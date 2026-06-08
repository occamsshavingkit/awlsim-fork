# -*- coding: utf-8 -*-
#
# Benchmark 7 — Memory footprint (RSS).
#
# Reads VmRSS from /proc/self/status at 5 specified points. Each variant
# builds the required state in a new subprocess and reports RSS so the
# readings aren't polluted by earlier variants. Running everything in one
# process would under-report because Python holds onto freed arenas.
#
# Variants:
#   idle            — loader imported, no CPU built yet
#   empty_program   — CPU built with empty OB1
#   5000i_50db      — 5000-instruction program, 50 DBs
#   50000i_200db    — 50000-instruction program, 200 DBs
#   with_s7comm     — 5000-instruction + S7comm server bound + one session
#   with_s7_modbus  — 5000-instruction + S7comm + Modbus server + masters
#

from __future__ import annotations

import os
import subprocess
import sys
import time
from typing import List, Optional

from quacks7.bench import awl_gen, harness


VARIANTS = [
    "idle",
    "empty_program",
    "5000i_50db",
    "50000i_200db",
    "with_s7comm",
    "with_s7_modbus",
]


def _build_program_with_dbs(n_instr: int, n_dbs: int) -> str:
    """Mixed-composition program of size ``n_instr`` with ``n_dbs`` DBs
    declared (DB 10 .. DB 10+n-1). DB 1 stays reserved for the mix.
    """
    base = awl_gen.generate_mixed_program(n_instr)
    extra = ""
    for i in range(n_dbs):
        num = 10 + i
        extra += (
            "DATA_BLOCK DB %d\n"
            "STRUCT\n"
            "    B : ARRAY [0 .. 15] OF BYTE;\n"
            "END_STRUCT;\n"
            "BEGIN\n"
            "END_DATA_BLOCK\n\n" % num)
    # Prepend extra DBs before any existing content.
    return (extra + base)


# ----------------------------------------------------------------------------
# In-process driver — simulates building the scenario and reads RSS.
# ----------------------------------------------------------------------------


def _variant_payload(variant: str) -> int:
    """Build the scenario, then return VmRSS in bytes. All scenarios
    include the loader's baseline cost.
    """
    if variant == "idle":
        # Import awlsim but don't build anything.
        from awlsim_loader import common as _c       # noqa: F401
        from awlsim_loader import core as _co        # noqa: F401
        from awlsim_loader import awlcompiler as _a  # noqa: F401
        time.sleep(0.05)
        return harness.read_rss_bytes()

    if variant == "empty_program":
        src = awl_gen.generate_empty_ob1().encode("ascii")
        sim, cpu = harness.build_cpu(src)
        sim.runCycle()
        return harness.read_rss_bytes()

    if variant == "5000i_50db":
        src = _build_program_with_dbs(5000, 50).encode("ascii")
        sim, cpu = harness.build_cpu(src)
        sim.runCycle()
        return harness.read_rss_bytes()

    if variant == "50000i_200db":
        src = _build_program_with_dbs(50000, 200).encode("ascii")
        sim, cpu = harness.build_cpu(src)
        sim.runCycle()
        return harness.read_rss_bytes()

    if variant == "with_s7comm":
        src = _build_program_with_dbs(5000, 50).encode("ascii")
        sim, cpu = harness.build_cpu(src)
        sim.runCycle()
        from quacks7.s7comm.server import S7commServer
        server = S7commServer(cpu=cpu)
        server.listen(host="127.0.0.1", port=0)
        # Open one connection to exercise the session alloc path.
        import socket
        from quacks7.s7comm import cotp, tpkt
        host, port = server.listen_addr
        s = socket.create_connection((host, port), timeout=1.0)
        try:
            cr = cotp.CotpConnect(
                pdu_type=cotp.COTP_PDU_CR,
                dst_ref=0x0000, src_ref=0x0001,
                src_tsap=b"\x01\x00", dst_tsap=b"\x01\x02")
            s.sendall(tpkt.encode(cotp.encode_connect(cr)))
            server.poll(timeout=0.1)
        finally:
            s.close()
        server.close()
        return harness.read_rss_bytes()

    if variant == "with_s7_modbus":
        src = _build_program_with_dbs(5000, 50).encode("ascii")
        sim, cpu = harness.build_cpu(src)
        sim.runCycle()
        from quacks7.s7comm.server import S7commServer
        from quacks7.modbus.server import ModbusTcpServer
        from quacks7.modbus.config import (
            ModbusArea, ModbusServerConfig, ModbusServerMapping,
            ModbusRegisterMap,
        )
        s7 = S7commServer(cpu=cpu)
        s7.listen(host="127.0.0.1", port=0)
        # pydantic's ModbusServerConfig requires bind_port >= 1; use any
        # free ephemeral port we pick up-front, since listen(port=0) would
        # also need the same validation.
        import socket as _sock
        _s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        _s.bind(("127.0.0.1", 0))
        _mb_port = _s.getsockname()[1]
        _s.close()
        mb_cfg = ModbusServerConfig(
            enabled=True,
            bind_address="127.0.0.1", bind_port=_mb_port, unit_id=1,
            register_map=ModbusRegisterMap(
                holding=[
                    ModbusServerMapping(
                        modbus_address=0, count=10,
                        area=ModbusArea.M, byte_offset=0, kind="holding"),
                ],
            ),
        )
        mb = ModbusTcpServer(mb_cfg, cpu)
        mb.listen(host="127.0.0.1", port=_mb_port)
        s7.poll(timeout=0.05)
        mb.poll(timeout=0.05)
        s7.close(); mb.close()
        return harness.read_rss_bytes()

    raise ValueError("unknown variant: %s" % variant)


# ----------------------------------------------------------------------------
# Subprocess wrapper — keeps variants isolated so RSS never gets
# polluted by earlier scenarios.
# ----------------------------------------------------------------------------


def _subprocess_measure(variant: str, mode: str) -> int:
    """Run ``_variant_payload`` in a fresh Python subprocess; return RSS."""
    env = os.environ.copy()
    if mode == "cython":
        env["AWLSIM_CYTHON"] = "2"
        # Inherit the Cython build path from the calling env if set; else
        # resolve it locally so subprocess-based measurements don't
        # silently fall back to pure Python.
        if "PYTHONPATH" in env and "awlsim_cython" in env["PYTHONPATH"]:
            pass  # Caller already set it up.
        else:
            import glob as _g
            root = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "..", "..", "build"))
            for cand in _g.glob(os.path.join(root, "lib.*")):
                if os.path.isdir(os.path.join(cand, "awlsim_cython")):
                    existing = env.get("PYTHONPATH", "")
                    env["PYTHONPATH"] = (
                        cand + (":" + existing if existing else ""))
                    break
    else:
        env["AWLSIM_CYTHON"] = "0"
    script = (
        "from quacks7.bench import bench7_memory as m;"
        "import sys;"
        "print(m._variant_payload(sys.argv[1]))")
    cp = subprocess.run(
        [sys.executable, "-c", script, variant],
        env=env, capture_output=True, text=True, timeout=300)
    if cp.returncode != 0:
        raise RuntimeError("subprocess failed: %s" % cp.stderr)
    # Last line of stdout is the RSS.
    lines = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError("subprocess emitted no output")
    return int(lines[-1])


# ----------------------------------------------------------------------------
# Runner
# ----------------------------------------------------------------------------


def run_one(variant: str, out_dir: str, mode: str,
            platform_info: dict) -> dict:
    rss_bytes = _subprocess_measure(variant, mode)
    results = {
        "variant": variant,
        "rss_bytes": rss_bytes,
        "rss_mib": round(rss_bytes / (1024 * 1024), 2),
    }
    payload = harness.build_result(
        bench_name="memory_footprint",
        variant=variant,
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
    )
    path = harness.result_filename("bench7", variant, mode, out_dir)
    harness.write_result(path, payload)
    return payload


def run_all(out_dir: str, mode: str, platform_info: dict,
            subset: Optional[List[str]] = None) -> list:
    variants = VARIANTS if subset is None else list(subset)
    out = []
    for v in variants:
        out.append(run_one(v, out_dir, mode, platform_info))
    return out
