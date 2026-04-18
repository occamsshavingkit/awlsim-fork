# -*- coding: utf-8 -*-
#
# Benchmark 3 — S7comm response latency.
#
# A client (python-snap7 if installed, else the fallback) measures round-
# trip time from request send to response received, while the CPU is
# running a program of known size. Reports p50 / p95 / p99.
#
# The S7comm server runs in a background thread polling the shared CPU;
# the main thread drives ``sim.runCycle()`` in a parallel thread so the
# system behaves like a real awlsim-server deployment (select loop +
# per-cycle runner).
#
# Test matrix (from the spec):
#
#   | Program size | Read size       | Label               |
#   |---|---|---|
#   | Empty        | 1 byte          | empty_1B            |
#   | Empty        | 100 bytes       | empty_100B          |
#   | 1,000 instr  | 1 byte          | 1000_1B             |
#   | 5,000 instr  | 1 byte          | 5000_1B             |
#   | 5,000 instr  | 100 bytes       | 5000_100B           |
#   | 5,000 instr  | 960 bytes       | 5000_960B           |
#

from __future__ import annotations

import socket
import threading
import time
from typing import List, Optional, Tuple

from quacks7.bench import awl_gen, harness


# The S7comm server reads bytes out of whatever memory the CPU exposes.
# We write a known pattern into M0..M127 and DB10.DBB0..DBB999 before
# the first request so the response lengths are stable.


# Which client to use: snap7 >= 3.0 (top-level snap7.Client / snap7.Area and
# a tcp_port kwarg on connect() — lets us target the server's ephemeral
# port), else our in-tree wire-compat fallback. The legacy snap7 v1 API is
# not supported: v1's connect(host, rack, slot) hardcoded port 102, so it
# could never reach this bench's ephemeral-port server anyway.
def _pick_client():
    try:
        import snap7
    except ImportError:
        return "fallback"
    if not hasattr(snap7, "Area") or not hasattr(snap7, "Client"):
        return "fallback"
    return "snap7"


_CLIENT_KIND = _pick_client()


# ----------------------------------------------------------------------------
# Program catalogue (Bench 3)
# ----------------------------------------------------------------------------

SCENARIOS = [
    # (variant_label, program_size, read_size_bytes, area, db_number, start)
    ("empty_1B",       0,    1,   "M", 0, 0),
    ("empty_100B",     0,   100,  "DB", 1, 0),
    ("1000_1B",      1000,    1,  "M", 0, 0),
    ("5000_1B",      5000,    1,  "M", 0, 0),
    ("5000_100B",    5000,  100,  "DB", 1, 0),
    ("5000_960B",    5000,  960,  "DB", 1, 0),
]


DEFAULT_REQUESTS = 1000
CI_REQUESTS = 50


# ----------------------------------------------------------------------------
# Runner infra
# ----------------------------------------------------------------------------


class _CpuRunner(threading.Thread):
    """Drive sim.runCycle() in a loop. Stops when stop() is called."""

    def __init__(self, sim, period_s: float = 0.0):
        super().__init__(daemon=True)
        self.sim = sim
        self.period_s = period_s
        self._stop_evt = threading.Event()

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        while not self._stop_evt.is_set():
            try:
                self.sim.runCycle()
            except Exception:
                self._stop_evt.set()
                return
            if self.period_s > 0:
                time.sleep(self.period_s)


class _ServerThread(threading.Thread):
    def __init__(self, server):
        super().__init__(daemon=True)
        self.server = server
        self._stop_evt = threading.Event()

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:
        # Use a short but non-zero timeout: a true zero-timeout busy-loop
        # would starve the CPU thread (especially in Python mode where GIL
        # contention already makes things tight). 1 ms is a good balance;
        # select() returns immediately when data arrives, so this only
        # caps the idle wake latency.
        while not self._stop_evt.is_set():
            self.server.poll(timeout=0.001)


def _build_program(size: int) -> bytes:
    """Mixed-composition program of requested size; empty if size==0.

    Always include DB1 + M area so the S7comm client can read from
    predictable locations.
    """
    if size == 0:
        src = (
            "DATA_BLOCK DB 1\n"
            "STRUCT\n"
            "    BUF : ARRAY [0 .. 999] OF BYTE;\n"
            "END_STRUCT;\n"
            "BEGIN\n"
            "END_DATA_BLOCK\n\n"
            "ORGANIZATION_BLOCK OB 1\n"
            "BEGIN\n"
            "    NOP   0\n"
            "END_ORGANIZATION_BLOCK\n"
        )
        src = src.replace("\n", "\r\n")
        return src.encode("ascii")
    # Mixed program, plus a larger DB for the 960-byte reads.
    base = awl_gen.generate_mixed_program(size)
    # Replace the default DB1 with a bigger one so DBW 0..999 is valid.
    big_db = (
        "DATA_BLOCK DB 1\n"
        "STRUCT\n"
        "    BUF : ARRAY [0 .. 999] OF BYTE;\n"
        "END_STRUCT;\n"
        "BEGIN\n"
        "END_DATA_BLOCK\n\n"
    )
    # The generator emits "DATA_BLOCK DB 1" at the top; splice over it.
    marker = "DATA_BLOCK DB 1"
    idx = base.find(marker)
    if idx < 0:
        return (big_db + base).replace("\n", "\r\n").encode("ascii")
    # Find the END_DATA_BLOCK for that DB and replace the span.
    end_marker = "END_DATA_BLOCK"
    end_idx = base.find(end_marker, idx) + len(end_marker)
    # Include any trailing blank line.
    while end_idx < len(base) and base[end_idx] in "\r\n":
        end_idx += 1
    spliced = base[:idx] + big_db + base[end_idx:]
    return spliced.encode("ascii")


def _start_server_and_cpu(program_bytes: bytes,
                           run_cpu: bool = True) -> Tuple[object, object,
                                                          _ServerThread,
                                                          Optional[_CpuRunner],
                                                          str, int]:
    """Build the CPU, start an S7comm server pointing at it, start a CPU
    runner thread, return all handles.

    ``run_cpu=False`` skips the cpu-runner thread (for the ``empty_*``
    scenarios where the spec says "0-instruction program" meaning no
    scan activity competing for the GIL).
    """
    from quacks7.s7comm.server import S7commServer

    sim, cpu = harness.build_cpu(program_bytes)

    # Prime M0..M15 and DB1 via setDataBytes — that's the only write path
    # accessible from Python in a Cython build (``store`` is cdef-only).
    try:
        m_bytes = cpu.flags.getDataBytes()
        m_bytes = bytearray(m_bytes)
        for i in range(16):
            if i < len(m_bytes):
                m_bytes[i] = i & 0xFF
        cpu.flags.setDataBytes(m_bytes)
    except Exception:
        pass

    # Look up DB1 via allDBs() — cpu.getDB() is cdef-only in Cython builds.
    db1 = None
    try:
        for db in cpu.allDBs():
            if db.index == 1:
                db1 = db
                break
    except Exception:
        db1 = None
    if db1 is not None:
        try:
            mem = db1.structInstance.memory
            buf = bytearray(mem.getDataBytes())
            for i in range(min(1000, len(buf))):
                buf[i] = (i * 7 + 3) & 0xFF
            mem.setDataBytes(buf)
        except Exception:
            pass

    server = S7commServer(cpu=cpu)
    host, port = server.listen(host="127.0.0.1", port=0)
    server_thread = _ServerThread(server)
    server_thread.start()
    cpu_thread = None
    if run_cpu:
        cpu_thread = _CpuRunner(sim, period_s=0.0)
        cpu_thread.start()
    return sim, server, server_thread, cpu_thread, host, port


def _get_client():
    if _CLIENT_KIND == "snap7":
        import snap7
        return snap7.Client(), "snap7"
    from quacks7.bench._fallback_client import FallbackClient
    return FallbackClient(timeout=1.0), "fallback"


def _area_code(client, area: str):
    """Return the area code the active client's read_area() expects.

    snap7 v3 takes the snap7.Area enum directly (integer-valued: MK=131,
    DB=132, PE=129, PA=130), which is wire-identical to the fallback's
    AREA_* byte constants (0x83/0x84/0x81/0x82).
    """
    if _CLIENT_KIND == "snap7":
        import snap7
        return {"M": snap7.Area.MK,
                "DB": snap7.Area.DB,
                "I": snap7.Area.PE,
                "Q": snap7.Area.PA}[area]
    from quacks7.bench._fallback_client import AREA_M, AREA_DB, AREA_I, AREA_Q
    return {"M": AREA_M, "DB": AREA_DB, "I": AREA_I, "Q": AREA_Q}[area]


# ----------------------------------------------------------------------------
# One scenario
# ----------------------------------------------------------------------------


def _skip_payload(label: str, size: int, read_size: int, area_name: str,
                  db_number: int, mode: str, platform_info: dict,
                  reason: str) -> dict:
    """Emit a result payload with skipped=True and the failure reason."""
    results = {
        "program_size": size,
        "read_size_bytes": read_size,
        "area": area_name,
        "db_number": db_number,
        "requests": 0,
        "skipped": True,
        "skip_reason": reason,
        "client_kind": _CLIENT_KIND,
    }
    return harness.build_result(
        bench_name="s7comm_response_latency",
        variant=label, mode=mode,
        platform_info_dict=platform_info, results_block=results,
        notes="skipped: " + reason)


def run_one(scenario, n_requests: int, out_dir: str, mode: str,
            platform_info: dict) -> dict:
    label, size, read_size, area_name, db_number, start = scenario
    program = _build_program(size)
    # For the ``empty_*`` scenarios (size==0 per spec) we skip running
    # the CPU thread: the spec's baseline measurement isolates the server
    # response path, not scan activity.
    sim, server, server_thread, cpu_thread, host, port = \
        _start_server_and_cpu(program, run_cpu=(size > 0))
    skip_reason: Optional[str] = None
    samples: List[int] = []
    t_start = 0
    t_end = 0
    try:
        # Let CPU settle for a few cycles (if running).
        time.sleep(0.05)
        client, kind = _get_client()
        try:
            if kind == "snap7":
                # snap7 v3: tcp_port kwarg targets our ephemeral port
                # instead of the default S7 PLC port 102.
                client.connect(host, 0, 0, tcp_port=port)
            else:
                client.connect_to(host, port)
        except Exception as e:
            skip_reason = "connect failed: %s" % e
            client = None
        if client is not None and skip_reason is None:
            area_code = _area_code(client, area_name)
            # Warm-up 5 requests — if any fails, mark the variant skipped.
            try:
                for _ in range(5):
                    if kind == "snap7":
                        client.read_area(
                            area_code, db_number, start, read_size)
                    else:
                        client.read_area(
                            area_code, db_number, start, read_size)
            except Exception as e:
                skip_reason = "warmup read failed: %s" % e
            if skip_reason is None:
                t_start = time.perf_counter_ns()
                for _ in range(n_requests):
                    t0 = time.perf_counter_ns()
                    try:
                        if kind == "snap7":
                            client.read_area(
                                area_code, db_number, start, read_size)
                        else:
                            client.read_area(
                                area_code, db_number, start, read_size)
                    except Exception as e:
                        skip_reason = "read failed mid-run: %s" % e
                        break
                    t1 = time.perf_counter_ns()
                    samples.append(t1 - t0)
                t_end = time.perf_counter_ns()
            try:
                if kind == "snap7":
                    client.disconnect()
                else:
                    client.disconnect()
            except Exception:
                pass
    finally:
        if cpu_thread is not None:
            cpu_thread.stop()
            cpu_thread.join(timeout=1.0)
        server_thread.stop()
        server_thread.join(timeout=1.0)
        server.close()

    if skip_reason is not None or not samples:
        reason = skip_reason or "no samples collected"
        payload = _skip_payload(
            label, size, read_size, area_name, db_number, mode,
            platform_info, reason)
        path = harness.result_filename("bench3", label, mode, out_dir)
        harness.write_result(path, payload)
        return payload

    stats = harness.summarize_samples(samples)
    wall_s = (t_end - t_start) / 1e9
    results = {
        "program_size": size,
        "read_size_bytes": read_size,
        "area": area_name,
        "db_number": db_number,
        "requests": n_requests,
        "wall_seconds": round(wall_s, 3),
        "requests_per_second": int(n_requests / wall_s) if wall_s > 0 else 0,
        "latency_ns_stats": stats,
        "latency_ms_median": round(stats["median"] / 1e6, 3),
        "latency_ms_p50": round(stats["p50"] / 1e6, 3),
        "latency_ms_p95": round(stats["p95"] / 1e6, 3),
        "latency_ms_p99": round(stats["p99"] / 1e6, 3),
        "client_kind": _CLIENT_KIND,
    }
    notes = ("using fallback client (no python-snap7)"
             if _CLIENT_KIND == "fallback" else "")
    payload = harness.build_result(
        bench_name="s7comm_response_latency",
        variant=label,
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
        notes=notes,
    )
    path = harness.result_filename("bench3", label, mode, out_dir)
    harness.write_result(path, payload)
    return payload


def run_all(out_dir: str, mode: str, platform_info: dict,
            requests: int = DEFAULT_REQUESTS,
            subset: Optional[list] = None) -> list:
    scenarios = SCENARIOS if subset is None else [
        s for s in SCENARIOS if s[0] in subset]
    out = []
    for sc in scenarios:
        out.append(run_one(sc, requests, out_dir, mode, platform_info))
    return out
