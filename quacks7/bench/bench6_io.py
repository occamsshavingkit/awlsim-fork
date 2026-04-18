# -*- coding: utf-8 -*-
#
# Benchmark 6 — Modbus + DP I/O overhead.
#
# Measures the impact on scan cycle time when I/O (Modbus master polls and
# DP round-trips) runs at the "safe point" between cycles.
#
# Variants (per spec):
#   * no_io                 — baseline, no I/O
#   * modbus_1_slave_10reg
#   * modbus_5_slaves_10reg_each
#   * dp_1_slave_16B
#   * dp_5_slaves_16B_each
#   * combined_3_modbus_3_dp
#
# Modbus slaves: use our own ModbusTcpServer with a static register map
# (no CPU interaction, memory-only register buffer). Masters poll these
# simulated slaves at 100 ms, which means each scan cycle pays roughly
# one poll worth of work at the safe point.
#
# DP slaves: drive pyprofibus's DPM1 master against CpPhyDummySlave with
# echoDX=True for an always-ready response. Each "slave" is a distinct
# slaveDesc entry. master.run() is called once per scan cycle.
#

from __future__ import annotations

import os
import socket
import threading
import time
from typing import List, Optional, Tuple

from quacks7.bench import awl_gen, harness


# ----------------------------------------------------------------------------
# Helpers: spin up fake Modbus slaves
# ----------------------------------------------------------------------------


def _free_ports(n: int) -> List[int]:
    """Pick N free ports in one shot and return them."""
    out = []
    socks = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            out.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return out


class _FakeSlaveMemory(object):
    """Minimal ModbusServer memory — bytearray with the AwlMemory
    fetch/store/fetchPyBytes interface the Modbus server relies on.
    """

    def __init__(self, n_bytes=256):
        self._buf = bytearray(n_bytes)

    def fetch(self, offset, width_bits):
        from awlsim.core.memory import make_AwlMemoryObject_fromBytes
        byte_off = offset.byteOffset
        if width_bits == 1:
            bit = (self._buf[byte_off] >> offset.bitOffset) & 1
            return make_AwlMemoryObject_fromBytes(bytes((bit,)), 1)
        n_bytes = width_bits // 8
        return make_AwlMemoryObject_fromBytes(
            bytes(self._buf[byte_off:byte_off + n_bytes]), width_bits)

    def fetchPyBytes(self, byte_off, bit_off, width_bits):
        """Zero-copy-ish byte read. The ModbusTcpServer fast path (Batch 2)
        bypasses AwlMemoryObject and expects raw bytes, so the fake slave
        memory must implement this or every holding-register read responds
        with exception 0x04.
        """
        if width_bits == 1:
            bit = (self._buf[byte_off] >> bit_off) & 1
            return bytes((bit,))
        n_bytes = width_bits // 8
        return bytes(self._buf[byte_off:byte_off + n_bytes])

    def store(self, offset, mem_obj):
        from awlsim.core.memory import AwlMemoryObject_asBytes
        raw = AwlMemoryObject_asBytes(mem_obj)
        byte_off = offset.byteOffset
        if len(raw) == 1 and mem_obj.width == 1:
            if raw[0] & 1:
                self._buf[byte_off] |= (1 << offset.bitOffset)
            else:
                self._buf[byte_off] &= ~(1 << offset.bitOffset)
        else:
            self._buf[byte_off:byte_off + len(raw)] = raw


class _FakeSlaveCpu(object):
    """Minimal CPU-like object for the slave-side Modbus server."""

    def __init__(self):
        self.flags = _FakeSlaveMemory(256)
        self.inputs = _FakeSlaveMemory(256)
        self.outputs = _FakeSlaveMemory(256)

    def getDB(self, n):
        return None


def _spawn_modbus_slave(port: int):
    """Start one ModbusTcpServer on ``port`` with a 10-register window."""
    from quacks7.modbus.config import (
        ModbusArea, ModbusServerConfig, ModbusServerMapping,
        ModbusRegisterMap,
    )
    from quacks7.modbus.server import ModbusTcpServer

    cfg = ModbusServerConfig(
        enabled=True,
        bind_address="127.0.0.1",
        bind_port=port,
        unit_id=1,
        register_map=ModbusRegisterMap(
            holding=[
                ModbusServerMapping(
                    modbus_address=0, count=10,
                    area=ModbusArea.M, byte_offset=0, kind="holding"),
            ],
        ),
    )
    cpu = _FakeSlaveCpu()
    # Seed the register bytes so reads return varied values.
    for i in range(20):
        cpu.flags._buf[i] = (i * 7 + 1) & 0xFF
    server = ModbusTcpServer(cfg, cpu)
    server.listen(host="127.0.0.1", port=port)

    stop = threading.Event()

    def loop():
        while not stop.is_set():
            server.poll(timeout=0.05)

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return server, t, stop


def _make_master(host: str, port: int, name: str, cpu):
    """Construct a ModbusMaster that reads 10 holding registers into M."""
    from quacks7.modbus.config import (
        ModbusArea, ModbusFunction, ModbusMasterMapping,
        ModbusTcpMasterConfig,
    )
    from quacks7.modbus.master import ModbusMaster

    cfg = ModbusTcpMasterConfig(
        name=name,
        host=host, port=port,
        unit_id=1,
        poll_interval_ms=100,
        timeout_ms=500,
        mappings=[
            ModbusMasterMapping(
                function=ModbusFunction.READ_HOLDING,
                modbus_address=0, count=10,
                area=ModbusArea.M, byte_offset=0),
        ],
    )
    master = ModbusMaster(cfg, cpu)
    master.connect()
    return master


# ----------------------------------------------------------------------------
# DP helpers
# ----------------------------------------------------------------------------


def _make_dp_master(n_slaves: int, io_size: int):
    """Build a pyprofibus DPM1 with ``n_slaves`` dummy slaves ready for
    DATA_EX. Returns (master, [slaveDesc, …]).
    """
    import pyprofibus
    import pyprofibus.dp_master as dpm_mod
    import pyprofibus.phy_dummy as phy_mod
    from pyprofibus import conf as pbconf_mod
    from pyprofibus import dp as dp_mod

    phy = phy_mod.CpPhyDummySlave(debug=False, echoDX=True)
    phy.setConfig(baudrate=19200)
    master = pyprofibus.DPM1(phy=phy, masterAddr=2, debug=False)

    descs = []
    for i in range(n_slaves):
        conf = pbconf_mod.PbConf._SlaveConf()
        conf.addr = 3 + i
        conf.inputSize = io_size
        conf.outputSize = io_size
        conf.diagPeriod = 0
        slaveDesc = dpm_mod.DpSlaveDesc(conf)
        slaveDesc.setCfgDataElements([
            dp_mod.DpCfgDataElement(dp_mod.DpCfgDataElement.ID_TYPE_OUT),
            dp_mod.DpCfgDataElement(dp_mod.DpCfgDataElement.ID_TYPE_IN),
        ])
        slaveDesc.setUserPrmData(bytearray([0x00, 0x00, 0x00]))
        slaveDesc.setSyncMode(True)
        slaveDesc.setFreezeMode(True)
        slaveDesc.setGroupMask(1)
        slaveDesc.setWatchdog(300)
        master.addSlave(slaveDesc)
        descs.append(slaveDesc)
    master.initialize()
    # Drive to DATA_EX.
    for _ in range(50):
        for d in descs:
            d.setMasterOutData(bytearray([0xAA] * io_size))
        master.run()
    return master, descs


# ----------------------------------------------------------------------------
# Benchmark variants
# ----------------------------------------------------------------------------


VARIANTS = [
    # (label, modbus_slaves, dp_slaves, dp_io_bytes)
    ("no_io",                   0, 0, 0),
    ("modbus_1_slave_10reg",    1, 0, 0),
    ("modbus_5_slaves_10reg",   5, 0, 0),
    ("dp_1_slave_16B",          0, 1, 16),
    ("dp_5_slaves_16B",         0, 5, 16),
    ("combined_3_modbus_3_dp",  3, 3, 16),
]


BASE_PROGRAM_SIZE = 1000
DEFAULT_CYCLES = 500


def run_one(variant, cycles: int, out_dir: str, mode: str,
            platform_info: dict) -> dict:
    label, n_mb, n_dp, dp_io = variant

    # DP variants need pyprofibus; skip cleanly if unavailable.
    if n_dp > 0:
        try:
            import pyprofibus  # noqa: F401
        except ImportError:
            results = {
                "program_size": BASE_PROGRAM_SIZE,
                "modbus_slaves": n_mb, "dp_slaves": n_dp,
                "dp_io_bytes": dp_io,
                "cycles_measured": 0,
                "skipped": True,
                "skip_reason": "pyprofibus not installed",
            }
            payload = harness.build_result(
                bench_name="modbus_dp_io_overhead",
                variant=label, mode=mode,
                platform_info_dict=platform_info,
                results_block=results,
                notes="skipped: pyprofibus not installed")
            path = harness.result_filename("bench6", label, mode, out_dir)
            harness.write_result(path, payload)
            return payload

    program = awl_gen.generate_mixed_program(BASE_PROGRAM_SIZE).encode("ascii")
    sim, cpu = harness.build_cpu(program)

    # Spin up Modbus slaves.
    slave_handles = []
    masters = []
    slave_ports = _free_ports(n_mb) if n_mb > 0 else []
    try:
        for i, port in enumerate(slave_ports):
            server, thread, stop_ev = _spawn_modbus_slave(port)
            slave_handles.append((server, thread, stop_ev))
        for i, port in enumerate(slave_ports):
            m = _make_master("127.0.0.1", port, "bench_%d" % i, cpu)
            masters.append(m)

        # Prepare DP.
        dp_master = None
        dp_descs = []
        if n_dp > 0:
            dp_master, dp_descs = _make_dp_master(n_dp, dp_io)

        def safe_point():
            """Run between-cycle I/O: one master.poll + one DP run per
            master / DP instance."""
            now_ms = time.monotonic() * 1000.0
            for m in masters:
                try:
                    m.poll(now_ms)
                except Exception:
                    pass
            if dp_master is not None:
                for d in dp_descs:
                    d.setMasterOutData(bytearray([0x55] * dp_io))
                try:
                    dp_master.run()
                except Exception:
                    pass

        # Warm-up.
        for _ in range(harness.WARMUP_CYCLES):
            safe_point()
            sim.runCycle()

        # Measure.
        samples = [0] * cycles
        import time as _t
        for i in range(cycles):
            safe_point()
            t0 = _t.perf_counter_ns()
            sim.runCycle()
            t1 = _t.perf_counter_ns()
            samples[i] = t1 - t0
        stats = harness.summarize_samples(samples)

        # Also record how many polls actually happened.
        poll_counts = [
            getattr(m, "_last_poll_ms", {}) and len(m._last_poll_ms)
            for m in masters]

    finally:
        for m in masters:
            try:
                m.close()
            except Exception:
                pass
        for server, thread, stop_ev in slave_handles:
            stop_ev.set()
            thread.join(timeout=1.0)
            server.close()
        if 'dp_master' in locals() and dp_master is not None:
            try:
                dp_master.destroy()
            except Exception:
                pass

    results = {
        "program_size": BASE_PROGRAM_SIZE,
        "modbus_slaves": n_mb,
        "dp_slaves": n_dp,
        "dp_io_bytes": dp_io,
        "cycles_measured": cycles,
        "scan_ns_stats": stats,
        "scan_ms_median": round(stats["median"] / 1e6, 3),
        "scan_ms_p95": round(stats["p95"] / 1e6, 3),
        "scan_ms_p99": round(stats["p99"] / 1e6, 3),
        "modbus_poll_count_per_master": poll_counts,
    }
    payload = harness.build_result(
        bench_name="modbus_dp_io_overhead",
        variant=label,
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
    )
    path = harness.result_filename("bench6", label, mode, out_dir)
    harness.write_result(path, payload)
    return payload


def run_all(out_dir: str, mode: str, platform_info: dict,
            cycles: int = DEFAULT_CYCLES,
            subset: Optional[List[str]] = None) -> list:
    variants = (VARIANTS if subset is None
                else [v for v in VARIANTS if v[0] in subset])
    out = []
    for v in variants:
        out.append(run_one(v, cycles, out_dir, mode, platform_info))
    return out
