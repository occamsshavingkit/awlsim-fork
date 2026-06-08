# -*- coding: utf-8 -*-
#
# Benchmark 5 — Interrupt dispatch overhead.
#
# Baseline: OB1 running a 1000-instruction program with no interrupts.
# Variants then add OB35 at 100 ms (with varying body sizes) and OB35+OB36
# both firing. Measurement is OB1 scan time median + p99 as OB35/OB36
# preemption activity scales.
#
# Drives ``monotonic_time`` via a FakeClock the same way
# test_sfc_tier2.py does, so the test is deterministic.
#

from __future__ import annotations

from typing import Iterable, List, Optional

from quacks7.bench import awl_gen, harness


OB1_BASE_INSNS = 1000
DEFAULT_CYCLES = 1000
CI_CYCLES = 200


# Each variant: (label, ob35_instructions, ob36_instructions)
VARIANTS = [
    ("no_interrupts",     None, None),
    ("ob35_empty",          0,  None),
    ("ob35_100",          100,  None),
    ("ob35_1000",        1000,  None),
    ("ob35_100_ob36_100", 100,  100),
]


class _FakeClock(object):
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def _patch_clock(clock):
    """Install the FakeClock as the monotonic source. Returns a
    restore-function for the caller's finally clause.
    """
    import awlsim.common.monotonic as _mon
    import awlsim.core.cpu as _cpu_mod
    old_mon = _mon.monotonic_time
    old_cpu = _cpu_mod.monotonic_time
    old_defaults = _cpu_mod.S7CPU.updateTimestamp.__defaults__
    _mon.monotonic_time = clock
    _cpu_mod.monotonic_time = clock
    _cpu_mod.S7CPU.updateTimestamp.__defaults__ = (clock,)

    def restore():
        _mon.monotonic_time = old_mon
        _cpu_mod.monotonic_time = old_cpu
        _cpu_mod.S7CPU.updateTimestamp.__defaults__ = old_defaults
    return restore


def _build_program(ob1_insns: int, ob35_insns: Optional[int],
                   ob36_insns: Optional[int]) -> bytes:
    """Compose an AWL source with OB1 + optional OB35 / OB36.

    Each extra OB contains a trivial counter + N filler increments. The
    aim is to pay real instruction cost without tripping timer / counter
    limits.
    """
    parts = []
    # DB1 for the mixed_program's DBW targets.
    parts.append(
        "DATA_BLOCK DB 1\n"
        "STRUCT\n"
        "    BUF : ARRAY [0 .. 63] OF BYTE;\n"
        "END_STRUCT;\n"
        "BEGIN\n"
        "END_DATA_BLOCK\n\n"
    )

    def _filler(mw_offset: int, count: int) -> str:
        lines = []
        for i in range(count):
            # L / L / +I / T pattern (4 insns) repeated count//4 times.
            lines.append("    L     MW %d" % ((mw_offset + (i % 16)) & 0xFF))
            lines.append("    L     %d" % ((i & 0x7F) + 1))
            lines.append("    +I")
            lines.append("    T     MW %d" % ((mw_offset + (i % 16)) & 0xFF))
        return "\n".join(lines[:count]) + "\n"

    # OB1: a lightweight counter plus the filler.
    parts.append(
        "ORGANIZATION_BLOCK OB 1\n"
        "BEGIN\n"
        "    L     MW 0\n"
        "    L     1\n"
        "    +I\n"
        "    T     MW 0\n"
        + (_filler(100, max(0, ob1_insns - 4)) if ob1_insns > 4 else "")
        + "END_ORGANIZATION_BLOCK\n\n"
    )

    if ob35_insns is not None:
        parts.append(
            "ORGANIZATION_BLOCK OB 35\n"
            "BEGIN\n"
            "    L     MW 200\n"
            "    L     1\n"
            "    +I\n"
            "    T     MW 200\n"
            + (_filler(220, max(0, ob35_insns - 4)) if ob35_insns > 4 else "")
            + "END_ORGANIZATION_BLOCK\n\n"
        )
    if ob36_insns is not None:
        parts.append(
            "ORGANIZATION_BLOCK OB 36\n"
            "BEGIN\n"
            "    L     MW 240\n"
            "    L     1\n"
            "    +I\n"
            "    T     MW 240\n"
            + (_filler(260, max(0, ob36_insns - 4)) if ob36_insns > 4 else "")
            + "END_ORGANIZATION_BLOCK\n\n"
        )

    src = "".join(parts)
    return src.replace("\n", "\r\n").encode("ascii")


def run_one(variant, cycles: int, out_dir: str, mode: str,
            platform_info: dict) -> dict:
    label, ob35_n, ob36_n = variant
    clock = _FakeClock()
    restore = _patch_clock(clock)
    try:
        program = _build_program(OB1_BASE_INSNS, ob35_n, ob36_n)
        sim, cpu = harness.build_cpu(program, setup_intctrl=(ob35_n is not None
                                                             or ob36_n is not None))
        # Register sources for OB 35 / OB 36 if present.
        if cpu.intCtrl is not None:
            from quacks7.intctrl import CyclicEventSource
            if ob35_n is not None:
                cpu.intCtrl.register_event_source(
                    CyclicEventSource(ob_number=35, period_s=0.1,
                                      priority=12))
            if ob36_n is not None:
                cpu.intCtrl.register_event_source(
                    CyclicEventSource(ob_number=36, period_s=0.05,
                                      priority=13))

        # Warm up.
        for _ in range(harness.WARMUP_CYCLES):
            clock.advance(0.01)
            sim.runCycle()

        samples = [0] * cycles
        import time as _t
        for i in range(cycles):
            clock.advance(0.01)  # 10 ms per cycle → OB35 fires every 10th
            t0 = _t.perf_counter_ns()
            sim.runCycle()
            t1 = _t.perf_counter_ns()
            samples[i] = t1 - t0

        stats = harness.summarize_samples(samples)
    finally:
        restore()

    results = {
        "ob1_base_instructions": OB1_BASE_INSNS,
        "ob35_instructions": ob35_n,
        "ob36_instructions": ob36_n,
        "cycles_measured": cycles,
        "synthetic_clock_step_ms": 10,
        "scan_ns_stats": stats,
        "scan_ms_median": round(stats["median"] / 1e6, 3),
        "scan_ms_p95": round(stats["p95"] / 1e6, 3),
        "scan_ms_p99": round(stats["p99"] / 1e6, 3),
    }
    payload = harness.build_result(
        bench_name="interrupt_dispatch_overhead",
        variant=label,
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
    )
    path = harness.result_filename("bench5", label, mode, out_dir)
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
