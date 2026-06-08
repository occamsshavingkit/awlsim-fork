# -*- coding: utf-8 -*-
#
# Benchmark 2 — Scan cycle time for synthetic programs.
#
# Measures median scan cycle time against program size. Mix per spec:
# 40% bit logic, 20% load/transfer, 15% arith+cmp, 10% call, 10% jump,
# 5% timer/counter. The generator enforces the mix via ``_mix_chunk``.
#
# Program sizes per spec:
#   100, 500, 1000, 5000, 10000, 50000 instructions.
#
# Measurement: 1000 cycles (or the CI-reduced subset).
#

from __future__ import annotations

import statistics
from typing import Iterable, List, Optional

from quacks7.bench import awl_gen, harness


PROGRAM_SIZES = [100, 500, 1000, 5000, 10000, 50000]
CI_PROGRAM_SIZES = [100, 500, 1000]
DEFAULT_CYCLES = 1000
CI_CYCLES = 100

# Cycle-time targets — programs that fit inside these at median are the
# headline claim of this benchmark.
CYCLE_TARGETS_MS = {
    "ob35_10ms": 10,
    "ob1_100ms": 100,
    "batch_500ms": 500,
}


def run_one(size: int, cycles: int, out_dir: str, mode: str,
            platform_info: dict,
            warmup: int = harness.WARMUP_CYCLES) -> dict:
    src = awl_gen.generate_mixed_program(size).encode("ascii")
    sim, _cpu = harness.build_cpu(src)
    samples = harness.measure_scan(sim, cycles, warmup=warmup)
    stats = harness.summarize_samples(samples)
    median_ms = stats["median"] / 1e6
    targets = {}
    for name, ms in CYCLE_TARGETS_MS.items():
        targets[name] = median_ms <= ms
    results = {
        "program_size": size,
        "cycles_measured": cycles,
        "scan_ns_stats": stats,
        "scan_ms_median": round(median_ms, 3),
        "scan_ms_p95": round(stats["p95"] / 1e6, 3),
        "scan_ms_p99": round(stats["p99"] / 1e6, 3),
        "fits_cycle_target": targets,
    }
    payload = harness.build_result(
        bench_name="scan_cycle_time",
        variant=f"{size}_instructions",
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
    )
    path = harness.result_filename(
        "bench2", f"size_{size}", mode, out_dir)
    harness.write_result(path, payload)
    return payload


def run_all(out_dir: str, mode: str, platform_info: dict,
            sizes: Optional[Iterable[int]] = None,
            cycles: int = DEFAULT_CYCLES) -> list:
    sizes = list(sizes) if sizes is not None else PROGRAM_SIZES
    out = []
    for sz in sizes:
        # For very large programs, a full 1000-cycle measurement would be
        # too long. Scale cycles down quadratically with size beyond 10k.
        cycles_this = cycles
        if sz >= 10000:
            cycles_this = max(100, cycles // (sz // 5000))
        out.append(run_one(sz, cycles_this, out_dir, mode, platform_info))
    return out
