# -*- coding: utf-8 -*-
#
# Benchmark 1 — Raw instruction throughput.
#
# For each entry in :data:`quacks7.bench.awl_gen.INSTRUCTIONS`:
#
#   1. Generate an unrolled OB1 with N repetitions of the instruction.
#   2. Generate the matching "setup-only" baseline (same DBs, FC/FBs,
#      preamble; empty body).
#   3. Measure scan cycle time over ~100 cycles in each program.
#   4. Report marginal ns/instruction = (measured_scan - baseline_scan) / N.
#
# Output: one result JSON per (instruction, mode) pair. ``runner.py``
# invokes this module once per mode.
#

from __future__ import annotations

import os
import statistics
from typing import Iterable, Optional

from quacks7.bench import awl_gen, harness


# S7-416 reference spec used for the "ratio_vs_s7_416" column.
# Bit instructions ~100 ns, word instructions ~200 ns. Source:
# PERFORMANCE_BENCHMARKS.md "Why this matters".
_SPEC_NS = {
    "bit": 100,
    "word": 200,
    "arith_i": 200,
    "arith_d": 300,
    "arith_r": 400,
    "cmp_i": 200,
    "cmp_r": 400,
    "jump": 100,
    "call": 1000,
    "db": 200,
    "indirect": 300,
    "timer": 300,
    "counter": 300,
}

DEFAULT_REPETITIONS = 1000
DEFAULT_CYCLES = 100


def run_one(instruction: str, repetitions: int, cycles: int,
            out_dir: str, mode: str, platform_info: dict,
            warmup: int = harness.WARMUP_CYCLES) -> dict:
    """Run benchmark-1 for one instruction. Returns the result dict and
    writes the JSON file.
    """
    spec = awl_gen.INSTRUCTIONS[instruction]
    category = spec["category"]
    label = spec["label"]

    # Measured program
    measured_src = awl_gen.generate(instruction, repetitions,
                                    measured=True).encode("ascii")
    baseline_src = awl_gen.generate(instruction, repetitions,
                                    measured=False).encode("ascii")

    # Build + measure baseline first so any GC/warm-up effects affect
    # both runs equally.
    sim_b, _cpu_b = harness.build_cpu(baseline_src)
    baseline_samples = harness.measure_scan(sim_b, cycles, warmup=warmup)

    sim_m, _cpu_m = harness.build_cpu(measured_src)
    measured_samples = harness.measure_scan(sim_m, cycles, warmup=warmup)

    baseline_median = statistics.median(baseline_samples)
    measured_median = statistics.median(measured_samples)
    marginal_ns = max(0.0, (measured_median - baseline_median)) / float(repetitions)

    # p95 of the marginal: approximate by taking p95 of measured and
    # subtracting baseline_median — can only be right or overestimate
    # the marginal, which is preferred over under-reporting.
    measured_p95 = harness.percentile(measured_samples, 95)
    marginal_p95 = max(0.0, (measured_p95 - baseline_median)) / float(repetitions)

    ins_per_sec = int(1e9 / marginal_ns) if marginal_ns > 0 else 0
    spec_ns = _SPEC_NS.get(category, 200)
    ratio = (marginal_ns / spec_ns) if spec_ns > 0 else 0.0

    results = {
        "iterations_per_cycle": repetitions,
        "cycles_measured": cycles,
        "baseline_scan_ns_median": int(baseline_median),
        "measured_scan_ns_median": int(measured_median),
        "ns_per_instruction_median": round(marginal_ns, 2),
        "ns_per_instruction_p95": round(marginal_p95, 2),
        "instructions_per_second": ins_per_sec,
        "s7_416_spec_ns": spec_ns,
        "ratio_vs_s7_416": round(ratio, 3),
        "baseline_stats": harness.summarize_samples(baseline_samples),
        "measured_stats": harness.summarize_samples(measured_samples),
        "category": category,
    }
    payload = harness.build_result(
        bench_name="raw_instruction_throughput",
        variant=label,
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
        notes=spec.get("note", ""),
    )
    path = harness.result_filename("bench1", instruction, mode, out_dir)
    harness.write_result(path, payload)
    return payload


def run_all(out_dir: str, mode: str, platform_info: dict,
            only: Optional[Iterable[str]] = None,
            repetitions: int = DEFAULT_REPETITIONS,
            cycles: int = DEFAULT_CYCLES) -> list:
    """Run benchmark-1 over ``only`` (or every entry in INSTRUCTIONS).

    Returns the list of result payloads. ``only`` is a list of keys
    matching :data:`awl_gen.INSTRUCTIONS`.
    """
    keys = list(only) if only is not None else list(awl_gen.INSTRUCTIONS)
    out = []
    for k in keys:
        result = run_one(k, repetitions, cycles, out_dir, mode,
                         platform_info)
        out.append(result)
    return out
