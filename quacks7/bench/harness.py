# -*- coding: utf-8 -*-
#
# QuackS7 bench — measurement primitives.
#
# All benchmarks share this harness. The rules (see
# /home/abe/QuackS7/docs/architecture/PERFORMANCE_BENCHMARKS.md
# "Implementation notes for the Coder"):
#
#   * timing:    time.perf_counter_ns
#   * warm-up:   10 cycles before the measured window
#   * CPU pin:   os.sched_setaffinity to a single core
#   * platform:  /proc/cpuinfo + /proc/meminfo + os.uname() + sys.version
#   * reporting: median + p95 + p99 + sample count
#

from __future__ import annotations

import gc
import json
import os
import platform as _platform
import re
import statistics
import struct
import sys
import time
from typing import Callable, Iterable, List, Optional, Sequence


# ============================================================================
# Platform info
# ============================================================================


def _read_cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", "r") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
                if line.startswith("Model"):      # ARM: 'Model : Raspberry …'
                    return line.split(":", 1)[1].strip()
                if line.startswith("Hardware"):   # ARM fallback
                    return line.split(":", 1)[1].strip()
    except OSError:
        return _platform.processor() or "unknown"
    return _platform.processor() or "unknown"


def _read_cpu_cores() -> int:
    try:
        return os.cpu_count() or 1
    except OSError:
        return 1


def _read_ram_gib() -> float:
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return round(kb / (1024 * 1024), 2)
    except OSError:
        return 0.0
    return 0.0


def _read_kernel() -> str:
    u = os.uname()
    return "%s %s (%s)" % (u.sysname, u.release, u.machine)


def _read_python() -> str:
    return sys.version.split()[0]


def _read_cython_mode() -> str:
    val = os.getenv("AWLSIM_CYTHON", "0")
    try:
        iv = int(val)
    except ValueError:
        iv = 0
    return {0: "python", 1: "cython_try", 2: "cython_force",
            3: "cython_verbose"}.get(iv, "python")


def platform_info(extras: Optional[dict] = None) -> dict:
    """Capture the platform descriptor every benchmark writes into its
    result JSON. Never raises — on any /proc read failure we fall back
    to platform module defaults.
    """
    info = {
        "cpu_model": _read_cpu_model(),
        "cpu_cores": _read_cpu_cores(),
        "ram_gib": _read_ram_gib(),
        "kernel": _read_kernel(),
        "python": _read_python(),
        "awlsim_mode": _read_cython_mode(),
        "arch": _platform.machine(),
    }
    if extras:
        info.update(extras)
    return info


def platform_string(info: dict) -> str:
    """One-line platform summary for the JSON 'platform' field (matches
    the spec's example format closely)."""
    return ("%s, %s, %s GiB, %s"
            % (info["arch"], info["cpu_model"],
               info["ram_gib"], info["kernel"]))


# ============================================================================
# CPU pinning
# ============================================================================


def pin_to_core(core: int = 0) -> bool:
    """Pin the current process to a single CPU core to reduce measurement
    noise. Returns True on success, False if the platform does not support
    sched_setaffinity.
    """
    try:
        os.sched_setaffinity(0, {core})
        return True
    except (AttributeError, OSError, ValueError):
        return False


def current_affinity() -> list:
    try:
        return sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return []


# ============================================================================
# CPU build helper (shared by every benchmark that runs AWL)
# ============================================================================


def build_cpu(program_bytes, extended_insns: bool = True,
              setup_intctrl: bool = False):
    """Compile ``program_bytes`` into a running AwlSim / S7CPU.

    Lazy-imports the awlsim stack through ``awlsim_loader`` so Cython
    vs pure-Python selection respects AWLSIM_CYTHON.
    """
    from awlsim_loader.common import AwlSource     # noqa: F401
    from awlsim_loader.core import AwlSim          # noqa: F401
    from awlsim_loader.awlcompiler import AwlParser  # noqa: F401
    # Re-import into locals (loader objects are the real classes).
    from awlsim_loader import awlcompiler as _awlc
    from awlsim_loader import core as _core
    from awlsim_loader import common as _common

    parser = _awlc.AwlParser()
    src = _common.AwlSource.fromBytes("bench.awl", program_bytes)
    parser.parseSource(src)
    parseTree = parser.getParseTree()

    sim = _core.AwlSim()
    sim.reset()
    cpu = sim.getCPU()
    cpu.enableExtendedInsns(extended_insns)
    cpu.enableObTempPresets(True)

    sim.load(parseTree)
    sim.build()
    if setup_intctrl:
        cpu.setupInterruptController()
    sim.startup()
    return sim, cpu


# ============================================================================
# Timed scan-cycle runner
# ============================================================================


WARMUP_CYCLES = 10


def measure_scan(sim, n_cycles: int, warmup: int = WARMUP_CYCLES,
                 per_cycle_hook: Optional[Callable[[int], None]] = None
                 ) -> List[int]:
    """Run ``warmup + n_cycles`` scan cycles. Discard the warm-up window.
    Return a list of ns-per-cycle durations (length ``n_cycles``).
    """
    # Warm-up
    for _ in range(warmup):
        sim.runCycle()
    # Measure
    samples = [0] * n_cycles
    gc.disable()
    try:
        for i in range(n_cycles):
            if per_cycle_hook is not None:
                per_cycle_hook(i)
            t0 = time.perf_counter_ns()
            sim.runCycle()
            t1 = time.perf_counter_ns()
            samples[i] = t1 - t0
    finally:
        gc.enable()
    return samples


# ============================================================================
# Statistics helpers
# ============================================================================


def percentile(samples: Sequence[int], p: float) -> float:
    """Percentile in (0..100); nearest-rank method."""
    if not samples:
        return 0.0
    ordered = sorted(samples)
    k = max(0, min(len(ordered) - 1,
                   int(round((p / 100.0) * (len(ordered) - 1)))))
    return float(ordered[k])


def summarize_samples(samples: Sequence[int]) -> dict:
    if not samples:
        return {
            "count": 0,
            "median": 0, "mean": 0, "min": 0, "max": 0,
            "p50": 0, "p90": 0, "p95": 0, "p99": 0,
            "stdev": 0,
        }
    n = len(samples)
    return {
        "count": n,
        "median": int(statistics.median(samples)),
        "mean": int(statistics.fmean(samples)),
        "min": int(min(samples)),
        "max": int(max(samples)),
        "p50": percentile(samples, 50),
        "p90": percentile(samples, 90),
        "p95": percentile(samples, 95),
        "p99": percentile(samples, 99),
        "stdev": int(statistics.pstdev(samples)) if n > 1 else 0,
    }


# ============================================================================
# Result file I/O
# ============================================================================


def result_filename(bench: str, variant: str, mode: str,
                    out_dir: str) -> str:
    """Stable naming: bench-<slug>-<mode>.json.

    ``variant`` is slugified. Matches the spec output convention:
    one JSON file per (benchmark, variant, mode) triple.
    """
    slug = _slugify(variant)
    name = "%s-%s-%s.json" % (bench, slug, mode)
    return os.path.join(out_dir, name)


def _slugify(s: str) -> str:
    s = s.strip().lower()
    s = re.sub(r"[^a-z0-9]+", "_", s)
    return s.strip("_") or "na"


def write_result(path: str, payload: dict) -> None:
    """Write a result JSON. Creates the directory tree if missing."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")


def build_result(bench_name: str, variant: str, mode: str,
                 platform_info_dict: dict,
                 results_block: dict,
                 notes: str = "") -> dict:
    """Assemble the standard result-JSON payload."""
    return {
        "benchmark": bench_name,
        "variant": variant,
        "mode": mode,
        "platform": platform_string(platform_info_dict),
        "platform_detail": platform_info_dict,
        "python": platform_info_dict.get("python"),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime()),
        "notes": notes,
        "results": results_block,
    }


# ============================================================================
# Memory (RSS) reader
# ============================================================================


def read_rss_bytes() -> int:
    """Read VmRSS from /proc/self/status. Returns bytes."""
    try:
        with open("/proc/self/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return kb * 1024
    except OSError:
        pass
    return 0
