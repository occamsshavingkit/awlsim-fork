# -*- coding: utf-8 -*-
#
# quacks7.bench.runner — CLI driver for the full suite.
#
# Usage:
#   python -m quacks7.bench.runner [--mode={python|cython|both}]
#                                   [--subset=1,2,3]
#                                   [--out=DIR]
#                                   [--ci]
#                                   [--skip=3,4]
#
# For --mode=both, the subprocess re-invokes itself twice, once per mode,
# setting AWLSIM_CYTHON accordingly. AWLSIM_CYTHON must be set BEFORE any
# awlsim import — attempting to toggle it mid-process is meaningless.
#
# The --ci flag runs the quick-subset: bench1 four instructions + bench2
# at 100/500/1000 sizes only. Target ~60s total.
#

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from typing import List, Optional

from quacks7.bench import harness


BENCH_ORDER = ["1", "2", "3", "4", "5", "6", "7"]


def _parse_subset(arg: Optional[str]) -> Optional[List[str]]:
    if not arg:
        return None
    raw = [x.strip() for x in arg.split(",") if x.strip()]
    return raw


def _run_subset_in_mode(mode: str, subset: List[str], out_dir: str,
                        ci: bool) -> None:
    """Invoke one benchmark-mode pass. We are already running in the
    correct AWLSIM_CYTHON environment; this function just dispatches.
    """
    os.makedirs(out_dir, exist_ok=True)
    info = harness.platform_info({"bench_mode": mode})
    harness.pin_to_core(0)

    t_start = time.perf_counter()

    if "1" in subset:
        from quacks7.bench import bench1_instructions as b1
        if ci:
            # CI: four most-common instructions, 1000 reps, fewer cycles
            b1.run_all(out_dir, mode, info,
                       only=["U", "L_MW", "PLUS_I", "CALL_FC"],
                       repetitions=1000, cycles=20)
        else:
            b1.run_all(out_dir, mode, info)

    if "2" in subset:
        from quacks7.bench import bench2_scan as b2
        if ci:
            b2.run_all(out_dir, mode, info,
                       sizes=[100, 500, 1000], cycles=100)
        else:
            b2.run_all(out_dir, mode, info)

    if not ci:
        if "3" in subset:
            from quacks7.bench import bench3_s7comm as b3
            b3.run_all(out_dir, mode, info, requests=500)
        if "4" in subset:
            from quacks7.bench import bench4_multi as b4
            b4.run_all(out_dir, mode, info)
        if "5" in subset:
            from quacks7.bench import bench5_interrupts as b5
            b5.run_all(out_dir, mode, info)
        if "6" in subset:
            from quacks7.bench import bench6_io as b6
            b6.run_all(out_dir, mode, info)
        if "7" in subset:
            from quacks7.bench import bench7_memory as b7
            b7.run_all(out_dir, mode, info)

    t_end = time.perf_counter()
    sys.stderr.write(
        "[runner] mode=%s elapsed=%.1fs\n" % (mode, t_end - t_start))


def _cython_build_pythonpath() -> Optional[str]:
    """Locate the built awlsim_cython artifact directory, if present."""
    import glob as _g
    root = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "build"))
    # build/lib.linux-aarch64-cpython-312 or similar.
    for cand in _g.glob(os.path.join(root, "lib.*")):
        if os.path.isdir(os.path.join(cand, "awlsim_cython")):
            return cand
    return None


def _run_mode_via_subprocess(mode: str, subset: List[str],
                             out_dir: str, ci: bool) -> int:
    """Run one mode in a fresh python subprocess with AWLSIM_CYTHON set."""
    env = os.environ.copy()
    if mode == "cython":
        env["AWLSIM_CYTHON"] = "2"
        # Prepend the Cython build dir so ``import awlsim_cython`` works.
        build_dir = _cython_build_pythonpath()
        if build_dir is not None:
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = (build_dir + (":" + existing if existing
                                               else ""))
        else:
            sys.stderr.write(
                "[runner] WARNING: no Cython build dir found; "
                "mode=cython will fall back to Python\n")
    elif mode == "python":
        env["AWLSIM_CYTHON"] = "0"
    else:
        raise ValueError("bad mode for subprocess: %s" % mode)
    cmd = [sys.executable, "-m", "quacks7.bench.runner",
           "--mode=" + mode,
           "--subset=" + ",".join(subset),
           "--out=" + out_dir,
           "--_inprocess"]
    if ci:
        cmd.append("--ci")
    sys.stderr.write("[runner] subprocess: %s\n" % " ".join(cmd))
    cp = subprocess.run(cmd, env=env)
    return cp.returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="QuackS7 benchmark suite")
    ap.add_argument("--mode", choices=("python", "cython", "both"),
                    default="both",
                    help="Which interpreter path to measure.")
    ap.add_argument("--subset", default=None,
                    help="Comma-separated bench numbers (1..7). Default: "
                         "all except 8 (8 runs automatically at the end).")
    ap.add_argument("--out", default=None,
                    help="Output directory. Default: "
                         "docs/coder/benchmarks/<timestamp>/")
    ap.add_argument("--ci", action="store_true",
                    help="Run the CI quick-subset (bench1 + bench2 only, "
                         "reduced sizes). ~60s total target.")
    ap.add_argument("--_inprocess", action="store_true",
                    help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    subset = _parse_subset(args.subset) or list(BENCH_ORDER)
    if args.ci:
        subset = [b for b in subset if b in ("1", "2")]

    out_dir = args.out
    if out_dir is None:
        stamp = time.strftime("%Y%m%d_%H%M%S")
        out_dir = os.path.abspath(
            os.path.join(
                os.path.dirname(__file__), "..", "..",
                "..", "docs", "coder", "benchmarks", "run_" + stamp))
    os.makedirs(out_dir, exist_ok=True)

    # Dispatch.
    if args._inprocess:
        _run_subset_in_mode(args.mode, subset, out_dir, args.ci)
        return 0

    if args.mode == "both":
        rc = _run_mode_via_subprocess("python", subset, out_dir, args.ci)
        if rc != 0:
            return rc
        rc = _run_mode_via_subprocess("cython", subset, out_dir, args.ci)
        if rc != 0:
            return rc
    else:
        rc = _run_mode_via_subprocess(args.mode, subset, out_dir, args.ci)
        if rc != 0:
            return rc

    # Post-process: bench8 + summary.
    info = harness.platform_info({"bench_mode": "both"})
    from quacks7.bench import bench8_speedup
    bench8_speedup.compute_and_write(out_dir, info)

    from quacks7.bench import summarize
    summarize.write_summary(out_dir)

    sys.stderr.write("[runner] results in %s\n" % out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
