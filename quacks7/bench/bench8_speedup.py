# -*- coding: utf-8 -*-
#
# Benchmark 8 — Cython vs pure-Python speedup ratio.
#
# Post-process only: reads the JSON files produced by bench1..bench6 in
# both ``mode="python"`` and ``mode="cython"`` and computes the median
# ratio python_median / cython_median. A ratio > 1 means Cython is
# faster (the expected case); < 1 would be a regression.
#
# Output: one JSON per (bench, variant) that has both modes measured.
# ``summarize.py`` picks these up to add a column to the Phase-4 table.
#

from __future__ import annotations

import glob
import json
import os
from typing import Dict, List, Tuple


TARGET_BENCHES = ("bench1", "bench2", "bench3", "bench4", "bench5", "bench6")


def _load_all_results(out_dir: str) -> Dict[Tuple[str, str], Dict[str, dict]]:
    """Collect all existing result JSONs into
    {(bench_prefix, variant_slug): {mode: payload}}.
    """
    by_key: dict = {}
    for path in sorted(glob.glob(os.path.join(out_dir, "*.json"))):
        name = os.path.basename(path)
        # bench<N>-<slug>-<mode>.json
        stem = name[:-5] if name.endswith(".json") else name
        parts = stem.split("-")
        if len(parts) < 3:
            continue
        bench = parts[0]
        mode = parts[-1]
        slug = "-".join(parts[1:-1])
        if bench not in TARGET_BENCHES:
            continue
        try:
            with open(path) as f:
                payload = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        by_key.setdefault((bench, slug), {})[mode] = payload
    return by_key


def _extract_median_ns(bench: str, payload: dict) -> float:
    r = payload.get("results", {})
    # Each bench reports its representative "median" under a different
    # key. Map them here:
    if bench == "bench1":
        return float(r.get("ns_per_instruction_median", 0.0))
    if bench == "bench2":
        return float(r.get("scan_ns_stats", {}).get("median", 0.0))
    if bench == "bench3":
        return float(r.get("latency_ns_stats", {}).get("median", 0.0))
    if bench == "bench4":
        return float(r.get("scan_ns_stats", {}).get("median", 0.0))
    if bench == "bench5":
        return float(r.get("scan_ns_stats", {}).get("median", 0.0))
    if bench == "bench6":
        return float(r.get("scan_ns_stats", {}).get("median", 0.0))
    return 0.0


def compute_and_write(out_dir: str, platform_info: dict) -> List[dict]:
    """For every (bench, variant) that has BOTH python and cython runs,
    write a bench8-<slug>.json with ratios. Returns payloads."""
    from quacks7.bench import harness
    all_results = _load_all_results(out_dir)
    emitted = []
    for (bench, slug), modes in sorted(all_results.items()):
        py = modes.get("python")
        cy = modes.get("cython")
        if py is None or cy is None:
            continue
        py_ns = _extract_median_ns(bench, py)
        cy_ns = _extract_median_ns(bench, cy)
        ratio = (py_ns / cy_ns) if cy_ns > 0 else 0.0
        results = {
            "bench_source": bench,
            "variant": py.get("variant"),
            "python_median_ns": py_ns,
            "cython_median_ns": cy_ns,
            "speedup_ratio": round(ratio, 2),
        }
        payload = harness.build_result(
            bench_name="speedup_ratio",
            variant="%s/%s" % (bench, slug),
            mode="both",
            platform_info_dict=platform_info,
            results_block=results,
        )
        path = harness.result_filename(
            "bench8", "%s_%s" % (bench, slug), "both", out_dir)
        harness.write_result(path, payload)
        emitted.append(payload)
    return emitted
