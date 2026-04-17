# -*- coding: utf-8 -*-
#
# quacks7.bench.summarize — read result JSONs and emit SUMMARY.md.
#
# Invocation:
#   python -m quacks7.bench.summarize <dir>
#
# Reads every *.json in <dir>, groups by benchmark, and writes a
# SUMMARY.md alongside them. If matplotlib is available, it also renders
# a PNG chart; otherwise it emits an ASCII-art scan-time bar chart as
# fallback (per spec "skip matplotlib if not available on the Pi").
#

from __future__ import annotations

import argparse
import glob
import json
import os
import statistics
import sys
from typing import Dict, List, Tuple


# ----------------------------------------------------------------------------
# Load
# ----------------------------------------------------------------------------


def load_all(out_dir: str) -> Dict[str, List[dict]]:
    """Group payloads by benchmark prefix (bench1..bench8)."""
    by_bench: dict = {}
    for p in sorted(glob.glob(os.path.join(out_dir, "*.json"))):
        name = os.path.basename(p)
        if not name.startswith("bench") or not name.endswith(".json"):
            continue
        bench = name.split("-", 1)[0]
        try:
            with open(p) as f:
                payload = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        by_bench.setdefault(bench, []).append(payload)
    return by_bench


# ----------------------------------------------------------------------------
# Markdown helpers
# ----------------------------------------------------------------------------


def _by_variant_and_mode(items: List[dict]) -> Dict[str, Dict[str, dict]]:
    d: dict = {}
    for p in items:
        var = p.get("variant", "?")
        mode = p.get("mode", "?")
        d.setdefault(var, {})[mode] = p
    return d


def _bench1_table(items: List[dict]) -> str:
    """Columns: instruction | py ns/insn | cy ns/insn | speedup | ratio_vs_s7"""
    grouped = _by_variant_and_mode(items)
    lines = ["| Instruction | Python ns/insn | Cython ns/insn | Speedup | vs S7-416 |",
             "|---|---:|---:|---:|---:|"]
    for var, modes in sorted(grouped.items()):
        py = modes.get("python")
        cy = modes.get("cython")
        py_ns = (py["results"]["ns_per_instruction_median"]
                 if py else None)
        cy_ns = (cy["results"]["ns_per_instruction_median"]
                 if cy else None)
        speedup = (py_ns / cy_ns) if (py_ns and cy_ns) else None
        ratio = (cy["results"]["ratio_vs_s7_416"] if cy
                 else (py["results"]["ratio_vs_s7_416"] if py else None))
        lines.append(
            "| %s | %s | %s | %s | %s |" % (
                var,
                ("%.1f" % py_ns) if py_ns is not None else "-",
                ("%.1f" % cy_ns) if cy_ns is not None else "-",
                ("%.2fx" % speedup) if speedup else "-",
                ("%.2f" % ratio) if ratio else "-",
            ))
    return "\n".join(lines)


def _bench2_table(items: List[dict]) -> str:
    """Columns: program size | py ms/scan | cy ms/scan | 10ms ok (cy)?"""
    grouped = _by_variant_and_mode(items)
    lines = ["| Program size | Python ms/scan | Cython ms/scan | Speedup | fits 10ms? | fits 100ms? |",
             "|---|---:|---:|---:|---|---|"]
    # Sort by the integer size in the variant label.
    def _size(v):
        try:
            return int(v.split("_")[0])
        except (ValueError, IndexError):
            return 0
    for var in sorted(grouped, key=_size):
        modes = grouped[var]
        py = modes.get("python")
        cy = modes.get("cython")
        py_ms = (py["results"]["scan_ms_median"] if py else None)
        cy_ms = (cy["results"]["scan_ms_median"] if cy else None)
        speedup = (py_ms / cy_ms) if (py_ms and cy_ms) else None
        fits10 = "-"
        fits100 = "-"
        if cy:
            fits10 = ("yes" if cy["results"]["fits_cycle_target"].get("ob35_10ms")
                      else "no")
            fits100 = ("yes" if cy["results"]["fits_cycle_target"].get("ob1_100ms")
                       else "no")
        lines.append(
            "| %s | %s | %s | %s | %s | %s |" % (
                var,
                ("%.3f" % py_ms) if py_ms else "-",
                ("%.3f" % cy_ms) if cy_ms else "-",
                ("%.2fx" % speedup) if speedup else "-",
                fits10, fits100,
            ))
    return "\n".join(lines)


def _bench3_table(items: List[dict]) -> str:
    grouped = _by_variant_and_mode(items)
    lines = ["| Scenario | Mode | p50 ms | p95 ms | p99 ms | req/s |",
             "|---|---|---:|---:|---:|---:|"]
    for var in sorted(grouped):
        for mode in ("python", "cython"):
            p = grouped[var].get(mode)
            if p is None:
                continue
            r = p["results"]
            if r.get("skipped"):
                lines.append("| %s | %s | skipped | skipped | skipped | - |"
                             % (var, mode))
                continue
            lines.append(
                "| %s | %s | %.3f | %.3f | %.3f | %d |" % (
                    var, mode,
                    r["latency_ms_p50"], r["latency_ms_p95"],
                    r["latency_ms_p99"], r["requests_per_second"]))
    return "\n".join(lines)


def _bench4_table(items: List[dict]) -> str:
    grouped = _by_variant_and_mode(items)
    lines = ["| N clients | Mode | lat p95 ms | lat p99 ms | scan p99 ms | total req/s |",
             "|---|---|---:|---:|---:|---:|"]
    def _n(v):
        try:
            return int(v.split("_")[-1])
        except (ValueError, IndexError):
            return 0
    for var in sorted(grouped, key=_n):
        for mode in ("python", "cython"):
            p = grouped[var].get(mode)
            if p is None:
                continue
            r = p["results"]
            if r.get("skipped"):
                lines.append("| %s | %s | skipped | skipped | skipped | - |"
                             % (var, mode))
                continue
            lines.append(
                "| %s | %s | %.3f | %.3f | %.3f | %d |" % (
                    var, mode,
                    r["latency_ms_p95"], r["latency_ms_p99"],
                    r["scan_ms_p99"], r["requests_per_second"]))
    return "\n".join(lines)


def _bench5_table(items: List[dict]) -> str:
    grouped = _by_variant_and_mode(items)
    lines = ["| Variant | Mode | scan median ms | scan p95 ms | scan p99 ms |",
             "|---|---|---:|---:|---:|"]
    for var in sorted(grouped):
        for mode in ("python", "cython"):
            p = grouped[var].get(mode)
            if p is None:
                continue
            r = p["results"]
            if r.get("skipped"):
                lines.append("| %s | %s | skipped | skipped | skipped |"
                             % (var, mode))
                continue
            lines.append("| %s | %s | %.3f | %.3f | %.3f |" % (
                var, mode,
                r["scan_ms_median"], r["scan_ms_p95"], r["scan_ms_p99"]))
    return "\n".join(lines)


def _bench6_table(items: List[dict]) -> str:
    grouped = _by_variant_and_mode(items)
    lines = ["| Variant | Mode | scan median ms | scan p95 ms | scan p99 ms |",
             "|---|---|---:|---:|---:|"]
    for var in sorted(grouped):
        for mode in ("python", "cython"):
            p = grouped[var].get(mode)
            if p is None:
                continue
            r = p["results"]
            if r.get("skipped"):
                lines.append("| %s | %s | skipped | skipped | skipped |"
                             % (var, mode))
                continue
            lines.append("| %s | %s | %.3f | %.3f | %.3f |" % (
                var, mode,
                r["scan_ms_median"], r["scan_ms_p95"], r["scan_ms_p99"]))
    return "\n".join(lines)


def _bench7_table(items: List[dict]) -> str:
    grouped = _by_variant_and_mode(items)
    lines = ["| Variant | Mode | RSS MiB |",
             "|---|---|---:|"]
    for var in sorted(grouped):
        for mode in ("python", "cython"):
            p = grouped[var].get(mode)
            if p is None:
                continue
            r = p["results"]
            lines.append("| %s | %s | %.2f |" % (
                var, mode, r["rss_mib"]))
    return "\n".join(lines)


def _bench8_table(items: List[dict]) -> str:
    lines = ["| Source bench / variant | Python ns | Cython ns | Speedup |",
             "|---|---:|---:|---:|"]
    for p in sorted(items, key=lambda x: x.get("variant", "")):
        r = p["results"]
        lines.append("| %s | %.0f | %.0f | %.2fx |" % (
            r.get("variant"),
            r.get("python_median_ns", 0),
            r.get("cython_median_ns", 0),
            r.get("speedup_ratio", 0)))
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# ASCII bar chart (fallback for scan time)
# ----------------------------------------------------------------------------


def _ascii_bar_chart(items: List[dict], title: str) -> str:
    """Render a small ASCII bar chart of bench2 scan times (cython)."""
    out = ["```", title]
    rows = []
    for p in items:
        if p.get("mode") != "cython":
            continue
        r = p.get("results", {})
        ms = r.get("scan_ms_median")
        if ms is None:
            continue
        rows.append((p.get("variant", "?"), ms))
    if not rows:
        return ""
    def _size(v):
        try:
            return int(v[0].split("_")[0])
        except (ValueError, IndexError):
            return 0
    rows.sort(key=_size)
    maxval = max(r[1] for r in rows)
    if maxval <= 0:
        return ""
    width = 40
    for name, ms in rows:
        n = int(round((ms / maxval) * width))
        out.append("%-22s |%s %.3f ms" % (name, "#" * n, ms))
    out.append("```")
    return "\n".join(out)


# ----------------------------------------------------------------------------
# Top level
# ----------------------------------------------------------------------------


def _header(payload_sample: dict) -> str:
    plat = payload_sample.get("platform", "")
    py = payload_sample.get("python", "")
    ts = payload_sample.get("timestamp_utc", "")
    return (
        "# QuackS7 Benchmark Summary\n\n"
        f"- Platform: `{plat}`\n"
        f"- Python: `{py}`\n"
        f"- Generated: `{ts}`\n"
        "- Source spec: `docs/architecture/PERFORMANCE_BENCHMARKS.md`\n"
    )


def write_summary(out_dir: str) -> str:
    by_bench = load_all(out_dir)

    # Pick a sample for header.
    any_item = None
    for items in by_bench.values():
        if items:
            any_item = items[0]
            break
    if any_item is None:
        sys.stderr.write("[summarize] no results in %s\n" % out_dir)
        return ""

    parts = [_header(any_item)]

    if "bench1" in by_bench:
        parts.append("\n## Benchmark 1 — Raw instruction throughput\n")
        parts.append(_bench1_table(by_bench["bench1"]))
    if "bench2" in by_bench:
        parts.append("\n## Benchmark 2 — Scan cycle time\n")
        parts.append(_bench2_table(by_bench["bench2"]))
        chart = _ascii_bar_chart(by_bench["bench2"],
                                 "Cython scan time by program size")
        if chart:
            parts.append("\n" + chart)
    if "bench3" in by_bench:
        parts.append("\n## Benchmark 3 — S7comm response latency\n")
        parts.append(_bench3_table(by_bench["bench3"]))
    if "bench4" in by_bench:
        parts.append("\n## Benchmark 4 — Multi-client S7comm load\n")
        parts.append(_bench4_table(by_bench["bench4"]))
    if "bench5" in by_bench:
        parts.append("\n## Benchmark 5 — Interrupt dispatch overhead\n")
        parts.append(_bench5_table(by_bench["bench5"]))
    if "bench6" in by_bench:
        parts.append("\n## Benchmark 6 — Modbus + DP I/O overhead\n")
        parts.append(_bench6_table(by_bench["bench6"]))
    if "bench7" in by_bench:
        parts.append("\n## Benchmark 7 — Memory footprint\n")
        parts.append(_bench7_table(by_bench["bench7"]))
    if "bench8" in by_bench:
        parts.append("\n## Benchmark 8 — Cython vs Python speedup\n")
        parts.append(_bench8_table(by_bench["bench8"]))

    # Notes section.
    parts.append("\n## Notes\n")
    client_kinds = set()
    for b in ("bench3", "bench4"):
        for p in by_bench.get(b, []):
            ck = p.get("results", {}).get("client_kind")
            if ck:
                client_kinds.add(ck)
    if "fallback" in client_kinds:
        parts.append(
            "- S7comm benchmarks used the **fallback TPKT/COTP client** "
            "under `quacks7.bench._fallback_client` because `python-snap7` "
            "is not installed on the Pi. Wire format is identical (Phase 3 "
            "codec), but per-request overhead may differ slightly vs snap7.\n")
    if "snap7" in client_kinds:
        parts.append("- S7comm benchmarks used `python-snap7`.\n")

    out_path = os.path.join(out_dir, "SUMMARY.md")
    with open(out_path, "w") as f:
        f.write("\n".join(parts) + "\n")
    return out_path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Summarize bench results")
    ap.add_argument("dir", help="Directory containing benchN-*.json files")
    args = ap.parse_args(argv)
    path = write_summary(args.dir)
    if path:
        sys.stderr.write("[summarize] wrote %s\n" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
