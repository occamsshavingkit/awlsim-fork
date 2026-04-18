# -*- coding: utf-8 -*-
#
# Benchmark 4 — Multi-client S7comm load.
#
# N concurrent clients each poll at 1-second intervals while the CPU runs
# a 5,000-instruction program. We measure:
#   * per-client median response latency
#   * scan cycle time degradation (median + p99) while multi-client load
#     is active
#
# Client counts: 1, 5, 10, 20, 50.
#
# Implementation: each client is a Python thread. The measurement window
# is 5 seconds; each client hammers read_area() as fast as it can within
# that window (we don't actually sleep 1 second between polls — that
# would give us 5 samples per client, way too few for p95/p99). The
# spec's 1-second cadence is the production polling rate; we use max
# throughput here to establish the worst-case envelope.
#

from __future__ import annotations

import threading
import time
from typing import List, Optional

from quacks7.bench import awl_gen, bench3_s7comm, harness


CLIENT_COUNTS = [1, 5, 10, 20, 50]
MEASURE_SECONDS = 5.0
CI_CLIENT_COUNTS = [1, 5]
CI_MEASURE_SECONDS = 2.0


class _ClientWorker(threading.Thread):
    """One polling client. Runs read_area in a loop for ``duration_s``."""

    def __init__(self, host: str, port: int, duration_s: float):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.duration_s = duration_s
        self.samples: list = []
        self.exc: Optional[BaseException] = None

    def run(self) -> None:
        try:
            client, kind = bench3_s7comm._get_client()
            area = bench3_s7comm._area_code(client, "M")
            if kind == "snap7":
                # snap7 v3: target the server's ephemeral port, not 102.
                client.connect(self.host, 0, 0, tcp_port=self.port)
            else:
                client.connect_to(self.host, self.port)
            t_end = time.perf_counter() + self.duration_s
            while time.perf_counter() < t_end:
                t0 = time.perf_counter_ns()
                try:
                    if kind == "snap7":
                        client.read_area(area, 0, 0, 1)
                    else:
                        client.read_area(area, 0, 0, 1)
                except Exception as e:
                    # A client dropped — record the error and stop.
                    self.exc = e
                    break
                t1 = time.perf_counter_ns()
                self.samples.append(t1 - t0)
            if kind == "snap7":
                client.disconnect()
            else:
                client.disconnect()
        except BaseException as e:
            self.exc = e


def run_one(n_clients: int, out_dir: str, mode: str,
            platform_info: dict,
            duration_s: float = MEASURE_SECONDS) -> dict:
    program = bench3_s7comm._build_program(5000)
    sim, server, server_thread, cpu_thread, host, port = \
        bench3_s7comm._start_server_and_cpu(program)
    workers: List[_ClientWorker] = []
    scan_samples: list = []
    stop_scan = threading.Event()

    # Custom scan monitor: piggy-back on the CPU runner by intercepting
    # runCycle through a wrapper thread that samples durations. Since
    # the CPU is already running in cpu_thread, we stop the original
    # cpu_thread and use our instrumented one.
    if cpu_thread is not None:
        cpu_thread.stop()
        cpu_thread.join(timeout=1.0)

    def instrumented_runner():
        while not stop_scan.is_set():
            t0 = time.perf_counter_ns()
            try:
                sim.runCycle()
            except Exception:
                return
            t1 = time.perf_counter_ns()
            scan_samples.append(t1 - t0)

    scan_thread = threading.Thread(target=instrumented_runner, daemon=True)
    scan_thread.start()

    try:
        # Let the CPU settle.
        time.sleep(0.2)

        for _ in range(n_clients):
            w = _ClientWorker(host, port, duration_s)
            workers.append(w)

        t0 = time.perf_counter_ns()
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=duration_s + 10.0)
        t1 = time.perf_counter_ns()
    finally:
        stop_scan.set()
        scan_thread.join(timeout=1.0)
        server_thread.stop()
        server_thread.join(timeout=1.0)
        server.close()

    wall_s = (t1 - t0) / 1e9
    all_latencies = []
    per_client_medians = []
    errors = 0
    first_error: Optional[str] = None
    for w in workers:
        if w.exc is not None:
            errors += 1
            if first_error is None:
                first_error = "%s: %s" % (type(w.exc).__name__, w.exc)
        all_latencies.extend(w.samples)
        if w.samples:
            per_client_medians.append(
                harness.percentile(w.samples, 50))

    if not all_latencies:
        # No samples: record a skipped result rather than empty stats.
        results = {
            "n_clients": n_clients,
            "duration_s": duration_s,
            "total_requests": 0,
            "errors": errors,
            "skipped": True,
            "skip_reason": first_error or "no client succeeded",
            "client_kind": bench3_s7comm._CLIENT_KIND,
        }
        payload = harness.build_result(
            bench_name="multi_client_s7comm_load",
            variant="clients_%d" % n_clients,
            mode=mode,
            platform_info_dict=platform_info,
            results_block=results,
            notes=("skipped: " + (first_error or "no client succeeded")),
        )
        path = harness.result_filename(
            "bench4", "clients_%d" % n_clients, mode, out_dir)
        harness.write_result(path, payload)
        return payload

    lat_stats = harness.summarize_samples(all_latencies)
    scan_stats = harness.summarize_samples(scan_samples)

    results = {
        "n_clients": n_clients,
        "duration_s": duration_s,
        "total_requests": len(all_latencies),
        "errors": errors,
        "wall_seconds": round(wall_s, 3),
        "requests_per_second": int(len(all_latencies) / wall_s)
            if wall_s > 0 else 0,
        "latency_ns_aggregate_stats": lat_stats,
        "latency_ms_median": round(lat_stats["median"] / 1e6, 3),
        "latency_ms_p95": round(lat_stats["p95"] / 1e6, 3),
        "latency_ms_p99": round(lat_stats["p99"] / 1e6, 3),
        "scan_ns_stats": scan_stats,
        "scan_ms_median": round(scan_stats["median"] / 1e6, 3),
        "scan_ms_p99": round(scan_stats["p99"] / 1e6, 3),
        "per_client_median_ms": [
            round(v / 1e6, 3) for v in per_client_medians],
        "client_kind": bench3_s7comm._CLIENT_KIND,
    }
    notes = ""
    if bench3_s7comm._CLIENT_KIND == "fallback":
        notes = "using fallback client (no python-snap7)"
    payload = harness.build_result(
        bench_name="multi_client_s7comm_load",
        variant="clients_%d" % n_clients,
        mode=mode,
        platform_info_dict=platform_info,
        results_block=results,
        notes=notes,
    )
    path = harness.result_filename(
        "bench4", "clients_%d" % n_clients, mode, out_dir)
    harness.write_result(path, payload)
    return payload


def run_all(out_dir: str, mode: str, platform_info: dict,
            counts: Optional[List[int]] = None,
            duration_s: float = MEASURE_SECONDS) -> list:
    counts = CLIENT_COUNTS if counts is None else list(counts)
    out = []
    for n in counts:
        out.append(run_one(n, out_dir, mode, platform_info,
                           duration_s=duration_s))
    return out
