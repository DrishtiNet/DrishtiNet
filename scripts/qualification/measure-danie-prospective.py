#!/usr/bin/env python3
# [INPUT]: An isolated source tree and a one- or four-peer synthetic signed workload with controlled clocks.
# [OUTPUT]: Admission and aligned-shadow latency, forecast retention and process resource measurements.
# [POS]: Exercises prospective P storage and concurrent bounded fusion reads in one disposable workspace.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import json
from math import ceil
from pathlib import Path
import platform
import re
import resource
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter_ns, process_time_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.fusion_aligned import read_aligned_shadow
from app.local_runtime.danie_runtime.prospective import read_shadow
from app.local_runtime.workspace import open_workspace, read_workspace, write_workspace
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory

with redirect_stdout(sys.stderr):
    from tests.test_danie_prospective_runtime import BASE, ProspectiveBrokerTests, clock

_COUNTER_WINDOWS = 48
_FLOW_TARGETS = range(8, _COUNTER_WINDOWS + 1, 5)
_FORECAST_LIMIT = 32
_PUBLIC_FORECAST_LIMIT = 4
_MIN_REFERENCE, _MAX_REFERENCE = 3, 12


def distribution(samples):
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        **{name: round(ordered[ceil(len(ordered) * fraction) - 1] / 1_000_000, 3)
           for name, fraction in (("p50_ms", .50), ("p95_ms", .95), ("p99_ms", .99), ("max_ms", 1))},
    }


def measure_fusion(database, runtime, peer_id, counter_id, flow_id, cutoff, gate):
    gate.wait(timeout=5)
    started = perf_counter_ns()
    with read_workspace(database) as connection:
        result = read_aligned_shadow(connection, runtime, peer_id, counter_id, "D+P+G", cutoff, cutoff)
    elapsed = perf_counter_ns() - started
    target = result["target"] or {}
    flow_target = (result["flow"] or {}).get("target") or {}
    if (result["endpoint_id"] != peer_id or target.get("evidence_id") != counter_id
            or flow_target.get("evidence_id") != flow_id
            or set(result["components"]) != {"D", "P", "G"}
            or result["fusion"]["state"] != "scored" or result["fusion"]["decision"] is not None):
        raise RuntimeError("the scored shadow did not match its signed counter and flow")
    return elapsed


def storage_summary(connection, runtime, peers, first_targets, original_bytes):
    page_bytes = connection.execute("PRAGMA page_count").fetchone()[0]
    page_bytes *= connection.execute("PRAGMA page_size").fetchone()[0]
    forecast_counts = dict(connection.execute(
        "SELECT endpoint_id, COUNT(*) FROM danie_counter_forecast GROUP BY endpoint_id",
    ))
    if forecast_counts != {peer.endpoint: _FORECAST_LIMIT for peer in peers}:
        raise RuntimeError("the workload did not reach the independent per-peer forecast caps")
    first_cutoff = BASE + _FLOW_TARGETS.start * 2000 + 2060
    for peer, first_target in zip(peers, first_targets, strict=True):
        boundary = BASE + 2000 * (_COUNTER_WINDOWS - _FORECAST_LIMIT + 1) + 6
        actual = connection.execute(
            "SELECT MIN(issued_at_ms) FROM danie_counter_forecast WHERE endpoint_id = ?", (peer.endpoint,),
        ).fetchone()[0]
        if actual != boundary:
            raise RuntimeError("forecast cap did not evict the oldest peer observations")
        projection = read_shadow(connection, runtime, peer.endpoint, clock(_COUNTER_WINDOWS * 2000 + 60))
        records = projection["records"]
        if len(records) != _PUBLIC_FORECAST_LIMIT or any(
            row["forecast"]["endpoint_id"] != peer.endpoint for row in records
        ):
            raise RuntimeError("the public forecast projection exceeded its cap or changed peer")
        evicted = read_aligned_shadow(
            connection, runtime, peer.endpoint, first_target, "D+P+G", first_cutoff, BASE + _COUNTER_WINDOWS * 2000 + 2060,
        )
        if set(evicted["components"]) != {"D", "G"} or evicted["fusion"]["reason"] != "missing_component":
            raise RuntimeError("an evicted P receipt remained visible or contaminated the retained shadow sources")
    inputs = 0
    for forecast_id, frozen, authorization, prior, target in connection.execute(
        "SELECT forecast_id, forecast_json, authorization_id, prior_id, target_id FROM danie_counter_forecast",
    ):
        references = {row["evidence_id"] for row in json.loads(frozen)["reference"]}
        intervening = {row[0] for row in connection.execute(
            """SELECT evidence_id FROM danie_authorized_counter WHERE authorization_id = ?
               AND sequence > (SELECT sequence FROM danie_authorized_counter WHERE evidence_id = ?)
               AND sequence < (SELECT sequence FROM danie_authorized_counter WHERE evidence_id = ?)""",
            (authorization, prior, target),
        )}
        saved = {row[0] for row in connection.execute(
            "SELECT evidence_id FROM danie_counter_forecast_input WHERE forecast_id = ?", (forecast_id,),
        )}
        if not _MIN_REFERENCE <= len(references) <= _MAX_REFERENCE or saved != references | intervening:
            raise RuntimeError("a retained forecast lost its exact reference or continuity evidence")
        inputs += len(saved)
    if inputs != connection.execute("SELECT COUNT(*) FROM danie_counter_forecast_input").fetchone()[0]:
        raise RuntimeError("forecast input rows did not follow forecast eviction")
    if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise RuntimeError("workspace failed its SQLite integrity check")
    return {
        "per_peer_forecast_rows": _FORECAST_LIMIT, "per_peer_public_records": _PUBLIC_FORECAST_LIMIT,
        "retained_forecast_rows": sum(forecast_counts.values()), "retained_forecast_inputs": inputs,
        "evicted_forecasts_abstained": len(first_targets),
        "growth_bytes": page_bytes - original_bytes,
    }


def measure(root, peer_count):
    database = root / "workspace" / "state.sqlite3"
    counter_times, fusion_times = [], []
    started = process_time_ns()
    with open_workspace(root) as workspace, ThreadPoolExecutor(max_workers=peer_count) as readers:
        runtime = DanieRuntime(workspace.principal, 1)
        runtime.memory = ReferenceMemory(MemoryConfig(min_reference=3))
        with write_workspace(database) as connection:
            runtime.attach(connection)
            original_bytes = connection.execute("PRAGMA page_count").fetchone()[0]
            original_bytes *= connection.execute("PRAGMA page_size").fetchone()[0]
            peers = [ProspectiveBrokerTests() for _ in range(peer_count)]
            first_targets = []
            for index, peer in enumerate(peers, start=1):
                peer.enroll_counter_peer(connection, runtime, collection=f"{index:032x}")
                peer.approve_flow()
                for start in (-21_000, -15_500, -10_000):
                    peer.certified_flow(start, collection=f"{index + peer_count:032x}")
                peer.warm()
            for sequence in range(5, _COUNTER_WINDOWS + 1):
                counters = []
                for peer in peers:
                    begin = perf_counter_ns()
                    receipt = peer.submit(sequence)
                    counter_times.append(perf_counter_ns() - begin)
                    if receipt["sequence"] != sequence or receipt["duplicated"]:
                        raise RuntimeError("counter intake changed its signed sequence")
                    counters.append(receipt["evidence_id"])
                if sequence not in _FLOW_TARGETS:
                    continue
                if sequence == _FLOW_TARGETS.start:
                    first_targets = counters
                start = sequence * 2000 - 3000
                flows = [peer.certified_flow(start, collection=f"{index + peer_count:032x}")
                         for index, peer in enumerate(peers, start=1)]
                gate = Barrier(peer_count)
                cutoff = BASE + start + 5060
                pending = [readers.submit(measure_fusion, database, runtime, peer.endpoint, counter, flow, cutoff, gate)
                           for peer, counter, flow in zip(peers, counters, flows, strict=True)]
                fusion_times.extend(reply.result(timeout=10) for reply in pending)
            storage = storage_summary(connection, runtime, peers, first_targets, original_bytes)
    return {
        "counter_windows_per_peer": _COUNTER_WINDOWS, "flow_windows_per_peer": 3 + len(_FLOW_TARGETS),
        "counter_admission_with_p": distribution(counter_times), "concurrent_aligned_shadow": distribution(fusion_times),
        "storage": storage, "schema_revision": workspace.schema_version,
        "process_cpu_ms": round((process_time_ns() - started) / 1_000_000, 3),
        "process_max_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024),
    }


def main():
    parser = argparse.ArgumentParser(description="Measure prospective storage and concurrent aligned DANIE shadow reads.")
    parser.add_argument("--source-tree", required=True)
    parser.add_argument("--peers", type=int, choices=(1, 4), default=4)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.source_tree):
        parser.error("provide an exact hexadecimal source tree")
    with TemporaryDirectory(prefix="drishti-prospective-qualification-") as directory:
        result = measure(Path(directory).resolve(), args.peers)
    print(json.dumps({
        "schema": "danie-prospective-measurement-v1", "source_tree": args.source_tree, "peers": args.peers,
        "sample_type": "synthetic_signed_sqlite_no_capture_or_ipc",
        "environment": {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version()},
        **result,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
