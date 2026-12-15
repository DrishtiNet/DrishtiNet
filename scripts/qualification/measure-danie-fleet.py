#!/usr/bin/env python3
# [INPUT]: An isolated source tree identity and a bounded one- or four-peer synthetic workload.
# [OUTPUT]: Redacted multi-peer admission, contention, Fleet and paged history reads, quota saturation and recovery measurements.
# [POS]: Exercises production SQLite, signed intake and scope fences on disposable workspaces.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

from __future__ import annotations

import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from hashlib import sha256
import json
import math
from pathlib import Path
import platform
import re
import resource
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from time import perf_counter_ns, process_time_ns, sleep

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from cryptography.hazmat.primitives.asymmetric import ec

from app.local_runtime.danie_evidence.schema import DanieEvidenceError, quota_limits
from app.local_runtime.danie_runtime import counter_broker, endpoint_flow, flow_grants
from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.counter_history import read_counter_history
from app.local_runtime.danie_runtime.errors import DanieRuntimeError
from app.local_runtime.danie_runtime.fleet import read_fleet_coverage
from app.local_runtime.danie_runtime.flow_reads import endpoint_flow_history
from app.local_runtime.snapshots import snapshot_database
from app.local_runtime.workspace import open_workspace, read_workspace, restore_backup, write_workspace
with redirect_stdout(sys.stderr):
    from tests.test_danie_counter_intake import frame_for
    from tests.test_danie_endpoint_flow import _fixture_window, _INTERFACE, _LOCAL, _proof, _register

_NOW = 1_810_000_000_000
_HOLD_SECONDS = 0.1


def _distribution(samples):
    ordered = sorted(samples)
    def percentile(fraction):
        return round(ordered[math.ceil(len(ordered) * fraction) - 1] / 1_000_000, 3)
    return {"count": len(ordered), "p50_ms": percentile(.5), "p95_ms": percentile(.95),
            "p99_ms": percentile(.99), "max_ms": percentile(1)}


def _elapsed_ms(started):
    return round((perf_counter_ns() - started) / 1_000_000, 3)


def _authorize(connection, runtime, key):
    peer = _register(connection, runtime.principal, key, _NOW)
    for offset, action in enumerate(("authorize_host", "authorize_endpoint"), 1):
        runtime.authorize(connection, peer.endpoint_id, action, os_permission="granted",
                          source_state="counter_only", now_ms=_NOW + offset)
    offer = flow_grants.approve_host(connection, runtime, peer.endpoint_id, peer.fingerprint.hex(), _NOW + 3)
    context = runtime.flow_challenges.get(runtime, offer["session_id"], _NOW + 4, report=False)
    proof = _proof(key, context.permission_transcript(_INTERFACE, _LOCAL))
    flow_grants.approve_endpoint(connection, runtime, offer["session_id"], proof,
                                 _INTERFACE, _LOCAL, _NOW + 4)
    return peer


def _counter(connection, runtime, peer, key, start, sequence):
    challenge = counter_broker.issue(connection, runtime, peer.endpoint_id, start)
    raw, _ = frame_for(
        endpoint_id=peer.endpoint_id, signer=key, fingerprint=peer.fingerprint, sequence=sequence,
        counts=(100, 200, 6000, 12000), start_ms=start, end_ms=start + 2000,
        nonce=bytes.fromhex(challenge["nonce"]), issued=challenge["issued_at_ms"],
        expires=challenge["expires_at_ms"], principal=runtime.principal,
    )
    return counter_broker.submit(connection, runtime, challenge["session_id"], b64encode(raw).decode("ascii"),
                                 start + 2001)


def _flow(connection, runtime, peer, key, start, sequence):
    challenge = flow_grants.issue(connection, runtime, peer.endpoint_id, start, report=True)
    window = _fixture_window(challenge, start)
    if window["seq"] != sequence:
        raise RuntimeError("flow challenge advanced outside its source's admission sequence")
    context = runtime.flow_challenges.get(runtime, challenge["session_id"], start, report=True)
    raw = json.dumps(window, separators=(",", ":")).encode()
    proof = _proof(key, context.report_transcript(sequence, sha256(raw).digest()))
    return endpoint_flow.submit(connection, runtime, challenge["session_id"], proof, b64encode(raw).decode("ascii"),
                                window["end_ms"] + 1)


def _admit(source, database, runtime, peer, key, start, sequence, gate):
    gate.wait(timeout=5)
    begun = perf_counter_ns()
    submit = _counter if source == "counters" else _flow
    with write_workspace(database) as connection:
        receipt = submit(connection, runtime, peer, key, start, sequence)
    elapsed = perf_counter_ns() - begun
    if receipt["sequence"] != sequence or receipt["duplicated"]:
        raise RuntimeError("admission did not commit the expected unique observation")
    return source, peer.endpoint_id, receipt["evidence_id"], elapsed


def _measure_batches(database, runtime, peers, samples):
    stage_times = {name: [] for name in ("counter_admission", "flow_admission", "fleet_read")}
    stage_names = {"counters": "counter_admission", "flows": "flow_admission"}
    expected_ids = set()
    history_ids = {(peer.endpoint_id, source): [] for peer, _ in peers for source in stage_names}
    elapsed_batch = []
    with ThreadPoolExecutor(max_workers=len(peers) * 2) as executor:
        for sequence in range(1, samples + 1):
            start = _NOW + sequence * 6_000
            gate = Barrier(len(peers) * 2 + 1)
            futures = [executor.submit(_admit, source, database, runtime, peer, key, start, sequence, gate)
                       for peer, key in peers for source in ("counters", "flows")]
            begun = perf_counter_ns()
            gate.wait(timeout=5)
            receipts = {}
            for future in futures:
                source, endpoint_id, evidence_id, elapsed = future.result(timeout=15)
                if evidence_id in expected_ids:
                    raise RuntimeError("cross-source or cross-peer duplicate evidence")
                expected_ids.add(evidence_id)
                receipts[endpoint_id, source] = evidence_id
                history_ids[endpoint_id, source].append(evidence_id)
                stage_times[stage_names[source]].append(elapsed)
            elapsed_batch.append(perf_counter_ns() - begun)
            begun = perf_counter_ns()
            with read_workspace(database) as connection:
                fleet = read_fleet_coverage(connection, runtime, start + 5002)
            stage_times["fleet_read"].append(perf_counter_ns() - begun)
            actual = {(device["endpoint_id"], source): device[source]["latest"]["evidence_id"]
                      for device in fleet["devices"] for source in ("counters", "flows")}
            if actual != receipts:
                raise RuntimeError("Fleet changed or lost exact observation scope")
    return {**{key: _distribution(value) for key, value in stage_times.items()},
            "concurrent_batch": _distribution(elapsed_batch)}, expected_ids, history_ids


def _measure_history(database, runtime, expected_ids, cutoff):
    def counter_page(connection, endpoint, before):
        return read_counter_history(connection, runtime, endpoint, before, now_ms=cutoff)

    def flow_page(connection, endpoint, before):
        return endpoint_flow_history(connection, runtime.principal, endpoint, 4, before)

    readers = {"counters": counter_page, "flows": flow_page}
    stages = {source: [] for source in readers}
    for (endpoint, source), evidence_ids in expected_ids.items():
        newest_first = evidence_ids[::-1]
        before = None
        for start in range(0, len(evidence_ids), 4):
            begun = perf_counter_ns()
            with read_workspace(database) as connection:
                page = readers[source](connection, endpoint, before)
            stages[source].append(perf_counter_ns() - begun)
            expected = newest_first[start:start + 4]
            if page["endpoint_id"] != endpoint or [row["evidence_id"] for row in page["records"]] != expected:
                raise RuntimeError("peer history changed evidence attribution or order")
            next_before = page["next_before"]
            if (next_before is not None) != (start + 4 < len(evidence_ids)):
                raise RuntimeError("peer history did not match the expected page boundary")
            before = int(next_before) if next_before is not None else None
    return {"counter_history_page": _distribution(stages["counters"]),
            "flow_history_page": _distribution(stages["flows"])}


def _measure_contention(database):
    attempted = Event()
    def wait_for_writer():
        with write_workspace(database) as connection:
            started = perf_counter_ns()
            attempted.set()
            connection.execute("BEGIN IMMEDIATE")
            connection.rollback()
            return _elapsed_ms(started)

    with ThreadPoolExecutor(max_workers=1) as executor:
        with write_workspace(database) as lock:
            lock.execute("BEGIN IMMEDIATE")
            contender = executor.submit(wait_for_writer)
            try:
                if not attempted.wait(timeout=5):
                    raise RuntimeError("competing writer did not start")
                sleep(_HOLD_SECONDS)
            finally:
                lock.rollback()
        return {"planned_lock_ms": round(_HOLD_SECONDS * 1000), "contending_begin_ms": contender.result(timeout=6)}


def _measure_saturation(database, runtime, peer, key, samples, expected_count):
    with write_workspace(database) as connection:
        _, row_limit, _ = quota_limits(connection)
        if expected_count < row_limit:
            return {"state": "below_row_limit", "row_limit": row_limit}

        preserved = list(connection.iterdump())
        sequence = samples + 1
        start = _NOW + sequence * 6_000
        begun = perf_counter_ns()
        try:
            _counter(connection, runtime, peer, key, start, sequence)
        except DanieEvidenceError as error:
            if error.code != "storage_full":
                raise
        else:
            raise RuntimeError("counter admission exceeded the evidence row limit")
        counter_ms = _elapsed_ms(begun)

        begun = perf_counter_ns()
        try:
            _flow(connection, runtime, peer, key, start, sequence)
        except DanieRuntimeError as error:
            if error.code != "flow_storage_full":
                raise
        else:
            raise RuntimeError("flow admission exceeded the evidence row limit")
        flow_ms = _elapsed_ms(begun)
        if list(connection.iterdump()) != preserved:
            raise RuntimeError("quota rejection changed durable workspace state")
    return {
        "state": "rejected_at_row_limit", "row_limit": row_limit,
        "counter_rejection_ms": counter_ms, "flow_rejection_ms": flow_ms,
    }


def measure(peers, samples):
    cpu_started = process_time_ns()
    with TemporaryDirectory(prefix="drishti-fleet-qualification-") as directory:
        root = Path(directory).resolve()
        workspace, restored = root / "primary", root / "restore"
        workspace.mkdir(mode=0o700)
        restored.mkdir(mode=0o700)
        database = workspace / "workspace" / "state.sqlite3"
        backup = root / "sealed-copy.sqlite3"
        with open_workspace(workspace) as opened:
            initial_bytes = database.stat().st_size
            runtime = DanieRuntime(opened.principal, 1)
            with write_workspace(database) as connection:
                runtime.attach(connection)
                keys = [ec.generate_private_key(ec.SECP256R1()) for _ in range(peers)]
                enrolled = [(_authorize(connection, runtime, key), key) for key in keys]
            stages, ids, history_ids = _measure_batches(database, runtime, enrolled, samples)
            stages.update(_measure_history(database, runtime, history_ids, _NOW + samples * 6_000 + 5002))
            contention = _measure_contention(database)
            saturation = _measure_saturation(database, runtime, *enrolled[0], samples, len(ids))
            begun = perf_counter_ns()
            snapshot_database(database, backup)
            backup_ms = _elapsed_ms(begun)
            backup_size = backup.stat().st_size
            with read_workspace(database) as connection:
                pages = connection.execute("PRAGMA page_count").fetchone()[0]
                stored_bytes = pages * connection.execute("PRAGMA page_size").fetchone()[0]
        begun = perf_counter_ns()
        revision = restore_backup(backup, restored)
        with open_workspace(restored) as reopened:
            if revision != opened.schema_version or reopened.principal != opened.principal:
                raise RuntimeError("backup recovery changed schema or workspace identity")
            restored_database = restored / "workspace" / "state.sqlite3"
            with read_workspace(restored_database) as connection:
                saved = {row[0] for row in connection.execute("SELECT commit_evidence_id FROM danie_evidence")}
                if saved != ids or connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise RuntimeError("backup recovery changed signed observation evidence")
            replacement = DanieRuntime(reopened.principal, 2)
            with write_workspace(restored_database) as connection:
                replacement.attach(connection)
                endpoint_id = enrolled[0][0].endpoint_id
                try:
                    counter_broker.issue(connection, replacement, endpoint_id, _NOW + (samples + 1) * 6_000)
                except DanieRuntimeError as error:
                    if error.code != "monitoring_not_authorized":
                        raise
                else:
                    raise RuntimeError("recovery restored stale collection authority")
        restore_ms = _elapsed_ms(begun)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return {
        "peers": peers, "samples": samples, "signed_observation_count": len(ids), "stages": stages,
        "writer_contention": contention,
        "storage_saturation": saturation,
        "storage": {"original_bytes": initial_bytes, "committed_page_bytes": stored_bytes,
                    "growth_bytes": stored_bytes - initial_bytes, "backup_bytes": backup_size},
        "snapshot_ms": backup_ms, "restore_and_verify_ms": restore_ms, "schema_revision": revision,
        "process_cpu_ms": round((process_time_ns() - cpu_started) / 1_000_000, 3),
        "process_max_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
    }


def main():
    cli = argparse.ArgumentParser(description="Measure bounded synthetic signed intake and Fleet verification.")
    cli.add_argument("--source-tree", required=True)
    cli.add_argument("--peers", type=int, choices=(1, 4), default=4)
    cli.add_argument("--samples", type=int, default=16)
    args = cli.parse_args()
    if not 1 <= args.samples <= 64 or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.source_tree):
        cli.error("provide a hexadecimal source tree and 1 to 64 samples")
    result = measure(args.peers, args.samples)
    print(json.dumps({"schema": "danie-fleet-measurement-v1", "source_tree": args.source_tree,
                      "sample_type": "synthetic_sqlite_no_capture_or_ipc",
                      "environment": {"platform": platform.platform(), "machine": platform.machine(),
                                      "python": platform.python_version()}, **result}, sort_keys=True))


if __name__ == "__main__":
    main()
