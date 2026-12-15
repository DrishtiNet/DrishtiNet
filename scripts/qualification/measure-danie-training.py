#!/usr/bin/env python3
# [INPUT]: A frozen source tree and disposable signed counter fixtures with a synthetic observation clock.
# [OUTPUT]: Wall time, CPU time, storage, reference bounds and one-use evaluation receipts.
# [POS]: Measures the local candidate builder and laboratory gate with disposable synthetic observations.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import resource
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, process_time_ns
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock
from app.local_runtime.danie_runtime.model_activation import LaboratoryCohort, ModelActivation, served_bundle
from app.local_runtime.danie_runtime.training import training_action
from app.local_runtime.workspace import open_workspace, write_workspace
from ml_engine.adaptive_network.bundle import load_bundle

with redirect_stdout(sys.stderr):
    from tests.test_danie_prospective_runtime import BASE, ProspectiveBrokerTests, clock

_WARMUP = 120
_ELIGIBLE = 260
_MANIFEST_LIMIT = 256
_BUILD_BUDGET_MS = 3000
_EVALUATION_ROWS_PER_SPLIT = 256
_COUNTS = (18, 24, 4096, 6144)


def pages_bytes(database):
    pages = database.execute("PRAGMA page_count").fetchone()[0]
    page_size = database.execute("PRAGMA page_size").fetchone()[0]
    return pages * page_size


def evaluation_cohort(reference, origin):
    rows = []
    for index in range(_EVALUATION_ROWS_PER_SPLIT * 2):
        start = origin + index * 1500
        event = index % 2 == 1
        sample = replace(
            reference, evidence_id=sha256(f"lab-resource-fixture:{index}".encode("ascii")).hexdigest(),
            sequence=1000 + index, interval_start_ms=start, interval_end_ms=start + 1000,
            available_at_ms=start + 1000, tx_bytes=96_000 if event else reference.tx_bytes,
        )
        rows.append((sample, "event" if event else "benign"))
    return LaboratoryCohort(tuple(rows[:_EVALUATION_ROWS_PER_SPLIT]), tuple(rows[_EVALUATION_ROWS_PER_SPLIT:]))


def measure(root):
    database = root / "workspace" / "state.sqlite3"
    with open_workspace(root) as workspace, write_workspace(database) as connection:
        runtime = DanieRuntime(workspace.principal, 1)
        runtime.attach(connection)
        peer = ProspectiveBrokerTests()
        peer.enroll_counter_peer(connection, runtime)

        for sequence in range(1, _WARMUP + _ELIGIBLE + 1):
            peer.submit(sequence, peer.frame(sequence, counts=_COUNTS))
            if sequence in (_WARMUP, _WARMUP + _ELIGIBLE):
                seen = sequence * 2000 + 200
                with patch.object(BrokerClock, "read", side_effect=[clock(seen), clock(seen + 1)]):
                    approved_count = runtime.approve_reference(connection, peer.endpoint, sequence)
        if approved_count != _ELIGIBLE:
            raise RuntimeError("the signed fixture did not admit the declared eligible inputs")

        def operation(name, time_ms, **selector):
            return training_action(
                connection, runtime, {"operation": name, "endpoint_id": peer.endpoint, **selector}, BASE + time_ms,
            )

        selected = operation(
            "training_approve", seen + 105, fingerprint=peer.fingerprint.hex(), cutoff_ms=BASE + seen + 101,
        )
        scope = {"consent_id": selected["consent_id"]}
        manifest = operation("training_manifest", seen + 106, **scope)["manifest"]
        if manifest["input_count"] != _MANIFEST_LIMIT or manifest["candidate_digest"] is not None:
            raise RuntimeError("the training manifest did not enforce the declared 256-input cap")
        before_bytes = pages_bytes(connection)

        start_wall, start_cpu = perf_counter_ns(), process_time_ns()
        built = operation("training_build", seen + 107, **scope)["manifest"]
        wall_ms = (perf_counter_ns() - start_wall) / 1_000_000
        cpu_ms = (process_time_ns() - start_cpu) / 1_000_000
        blob, stored_at = connection.execute(
            "SELECT candidate_blob, built_at_ms FROM danie_training_artifact WHERE manifest_id = ?", (manifest["id"],),
        ).fetchone()
        candidate = load_bundle(blob, expected_digest=built["candidate_digest"])
        if built["id"] != manifest["id"] or candidate.reference_count == 0:
            raise RuntimeError("the stored artifact did not match the exact training build")
        if not BASE + seen + 107 <= stored_at <= BASE + seen + 107 + _BUILD_BUDGET_MS:
            raise RuntimeError("the stored artifact was committed outside the training budget")
        if operation("training_build", seen + 107 + _BUILD_BUDGET_MS, **scope)["manifest"] != built:
            raise RuntimeError("the first durable candidate receipt was lost on retry")
        build_page_growth = pages_bytes(connection) - before_bytes

        cohort = evaluation_cohort(candidate.observations[-1], BASE + seen + 10_000)
        evaluate_at = cohort.heldout[-1][0].available_at_ms - BASE + 1
        runtime.model_activation = ModelActivation(cohort)
        evaluation_scope = {**scope, "manifest_id": manifest["id"], "candidate_digest": candidate.digest}
        active_before = served_bundle(connection, runtime.principal.workspace_id)
        before_evaluation = pages_bytes(connection)
        start_wall, start_cpu = perf_counter_ns(), process_time_ns()
        evaluated = operation("training_evaluate", evaluate_at, **evaluation_scope)["manifest"]
        evaluation_wall_ms = (perf_counter_ns() - start_wall) / 1_000_000
        evaluation_cpu_ms = (process_time_ns() - start_cpu) / 1_000_000
        rows = connection.execute("SELECT accepted, report_json FROM danie_evaluation_seal").fetchall()
        if (evaluated["evaluation"] != "accepted" or len(rows) != 2
                or sum(accepted for accepted, _ in rows) != 1
                or served_bundle(connection, runtime.principal.workspace_id) != active_before):
            raise RuntimeError("the bounded evaluation must commit one claim and one accepted lab result")
        if operation("training_evaluate", evaluate_at + 1, **evaluation_scope)["manifest"] != evaluated:
            raise RuntimeError("the sealed laboratory result changed on exact retry")
        if connection.execute("SELECT COUNT(*) FROM danie_evaluation_seal").fetchone()[0] != 2:
            raise RuntimeError("the exact retry must not record a new evaluation")
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("the training workspace failed its SQLite integrity check")
        return {
            "manifest_inputs": manifest["input_count"], "candidate_references": candidate.reference_count,
            "candidate_bytes": len(blob), "candidate_file_sha256": sha256(blob).hexdigest(),
            "build_wall_ms": round(wall_ms, 3), "build_cpu_ms": round(cpu_ms, 3),
            "build_sqlite_page_growth_bytes": build_page_growth, "exact_receipt_retry": True,
            "evaluation": {"validation_rows": len(cohort.validation), "holdout_rows": len(cohort.heldout),
                           "wall_ms": round(evaluation_wall_ms, 3), "cpu_ms": round(evaluation_cpu_ms, 3),
                           "sqlite_page_growth_bytes": pages_bytes(connection) - before_evaluation,
                           "seal_replayed": True, "served_model_unchanged": True},
        }


def main():
    parser = argparse.ArgumentParser(description="Measure the governed DANIE training build at its 256-input limit.")
    parser.add_argument("--source-tree", required=True)
    parser.add_argument("--runs", type=int, choices=(1, 3), default=3)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.source_tree):
        parser.error("provide an exact hexadecimal source tree")
    runs = []
    for _ in range(args.runs):
        with TemporaryDirectory(prefix="drishti-training-qualification-") as directory:
            runs.append(measure(Path(directory).resolve()))
    rss_scale = 1 if sys.platform == "darwin" else 1024
    print(json.dumps({
        "schema": "danie-training-measurement-v2", "source_tree": args.source_tree,
        "sample_type": "synthetic_signed_sqlite_no_capture_or_ipc",
        "environment": {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version()},
        "warmup_windows": _WARMUP, "approved_input_windows": _ELIGIBLE, "build_budget_ms": _BUILD_BUDGET_MS,
        "process_max_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * rss_scale,
        "runs": runs,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
