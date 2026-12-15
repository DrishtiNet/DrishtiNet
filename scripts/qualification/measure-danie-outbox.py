#!/usr/bin/env python3
# [INPUT]: Exact candidate identity, disposable signed counter evidence and controlled broker clocks.
# [OUTPUT]: Measured counter commit, durable notification claim, synthetic receipt and navigation timings.
# [POS]: Exercises the workspace outbox with four enrolled peers. It does not submit operating-system notifications.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

import argparse
from contextlib import redirect_stdout
import json
from math import ceil
from pathlib import Path
import platform
import re
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, process_time_ns
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock
from app.local_runtime.danie_runtime.notifications import (
    claim_notifications, record_notification_receipt, resolve_notification,
)
from app.local_runtime.workspace import open_workspace, write_workspace

with redirect_stdout(sys.stderr):
    from tests.test_danie_prospective_runtime import BASE, ProspectiveBrokerTests, clock

_PEERS = 4
_WARMUP = 120
_NORMAL = (18, 24, 4096, 6144)
_DEVIATION = (50_000, 50_000, 12_000_000, 12_000_000)


def distribution(samples):
    ordered = sorted(samples)
    return {"count": len(ordered), **{
        f"p{percent}_ms": round(ordered[ceil(len(ordered) * percent / 100) - 1] / 1_000_000, 3)
        for percent in (50, 95, 99)
    }}


def measure(root, samples):
    database = root / "workspace" / "state.sqlite3"
    with open_workspace(root) as workspace, write_workspace(database) as connection:
        runtime = DanieRuntime(workspace.principal, 1)
        runtime.attach(connection)
        peers = [ProspectiveBrokerTests() for _ in range(_PEERS)]
        for peer in peers:
            peer.enroll_counter_peer(connection, runtime)
        for sequence in range(1, _WARMUP + 1):
            for peer in peers:
                peer.submit(sequence, peer.frame(sequence, counts=_NORMAL))
        for peer in peers:
            with patch.object(BrokerClock, "read", side_effect=[clock(240_200), clock(240_201)]):
                if runtime.approve_reference(connection, peer.endpoint, _WARMUP) != _WARMUP:
                    raise RuntimeError("synthetic reference warm-up did not complete")

        incidents = {}
        for sequence in (121, 122, 123):
            for peer in peers:
                frame = peer.frame(sequence, counts=_DEVIATION)
                before_submit = perf_counter_ns()
                receipt = peer.submit(sequence, frame)
                after_commit = perf_counter_ns()
                notification, incident = connection.execute(
                    "SELECT notification, incident_id FROM danie_ecrnd_decision WHERE evidence_id = ?",
                    (receipt["evidence_id"],),
                ).fetchone()
                if notification == "open":
                    if peer.endpoint in incidents:
                        raise RuntimeError("the same peer opened a duplicate incident")
                    incidents[peer.endpoint] = incident, after_commit
                    samples["signed_submit_through_outbox_commit"].append(after_commit - before_submit)
        if len(incidents) != _PEERS:
            raise RuntimeError("the declared workload did not open one incident per peer")

        now = BASE + 246_010
        seen = set()
        for _ in peers:
            start = perf_counter_ns()
            claim, = claim_notifications(connection, runtime, now)["claims"]
            claimed_at = perf_counter_ns()
            notice = claim["notification_id"]
            row = connection.execute(
                "SELECT device_id, incident_id FROM notification_outbox WHERE notification_id = ?", (notice,),
            ).fetchone()
            device, incident = row
            if claim["reconcile_only"] or device in seen or incidents[device][0] != incident:
                raise RuntimeError("notification claim did not identify its unique committed incident")
            seen.add(device)
            samples["durable_claim"].append(claimed_at - start)
            samples["commit_return_to_claim_return"].append(claimed_at - incidents[device][1])
            start = perf_counter_ns()
            record_notification_receipt(connection, runtime, notice, claim["token"], "accepted", now + 1)
            samples["synthetic_acceptance_receipt"].append(perf_counter_ns() - start)
            start = perf_counter_ns()
            resolved = resolve_notification(connection, runtime, notice)
            samples["scoped_navigation_lookup"].append(perf_counter_ns() - start)
            if resolved["incident_id"] != incident or resolved["runtime_generation"] != 1:
                raise RuntimeError("native navigation lookup returned a different incident")
        if claim_notifications(connection, runtime, now + 2)["claims"]:
            raise RuntimeError("a still-active claim was offered twice")
        persisted = [row[0] for row in connection.execute("SELECT state FROM notification_outbox")]
        integrity = connection.execute("PRAGMA quick_check").fetchone()[0]
        if persisted != ["attempted"] * _PEERS or integrity != "ok":
            raise RuntimeError("the outbox did not preserve the synthetic acceptance boundary")


def main():
    parser = argparse.ArgumentParser(description="Measure four-peer DANIE incident and outbox mechanics.")
    parser.add_argument("--source-tree", required=True)
    parser.add_argument("--runs", type=int, choices=(1, 3), default=3)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.source_tree):
        parser.error("provide the exact source tree digest")
    samples = {name: [] for name in (
        "signed_submit_through_outbox_commit", "durable_claim", "commit_return_to_claim_return",
        "synthetic_acceptance_receipt", "scoped_navigation_lookup",
    )}
    start = process_time_ns()
    for _ in range(args.runs):
        with TemporaryDirectory(prefix="drishti-outbox-measurement-") as directory:
            measure(Path(directory).resolve(), samples)
    print(json.dumps({"schema": "danie-outbox-measurement-v1", "source_tree": args.source_tree,
        "runtime": "synthetic_signed_sqlite_without_platform_submission", "system": platform.platform(),
        "python": platform.python_version(), "peers_per_run": _PEERS, "runs": args.runs, "warmup_per_peer": _WARMUP,
        "cpu_ms_including_setup": round((process_time_ns() - start) / 1_000_000, 3),
        "samples": {name: distribution(times) for name, times in samples.items()}}, sort_keys=True))


if __name__ == "__main__":
    main()
