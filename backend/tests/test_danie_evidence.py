"""
[INPUT]: Disposable SQLite files and committed counter and flow fixtures.
[OUTPUT]: Proves DN-D01 through DN-D04 for the unwired danie-evidence-v1 projection.
[POS]: Exercises mapping, crash-safe decisions, the bounded worker, and redacted retention.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from app.local_runtime.danie_evidence import (
    PROPOSED_SCHEMA_VERSION,
    SCHEMA_ID,
    CounterIntervalFixture,
    DanieEvidenceError,
    DecisionWorker,
    FlowWindowFixture,
    GatewayObservationFixture,
    ImportedCaptureFixture,
    ModelBundle,
    WriterLease,
    activate_model,
    apply_danie_tables,
    apply_retention,
    approve_policy,
    commit_detection,
    delete_scoped,
    enroll_endpoint,
    export_redacted,
    open_writer_lease,
    project_counter_intervals,
    project_flow_windows,
    project_gateway_observations,
    project_imported_captures,
    project_source,
    publish_model_bundle,
    read_decision,
    read_derived_features,
    read_evidence,
    retire_writer_lease,
    revoke_policy,
    set_storage_quota,
)
from app.local_runtime.live_flow_history import _validate_window
from app.local_runtime.migrations import CURRENT_SCHEMA_VERSION

WORKSPACE = "11111111-1111-4111-8111-111111111111"
ENDPOINT = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
FOREIGN = "44444444-4444-4444-8444-444444444444"
SESSION = "55555555-5555-4555-8555-555555555555"
ORIGIN = 1_800_000_000_000
FINGERPRINT = b"\x11" * 32
OTHER_FINGERPRINT = b"\x22" * 32
REPLAY = b"\x33" * 32
LOCAL_ADDRESS = "192.0.2.10"
REMOTE_ADDRESS = "198.51.100.20"
PRIVATE_KEY = "BEGIN PRIVATE KEY canary-not-stored"


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _evidence_id(identity: dict) -> str:
    return hashlib.sha256(_canonical(identity).encode("ascii")).hexdigest()


def _deny_commit(action, operation, *_):
    if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class _Source:
    def __init__(self, items):
        self.items = items
        self.down = set()

    def poll(self, endpoint_id, *, after_sequence, limit):
        if endpoint_id in self.down:
            return "unavailable", ()
        chosen = tuple(item for item in self.items[endpoint_id] if item.sequence > after_sequence)[:limit]
        return "ok", chosen


class DanieEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="drishtinet-danie-")
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "danie.sqlite3"

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.database, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection

    def boot(self, connection, *endpoints, retention_days=30):
        apply_danie_tables(connection)
        lease = open_writer_lease(connection, WORKSPACE)
        for endpoint in endpoints or (ENDPOINT,):
            enroll_endpoint(connection, lease, endpoint)
            approve_policy(
                connection, lease, endpoint_id=endpoint, revision="policy-1",
                storage_permitted=True, export_permitted=True, delete_permitted=True,
                retention_days=retention_days,
            )
        digest = publish_model_bundle(connection, lease, ModelBundle(
            "reference", "v0", "policy-1", 100, 0, 0,
        ))
        activate_model(connection, lease, digest)
        return lease, digest

    def counter(self, sequence=1, **changes):
        start = changes.pop("start_ms", ORIGIN + (sequence - 1) * 1000)
        end = changes.pop("end_ms", start + 1000)
        values = {
            "workspace_id": WORKSPACE,
            "endpoint_id": ENDPOINT,
            "fingerprint": FINGERPRINT,
            "sequence": sequence,
            "start_ms": start,
            "end_ms": end,
            "rx_packets": "2",
            "tx_packets": "3",
            "rx_bytes": "4",
            "tx_bytes": "5",
            "replay_digest": bytes([sequence]) + b"\x33" * 31,
            "policy_revision": "policy-1",
            "available_at_ms": end,
            "acquired_at_ms": None,
        }
        values.update(changes)
        return CounterIntervalFixture(**values)

    def test_disposable_projection_does_not_set_the_workspace_revision(self):
        self.assertEqual(CURRENT_SCHEMA_VERSION, 22)
        self.assertEqual(PROPOSED_SCHEMA_VERSION, 12)
        with self.connect() as connection:
            apply_danie_tables(connection)
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (0,))
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        self.assertIn("danie_evidence", names)
        self.assertNotIn("endpoint_counter_intervals", names)
        self.assertNotIn("live_flow_windows", names)
        self.assertNotIn("schema_migrations", names)

    def test_golden_counter_mapping_preserves_units_and_hides_flow(self):
        record = self.counter(
            1, rx_packets="0", tx_packets="3", rx_bytes="0",
            tx_bytes=str((1 << 64) - 1), replay_digest=REPLAY,
            start_ms=ORIGIN, end_ms=ORIGIN + 1000, available_at_ms=ORIGIN + 1000,
        )
        identity = {
            "credential_revision": FINGERPRINT.hex(),
            "endpoint_id": ENDPOINT,
            "schema": SCHEMA_ID,
            "sequence": "1",
            "source_contract": "endpoint-counter-report/v1",
            "source_digest": REPLAY.hex(),
            "source_kind": "endpoint_counter_v1",
            "source_session_id": "not-applicable",
            "workspace_id": WORKSPACE,
        }
        expected = {
            "schema": SCHEMA_ID,
            "workspace_id": WORKSPACE,
            "endpoint_id": ENDPOINT,
            "source_kind": "endpoint_counter_v1",
            "source_contract": "endpoint-counter-report/v1",
            "source_session_id": "not-applicable",
            "credential_revision": FINGERPRINT.hex(),
            "policy_revision": "policy-1",
            "sequence": "1",
            "interval_start_ms": ORIGIN,
            "interval_end_ms": ORIGIN + 1000,
            "available_at_ms": ORIGIN + 1000,
            "acquired_at_ms": None,
            "clock_quality": "known",
            "coverage": "observed_complete",
            "coverage_reasons": [],
            "fields": {
                "rx_bytes": "0",
                "rx_packets": "0",
                "tx_bytes": "18446744073709551615",
                "tx_packets": "3",
            },
            "availability_mask": {name: True for name in ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets")},
            "source_digest": REPLAY.hex(),
            "source_limitations": ["counter_only", "no_flow_tuples", "no_payload", "no_remote_addresses"],
            "commit_evidence_id": _evidence_id(identity),
        }
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            projected = project_counter_intervals(connection, lease, [record])
            self.assertEqual(projected, (expected,))
            visible = read_evidence(connection, lease, endpoint_id=ENDPOINT, cutoff_ms=ORIGIN + 1000)
        self.assertEqual(visible["records"], [expected])
        encoded = json.dumps(expected)
        for banned in ("source_address", "destination_address", "source_port", "protocol", "flows", "interface_index"):
            self.assertNotIn(banned, encoded)
        self.assertEqual(expected["interval_end_ms"] - expected["interval_start_ms"], 1000)
        self.assertIsInstance(expected["sequence"], str)
        self.assertNotIn("18446744073709551615.0", encoded)

    def test_cutoff_requires_both_interval_end_and_availability(self):
        rows = [
            self.counter(1, start_ms=0, end_ms=1000, available_at_ms=1000),
            self.counter(2, start_ms=1000, end_ms=2000, available_at_ms=2001),
            self.counter(3, start_ms=2000, end_ms=3000, available_at_ms=3000),
            self.counter(4, start_ms=3000, end_ms=4000, available_at_ms=None),
        ]
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            project_counter_intervals(connection, lease, rows)
            at_999 = read_evidence(connection, lease, endpoint_id=ENDPOINT, cutoff_ms=999)
            at_1000 = read_evidence(connection, lease, endpoint_id=ENDPOINT, cutoff_ms=1000)
            at_2000 = read_evidence(connection, lease, endpoint_id=ENDPOINT, cutoff_ms=2000)
            at_4000 = read_evidence(connection, lease, endpoint_id=ENDPOINT, cutoff_ms=4000)
        self.assertEqual([item["sequence"] for item in at_999["records"]], [])
        self.assertEqual([item["sequence"] for item in at_1000["records"]], ["1"])
        self.assertEqual([item["sequence"] for item in at_2000["records"]], ["1"])
        self.assertEqual([item["sequence"] for item in at_4000["records"]], ["1", "2", "3"])
        self.assertIsNone(rows[3].available_at_ms)

    def test_gaps_are_omissions_and_not_zero_measurements(self):
        first = self.counter(1, rx_packets="0", tx_packets="4", rx_bytes="8", tx_bytes="9")
        third = self.counter(3, start_ms=ORIGIN + 2000, end_ms=ORIGIN + 3000, rx_packets="7")
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            project_counter_intervals(connection, lease, [first, third])
            page = read_evidence(connection, lease, endpoint_id=ENDPOINT, cutoff_ms=ORIGIN + 3000)
            with self.assertRaisesRegex(DanieEvidenceError, "sequence_replay_rejected"):
                project_counter_intervals(connection, lease, [self.counter(
                    2, start_ms=ORIGIN + 1000, end_ms=ORIGIN + 2000, rx_packets="0", tx_packets="0",
                    rx_bytes="0", tx_bytes="0",
                )])
            stored = connection.execute("SELECT sequence FROM danie_evidence ORDER BY sequence").fetchall()
        self.assertEqual([item["sequence"] for item in page["records"]], ["1", "3"])
        self.assertEqual(page["records"][0]["fields"]["rx_packets"], "0")
        self.assertEqual(len(page["omissions"]), 1)
        self.assertEqual(page["omissions"][0]["sequence"], "2")
        self.assertEqual(page["omissions"][0]["reason"], "sequence_gap")
        self.assertIsNone(page["omissions"][0]["fields"])
        self.assertNotIn("rx_packets", json.dumps(page["omissions"]))
        self.assertEqual(stored, [("1",), ("3",)])

    def test_duplicate_retry_and_foreign_scope_do_not_invent_rows(self):
        record = self.counter()
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            first = project_counter_intervals(connection, lease, [record])
            second = project_counter_intervals(connection, lease, [record])
            with self.assertRaisesRegex(DanieEvidenceError, "evidence_conflict"):
                project_counter_intervals(connection, lease, [self.counter(tx_packets="9", replay_digest=record.replay_digest)])
            with self.assertRaisesRegex(DanieEvidenceError, "foreign_workspace"):
                project_counter_intervals(connection, lease, [
                    record, self.counter(2, workspace_id=FOREIGN),
                ])
            with self.assertRaisesRegex(DanieEvidenceError, "foreign_endpoint"):
                project_counter_intervals(connection, lease, [self.counter(4, endpoint_id=OTHER)])
            count = connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0]
        self.assertEqual(first, second)
        self.assertEqual(count, 1)

    def test_flow_projection_keeps_limitations_and_drops_addresses(self):
        window = _window()
        validated = _validate_window(window, None)
        digest = hashlib.sha256(_canonical(validated).encode("ascii")).hexdigest()
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            projected = project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-1", window, window["end_ms"], None,
            )])
            partial = _window(seq=2, coverage="partial", gaps={
                "source_unconfirmed": False, "source_drops": True, "truncated": False,
                "capacity_loss": False, "counter_overflow": False,
            })
            partial_record = project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-1", partial, partial["end_ms"], None,
            )])[0]
            unavailable = dict(window, seq=3, start_ms=window["end_ms"] + 5000, end_ms=window["end_ms"] + 10000,
                               coverage="unavailable", gaps=None, flows=[])
            unavailable["start_ms"] = window["end_ms"]
            unavailable["end_ms"] = window["end_ms"] + 5000
            lost = project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-1", unavailable, unavailable["end_ms"], None,
            )])[0]
            dumped = "\n".join(connection.iterdump())
        record = projected[0]
        self.assertEqual(record["source_kind"], "native_local_flow_v1")
        self.assertEqual(record["source_contract"], "live-flow-history/v10")
        self.assertEqual(record["source_digest"], digest)
        self.assertEqual(record["interface_index"], 1)
        self.assertEqual(record["interval_end_ms"] - record["interval_start_ms"], 5000)
        self.assertEqual(record["fields"]["packets"], "4")
        self.assertEqual(record["fields"]["captured_bytes"], "200")
        self.assertIn("local_interface_only", record["source_limitations"])
        self.assertNotIn("counter_only", record["source_limitations"])
        self.assertEqual(partial_record["coverage"], "observed_partial")
        self.assertEqual(partial_record["coverage_reasons"], ["source_drops"])
        self.assertEqual(lost["coverage"], "unavailable")
        self.assertEqual(lost["fields"], {})
        self.assertTrue(all(flag is False for flag in lost["availability_mask"].values()))
        self.assertNotIn("0", json.dumps(lost["fields"]))
        self.assertNotIn(LOCAL_ADDRESS, dumped)
        self.assertNotIn(REMOTE_ADDRESS, dumped)
        self.assertNotIn(LOCAL_ADDRESS, json.dumps(record))

    def test_invalid_flow_private_key_and_other_sources_fail_closed(self):
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            hostile = _window()
            hostile["flows"][0]["destination_address"] = PRIVATE_KEY
            with self.assertRaises(DanieEvidenceError):
                project_flow_windows(connection, lease, [FlowWindowFixture(
                    WORKSPACE, ENDPOINT, "policy-1", hostile, hostile["end_ms"], None,
                )])
            imported = project_imported_captures(connection, lease, [ImportedCaptureFixture(
                WORKSPACE, ENDPOINT, "policy-1", 1, ORIGIN, ORIGIN + 1000, ORIGIN + 1000,
                {"packets": "8"}, "archive-a",
            )])
            unresolved = project_gateway_observations(connection, lease, [GatewayObservationFixture(
                WORKSPACE, ENDPOINT, "policy-1", 1, ORIGIN + 1000, ORIGIN + 2000, ORIGIN + 2000,
                "gw-1", None, None, {"packets": "5"},
            )])
            with self.assertRaisesRegex(DanieEvidenceError, "unsupported_source_contract"):
                project_source(connection, lease, "endpoint_flow_v1", [object()])
            dumped = "\n".join(connection.iterdump())
        self.assertIn("historical_not_live", imported[0]["source_limitations"])
        self.assertNotEqual(imported[0]["source_kind"], "endpoint_counter_v1")
        self.assertEqual(unresolved[0]["coverage"], "unavailable")
        self.assertEqual(unresolved[0]["coverage_reasons"], ["unresolved_gateway"])
        self.assertEqual(unresolved[0]["fields"], {})
        self.assertIn("unresolved_neighbor", unresolved[0]["source_limitations"])
        self.assertNotIn("gw-1", json.dumps(unresolved[0]))
        self.assertNotIn(PRIVATE_KEY, dumped)
        self.assertNotIn('"packets": "5"', json.dumps(unresolved[0]))

    def test_crash_retry_lease_model_policy_and_storage_full(self):
        with self.connect() as connection:
            lease, digest = self.boot(connection)
            first = project_counter_intervals(connection, lease, [self.counter(1, rx_bytes="10", tx_bytes="15")])[0]
            second = project_counter_intervals(connection, lease, [self.counter(2, rx_bytes="10", tx_bytes="15")])[0]
            connection.set_authorizer(_deny_commit)
            with self.assertRaisesRegex(DanieEvidenceError, "storage_failed"):
                commit_detection(
                    connection, lease, evidence_id=first["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=second["interval_end_ms"],
                )
            self.assertFalse(connection.in_transaction)
        with self.connect() as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0], 0)
            self.assertIsNone(connection.execute("SELECT * FROM danie_detector_cursor").fetchone())
            decision = commit_detection(
                connection, lease, evidence_id=first["commit_evidence_id"],
                expected_model_digest=digest, now_ms=second["interval_end_ms"],
            )
        with self.connect() as connection:
            replayed = commit_detection(
                connection, lease, evidence_id=first["commit_evidence_id"],
                expected_model_digest=digest, now_ms=second["interval_end_ms"],
            )
            again = commit_detection(
                connection, lease, evidence_id=first["commit_evidence_id"],
                expected_model_digest=digest, now_ms=second["interval_end_ms"],
            )
            self.assertEqual(replayed, decision)
            self.assertEqual(again, decision)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT detection_count FROM danie_detector_cursor").fetchone()[0], 1)
            self.assertEqual(decision["status"], "normal_score")
            self.assertEqual(decision["score"], 25)
            self.assertIn("model_no_anomaly_not_safety", decision["reasons"])
            bad_lease = WriterLease(lease.workspace_id, bytes([lease.token[0] ^ 255]) + lease.token[1:], lease.generation)
            with self.assertRaisesRegex(DanieEvidenceError, "lease_rejected"):
                commit_detection(
                    connection, bad_lease, evidence_id=second["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=second["interval_end_ms"],
                )
            other = publish_model_bundle(connection, lease, ModelBundle(
                "reference-b", "v0", "policy-1", 100, 0, 0,
            ))

            def switch():
                activate_model(connection, lease, other)
            with self.assertRaisesRegex(DanieEvidenceError, "stale_model_digest"):
                commit_detection(
                    connection, lease, evidence_id=second["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=second["interval_end_ms"], before_lock=switch,
                )
            activate_model(connection, lease, digest)
            revoke_policy(connection, lease, endpoint_id=ENDPOINT, revision="policy-1")
            with self.assertRaisesRegex(DanieEvidenceError, "revoked_policy"):
                commit_detection(
                    connection, lease, evidence_id=second["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=second["interval_end_ms"],
                )
            self.assertEqual(read_decision(connection, lease, decision["decision_id"]), decision)
            retire_writer_lease(connection, lease)
            with self.assertRaisesRegex(DanieEvidenceError, "lease_retired"):
                commit_detection(
                    connection, lease, evidence_id=second["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=second["interval_end_ms"],
                )
            self.assertEqual(read_decision(connection, lease, decision["decision_id"]), decision)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0], 1)

    def test_storage_quota_rolls_back_without_a_decision(self):
        with self.connect() as connection:
            lease, digest = self.boot(connection)
            evidence = project_counter_intervals(connection, lease, [self.counter()])[0]
            set_storage_quota(connection, lease, max_decisions=0, max_evidence=512, max_bytes=8 * 1024 * 1024)
            with self.assertRaisesRegex(DanieEvidenceError, "storage_full"):
                commit_detection(
                    connection, lease, evidence_id=evidence["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=evidence["interval_end_ms"],
                )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0], 0)
            self.assertIsNone(connection.execute("SELECT * FROM danie_detector_cursor").fetchone())
            set_storage_quota(connection, lease, max_decisions=1, max_evidence=512, max_bytes=8 * 1024 * 1024)
            first = commit_detection(
                connection, lease, evidence_id=evidence["commit_evidence_id"],
                expected_model_digest=digest, now_ms=evidence["interval_end_ms"],
            )
            self.assertEqual(commit_detection(
                connection, lease, evidence_id=evidence["commit_evidence_id"],
                expected_model_digest=digest, now_ms=evidence["interval_end_ms"],
            ), first)
            other = project_counter_intervals(connection, lease, [self.counter(2)])[0]
            with self.assertRaisesRegex(DanieEvidenceError, "storage_full"):
                commit_detection(
                    connection, lease, evidence_id=other["commit_evidence_id"],
                    expected_model_digest=digest, now_ms=other["interval_end_ms"],
                )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0], 1)

    def test_sqlite_disk_full_rolls_back_the_decision_transaction(self):
        with self.connect() as connection:
            lease, digest = self.boot(connection)
            evidences = project_counter_intervals(
                connection, lease, [self.counter(sequence) for sequence in range(1, 41)],
            )
            pages = connection.execute("PRAGMA page_count").fetchone()[0]
            connection.execute(f"PRAGMA max_page_count = {pages}")
            stored = []
            with self.assertRaisesRegex(DanieEvidenceError, "storage_full"):
                for evidence in evidences:
                    stored.append(commit_detection(
                        connection, lease, evidence_id=evidence["commit_evidence_id"],
                        expected_model_digest=digest, now_ms=ORIGIN + 100_000,
                    ))
            self.assertFalse(connection.in_transaction)
            self.assertLess(len(stored), len(evidences))
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0],
                len(stored),
            )
            failed = evidences[len(stored)]["commit_evidence_id"]
            self.assertIsNone(connection.execute(
                "SELECT 1 FROM danie_detection_decision WHERE evidence_id = ?",
                (failed,),
            ).fetchone())
            if stored:
                self.assertEqual(
                    connection.execute("SELECT detection_count FROM danie_detector_cursor").fetchone()[0],
                    len(stored),
                )
            else:
                self.assertIsNone(connection.execute("SELECT * FROM danie_detector_cursor").fetchone())

    def test_unavailable_and_partial_decisions_have_null_scores(self):
        lost = _window(seq=1, coverage="unavailable", gaps=None, flows=[])
        partial = _window(seq=2, coverage="partial", gaps={
            "source_unconfirmed": False, "source_drops": True, "truncated": False,
            "capacity_loss": False, "counter_overflow": False,
        })
        with self.connect() as connection:
            lease, digest = self.boot(connection)
            lost_row = project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-1", lost, lost["end_ms"], None,
            )])[0]
            partial_row = project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-1", partial, partial["end_ms"], None,
            )])[0]
            lost_decision = commit_detection(
                connection, lease, evidence_id=lost_row["commit_evidence_id"],
                expected_model_digest=digest, now_ms=partial["end_ms"],
            )
            partial_decision = commit_detection(
                connection, lease, evidence_id=partial_row["commit_evidence_id"],
                expected_model_digest=digest, now_ms=partial["end_ms"],
            )
        self.assertEqual(lost_decision["status"], "unavailable")
        self.assertIsNone(lost_decision["score"])
        self.assertEqual(partial_decision["status"], "abstain")
        self.assertIsNone(partial_decision["score"])

    def test_worker_is_idempotent_fair_and_cancels_late_writes(self):
        with self.connect() as connection:
            lease, _digest = self.boot(connection, ENDPOINT, OTHER)
            items = {
                ENDPOINT: [self.counter(sequence, endpoint_id=ENDPOINT, fingerprint=FINGERPRINT) for sequence in range(1, 7)],
                OTHER: [self.counter(
                    sequence, endpoint_id=OTHER, fingerprint=OTHER_FINGERPRINT,
                    replay_digest=bytes([sequence]) + b"\x44" * 31,
                ) for sequence in range(1, 7)],
            }
            source = _Source(items)
            worker = DecisionWorker(connection, lease, source, [ENDPOINT, OTHER], now_ms=ORIGIN + 20_000)
            first = worker.run(pending_cap=2, total_cap=4)
            self.assertEqual(sorted(item["endpoint_id"] for item in first["published"]), [ENDPOINT, ENDPOINT, OTHER, OTHER])
            self.assertLessEqual(first["max_pending"], 4)
            self.assertTrue(all(item["score"] != 0 or item["status"] == "normal_score" for item in first["published"]))
            DecisionWorker(connection, lease, _Source(items), [ENDPOINT, OTHER], now_ms=ORIGIN + 20_000).run(pending_cap=2, total_cap=4)
            DecisionWorker(connection, lease, _Source(items), [ENDPOINT, OTHER], now_ms=ORIGIN + 20_000).run(pending_cap=2, total_cap=4)
            self.assertEqual(connection.execute(
                "SELECT endpoint_id, COUNT(*) FROM danie_detection_decision GROUP BY endpoint_id ORDER BY endpoint_id"
            ).fetchall(), [(ENDPOINT, 6), (OTHER, 6)])
            replayed = connection.execute(
                "SELECT decision_id FROM danie_detection_decision ORDER BY decision_id"
            ).fetchall()
            DecisionWorker(connection, lease, _Source(items), [ENDPOINT, OTHER], now_ms=ORIGIN + 20_000).run()
            self.assertEqual(connection.execute(
                "SELECT decision_id FROM danie_detection_decision ORDER BY decision_id"
            ).fetchall(), replayed)
            source.down.add(ENDPOINT)
            restarted = DecisionWorker(
                connection, lease, source, [ENDPOINT, OTHER], now_ms=ORIGIN + 20_000,
            ).run()
            loss = connection.execute(
                "SELECT status, score, reason FROM danie_source_loss WHERE endpoint_id = ?",
                (ENDPOINT,),
            ).fetchone()
            self.assertEqual(loss, ("unavailable", None, "source_unavailable"))
            self.assertEqual(restarted["losses"][0]["score"], None)
            self.assertEqual(restarted["losses"][0]["status"], "unavailable")
            self.assertFalse(any(row[0] == 0 for row in connection.execute(
                "SELECT score FROM danie_detection_decision WHERE endpoint_id = ? AND status = 'unavailable'",
                (ENDPOINT,),
            )))

    def test_stop_and_revoke_do_not_publish_late_or_starved_decisions(self):
        with self.connect() as connection:
            lease, digest = self.boot(connection, ENDPOINT, OTHER)
            revoke_policy(connection, lease, endpoint_id=ENDPOINT, revision="policy-1")
            source = _Source({
                ENDPOINT: [self.counter(1, endpoint_id=ENDPOINT)],
                OTHER: [self.counter(1, endpoint_id=OTHER, fingerprint=OTHER_FINGERPRINT, replay_digest=b"\x55" * 32)],
            })
            report = DecisionWorker(connection, lease, source, [ENDPOINT, OTHER], now_ms=ORIGIN + 5000).run()
            self.assertEqual([item["endpoint_id"] for item in report["published"]], [OTHER])
            self.assertEqual(report["skipped"][0]["endpoint_id"], ENDPOINT)
            self.assertIsNone(report["skipped"][0]["score"])
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM danie_detection_decision WHERE endpoint_id = ?", (ENDPOINT,),
            ).fetchone()[0], 0)
            approve_policy(
                connection, lease, endpoint_id=ENDPOINT, revision="policy-2",
                storage_permitted=True, export_permitted=True, delete_permitted=True, retention_days=30,
            )
            held = DecisionWorker(
                connection, lease, _Source({ENDPOINT: [self.counter(1, policy_revision="policy-2")]}),
                [ENDPOINT], now_ms=ORIGIN + 5000,
            )

            def cancel(worker):
                worker.retire()

            held.before_commit = cancel
            cancelled = held.run()
            self.assertTrue(cancelled["cancelled"])
            self.assertEqual(cancelled["published"], [])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0], 1)
            with self.assertRaisesRegex(DanieEvidenceError, "worker_stopped"):
                held.run()
            with self.assertRaisesRegex(DanieEvidenceError, "lease_retired"):
                commit_detection(
                    connection, lease, evidence_id="0" * 64, expected_model_digest=digest, now_ms=ORIGIN,
                )

    def test_retention_deletion_permission_export_and_old_recovery(self):
        old = self.counter(1, start_ms=ORIGIN, end_ms=ORIGIN + 1000, available_at_ms=ORIGIN + 1000)
        recent = self.counter(
            2, start_ms=ORIGIN + 2 * 86_400_000, end_ms=ORIGIN + 2 * 86_400_000 + 1000,
            available_at_ms=ORIGIN + 2 * 86_400_000 + 1000,
        )
        with self.connect() as connection:
            lease, digest = self.boot(connection, ENDPOINT, OTHER, retention_days=1)
            projected = project_counter_intervals(connection, lease, [old, recent])
            commit_detection(
                connection, lease, evidence_id=projected[1]["commit_evidence_id"],
                expected_model_digest=digest, now_ms=recent.end_ms,
            )
            other = project_counter_intervals(connection, lease, [self.counter(
                1, endpoint_id=OTHER, fingerprint=OTHER_FINGERPRINT, replay_digest=b"\x66" * 32,
            )])[0]
            replay_before = connection.execute(
                "SELECT committed_through_sequence FROM danie_security_replay WHERE endpoint_id = ?",
                (ENDPOINT,),
            ).fetchone()
            removed = apply_retention(connection, lease, endpoint_id=ENDPOINT, now_ms=recent.end_ms)
            self.assertIn(projected[0]["commit_evidence_id"], removed["removed"])
            self.assertNotIn(projected[1]["commit_evidence_id"], removed["removed"])
            self.assertEqual(connection.execute(
                "SELECT committed_through_sequence FROM danie_security_replay WHERE endpoint_id = ?",
                (ENDPOINT,),
            ).fetchone(), replay_before)
            self.assertEqual(connection.execute(
                "SELECT reason FROM danie_tombstone WHERE evidence_id = ?",
                (projected[0]["commit_evidence_id"],),
            ).fetchone(), ("expired",))
            tombstone_columns = {row[1] for row in connection.execute("PRAGMA table_info(danie_tombstone)")}
            self.assertNotIn("fields", tombstone_columns)
            self.assertNotIn("payload", tombstone_columns)
            with self.assertRaisesRegex(DanieEvidenceError, "evidence_deleted"):
                project_counter_intervals(connection, lease, [old])
            deleted = delete_scoped(connection, lease, endpoint_id=OTHER)
            self.assertEqual(deleted["removed"], [other["commit_evidence_id"]])
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM danie_evidence WHERE endpoint_id = ?", (ENDPOINT,),
            ).fetchone()[0], 1)
            self.assertIsNotNone(connection.execute(
                "SELECT 1 FROM danie_security_replay WHERE endpoint_id = ?", (OTHER,),
            ).fetchone())
            approve_policy(
                connection, lease, endpoint_id=ENDPOINT, revision="policy-deny",
                storage_permitted=False, export_permitted=False, delete_permitted=False, retention_days=30,
            )
            revoke_policy(connection, lease, endpoint_id=ENDPOINT, revision="policy-1")
            before = connection.total_changes
            with self.assertRaisesRegex(DanieEvidenceError, "permission_denied"):
                export_redacted(connection, lease, endpoint_id=ENDPOINT)
            with self.assertRaisesRegex(DanieEvidenceError, "permission_denied"):
                delete_scoped(connection, lease, endpoint_id=ENDPOINT)
            self.assertEqual(connection.total_changes, before)
            revoke_policy(connection, lease, endpoint_id=ENDPOINT, revision="policy-deny")
            approve_policy(
                connection, lease, endpoint_id=ENDPOINT, revision="policy-export",
                storage_permitted=True, export_permitted=True, delete_permitted=False, retention_days=30,
            )
            window = _window(seq=4)
            project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-export", window, window["end_ms"], None,
            )])
            exported = export_redacted(connection, lease, endpoint_id=ENDPOINT)
            encoded = json.dumps(exported)
            self.assertTrue(exported["redacted"])
            self.assertNotIn(LOCAL_ADDRESS, encoded)
            self.assertNotIn(REMOTE_ADDRESS, encoded)
            self.assertNotIn(FINGERPRINT.hex(), encoded)
            self.assertNotIn(PRIVATE_KEY, encoded)
            snapshot = connection.execute(
                "SELECT decision_id, canonical_json FROM danie_detection_decision ORDER BY decision_id"
            ).fetchall()
            user_version = connection.execute("PRAGMA user_version").fetchone()[0]
            before_read = connection.total_changes
            unavailable = read_derived_features(
                connection, observed_schema_version=11, workspace_id=WORKSPACE, endpoint_id=ENDPOINT, lease=lease,
            )
            self.assertEqual(unavailable["status"], "unavailable")
            self.assertEqual(unavailable["reason"], "derived_features_unavailable")
            self.assertIsNone(unavailable["decisions"])
            self.assertIsNone(unavailable["features"])
            self.assertEqual(connection.total_changes, before_read)
            available = read_derived_features(
                connection, observed_schema_version=PROPOSED_SCHEMA_VERSION, workspace_id=WORKSPACE,
                endpoint_id=ENDPOINT, lease=lease,
            )
            self.assertEqual(available["status"], "available")
            self.assertEqual(len(available["decisions"]), 1)
            self.assertEqual(connection.total_changes, before_read)
            self.assertEqual(connection.execute(
                "SELECT decision_id, canonical_json FROM danie_detection_decision ORDER BY decision_id"
            ).fetchall(), snapshot)
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], user_version)
            approve_policy(
                connection, lease, endpoint_id=ENDPOINT, revision="policy-delete",
                storage_permitted=True, export_permitted=False, delete_permitted=True, retention_days=30,
            )
            delete_scoped(connection, lease, endpoint_id=ENDPOINT)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_feature_window").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
            self.assertEqual(read_decision(connection, lease, snapshot[0][0])["decision_id"], snapshot[0][0])
            self.assertIsNotNone(connection.execute(
                "SELECT 1 FROM danie_security_replay WHERE endpoint_id = ?",
                (ENDPOINT,),
            ).fetchone())

    def test_database_export_and_log_omit_payloads_and_private_keys(self):
        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Capture()
        logger = logging.getLogger("app.local_runtime.danie_evidence")
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        with self.connect() as connection:
            lease, _digest = self.boot(connection)
            window = _window()
            project_flow_windows(connection, lease, [FlowWindowFixture(
                WORKSPACE, ENDPOINT, "policy-1", window, window["end_ms"], None,
            )])
            exported = export_redacted(connection, lease, endpoint_id=ENDPOINT)
            dumped = "\n".join(connection.iterdump())
            columns = []
            for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
                columns.extend(row[1] for row in connection.execute(f"PRAGMA table_info({name})"))
        self.assertNotIn(LOCAL_ADDRESS, dumped)
        self.assertNotIn(REMOTE_ADDRESS, dumped)
        self.assertNotIn(PRIVATE_KEY, dumped)
        self.assertNotIn(LOCAL_ADDRESS, json.dumps(exported))
        self.assertNotIn(PRIVATE_KEY, "\n".join(records))
        for name in columns:
            lowered = name.lower()
            self.assertNotIn("payload", lowered)
            self.assertNotIn("private", lowered)
            self.assertNotIn("secret", lowered)


def _window(seq=1, **changes):
    start = ORIGIN + (seq - 1) * 5000
    if seq == 2:
        start = ORIGIN + 5000
    window = {
        "version": 1,
        "source": "macos_pcap_bpf",
        "session_id": SESSION,
        "generation": 1,
        "interface_index": 1,
        "seq": seq,
        "start_ms": start,
        "end_ms": start + 5000,
        "coverage": "complete",
        "gaps": None,
        "flows": [{
            "source_address": LOCAL_ADDRESS,
            "source_port": 12345,
            "destination_address": REMOTE_ADDRESS,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "outbound",
            "packets": "4",
            "captured_bytes": "200",
            "first_timestamp_ms": start,
            "last_timestamp_ms": start + 10,
        }],
    }
    window.update(changes)
    return window
