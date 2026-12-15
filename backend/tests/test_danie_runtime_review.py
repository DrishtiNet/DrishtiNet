"""Disposable inbox review for the DANIE runtime.

[INPUT]: One disposable inbox database and advisory decisions committed through the existing inbox.
[OUTPUT]: Proves native review leaves the notification outbox unchanged and applied_to_model at 0.
[POS]: Runtime review against the existing incident store. It does not open a second store or deliver a notice.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import inspect
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_URL, uuid4, uuid5

from app.local_runtime.danie_alerts.inbox import (
    NotificationPermit,
    commit_decision,
    connect,
    record_platform_outcome,
)
from app.local_runtime.danie_alerts.policy import Decision
import app.local_runtime.danie_runtime.review as review_module
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.review import (
    commit_review, incident_detail, incident_page, native_review, page_incident_snapshot, page_incident_summaries,
)
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate

WORKSPACE = "workspace-a"
_PAGE_FIELDS = {
    "incident_id",
    "device_id",
    "status",
    "calibration_claim",
    "evidence_ref",
    "policy_revision",
    "model_profile",
}
_DETAIL_FIELDS = _PAGE_FIELDS | {"notification_state", "delivered"}


def _decision(**kwargs) -> Decision:
    values = dict(
        kind="security_anomaly",
        reason="repeated_candidate",
        scope_id=WORKSPACE,
        device_id="device-a",
        session_id="session-1",
        scope_epoch=1,
        window_seq=1,
        observed_at_ms=1_000,
        score="1.000000",
        policy_revision="fixture-k2of3-v1",
        model_profile="d_only_lab_fixture",
        calibration_claim="lab_only",
        threshold_tau="0.750000",
        threshold_clear="0.250000",
        evidence_ref="evidence-a",
        source_kind="aggregate_counter",
        coverage="complete",
        contributions=(("RAW_KEY", 0.5),),
        baseline_label="Constant benign reference",
        reference_count=120,
        persistence=2,
        opens_incident=True,
        incident_id="incident-a",
        incident_action="open",
        severity="high",
        severity_rationale="RAW_PAYLOAD is not an attack probability",
        security_anomaly=True,
        verified_indicator=False,
        would_alert=True,
        stale=False,
    )
    values.update(kwargs)
    return Decision(**values)


class DanieRuntimeReviewTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="drishtinet-danie-review-")
        self.addCleanup(self.directory.cleanup)
        self.connection = connect(Path(self.directory.name) / "inbox.sqlite3")
        self.addCleanup(self.connection.close)
        commit_decision(self.connection, _decision(), NotificationPermit("granted"), now_ms=1_000)
        commit_decision(
            self.connection,
            _decision(
                incident_id="incident-b",
                device_id="device-b",
                window_seq=1,
                evidence_ref="evidence-b",
            ),
            NotificationPermit("granted"),
            now_ms=1_000,
        )
        commit_decision(
            self.connection,
            _decision(
                incident_id="incident-c",
                device_id="device-c",
                window_seq=1,
                evidence_ref="evidence-c",
            ),
            NotificationPermit("denied"),
            now_ms=1_000,
        )

    def test_summary_keyset_walk_has_no_gaps_or_duplicate_rows(self):
        commit_decision(
            self.connection, _decision(incident_id="foreign", scope_id="foreign"),
            NotificationPermit("granted"), now_ms=1_000,
        )
        actual = []
        cursor = None
        for _ in range(3):
            page = page_incident_summaries(self.connection, WORKSPACE, 1, cursor)
            actual.append(page["incidents"][0]["incident_id"])
            cursor = page["next"]
        self.assertEqual(actual, ["incident-a", "incident-b", "incident-c"])
        self.assertIsNone(cursor)

    def test_snapshot_count_and_cursor_exclude_later_and_foreign_incidents(self):
        connection = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        connection.row_factory = sqlite3.Row
        principals = []
        migrate(connection, finalize=lambda db: principals.append(initialize_principal(db)))
        runtime = DanieRuntime(principals[0], 3)
        runtime.attach(connection)
        permit = NotificationPermit("granted")
        workspace_id = runtime.principal.workspace_id
        commit_decision(connection, _decision(scope_id=workspace_id), permit, now_ms=1_000)
        commit_decision(connection, _decision(scope_id="foreign", incident_id="incident-b"), permit, now_ms=1_000)
        commit_decision(connection, _decision(
            scope_id=workspace_id, incident_id="incident-d", device_id="device-d",
        ), permit, now_ms=1_000)
        first = page_incident_snapshot(connection, runtime, 1, None)
        self.assertEqual(first["count"], {"value": 2, "complete": True})
        self.assertEqual([row["incident_id"] for row in first["incidents"]], ["incident-a"])
        commit_decision(connection, _decision(
            scope_id=workspace_id, incident_id="incident-c", device_id="device-c",
        ), permit, now_ms=1_000)
        second = page_incident_snapshot(connection, runtime, 1, first["next"])
        self.assertEqual(second["count"], first["count"])
        self.assertEqual([row["incident_id"] for row in second["incidents"]], ["incident-d"])
        self.assertIsNone(second["next"])
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_page"):
            page_incident_snapshot(connection, runtime, 1, {**first["next"], "runtime_generation": 4})

    def test_current_native_generation_can_review_persisted_incidents(self):
        connection = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        connection.row_factory = sqlite3.Row
        principals = []
        migrate(connection, finalize=lambda db: principals.append(initialize_principal(db)))
        original = DanieRuntime(principals[0], 1)
        original.attach(connection)
        incident_id = str(uuid5(NAMESPACE_URL, "historical-incident"))
        commit_decision(
            connection, _decision(scope_id=original.principal.workspace_id, incident_id=incident_id),
            NotificationPermit("granted"), now_ms=1_000,
        )
        feedback_id = str(uuid4())
        receipt = native_review(connection, original, "commit", incident_id, "acknowledge", feedback_id, 1_001)
        replacement = DanieRuntime(principals[0], 2)
        replacement.attach(connection)
        with self.assertRaises(DanieEvidenceError):
            native_review(connection, original, "receipt", incident_id, "acknowledge", feedback_id, 1_002)
        self.assertEqual(native_review(
            connection, replacement, "receipt", incident_id, "acknowledge", feedback_id, 1_002,
        ), receipt)
        self.assertEqual(native_review(
            connection, replacement, "commit", incident_id, "resolve", str(uuid4()), 1_003,
        )["status"], "resolved")

    def test_commit_review_keeps_the_outbox_and_rejects_a_foreign_scope(self):
        outbox = self._outbox("incident-a")
        attempts = self._attempts("incident-a")
        self.assertEqual(outbox["state"], "pending")
        with self.assertRaises(DanieRuntimeError) as missing:
            incident_detail(self.connection, WORKSPACE, "incident-missing")
        self.assertEqual(missing.exception.code, "missing_incident")
        with self.assertRaises(DanieRuntimeError) as missing_review:
            commit_review(
                self.connection, WORKSPACE, "incident-missing", "acknowledge",
                "native-reviewer", 5_000, 1,
            )
        self.assertEqual(missing_review.exception.code, "missing_incident")
        with self.assertRaises(DanieRuntimeError) as invalid:
            commit_review(
                self.connection, WORKSPACE, "incident-a", "delete",
                "native-reviewer", 5_000, 1,
            )
        self.assertEqual(invalid.exception.code, "invalid_review")
        with self.assertRaises(DanieRuntimeError) as stale:
            commit_review(
                self.connection, WORKSPACE, "incident-a", "acknowledge",
                "native-reviewer", 5_000, 9,
            )
        self.assertEqual(stale.exception.code, "stale_scope")
        with self.assertRaises(DanieRuntimeError) as foreign_detail:
            incident_detail(self.connection, "workspace-b", "incident-a")
        self.assertEqual(foreign_detail.exception.code, "cross_scope")
        with self.assertRaises(DanieRuntimeError) as foreign_review:
            commit_review(
                self.connection, "workspace-b", "incident-a", "dismiss",
                "native-reviewer", 5_000, 1,
            )
        self.assertEqual(foreign_review.exception.code, "cross_scope")
        self.assertEqual(self._feedback_count(), 0)
        self.assertEqual(self._outbox("incident-a"), outbox)

        result = commit_review(
            self.connection, WORKSPACE, "incident-a", "acknowledge",
            "native-reviewer", 5_000, 1,
        )
        self.assertEqual(
            set(result),
            {"incident_id", "status", "feedback_id", "applied_to_model", "notification_state"},
        )
        self.assertEqual(result["incident_id"], "incident-a")
        self.assertEqual(result["status"], "acknowledged")
        self.assertIs(result["applied_to_model"], False)
        self.assertEqual(result["notification_state"], "pending")
        self.assertEqual(self._outbox("incident-a"), outbox)
        self.assertEqual(self._attempts("incident-a"), attempts)
        self.assertNotEqual(self._outbox("incident-a")["state"], "delivered")
        stored = self.connection.execute(
            """
            SELECT feedback_id, incident_id, scope_id, action, provenance, actor, applied_to_model
            FROM incident_feedback
            """,
        ).fetchone()
        self.assertEqual(stored["feedback_id"], result["feedback_id"])
        self.assertEqual(stored["incident_id"], "incident-a")
        self.assertEqual(stored["scope_id"], WORKSPACE)
        self.assertEqual(stored["action"], "acknowledge")
        self.assertEqual(stored["provenance"], "native_review")
        self.assertEqual(stored["actor"], "native-reviewer")
        self.assertEqual(stored["applied_to_model"], 0)
        incident = self.connection.execute(
            "SELECT status, proves_fixed, threshold_tau FROM incidents WHERE incident_id = ?",
            ("incident-a",),
        ).fetchone()
        self.assertEqual(tuple(incident), ("acknowledged", 0, "0.750000"))
        detail = incident_detail(self.connection, WORKSPACE, "incident-a")
        self.assertEqual(detail["status"], "acknowledged")
        self.assertEqual(detail["notification_state"], "pending")
        self.assertIs(detail["delivered"], False)

    def test_page_and_detail_omit_payloads_and_report_delivery(self):
        page = incident_page(self.connection, WORKSPACE, 50, None)
        self.assertEqual(
            [item["incident_id"] for item in page],
            ["incident-c", "incident-b", "incident-a"],
        )
        stored_refs = {
            row["incident_id"]: row["first_evidence_ref"]
            for row in self.connection.execute("SELECT incident_id, first_evidence_ref FROM incidents")
        }
        encoded = json.dumps(page)
        self.assertNotIn("RAW_KEY", encoded)
        self.assertNotIn("RAW_PAYLOAD", encoded)
        for item in page:
            self.assertEqual(set(item), _PAGE_FIELDS)
            self.assertEqual(item["evidence_ref"], stored_refs[item["incident_id"]])
            self.assertEqual(item["calibration_claim"], "lab_only")
            self.assertEqual(item["policy_revision"], "fixture-k2of3-v1")
            self.assertEqual(item["model_profile"], "d_only_lab_fixture")
            self.assertEqual(item["status"], "open")
        self.assertEqual(
            [item["incident_id"] for item in incident_page(self.connection, WORKSPACE, 1, None)],
            ["incident-c"],
        )
        self.assertEqual(
            [item["incident_id"] for item in incident_page(self.connection, WORKSPACE, 50, "incident-c")],
            ["incident-b", "incident-a"],
        )
        self.assertEqual(incident_page(self.connection, WORKSPACE, 50, "incident-a"), [])
        self.assertEqual(incident_page(self.connection, "workspace-b", 50, None), [])

        pending = incident_detail(self.connection, WORKSPACE, "incident-a")
        denied = incident_detail(self.connection, WORKSPACE, "incident-c")
        self.assertEqual(set(pending), _DETAIL_FIELDS)
        self.assertEqual(pending["evidence_ref"], "evidence-a")
        self.assertEqual(pending["notification_state"], "pending")
        self.assertIs(pending["delivered"], False)
        self.assertEqual(denied["notification_state"], "denied")
        self.assertIs(denied["delivered"], False)
        self.assertNotIn("RAW_KEY", json.dumps([pending, denied]))
        self.assertNotIn("RAW_PAYLOAD", json.dumps([pending, denied]))

        notification_id = self.connection.execute(
            "SELECT notification_id FROM notification_outbox WHERE incident_id = ?",
            ("incident-b",),
        ).fetchone()["notification_id"]
        record_platform_outcome(
            self.connection,
            notification_id=notification_id,
            attempt_token="platform-delivered",
            outcome="delivered",
            now_ms=9_000,
        )
        delivered = incident_detail(self.connection, WORKSPACE, "incident-b")
        self.assertEqual(delivered["notification_state"], "delivered")
        self.assertIs(delivered["delivered"], True)
        self.assertEqual(self._outbox("incident-a")["state"], "pending")

    def test_page_limit_rejects_values_outside_1_to_50(self):
        self.assertEqual(len(incident_page(self.connection, WORKSPACE, 50, None)), 3)
        self.assertEqual(len(incident_page(self.connection, WORKSPACE, 2, None)), 2)
        for limit in (0, 51, -1, True, False):
            with self.assertRaises(DanieRuntimeError) as rejected:
                incident_page(self.connection, WORKSPACE, limit, None)
            self.assertEqual(rejected.exception.code, "invalid_page")
        with self.assertRaises(DanieRuntimeError) as cursor:
            incident_page(self.connection, WORKSPACE, 10, "")
        self.assertEqual(cursor.exception.code, "invalid_page")

    def test_module_reviews_through_the_existing_inbox(self):
        source = inspect.getsource(review_module)
        self.assertIn("review_incident", source)
        self.assertIn("native_review", source)
        self.assertNotIn("CREATE TABLE", source)

    def _outbox(self, incident_id):
        return self.connection.execute(
            "SELECT * FROM notification_outbox WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()

    def _attempts(self, incident_id):
        return self.connection.execute(
            """
            SELECT notification_attempts.*
            FROM notification_attempts
            JOIN notification_outbox USING (notification_id)
            WHERE notification_outbox.incident_id = ?
            ORDER BY attempt_token
            """,
            (incident_id,),
        ).fetchall()

    def _feedback_count(self):
        return self.connection.execute("SELECT COUNT(*) FROM incident_feedback").fetchone()[0]
