"""In-process notification contract. No OS notification center and no BPF device.

[INPUT]: DesktopNotificationAdapter and a disposable inbox opened with connect.
[OUTPUT]: An advisory notice stays unavailable, an address is denied, and unavailable is not delivered.
[POS]: Private notification boundary. It does not send a platform notification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_URL, uuid5

from app.local_runtime.danie_alerts.inbox import InboxError, NotificationPermit, commit_decision, connect, record_platform_outcome
from app.local_runtime.danie_alerts.policy import Decision
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DesktopNotificationAdapter
from app.local_runtime.danie_runtime.notifications import claim_notifications, record_notification_receipt, resolve_notification
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate


def _pending_decision() -> Decision:
    return Decision(
        kind="security_anomaly",
        reason="repeated_candidate",
        scope_id="scope-a",
        device_id="device-a",
        session_id="session-1",
        scope_epoch=1,
        window_seq=1,
        observed_at_ms=1000,
        score="1.000000",
        policy_revision="fixture-k2of3-v1",
        model_profile="d_only_lab_fixture",
        calibration_claim="lab_only",
        threshold_tau="0.750000",
        threshold_clear="0.250000",
        evidence_ref="evidence-1",
        source_kind="aggregate_counter",
        coverage="complete",
        contributions=(("tx_bytes", 0.5),),
        baseline_label="Constant benign reference",
        reference_count=120,
        persistence=2,
        opens_incident=True,
        incident_id="incident-a",
        incident_action="open",
        severity="high",
        severity_rationale="magnitude=1.000; persistence=2; corroboration=none; not an attack probability",
        security_anomaly=True,
        verified_indicator=False,
        would_alert=True,
        stale=False,
    )


class NotifyContractTests(unittest.TestCase):
    def _native_workspace(self):
        connection = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        principals = []
        migrate(connection, finalize=lambda db: principals.append(initialize_principal(db)))
        principal = principals[0]
        connection.row_factory = sqlite3.Row
        runtime = DanieRuntime(principal, 1)
        runtime.attach(connection)
        return connection, runtime

    def test_unavailable_retry_is_bounded_and_denial_is_terminal(self):
        connection, runtime = self._native_workspace()
        decision = replace(_pending_decision(), scope_id=runtime.principal.workspace_id)
        commit_decision(connection, decision, NotificationPermit(permission="granted"), now_ms=1)
        for attempt in range(3):
            tick = 2 + 31_000 * attempt
            claim, = claim_notifications(connection, runtime, tick)["claims"]
            with self.assertRaisesRegex(InboxError, "invalid_outcome"):
                record_notification_receipt(
                    connection, runtime, claim["notification_id"], claim["token"], "delivered", tick + 1,
                )
            record_notification_receipt(
                connection, runtime, claim["notification_id"], claim["token"], "unavailable", tick + 1,
            )
            self.assertEqual(claim_notifications(connection, runtime, tick + 2)["claims"], [])
        self.assertEqual(claim_notifications(connection, runtime, 1_000_000)["claims"], [])
        self.assertEqual(tuple(connection.execute(
            "SELECT state, delivery_attempts FROM notification_outbox",
        ).fetchone()), ("unavailable", 3))

        second = replace(decision, incident_id="incident-b", device_id="device-b")
        commit_decision(connection, second, NotificationPermit(permission="granted"), now_ms=1_000_001)
        claim, = claim_notifications(connection, runtime, 1_000_002)["claims"]
        record_notification_receipt(
            connection, runtime, claim["notification_id"], claim["token"], "denied", 1_000_003,
        )
        self.assertEqual(claim_notifications(connection, runtime, 2_000_000)["claims"], [])

    def test_failed_receipt_write_preserves_the_claim_for_platform_reconciliation(self):
        connection, runtime = self._native_workspace()
        decision = replace(_pending_decision(), scope_id=runtime.principal.workspace_id)
        commit_decision(connection, decision, NotificationPermit(permission="granted"), now_ms=1)
        claim, = claim_notifications(connection, runtime, 2)["claims"]
        connection.execute("""CREATE TEMP TRIGGER refuse_receipt BEFORE UPDATE ON notification_outbox
                              BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END""")
        with self.assertRaises(DanieEvidenceError):
            record_notification_receipt(
                connection, runtime, claim["notification_id"], claim["token"], "accepted", 3,
            )
        self.assertEqual(connection.execute("SELECT outcome FROM danie_notification_dispatch").fetchone()[0], "claimed")
        connection.execute("DROP TRIGGER refuse_receipt")
        next_claim, = claim_notifications(connection, runtime, 31_000)["claims"]
        self.assertTrue(next_claim["reconcile_only"])
        record_notification_receipt(
            connection, runtime, next_claim["notification_id"], next_claim["token"], "delivered", 31_001,
        )
        self.assertEqual(tuple(connection.execute(
            "SELECT state, delivery_attempts FROM notification_outbox",
        ).fetchone()), ("delivered", 1))

    def test_native_dispatch_claim_is_scoped_and_reconciles_after_engine_restart(self):
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
            principals = []
            migrate(connection, finalize=lambda db: principals.append(initialize_principal(db)))
            principal = principals[0]
            connection.row_factory = sqlite3.Row
            decision = replace(_pending_decision(), scope_id=principal.workspace_id)
            committed = commit_decision(connection, decision, NotificationPermit(permission="granted"), now_ms=1)
            runtime = DanieRuntime(principal, 1)
            runtime.attach(connection)
            first, = claim_notifications(connection, runtime, 2)["claims"]
            self.assertEqual(first["notification_id"], committed.notification_id)
            self.assertFalse(first["reconcile_only"])
            self.assertEqual(claim_notifications(connection, runtime, 3)["claims"], [])

            replacement = DanieRuntime(principal, 2)
            replacement.attach(connection)
            with self.assertRaises(DanieEvidenceError):
                record_notification_receipt(connection, runtime, first["notification_id"], first["token"], "accepted", 4)
            with self.assertRaisesRegex(InboxError, "missing_notification_claim"):
                record_notification_receipt(
                    connection, replacement, first["notification_id"], first["token"], "accepted", 4,
                )
            claim, = claim_notifications(connection, replacement, 4)["claims"]
            self.assertTrue(claim["reconcile_only"])
            self.assertEqual(claim["notification_id"], first["notification_id"])
            self.assertNotEqual(claim["token"], first["token"])
            args = (connection, replacement, claim["notification_id"], claim["token"], "accepted")
            receipt = record_notification_receipt(*args, 5)
            self.assertEqual(record_notification_receipt(*args, 6), receipt)
            self.assertEqual(receipt["outcome"], "accepted")
            self.assertEqual(tuple(connection.execute(
                "SELECT state, delivery_attempts FROM notification_outbox",
            ).fetchone()), ("attempted", 1))
            self.assertEqual(claim_notifications(connection, replacement, 29_000)["claims"], [])
            follow_up, = claim_notifications(connection, replacement, 40_000)["claims"]
            self.assertTrue(follow_up["reconcile_only"])
            self.assertEqual(follow_up["expires_at_ms"], 70_000)
            self.assertEqual(record_notification_receipt(*args, 40_001), receipt)
            record_notification_receipt(
                connection, replacement, follow_up["notification_id"], follow_up["token"], "delivered", 40_002,
            )
            self.assertEqual(tuple(connection.execute(
                "SELECT state, delivery_attempts FROM notification_outbox",
            ).fetchone()), ("delivered", 1))

    def test_accepted_without_delivery_evidence_expires_without_resubmission(self):
        connection, runtime = self._native_workspace()
        incident_id = str(uuid5(NAMESPACE_URL, "owned-incident"))
        decision = replace(_pending_decision(), scope_id=runtime.principal.workspace_id, incident_id=incident_id)
        committed = commit_decision(connection, decision, NotificationPermit(permission="granted"), now_ms=1)
        notification_id = committed.notification_id
        first, = claim_notifications(connection, runtime, 2)["claims"]
        self.assertEqual(resolve_notification(connection, runtime, notification_id), {
            "incident_id": incident_id, "notification_id": notification_id, "runtime_generation": runtime.generation,
        })
        with self.assertRaisesRegex(InboxError, "missing_notification"):
            resolve_notification(connection, runtime, str(uuid5(NAMESPACE_URL, "foreign-notification")))
        record_notification_receipt(connection, runtime, notification_id, first["token"], "accepted", 3)
        for now_ms in (30_003, 60_003, 90_003):
            follow_up, = claim_notifications(connection, runtime, now_ms)["claims"]
            self.assertTrue(follow_up["reconcile_only"])
            record_notification_receipt(connection, runtime, notification_id, follow_up["token"], "accepted", now_ms)
        self.assertEqual(claim_notifications(connection, runtime, 120_003)["claims"], [])
        self.assertEqual(tuple(connection.execute(
            "SELECT state, delivery_attempts FROM notification_outbox",
        ).fetchone()), ("unknown", 1))
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM notification_attempts").fetchone()[0], 4)

    def test_adapter_does_not_report_delivery(self) -> None:
        adapter = DesktopNotificationAdapter()
        self.assertEqual(adapter.deliver("Advisory notice"), "unavailable")
        self.assertEqual(adapter.deliver("192.0.2.10"), "denied")

    def test_unavailable_outcome_does_not_set_delivered(self) -> None:
        with TemporaryDirectory() as directory:
            connection = connect(Path(directory) / "inbox.sqlite3")
            self.addCleanup(connection.close)
            receipt = commit_decision(
                connection,
                _pending_decision(),
                NotificationPermit(permission="granted"),
                now_ms=0,
            )
            self.assertEqual(receipt.notification_state, "pending")
            view = record_platform_outcome(
                connection,
                notification_id=receipt.notification_id,
                attempt_token="native-1",
                outcome="unavailable",
                now_ms=1,
            )
            self.assertEqual(view.state, "unavailable")
            self.assertNotEqual(view.state, "delivered")
            stored = connection.execute(
                "SELECT state FROM notification_outbox WHERE notification_id = ?",
                (receipt.notification_id,),
            ).fetchone()
            attempt = connection.execute(
                "SELECT outcome FROM notification_attempts WHERE notification_id = ? AND attempt_token = ?",
                (receipt.notification_id, "native-1"),
            ).fetchone()
            self.assertEqual(stored["state"], "unavailable")
            self.assertNotEqual(stored["state"], "delivered")
            self.assertEqual(attempt["outcome"], "unavailable")
            self.assertNotEqual(attempt["outcome"], "delivered")
