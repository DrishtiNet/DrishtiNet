"""
[INPUT]: Advisory orchestration, fixture policy, disposable SQLite inbox, and explanation projection.
[OUTPUT]: Exercises DN-A01 through DN-A05. DN-A06 stays blocked.
[POS]: Proves consent, 2-of-3 decisions, durable review, and notification limits without a network.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import ast
import inspect
import json
import sqlite3
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from app.local_runtime.danie_alerts.explanation import project_explanation
from app.local_runtime.danie_alerts.inbox import (
    OS_NOTIFICATION_SEMANTICS,
    NotificationPermit,
    apply_retention,
    attempt_delivery,
    commit_decision,
    connect,
    delete_incident,
    explain_incident,
    export_scope,
    list_attempts,
    lock_screen_text,
    mark_incidents_stale,
    proves_fixed,
    read_incidents,
    read_outbox_for_incident,
    review_incident,
)
from app.local_runtime.danie_alerts.orchestration import (
    DN_A06_STATUS,
    EVENTS,
    NATIVE_C05_EVIDENCE_AVAILABLE,
    PHASES,
    TRANSITIONS,
    MonitoringOrchestrator,
    OrchestrationError,
    OrchestrationSnapshot,
)
from app.local_runtime.danie_alerts.pipeline import ingest, sync_stop
from app.local_runtime.danie_alerts.policy import (
    INCIDENT_NAMESPACE,
    Decision,
    FixturePolicy,
    Observation,
    PolicyError,
    empty_cursor,
    incident_id_for,
    reduce_observation,
)

PACKAGE = Path(__file__).resolve().parents[1] / "app" / "local_runtime" / "danie_alerts"
POLICY = FixturePolicy()


def _ids():
    issued: list[str] = []

    def issue() -> str:
        issued.append(f"session-{len(issued) + 1}")
        return issued[-1]

    return issued, issue


def obs(seq, score=0.125, device="device-a", scope="scope-a", **kwargs):
    values = dict(
        scope_id=scope,
        device_id=device,
        window_seq=seq,
        observed_at_ms=seq * 1000,
        session_id="session-1",
        score=score,
        eligible=True,
        abstain=False,
        gap=False,
        insufficient_evidence=False,
        legitimate_shift=False,
        warm_up=False,
        stale=False,
        source_kind="aggregate_counter",
        model_profile="d_only_lab_fixture",
        policy_revision="fixture-k2of3-v1",
        evidence_ref=f"evidence-{device}-{seq}",
        contributions=(("tx_bytes", 0.5),),
        baseline_label="Constant benign reference",
        coverage="complete",
        reference_count=120,
    )
    values.update(kwargs)
    return Observation(**values)


def _run(observations, cursor=None, policy=POLICY):
    cursor = empty_cursor() if cursor is None else cursor
    decisions = [reduce_observation(cursor, item, policy) for item in observations]
    return cursor, decisions


def _security(**kwargs):
    values = dict(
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
    values.update(kwargs)
    return Decision(**values)


def _permit(permission="granted", **kwargs):
    return NotificationPermit(permission=permission, **kwargs)


class OrchestrationTests(unittest.TestCase):
    def test_collection_waits_for_both_approvals_and_one_session(self):
        issued, issue = _ids()
        machine = MonitoringOrchestrator(session_ids=issue)
        self.assertEqual(machine.phase, "enrolled_not_monitoring")
        self.assertFalse(machine.collection_allowed)
        self.assertEqual(machine.consider(1).reason, "not_collecting")
        machine.apply("approve_host")
        self.assertIsNone(machine.session_id)
        self.assertEqual(machine.consider(1).reason, "not_collecting")
        self.assertEqual(issued, [])
        machine.apply("approve_endpoint")
        self.assertEqual((machine.phase, machine.session_id, machine.collection_allowed), ("monitoring", "session-1", True))
        self.assertEqual([machine.consider(seq).reason for seq in (1, 2, 3)], ["collected", "collected", "collected"])
        machine.apply("approve_host")
        self.assertEqual(issued, ["session-1"])
        self.assertNotIn("consent_window", EVENTS)
        self.assertEqual(list(inspect.signature(MonitoringOrchestrator.consider).parameters), ["self", "seq"])

    def test_endpoint_approval_can_arrive_first(self):
        machine = MonitoringOrchestrator(session_ids=lambda: "session-endpoint")
        machine.apply("approve_endpoint")
        self.assertEqual(machine.phase, "enrolled_not_monitoring")
        machine.apply("approve_host")
        self.assertEqual(machine.session_id, "session-endpoint")
        self.assertTrue(machine.collection_allowed)

    def test_denial_and_cancel_leave_the_endpoint_enrolled_and_idle(self):
        denied = MonitoringOrchestrator(session_ids=lambda: "session-1")
        denied.apply("approve_host")
        denied.apply("deny_endpoint")
        self.assertEqual(denied.phase, "enrolled_not_monitoring")
        self.assertIsNone(denied.session_id)
        self.assertEqual(denied.consider(4).reason, "not_collecting")
        cancelled = MonitoringOrchestrator(session_ids=lambda: "session-1")
        cancelled.apply("approve_host")
        cancelled.apply("approve_endpoint")
        cancelled.apply("cancel")
        self.assertEqual(cancelled.phase, "enrolled_not_monitoring")
        self.assertEqual((cancelled.host_approval, cancelled.endpoint_approval, cancelled.session_id), ("absent", "absent", None))
        self.assertEqual(cancelled.consider(4).reason, "not_collecting")

    def test_pause_revoke_and_retire_stop_intake_and_keep_later_scores_stale(self):
        for event in ("pause", "revoke", "retire"):
            with self.subTest(event=event):
                machine = self._monitoring()
                self.assertEqual(machine.consider(1).reason, "collected")
                machine.apply(event)
                self.assertFalse(machine.collection_allowed)
                self.assertEqual(machine.consider(2).reason, "stale")
                if event == "pause":
                    machine.apply("resume")
                    self.assertEqual(machine.session_id, "session-1")
                    self.assertEqual(machine.consider(2).reason, "stale")
                    self.assertEqual(machine.consider(3).reason, "collected")
                else:
                    with self.assertRaisesRegex(OrchestrationError, "^illegal_transition$"):
                        machine.apply("resume")

    def test_unavailable_can_resume_inside_the_same_grant(self):
        machine = self._monitoring()
        machine.consider(1)
        machine.apply("unavailable")
        self.assertEqual(machine.consider(2).reason, "stale")
        machine.apply("resume")
        self.assertEqual((machine.phase, machine.session_id), ("monitoring", "session-1"))
        self.assertEqual(machine.consider(2).reason, "stale")
        self.assertEqual(machine.consider(3).reason, "collected")

    def test_boot_does_not_resume_and_revoke_stays_revoked(self):
        machine = self._monitoring()
        machine.consider(1)
        snapshot = machine.snapshot()
        booted = MonitoringOrchestrator.from_snapshot(snapshot, boot=True, session_ids=lambda: "session-boot")
        self.assertEqual(booted.phase, "enrolled_not_monitoring")
        self.assertIsNone(booted.session_id)
        self.assertEqual(booted.consider(2).reason, "not_collecting")
        booted.apply("approve_host")
        booted.apply("approve_endpoint")
        self.assertEqual(booted.session_id, "session-boot")
        self.assertEqual(booted.consider(1).reason, "duplicate")
        self.assertEqual(booted.consider(2).reason, "collected")
        revoked = self._monitoring()
        revoked.apply("revoke")
        cold = MonitoringOrchestrator.from_snapshot(revoked.snapshot(), boot=True, session_ids=lambda: "unused")
        self.assertEqual(cold.phase, "revoked")
        self.assertFalse(cold.collection_allowed)

    def test_in_process_restore_keeps_a_valid_grant_only(self):
        machine = self._monitoring()
        machine.consider(1)

        def fail():
            raise AssertionError("session factory called")

        restored = MonitoringOrchestrator.from_snapshot(machine.snapshot(), boot=False, session_ids=fail)
        self.assertEqual(restored.session_id, "session-1")
        self.assertTrue(restored.collection_allowed)
        self.assertEqual(restored.consider(2).reason, "collected")
        denied = replace(machine.snapshot(), host_approval="denied")
        idle = MonitoringOrchestrator.from_snapshot(denied, boot=False, session_ids=fail)
        self.assertEqual(idle.phase, "enrolled_not_monitoring")
        self.assertFalse(idle.collection_allowed)

    def test_transition_table_rejects_every_illegal_pair_and_native_claims(self):
        self.assertEqual(len(TRANSITIONS), len(PHASES) * len(EVENTS))
        for (phase, event), action in TRANSITIONS.items():
            if action != "illegal":
                continue
            machine = MonitoringOrchestrator(session_ids=lambda: "session-1")
            machine.phase = phase
            with self.assertRaisesRegex(OrchestrationError, "^illegal_transition$"):
                machine.apply(event)
        machine = self._monitoring()
        with self.assertRaisesRegex(OrchestrationError, "^native_c05_not_available$"):
            MonitoringOrchestrator.from_snapshot(replace(machine.snapshot(), native_c05="available"), boot=False)
        with self.assertRaisesRegex(OrchestrationError, "^advisory_only$"):
            MonitoringOrchestrator.from_snapshot(replace(machine.snapshot(), control_actions=("change_route",)), boot=False)
        self.assertFalse(NATIVE_C05_EVIDENCE_AVAILABLE)
        self.assertEqual(DN_A06_STATUS, "BLOCKED")
        self.assertEqual(machine.native_prerequisite()["c05"], "not_available")
        self.assertEqual(machine.native_prerequisite()["dn_a06"], "BLOCKED")
        self.assertEqual(machine.control_actions, ())
        self.assertIsInstance(machine.snapshot(), OrchestrationSnapshot)

    def _monitoring(self):
        machine = MonitoringOrchestrator(session_ids=lambda: "session-1")
        machine.apply("approve_host")
        machine.apply("approve_endpoint")
        return machine


class PolicyTests(unittest.TestCase):
    def test_fixture_sequence_groups_one_incident_and_resets_on_a_gap(self):
        steps = [
            obs(1, 0.125),
            obs(2, 0.875),
            obs(3, 1.0),
            obs(4, score=None, eligible=False, gap=True, coverage="gap", contributions=()),
            obs(5, 1.0, legitimate_shift=True),
            obs(6, 0.0),
        ]
        cursor, decisions = _run(steps)
        self.assertEqual(
            [(item.kind, item.reason) for item in decisions],
            [
                ("normal", "normal"),
                ("candidate", "controlled_high_deviation"),
                ("security_anomaly", "repeated_candidate"),
                ("coverage_warning", "gap"),
                ("legitimate_shift", "legitimate_shift"),
                ("clear", "clear"),
            ],
        )
        security = decisions[2]
        expected = str(uuid.uuid5(INCIDENT_NAMESPACE, "scope-a|device-a|d_only_lab_fixture|fixture-k2of3-v1|1|repeated_candidate"))
        self.assertEqual(security.incident_id, expected)
        self.assertEqual(incident_id_for(
            scope_id="scope-a", device_id="device-a", model_profile="d_only_lab_fixture",
            policy_revision="fixture-k2of3-v1", episode=1, reason="repeated_candidate",
        ), expected)
        self.assertTrue(security.security_anomaly)
        self.assertEqual(security.calibration_claim, "lab_only")
        self.assertIn("not an attack probability", security.severity_rationale)
        self.assertFalse(decisions[3].security_anomaly)
        self.assertNotEqual(decisions[3].incident_id, security.incident_id)
        self.assertIsNone(decisions[4].incident_id)
        self.assertEqual(decisions[5].incident_action, "resolve")
        self.assertEqual(cursor.open_security, {})
        self.assertTrue(cursor.open_coverage)
        for item in decisions:
            self.assertEqual(item.control_actions, ())
            self.assertEqual(item.native_c05, "not_available")
            self.assertNotEqual(item.calibration_claim, "production")
        replayed, again = _run(steps)
        self.assertEqual([item.incident_id for item in again], [item.incident_id for item in decisions])
        self.assertEqual(reduce_observation(replayed, steps[2], POLICY), again[2])
        self.assertEqual(replayed.open_security, {})

    def test_gap_resets_and_insufficient_evidence_does_not_become_a_security_anomaly(self):
        _, reset = _run([
            obs(1, 0.875),
            obs(2, score=None, eligible=False, gap=True, coverage="gap", contributions=()),
            obs(3, 0.875),
        ])
        self.assertEqual([item.kind for item in reset], ["candidate", "coverage_warning", "candidate"])
        _, kept = _run([
            obs(1, 0.875),
            obs(2, score=None, eligible=False, insufficient_evidence=True, coverage="insufficient", contributions=()),
            obs(3, 0.875),
        ])
        self.assertEqual(kept[1].kind, "coverage_warning")
        self.assertFalse(kept[1].security_anomaly)
        self.assertEqual(kept[1].reason, "insufficient_evidence")
        self.assertEqual(kept[2].kind, "security_anomaly")

    def test_duplicate_conflict_devices_and_hysteresis(self):
        cursor, decisions = _run([obs(1, 0.875), obs(2, 1.0)])
        incident = decisions[1].incident_id
        with self.assertRaisesRegex(PolicyError, "^duplicate_conflict$"):
            reduce_observation(cursor, replace(obs(2, 1.0), score=0.125), POLICY)
        self.assertEqual(cursor.open_security[("scope-a", "device-a", "d_only_lab_fixture")], incident)
        self.assertEqual(reduce_observation(cursor, obs(2, 1.0), POLICY).incident_id, incident)
        other, isolated = _run([obs(1, 0.875, device="device-b"), obs(2, 1.0, device="device-b")], cursor)
        self.assertNotEqual(isolated[1].incident_id, incident)
        self.assertEqual(other.open_security[("scope-a", "device-a", "d_only_lab_fixture")], incident)
        scoped, _ = _run([obs(1, 0.875, scope="scope-b"), obs(2, 1.0, scope="scope-b")])
        self.assertNotEqual(scoped.open_security[("scope-b", "device-a", "d_only_lab_fixture")], incident)
        held, hold = _run([obs(1, 0.875), obs(2, 1.0), obs(3, 0.5), obs(4, 0.0)])
        self.assertEqual(hold[2].kind, "hold")
        self.assertEqual(hold[2].incident_id, hold[1].incident_id)
        self.assertEqual(hold[3].kind, "clear")
        self.assertEqual(held.open_security, {})

    def test_persistence_window_shadow_calibration_and_indicator_limits(self):
        _, sparse = _run([obs(1, 0.875), obs(2, 0.125), obs(3, 0.125)])
        self.assertTrue(all(item.incident_id is None for item in sparse))
        _, mixed = _run([obs(1, 0.875), obs(2, 0.125), obs(3, 0.875)])
        self.assertEqual(mixed[2].kind, "security_anomaly")
        _, shadow = _run([
            obs(1, 0.875, model_profile="d_only_shadow"),
            obs(2, 1.0, model_profile="d_only_shadow"),
        ])
        self.assertEqual(shadow[1].kind, "shadow_recorded")
        self.assertTrue(shadow[1].would_alert)
        self.assertFalse(shadow[1].opens_incident)
        _, calibrated = _run([
            obs(1, 0.875, model_profile="d_only_calibrated"),
            obs(2, 1.0, model_profile="d_only_calibrated"),
        ])
        self.assertEqual(calibrated[1].reason, "calibration_unavailable")
        self.assertEqual(calibrated[1].calibration_claim, "not_claimed")
        self.assertFalse(calibrated[1].would_alert)
        one = _run([obs(1, 1.0, verified_indicator=True)])[1][0]
        self.assertEqual(one.kind, "candidate")
        self.assertTrue(one.verified_indicator)
        blocked = _run([obs(1, score=None, eligible=False, gap=True, coverage="gap", contributions=(), verified_indicator=True)])[1][0]
        self.assertEqual(blocked.kind, "coverage_warning")
        with self.assertRaisesRegex(PolicyError, "^production_calibration_not_claimed$"):
            FixturePolicy(calibration_claim="production")
        with self.assertRaisesRegex(PolicyError, "^invalid_thresholds$"):
            FixturePolicy(tau_clear=0.75, tau=0.75)

    def test_stale_warmup_and_invalid_profile_do_not_complete_persistence(self):
        _, stale = _run([obs(1, 0.875), obs(2, 1.0, stale=True, eligible=True), obs(3, 0.875)])
        self.assertEqual([item.kind for item in stale], ["candidate", "stale_rejected", "candidate"])
        self.assertFalse(stale[1].opens_incident)
        _, warmed = _run([
            obs(1, 0.875),
            obs(2, 1.0, warm_up=True, eligible=False, coverage="warming"),
            obs(3, 0.875),
        ])
        self.assertEqual(warmed[1].kind, "warming")
        self.assertEqual(warmed[2].kind, "security_anomaly")
        _, invalid = _run([obs(1, 0.875), obs(2, 1.0, model_profile="fused"), obs(3, 0.875)])
        self.assertEqual(invalid[1].kind, "invalid_profile")
        self.assertEqual(invalid[2].kind, "candidate")
        cursor, _ = _run([obs(1, 0.875)])
        with self.assertRaisesRegex(PolicyError, "^invalid_score$"):
            reduce_observation(cursor, obs(2, 1.5), POLICY)
        self.assertEqual(reduce_observation(cursor, obs(2, 1.0), POLICY).kind, "security_anomaly")


class InboxTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "alerts.sqlite3"
        self.connection = connect(self.path)
        self.addCleanup(self.connection.close)

    def test_commit_is_atomic_and_a_retry_does_not_duplicate_the_incident(self):
        decision = _security()
        with self.assertRaisesRegex(Exception, "^aborted_before_commit$"):
            commit_decision(self.connection, decision, _permit(), now_ms=0, abort_before_commit=True)
        self.assertEqual(self._count("incidents"), 0)
        self.assertEqual(self._count("notification_outbox"), 0)
        first = commit_decision(self.connection, decision, _permit(), now_ms=0)
        second = commit_decision(self.connection, decision, _permit(), now_ms=1)
        self.assertFalse(first.duplicated)
        self.assertTrue(second.duplicated)
        self.assertEqual(self._count("incidents"), 1)
        self.assertEqual(self._count("notification_outbox"), 1)
        self.assertEqual(first.notification_id, second.notification_id)

    def test_outbox_failure_rolls_back_the_incident(self):
        self.connection.execute(
            """
            CREATE TRIGGER danie_fail_outbox
            BEFORE INSERT ON notification_outbox
            BEGIN
                SELECT RAISE(ABORT, 'fixture_outbox_failure');
            END
            """
        )
        with self.assertRaisesRegex(Exception, "^storage_failed$"):
            commit_decision(self.connection, _security(), _permit(), now_ms=0)
        self.assertEqual(self._count("incidents"), 0)
        self.assertEqual(self._count("alert_decisions"), 0)
        self.connection.execute("DROP TRIGGER danie_fail_outbox")
        commit_decision(self.connection, _security(), _permit(), now_ms=0)
        self.assertEqual(self._count("incidents"), 1)
        self.assertEqual(self._count("notification_outbox"), 1)

    def test_denied_and_unavailable_permissions_keep_the_inbox_row(self):
        for permission in ("denied", "unavailable"):
            with self.subTest(permission=permission):
                decision = _security(incident_id=f"incident-{permission}", window_seq=1 if permission == "denied" else 2)
                receipt = commit_decision(self.connection, decision, _permit(permission), now_ms=0)
                self.assertEqual(receipt.notification_state, permission)
                self.assertEqual(self._count("incidents", "incident_id = ?", (decision.incident_id,)), 1)
                view = read_outbox_for_incident(self.connection, decision.incident_id)[0]
                self.assertEqual(view.delivery_attempts, 0)
                self.assertEqual(view.crash_semantics, OS_NOTIFICATION_SEMANTICS)
                self.assertNotIn("http", view.lock_screen_text)
                again = attempt_delivery(
                    self.connection, notification_id=view.notification_id, attempt_token="retry",
                    outcome="delivered", now_ms=5,
                )
                self.assertEqual(again.state, permission)
                self.assertEqual(again.delivery_attempts, 0)

    def test_delivery_is_idempotent_bounded_and_rate_limited(self):
        granted = commit_decision(self.connection, _security(), _permit(alias_allowed=True, device_alias="Fixture endpoint"), now_ms=0)
        view = read_outbox_for_incident(self.connection, "incident-a")[0]
        self.assertEqual(view.lock_screen_text, "Fixture endpoint: advisory notice")
        self.assertEqual(view.state, "pending")
        first = attempt_delivery(self.connection, notification_id=granted.notification_id, attempt_token="a", outcome="unconfirmed", now_ms=1)
        repeat = attempt_delivery(self.connection, notification_id=granted.notification_id, attempt_token="a", outcome="unconfirmed", now_ms=2)
        self.assertEqual((first.delivery_attempts, repeat.delivery_attempts, repeat.state), (1, 1, "attempted"))
        delivered = attempt_delivery(self.connection, notification_id=granted.notification_id, attempt_token="b", outcome="delivered", now_ms=3)
        ignored = attempt_delivery(self.connection, notification_id=granted.notification_id, attempt_token="c", outcome="unconfirmed", now_ms=4)
        self.assertEqual((delivered.state, delivered.delivery_attempts, ignored.delivery_attempts), ("delivered", 2, 2))

        limited = connect(self.path.parent / "limited.sqlite3")
        self.addCleanup(limited.close)
        for seq, device, when, incident in (
            (1, "device-a", 0, "incident-1"),
            (2, "device-a", 59_999, "incident-2"),
            (3, "device-a", 60_000, "incident-3"),
            (1, "device-b", 60_000, "incident-4"),
        ):
            commit_decision(
                limited,
                _security(window_seq=seq, device_id=device, incident_id=incident, evidence_ref=f"evidence-{incident}"),
                _permit(),
                now_ms=when,
            )
        states = {row["incident_id"]: row["state"] for row in limited.execute("SELECT incident_id, state FROM notification_outbox")}
        self.assertEqual(states, {
            "incident-1": "pending",
            "incident-2": "suppressed",
            "incident-3": "pending",
            "incident-4": "pending",
        })
        suppressed = limited.execute(
            "SELECT outcome FROM notification_attempts WHERE notification_id = ?",
            (read_outbox_for_incident(limited, "incident-2")[0].notification_id,),
        ).fetchone()
        self.assertEqual(suppressed["outcome"], "suppressed")
        self.assertEqual(self._count("incidents", connection=limited), 4)

        bounded = connect(self.path.parent / "bounded.sqlite3")
        self.addCleanup(bounded.close)
        receipt = commit_decision(bounded, _security(), _permit(), now_ms=0)
        for token in ("a", "b", "c"):
            view = attempt_delivery(bounded, notification_id=receipt.notification_id, attempt_token=token, outcome="unconfirmed", now_ms=10)
        self.assertEqual((view.state, view.delivery_attempts), ("unknown", 3))
        self.assertEqual(len(list_attempts(bounded, receipt.notification_id)), 3)
        stopped = attempt_delivery(bounded, notification_id=receipt.notification_id, attempt_token="d", outcome="unconfirmed", now_ms=11)
        self.assertEqual(stopped.delivery_attempts, 3)

    def test_quiet_hours_severity_and_unsafe_alias_do_not_drop_the_incident(self):
        quiet = commit_decision(self.connection, _security(incident_id="incident-quiet"), _permit(quiet_hours=True), now_ms=0)
        self.assertEqual(quiet.notification_state, "suppressed")
        low = commit_decision(
            self.connection,
            _security(incident_id="incident-low", window_seq=2, severity="elevated", evidence_ref="evidence-low"),
            _permit(min_severity="high"),
            now_ms=0,
        )
        self.assertEqual(low.notification_state, "suppressed")
        self.assertEqual(lock_screen_text("http://fixture.invalid", True), "Advisory notice")
        self.assertEqual(self._count("incidents"), 2)

    def test_review_feedback_scope_retention_export_and_reopen(self):
        commit_decision(self.connection, _security(evidence_ref="RAW_PAYLOAD", contributions=(("RAW_KEY", 0.5),)), _permit(), now_ms=1_000)
        commit_decision(
            self.connection,
            _security(incident_id="incident-new", window_seq=2, evidence_ref="evidence-new"),
            _permit(),
            now_ms=9_000,
        )
        commit_decision(
            self.connection,
            _security(incident_id="incident-b", scope_id="scope-b", window_seq=1, evidence_ref="evidence-b"),
            _permit(),
            now_ms=1_000,
        )
        tau = self.connection.execute("SELECT threshold_tau FROM incidents WHERE incident_id = 'incident-a'").fetchone()[0]
        status = review_incident(
            self.connection, scope_id="scope-a", incident_id="incident-a", action="acknowledge",
            actor="reviewer", provenance="local-review", feedback_id="feedback-1", now_ms=1_500, reader_epoch=1,
        )
        self.assertEqual(status, "acknowledged")
        self.assertFalse(proves_fixed(status))
        self.assertNotEqual(status, "resolved")
        stored = self.connection.execute(
            "SELECT threshold_tau, proves_fixed FROM incidents WHERE incident_id = 'incident-a'",
        ).fetchone()
        self.assertEqual((stored["threshold_tau"], stored["proves_fixed"]), (tau, 0))
        self.assertEqual(self.connection.execute("SELECT applied_to_model FROM incident_feedback").fetchone()[0], 0)
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("UPDATE incident_feedback SET applied_to_model = 1")
        self.assertEqual(self.connection.execute("SELECT applied_to_model FROM incident_feedback").fetchone()[0], 0)
        with self.assertRaisesRegex(Exception, "^cross_scope$"):
            review_incident(
                self.connection, scope_id="scope-b", incident_id="incident-a", action="dismiss",
                actor="reviewer", provenance="local-review", feedback_id="feedback-2", now_ms=1_600, reader_epoch=1,
            )
        with self.assertRaisesRegex(Exception, "^stale_scope$"):
            review_incident(
                self.connection, scope_id="scope-a", incident_id="incident-a", action="resolve",
                actor="reviewer", provenance="local-review", feedback_id="feedback-3", now_ms=1_700, reader_epoch=2,
            )
        mark_incidents_stale(self.connection, "scope-a", "device-a")
        with self.assertRaisesRegex(Exception, "^stale_scope$"):
            review_incident(
                self.connection, scope_id="scope-a", incident_id="incident-a", action="legitimate",
                actor="reviewer", provenance="local-review", feedback_id="feedback-4", now_ms=1_800, reader_epoch=1,
            )
        exported = export_scope(self.connection, "scope-a")
        self.assertNotIn("RAW_PAYLOAD", exported)
        self.assertNotIn("RAW_KEY", exported)
        self.assertNotIn("evidence_ref", exported)
        self.assertNotIn("contributions", exported)
        self.assertIn(OS_NOTIFICATION_SEMANTICS, exported)
        self.assertEqual(json.loads(exported)["incidents"][0]["calibration_claim"], "lab_only")
        deleted = apply_retention(
            self.connection, "scope-a", older_than_ms=5_000, deletion_id="deletion-1", now_ms=9_500,
        )
        self.assertEqual(deleted, 1)
        self.assertIsNone(self.connection.execute("SELECT 1 FROM incidents WHERE incident_id = 'incident-a'").fetchone())
        self.assertIsNotNone(self.connection.execute("SELECT 1 FROM incidents WHERE incident_id = 'incident-new'").fetchone())
        self.assertIsNotNone(self.connection.execute("SELECT 1 FROM incidents WHERE incident_id = 'incident-b'").fetchone())
        audit = self.connection.execute("SELECT deleted_incidents, scope_id FROM deletion_audit").fetchone()
        self.assertEqual(tuple(audit), (1, "scope-a"))
        with self.assertRaisesRegex(Exception, "^cross_scope$"):
            delete_incident(self.connection, scope_id="scope-a", incident_id="incident-b", deletion_id="deletion-2", now_ms=9_600)
        delete_incident(self.connection, scope_id="scope-a", incident_id="incident-new", deletion_id="deletion-3", now_ms=9_700)
        self.assertEqual([row["incident_id"] for row in read_incidents(self.connection, "scope-a")], [])
        reopened = connect(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual(read_incidents(reopened, "scope-b")[0]["incident_id"], "incident-b")
        names = {row[0] for row in reopened.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        self.assertIn("incident_feedback", names)
        self.assertNotIn("model_parameters", names)

    def _count(self, table, where="1", parameters=(), connection=None):
        connection = self.connection if connection is None else connection
        return connection.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", parameters).fetchone()[0]


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.connection = connect(Path(self.directory.name) / "alerts.sqlite3")
        self.addCleanup(self.connection.close)
        issued, issue = _ids()
        self.issued = issued
        self.machine = MonitoringOrchestrator(session_ids=issue)
        self.cursor = empty_cursor()

    def test_no_security_row_before_both_approvals_and_sequence_reopens(self):
        for item in (obs(1, 1.0),):
            result = ingest(self.machine, self.cursor, POLICY, self.connection, item, _permit(), now_ms=item.window_seq)
            self.assertIsNone(result.decision)
        self.machine.apply("approve_host")
        ingest(self.machine, self.cursor, POLICY, self.connection, obs(2, 1.0), _permit(), now_ms=2)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM alert_decisions").fetchone()[0], 0)
        self.machine.apply("approve_endpoint")
        steps = [
            obs(3, 0.125),
            obs(4, 0.875),
            obs(5, 1.0, contributions=(("rx_bytes", 0.0), ("tx_packets", 0.25), ("tx_bytes", 0.5))),
            obs(6, score=None, eligible=False, gap=True, coverage="gap", contributions=()),
            obs(7, 1.0, legitimate_shift=True),
            obs(8, 0.0),
        ]
        results = [
            ingest(self.machine, self.cursor, POLICY, self.connection, item, _permit(), now_ms=1_000 + item.window_seq)
            for item in steps
        ]
        self.assertEqual([item.decision.kind for item in results], [
            "normal", "candidate", "security_anomaly", "coverage_warning", "legitimate_shift", "clear",
        ])
        security = self.connection.execute("SELECT * FROM incidents WHERE kind = 'security_anomaly'").fetchall()
        self.assertEqual(len(security), 1)
        self.assertEqual(security[0]["status"], "resolved")
        self.assertEqual(security[0]["first_evidence_ref"], "evidence-device-a-5")
        self.assertFalse(proves_fixed(security[0]["status"]))
        explanation = explain_incident(self.connection, "scope-a", security[0]["incident_id"])
        stored = self.connection.execute(
            "SELECT COUNT(*) FROM alert_decisions WHERE incident_id = ?",
            (security[0]["incident_id"],),
        ).fetchone()[0]
        self.assertEqual(explanation.observed_count, stored)
        self.assertEqual(explanation.reference_count, 120)
        self.assertEqual(tuple(item[0] for item in explanation.top_contributions), ("tx_bytes", "tx_packets", "rx_bytes"))
        self.assertEqual(explanation.classification, "anomaly")
        self.assertEqual(explanation.limitation, "This score is not an attack probability.")
        again = project_explanation(
            kind="security_anomaly",
            verified_indicator=False,
            human_confirmed=True,
            contributions=explanation.top_contributions,
            baseline_label=explanation.baseline_label,
            coverage=explanation.coverage,
            source_kind=explanation.source_kind,
            observed_count=explanation.observed_count,
            reference_count=explanation.reference_count,
            window_count=explanation.window_count,
        )
        self.assertEqual(again.classification, "confirmed_incident")
        self.assertNotEqual(explain_incident(self.connection, "scope-a", security[0]["incident_id"]).classification, "confirmed_incident")
        fresh = empty_cursor()
        for item in steps:
            decision = reduce_observation(fresh, item, POLICY)
            receipt = commit_decision(self.connection, decision, _permit(), now_ms=2_000)
            self.assertTrue(receipt.duplicated)
        self.assertEqual(len(self.connection.execute("SELECT incident_id FROM incidents WHERE kind = 'security_anomaly'").fetchall()), 1)

    def test_pause_keeps_review_open_and_revoke_denies_it(self):
        self.machine.apply("approve_host")
        self.machine.apply("approve_endpoint")
        for seq, score in ((1, 0.875), (2, 1.0)):
            ingest(self.machine, self.cursor, POLICY, self.connection, obs(seq, score), _permit(), now_ms=seq)
        incident_id = self.cursor.open_security[("scope-a", "device-a", "d_only_lab_fixture")]
        self.machine.apply("pause")
        paused = ingest(self.machine, self.cursor, POLICY, self.connection, obs(3, 1.0), _permit(), now_ms=3)
        self.assertEqual(paused.decision.kind, "stale_rejected")
        self.assertEqual(sync_stop(self.connection, self.machine, "scope-a", "device-a"), 0)
        review_incident(
            self.connection, scope_id="scope-a", incident_id=incident_id, action="acknowledge",
            actor="reviewer", provenance="local-review", feedback_id="feedback-pause", now_ms=4, reader_epoch=1,
        )
        self.machine.apply("resume")
        self.assertEqual(
            ingest(self.machine, self.cursor, POLICY, self.connection, obs(4, 0.875), _permit(), now_ms=4).decision.kind,
            "candidate",
        )
        self.machine.apply("revoke")
        ingest(self.machine, self.cursor, POLICY, self.connection, obs(5, 1.0), _permit(), now_ms=5)
        with self.assertRaisesRegex(Exception, "^stale_scope$"):
            review_incident(
                self.connection, scope_id="scope-a", incident_id=incident_id, action="resolve",
                actor="reviewer", provenance="local-review", feedback_id="feedback-revoke", now_ms=6,
                reader_epoch=self.machine.epoch,
            )

    def test_indicator_classification_comes_from_the_stored_flag(self):
        self.machine.apply("approve_host")
        self.machine.apply("approve_endpoint")
        for seq in (1, 2):
            ingest(
                self.machine, self.cursor, POLICY, self.connection,
                obs(seq, 1.0, verified_indicator=True, reference_count=7),
                _permit(),
                now_ms=seq,
            )
        incident_id = self.cursor.open_security[("scope-a", "device-a", "d_only_lab_fixture")]
        explained = explain_incident(self.connection, "scope-a", incident_id)
        self.assertEqual(explained.classification, "verified_threat_indicator")
        self.assertEqual(explained.reference_count, 7)
        self.assertEqual(explained.observed_count, 1)
        self.assertNotEqual(explained.classification, "anomaly")
        covered = project_explanation(
            kind="coverage_warning", verified_indicator=True, human_confirmed=False, contributions=(),
            baseline_label="Constant benign reference", coverage="gap", source_kind="aggregate_counter",
            observed_count=1, reference_count=7, window_count=1,
        )
        self.assertEqual(covered.classification, "coverage")


class BoundaryTests(unittest.TestCase):
    def test_package_has_no_network_or_model_training_imports(self):
        forbidden = {
            "socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp", "smtplib",
            "openai", "anthropic", "subprocess", "random", "ftplib", "telnetlib",
        }
        for path in PACKAGE.glob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.Import):
                    modules = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    modules = [node.module.split(".")[0]]
                self.assertTrue(forbidden.isdisjoint(modules), path.name)
            text = path.read_text()
            self.assertNotIn("applied_to_model = 1", text)
            self.assertNotIn("applied_to_model=1", text)

    def test_native_click_through_is_blocked(self):
        self.assertEqual(DN_A06_STATUS, "BLOCKED")
        self.assertFalse(NATIVE_C05_EVIDENCE_AVAILABLE)


if __name__ == "__main__":
    unittest.main()
