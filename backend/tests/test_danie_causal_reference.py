"""
[INPUT]: A disposable leased workspace, scoped counters, and deterministic broker clocks.
[OUTPUT]: Verifies approval timing, clock and scope rejection, recovery, and retention.
[POS]: Exercises prospective reference contracts without hardware or prediction results.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch
from uuid import uuid4

from app.local_runtime.danie_alerts.inbox import DDL as ALERT_DDL
from app.local_runtime.danie_evidence.schema import immediate
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock, EndpointClockBound, next_counter_target
from app.local_runtime.danie_runtime.intelligence import retain_endpoint
from app.local_runtime.endpoint_counter_store import EndpointCounterReport
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, rotate_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import MigrationError, migrate, schema_version
from tests.test_danie_runtime import DIGEST, ORIGIN, _binding


class CounterCadenceTests(unittest.TestCase):
    def test_target_has_persistence_lead_and_conservative_window_edges(self):
        target = next_counter_target(ORIGIN + 1999)
        self.assertEqual((target.start_ms, target.end_ms, target.expires_at_ms), (
            ORIGIN + 4000, ORIGIN + 6000, ORIGIN + 10000,
        ))
        clock = EndpointClockBound(-20, 20, ORIGIN, ORIGIN + 10000)
        self.assertTrue(target.matches(target.start_ms - 230, target.end_ms + 230, clock))
        self.assertFalse(target.matches(target.start_ms - 231, target.end_ms, clock))
        self.assertFalse(target.matches(target.start_ms, target.end_ms + 231, clock))
        self.assertFalse(target.matches(target.start_ms + 2000, target.end_ms + 2000, clock))
        self.assertFalse(target.matches(target.start_ms, target.start_ms, clock))
        expired = EndpointClockBound(-20, 20, ORIGIN, target.end_ms)
        self.assertFalse(target.matches(target.start_ms, target.end_ms, expired))
        with self.assertRaisesRegex(ValueError, "invalid_counter_clock_bound"):
            EndpointClockBound(-51, 50, ORIGIN, ORIGIN + 10000)


class CausalReferenceTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        principals = []
        migrate(self.db, finalize=lambda db: principals.append(initialize_principal(db)))
        self.runtime = DanieRuntime(principals[0], 1)
        self.runtime.attach(self.db)
        self.endpoint = commit_endpoint_peer(self.db, principals[0], *_binding(7), enrolled_at_ms=ORIGIN)
        for action in ("authorize_host", "authorize_endpoint"):
            status = self.runtime.authorize(
                self.db, self.endpoint.endpoint_id, action,
                os_permission="granted", source_state="counter_only", now_ms=ORIGIN,
            )
        self.grant = status["authorization_id"]
        self.source = str(uuid4())
        self.evidence = self.ingest(1, ORIGIN + 2200)

    def ingest(self, sequence, available_at_ms):
        start_ms = ORIGIN + (sequence - 1) * 2000
        report = EndpointCounterReport(
            self.endpoint.endpoint_id, self.endpoint.fingerprint, sequence,
            start_ms, start_ms + 2000, 1, 2, 3, 4,
        )
        return self.runtime.ingest_counter(
            self.db, report, digest=DIGEST, now_ms=available_at_ms,
            authorization_id=self.grant, source_session_id=self.source,
        )["evidence_id"]

    def approve(self, start_ms, end_ms=None, *, elapsed_ms=1, through=1):
        monotonic_ns = (start_ms - ORIGIN) * 10**6
        readings = (
            BrokerClock(start_ms, monotonic_ns),
            BrokerClock(start_ms + 1 if end_ms is None else end_ms, monotonic_ns + elapsed_ms * 10**6),
        )
        with patch.object(BrokerClock, "read", side_effect=readings):
            return self.runtime.approve_reference(
                self.db, self.endpoint.endpoint_id, through, authorization_id=self.grant,
            )

    def references(self, cutoff_ms, *, source=None, target_ms=None, monotonic_cutoff_ms=None, clock=None):
        monotonic_ms = cutoff_ms if monotonic_cutoff_ms is None else monotonic_cutoff_ms
        self.db.execute("BEGIN")
        try:
            return self.runtime.prospective_reference(
                self.db, self.endpoint.endpoint_id, authorization_id=self.grant,
                source_session_id=source or self.source,
                issue_clock=BrokerClock(cutoff_ms, (monotonic_ms - ORIGIN) * 10**6),
                target_earliest_ms=target_ms or cutoff_ms + 1000,
                clock=clock or EndpointClockBound(0, 20, ORIGIN, ORIGIN + 100_000),
            )
        finally:
            self.db.execute("ROLLBACK")

    def test_only_approval_committed_by_issuance_is_visible_and_retry_preserves_it(self):
        self.assertEqual(self.approve(ORIGIN + 3000), 1)
        self.assertEqual(self.references(ORIGIN + 3000), ())
        approval, = self.references(ORIGIN + 3001)
        self.assertEqual((approval.evidence_id, approval.commit_observed_at_ms), (self.evidence, ORIGIN + 3001))
        self.assertEqual(self.approve(ORIGIN + 5000), 0)
        self.assertEqual(self.references(ORIGIN + 3001), (approval,))
        self.assertEqual(self.references(ORIGIN + 3001, source=str(uuid4())), ())
        uncertain_end = EndpointClockBound(1100, 1120, ORIGIN, ORIGIN + 100_000)
        self.assertEqual(self.references(ORIGIN + 3119, clock=uncertain_end), ())
        self.assertEqual(self.references(ORIGIN + 3120, clock=uncertain_end), (approval,))
        self.assertEqual(self.references(ORIGIN + 3001, monotonic_cutoff_ms=ORIGIN + 3000), ())
        self.assertEqual(self.references(ORIGIN + 5000, monotonic_cutoff_ms=ORIGIN + 4900), ())
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_clock"):
            self.references(ORIGIN + 3001, target_ms=ORIGIN + 3001)

    def test_late_availability_and_wall_clock_jump_never_create_a_timestamp(self):
        late = self.ingest(2, ORIGIN + 4600)
        self.assertEqual(self.approve(ORIGIN + 4500, through=2), 2)
        self.assertEqual(tuple(row.evidence_id for row in self.references(ORIGIN + 5000)), (self.evidence,))
        self.assertEqual(self.approve(ORIGIN + 5000, ORIGIN + 6000, through=2), 0)
        self.assertEqual(tuple(row.evidence_id for row in self.references(ORIGIN + 7000)), (self.evidence,))
        self.assertEqual(self.approve(ORIGIN + 7000, through=2), 0)
        self.assertEqual(tuple(row.evidence_id for row in self.references(ORIGIN + 7001)), (self.evidence, late))

    def test_interruption_leaves_unwitnessed_rows_and_retention_deletes_approval(self):
        with patch.object(BrokerClock, "read", side_effect=[BrokerClock(ORIGIN + 3000, 0), RuntimeError("interrupt")]):
            with self.assertRaisesRegex(RuntimeError, "interrupt"):
                self.runtime.approve_reference(self.db, self.endpoint.endpoint_id, 1)
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.references(ORIGIN + 5000), ())
        self.assertEqual(self.approve(ORIGIN + 6000), 0)
        self.assertEqual(len(self.references(ORIGIN + 6001)), 1)
        retain_endpoint(self.runtime, self.db, self.endpoint.endpoint_id, ORIGIN + 31 * 86_400_000)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_reference_approval").fetchone(), (0,))
        self.assertEqual(self.references(ORIGIN + 6001), ())

    def test_revoked_period_cannot_read_causal_reference(self):
        self.approve(ORIGIN + 3000)
        with immediate(self.db, self.runtime.lease):
            self.runtime.persist_permission_retirement(
                self.db, self.endpoint.endpoint_id, authorization_id=self.grant,
                expected_fingerprint=self.endpoint.fingerprint, now_ms=ORIGIN + 5000,
            )
        with self.assertRaisesRegex(DanieRuntimeError, "reference_authorization_mismatch"):
            self.references(ORIGIN + 4000)

    def test_rotated_credential_and_restarted_writer_cannot_reuse_approval(self):
        self.approve(ORIGIN + 3000)
        replacement_key, replacement_fingerprint = _binding(8)
        rotate_endpoint_peer(
            self.db, self.runtime.principal, self.endpoint.endpoint_id, self.endpoint.fingerprint,
            replacement_key, replacement_fingerprint, rotated_at_ms=ORIGIN + 5000,
        )
        with self.assertRaisesRegex(DanieRuntimeError, "reference_authorization_mismatch"):
            self.references(ORIGIN + 4000)
        self.runtime = DanieRuntime(self.runtime.principal, 2)
        self.runtime.attach(self.db)
        with self.assertRaisesRegex(DanieRuntimeError, "reference_authorization_mismatch"):
            self.references(ORIGIN + 5000)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_reference_approval").fetchone(), (1,))

    def test_schema14_keeps_reference_without_inventing_approval_and_rollback_is_atomic(self):
        self.approve(ORIGIN + 3000)
        self.db.execute("DROP TABLE danie_deferred_counter_job")
        self.db.execute("DROP TABLE danie_counter_grant_protocol")
        self.db.execute("DROP TABLE asset_package_observations")
        self.db.execute("DROP TABLE asset_package_observation_sequence")
        self.db.execute("DROP INDEX ux_asset_package_parent_org_id_asset_id")
        self.db.execute("DROP TABLE alert_decisions")
        self.db.execute(next(statement for statement in ALERT_DDL if "CREATE TABLE IF NOT EXISTS alert_decisions (" in statement))
        self.db.execute("DROP TRIGGER danie_retire_leased_counters")
        self.db.execute("DROP TRIGGER danie_retire_leased_flows")
        self.db.execute("DROP TABLE danie_monitor_lease")
        self.db.execute("DROP TABLE danie_monitor_renewal")
        self.db.execute("DROP TABLE danie_counter_forecast_input")
        self.db.execute("DROP TABLE danie_counter_forecast")
        self.db.execute("DROP TABLE danie_training_artifact")
        self.db.execute("DROP TABLE danie_training_input")
        self.db.execute("DROP TABLE danie_training_manifest")
        self.db.execute("DROP TABLE danie_training_consent")
        self.db.execute("DROP TABLE danie_flow_timing")
        self.db.execute("DROP TABLE danie_counter_timing")
        self.db.execute("DROP TABLE danie_reference_approval")
        self.db.execute("DELETE FROM schema_migrations WHERE version > 14")
        self.db.execute("PRAGMA user_version = 14")
        self.assertEqual(schema_version(self.db), 14)
        history = self.db.execute("SELECT * FROM schema_migrations ORDER BY version").fetchall()
        before = list(self.db.iterdump())
        def interrupt(_):
            raise RuntimeError("interrupt")

        with self.assertRaisesRegex(RuntimeError, "interrupt"):
            migrate(self.db, finalize=interrupt)
        self.assertEqual(list(self.db.iterdump()), before)
        self.assertEqual(migrate(self.db), 22)
        self.assertEqual(self.db.execute("SELECT * FROM schema_migrations WHERE version < 15 ORDER BY version").fetchall(), history)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_behaviour_sample").fetchone(), (1,))
        self.assertEqual(self.references(ORIGIN + 5000), ())
        self.assertEqual(self.approve(ORIGIN + 6000), 0)
        self.assertEqual(self.references(ORIGIN + 5000), ())
        self.assertEqual(len(self.references(ORIGIN + 6001)), 1)
