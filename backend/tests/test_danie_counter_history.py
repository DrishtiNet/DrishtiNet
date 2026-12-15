"""
[INPUT]: Disposable leased SQLite workspaces and signed counters from separate enrolled credentials.
[OUTPUT]: Exercises bounded history, grant provenance, gaps, retention, private route fencing and consecutive laboratory decisions.
[POS]: Tests the production retained counter projection without a live source.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64encode
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_alerts.inbox import DDL as ALERT_DDL, persist_alert_decision
from app.local_runtime.danie_alerts.policy import incident_id_for
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_runtime import counter_broker
from app.local_runtime.danie_runtime.coordinator import FIXTURE_POLICY_NAME, PROFILE, DanieRuntime
from app.local_runtime.danie_runtime.counter_history import read_counter_history
from app.local_runtime.danie_runtime.errors import DanieRuntimeError
from app.local_runtime.danie_runtime.intelligence import retain_endpoint
from app.local_runtime.endpoint_peer_registry import revoke_endpoint_peer, rotate_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate, schema_version
from app.main import _create_desktop_app
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _register


_NOW = 1_810_000_000_000
_ROUTE = "/desktop/v1/danie/monitoring"
_BASELINE = (10, 10, 1000, 1000)
_DEVIATION = (10, 50_000, 1000, 5_000_000)


class CounterHistoryTests(TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.db.execute("PRAGMA foreign_keys = ON")
        principals = []
        migrate(self.db, finalize=lambda connection: principals.append(initialize_principal(connection)))
        self.runtime = DanieRuntime(principals[0], 17)
        self.runtime.attach(self.db)

    def enroll(self):
        key = ec.generate_private_key(ec.SECP256R1())
        peer = _register(self.db, self.runtime.principal, key, _NOW)
        for action in ("authorize_host", "authorize_endpoint"):
            self.runtime.authorize(
                self.db, peer.endpoint_id, action, os_permission="granted", source_state="counter_only", now_ms=_NOW,
            )
        return peer, key

    def counter(self, peer, key, sequence, start, counts=(50, 100, 5000, 10_000), *, receipt_delay_ms=1):
        start_ms, end_ms = _NOW + start, _NOW + start + 2000
        received_ms = end_ms + receipt_delay_ms
        issued = counter_broker.issue(self.db, self.runtime, peer.endpoint_id, received_ms)
        raw, _ = frame_for(
            endpoint_id=peer.endpoint_id, signer=key, fingerprint=peer.fingerprint, sequence=sequence,
            counts=counts, start_ms=start_ms, end_ms=end_ms, nonce=bytes.fromhex(issued["nonce"]),
            issued=issued["issued_at_ms"], expires=issued["expires_at_ms"], principal=self.runtime.principal,
        )
        payload = b64encode(raw).decode("ascii")
        result = counter_broker.submit(self.db, self.runtime, issued["session_id"], payload, received_ms)
        replay = counter_broker.submit(self.db, self.runtime, issued["session_id"], payload, received_ms)
        self.assertEqual(replay, {**result, "duplicated": True})
        return result

    def history(self, peer_id, before=None, at=40_000):
        self.db.execute("BEGIN")
        try:
            return read_counter_history(self.db, self.runtime, peer_id, before, now_ms=_NOW + at)
        finally:
            self.db.rollback()

    def test_signed_counter_receipts_survive_a_second_laboratory_incident(self):
        peer, key = self.enroll()
        for sequence in range(1, 121):
            self.counter(peer, key, sequence, (sequence - 1) * 2000, _BASELINE)
        self.assertEqual(self.runtime.approve_reference(self.db, peer.endpoint_id, 120), 120)

        receipts = {
            sequence: self.counter(
                peer, key, sequence, (sequence - 1) * 2000,
                _BASELINE if 124 <= sequence <= 126 else _DEVIATION,
            )
            for sequence in range(121, 131)
        }
        incidents = self.db.execute(
            """SELECT incident_id, first_window_seq, first_evidence_ref FROM incidents ORDER BY first_window_seq"""
        ).fetchall()
        self.assertEqual([row[1] for row in incidents], [123, 128])
        self.assertEqual(len({row[0] for row in incidents}), 2)
        self.assertEqual([row[2] for row in incidents], [receipts[123]["evidence_id"], receipts[128]["evidence_id"]])
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM danie_ecrnd_decision WHERE notification = 'cleared'"
        ).fetchone()[0], 1)
        self.assertEqual(self.history(peer.endpoint_id, at=270_000)["records"][0]["sequence"], "130")

    def test_signed_interval_gap_resets_votes_without_clearing_an_open_incident(self):
        peer, key = self.enroll()
        for sequence in range(1, 121):
            self.counter(peer, key, sequence, (sequence - 1) * 2000, _BASELINE)
        self.assertEqual(self.runtime.approve_reference(self.db, peer.endpoint_id, 120), 120)
        self.counter(peer, key, 121, 240_000, _DEVIATION)
        self.counter(peer, key, 122, 242_000, _DEVIATION)
        self.counter(peer, key, 123, 296_000, _BASELINE)
        self.assertEqual(self.history(peer.endpoint_id, at=298_001)["records"][0]["continuity"], "gap")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM incidents WHERE kind = 'security_anomaly'").fetchone()[0], 0)
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM incidents WHERE kind = 'coverage_warning' AND reason = 'gap'"
        ).fetchone()[0], 1)

        before = self.counter(peer, key, 124, 298_000, _DEVIATION)
        opened = self.counter(peer, key, 125, 300_000, _DEVIATION)
        self.assertEqual(before["authorization_id"], opened["authorization_id"])
        self.assertNotEqual(before["session_id"], opened["session_id"])
        self.counter(peer, key, 126, 308_000, _DEVIATION)
        self.counter(peer, key, 127, 310_000, _BASELINE)

        decisions = self.db.execute(
            "SELECT sequence, score_milli, notification FROM danie_ecrnd_decision WHERE sequence >= 123 ORDER BY sequence",
        ).fetchall()
        self.assertEqual([tuple(row) for row in decisions], [
            (123, 0, "none"), (124, 600, "none"), (125, 600, "open"),
            (126, 600, "suppressed"), (127, 0, "cleared"),
        ])
        self.assertEqual([tuple(row) for row in self.db.execute(
            "SELECT first_window_seq, first_evidence_ref FROM incidents WHERE kind = 'security_anomaly'",
        )], [(125, opened["evidence_id"])])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM notification_outbox WHERE category = 'security'").fetchone()[0], 1)

    def test_touching_interval_under_a_replacement_grant_does_not_carry_prior_votes(self):
        peer, key = self.enroll()
        for sequence in range(1, 121):
            self.counter(peer, key, sequence, (sequence - 1) * 2000, _BASELINE)
        self.assertEqual(self.runtime.approve_reference(self.db, peer.endpoint_id, 120), 120)
        self.counter(peer, key, 121, 240_000, _DEVIATION)
        before = self.counter(peer, key, 122, 242_000, _DEVIATION, receipt_delay_ms=0)
        for action in ("pause", "resume"):
            self.runtime.authorize(
                self.db, peer.endpoint_id, action, os_permission="granted", source_state="counter_only",
                now_ms=_NOW + 244_000,
            )
        after = self.counter(peer, key, 123, 244_000, _BASELINE)
        self.assertNotEqual(before["authorization_id"], after["authorization_id"])
        row = self.db.execute(
            "SELECT score_milli, notification FROM danie_ecrnd_decision WHERE evidence_id = ?", (after["evidence_id"],),
        ).fetchone()
        self.assertEqual(tuple(row), (0, "none"))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 0)

    def test_schema19_incident_survives_upgrade_and_reused_sequence_after_rotation(self):
        self.db.execute("DROP TABLE danie_deferred_counter_job")
        self.db.execute("DROP TABLE danie_counter_grant_protocol")
        self.db.execute("DROP TABLE asset_package_observations")
        self.db.execute("DROP TABLE asset_package_observation_sequence")
        self.db.execute("DROP INDEX ux_asset_package_parent_org_id_asset_id")
        self.db.execute("DROP TABLE alert_decisions")
        self.db.execute(next(statement for statement in ALERT_DDL if "CREATE TABLE IF NOT EXISTS alert_decisions (" in statement))
        self.db.execute("DELETE FROM schema_migrations WHERE version > 19")
        self.db.execute("PRAGMA user_version = 19")
        self.assertEqual(schema_version(self.db), 19)
        peer, key = self.enroll()
        legacy_id = incident_id_for(
            scope_id=self.runtime.principal.workspace_id, device_id=peer.endpoint_id,
            model_profile=PROFILE, policy_revision=FIXTURE_POLICY_NAME, episode=1, reason="lab_k_of_n",
        )

        def open_incident(endpoint, signer, offset_ms):
            for sequence in range(1, 121):
                self.counter(endpoint, signer, sequence, offset_ms + (sequence - 1) * 2000, _BASELINE)
            self.assertEqual(self.runtime.approve_reference(self.db, endpoint.endpoint_id, 120), 120)
            for sequence in (121, 122, 123):
                receipt = self.counter(endpoint, signer, sequence, offset_ms + (sequence - 1) * 2000, _DEVIATION)
            return receipt

        def persist_legacy(connection, decision, permit, *, now_ms, credential_revision):
            self.assertEqual(credential_revision, peer.fingerprint.hex())
            return persist_alert_decision(connection, decision, permit, now_ms=now_ms)

        # Revision 19 had no durable per-grant protocol marker.
        with (
            patch("app.local_runtime.danie_runtime.coordinator.uuid5", return_value=UUID(legacy_id)),
            patch("app.local_runtime.danie_runtime.coordinator.persist_alert_decision", side_effect=persist_legacy),
            patch("app.local_runtime.danie_runtime.coordinator.require_counter_protocol", return_value=False),
            patch("app.local_runtime.danie_runtime.counter_scoring.claim_counter_protocol", return_value=None),
        ):
            first = open_incident(peer, key, 0)
        previous = list(self.db.iterdump())

        def interrupt(_connection):
            raise RuntimeError("interrupted at revision-20 publication")

        with self.assertRaisesRegex(RuntimeError, "revision-20 publication"):
            migrate(self.db, finalize=interrupt)
        self.assertEqual(list(self.db.iterdump()), previous)
        self.assertEqual(migrate(self.db), 22)
        self.runtime = DanieRuntime(self.runtime.principal, self.runtime.generation + 1)
        self.runtime.attach(self.db)
        replacement = ec.generate_private_key(ec.SECP256R1())
        public = replacement.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        rotated = rotate_endpoint_peer(
            self.db, self.runtime.principal, peer.endpoint_id, peer.fingerprint, public, sha256(public).digest(),
            rotated_at_ms=_NOW + 250_000,
        )
        for action in ("authorize_host", "authorize_endpoint"):
            self.runtime.authorize(self.db, rotated.endpoint_id, action, os_permission="granted",
                                   source_state="counter_only", now_ms=_NOW + 260_000)
        second = open_incident(rotated, replacement, 260_000)
        rows = self.db.execute(
            """SELECT incident_id, window_seq, evidence_ref, credential_revision FROM alert_decisions
               ORDER BY observed_at_ms"""
        ).fetchall()
        self.assertEqual([(row[1], row[2], row[3]) for row in rows], [
            (123, first["evidence_id"], peer.fingerprint.hex()),
            (123, second["evidence_id"], rotated.fingerprint.hex()),
        ])
        self.assertEqual(rows[0][0], legacy_id)
        self.assertNotEqual(rows[1][0], legacy_id)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM notification_outbox").fetchone()[0], 2)

    def test_keyset_pages_preserve_exact_counts_provenance_and_gaps(self):
        peer, key = self.enroll()
        other, other_key = self.enroll()
        foreign = self.counter(other, other_key, 1, 1000)
        self.counter(peer, key, 1, 1000, counts=(0, 0, 0, 0))
        self.counter(peer, key, 2, 3000)
        self.counter(peer, key, 3, 6000)
        self.counter(peer, key, 4, 8000)
        self.counter(peer, key, 5, 10_000)
        newest = self.counter(peer, key, 6, 12_000, counts=(50, 100, 9007199254740993, 10_000))
        before_read = list(self.db.iterdump())
        first = self.history(peer.endpoint_id)
        self.assertEqual(first, self.history(peer.endpoint_id))
        self.assertEqual(list(self.db.iterdump()), before_read)
        self.assertEqual([row["sequence"] for row in first["records"]], ["6", "5", "4", "3"])
        self.assertEqual(first["records"][-1]["continuity"], "gap")
        self.assertEqual(first["records"][0]["continuity"], "contiguous")
        self.assertEqual(first["records"][0]["counts"]["rx_bytes"], "9007199254740993")
        self.assertEqual(first["records"][0]["evidence_id"], newest["evidence_id"])
        self.assertEqual(first["records"][0]["credential_revision"], peer.fingerprint.hex())
        self.assertEqual(first["records"][0]["authorization_id"], newest["authorization_id"])
        self.assertEqual(self.history(peer.endpoint_id, at=13_000)["records"][0]["sequence"], "5")
        self.counter(peer, key, 7, 14_000)
        older = self.history(peer.endpoint_id, int(first["next_before"]))
        self.assertEqual([row["sequence"] for row in older["records"]], ["2", "1"])
        self.assertEqual(older["records"][-1]["continuity"], "no_older_retained")
        self.assertTrue(all(count == "0" for count in older["records"][-1]["counts"].values()))
        self.assertIsNone(older["next_before"])
        self.assertNotIn(foreign["evidence_id"], [r["evidence_id"] for r in first["records"] + older["records"]])

    def test_revocation_preserves_history_until_retention_and_invalid_scope_is_denied(self):
        peer, key = self.enroll()
        evidence = self.counter(peer, key, 1, 1000)
        revoked_at = _NOW + 5000
        revoke_endpoint_peer(self.db, self.runtime.principal, peer.endpoint_id, revoked_at_ms=revoked_at)
        self.assertEqual(self.history(peer.endpoint_id)["records"][0]["evidence_id"], evidence["evidence_id"])
        cutoff = 370 * 24 * 60 * 60 * 1000
        retain_endpoint(self.runtime, self.db, peer.endpoint_id, _NOW + cutoff)
        self.assertEqual(self.history(peer.endpoint_id, at=cutoff)["records"], [])
        with self.assertRaisesRegex(DanieRuntimeError, "peer_not_found"):
            self.history(str(uuid4()))
        for cursor in ("4", True, -1, 1 << 63):
            with self.subTest(cursor=cursor), self.assertRaisesRegex(DanieRuntimeError, "invalid_counter_history_cursor"):
                self.history(peer.endpoint_id, cursor)

    def test_rotation_and_new_writer_keep_original_counter_provenance(self):
        peer, key = self.enroll()
        prior = self.counter(peer, key, 1, 1000)
        old_runtime = self.runtime
        self.runtime = DanieRuntime(old_runtime.principal, old_runtime.generation)
        self.runtime.attach(self.db)
        self.db.execute("BEGIN")
        try:
            with self.assertRaisesRegex(DanieEvidenceError, "lease_rejected"):
                read_counter_history(self.db, old_runtime, peer.endpoint_id, None, now_ms=_NOW + 5000)
        finally:
            self.db.rollback()

        replacement_key = ec.generate_private_key(ec.SECP256R1())
        public = replacement_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        replacement = rotate_endpoint_peer(
            self.db, self.runtime.principal, peer.endpoint_id, peer.fingerprint,
            public, sha256(public).digest(), rotated_at_ms=_NOW + 5000,
        )
        for action in ("authorize_host", "authorize_endpoint"):
            self.runtime.authorize(
                self.db, peer.endpoint_id, action, os_permission="granted", source_state="counter_only",
                now_ms=_NOW + 6000,
            )
        current = self.counter(replacement, replacement_key, 1, 7000)
        page = self.history(peer.endpoint_id)
        latest, previous = page["records"]
        self.assertEqual(latest["evidence_id"], current["evidence_id"])
        self.assertEqual(previous["evidence_id"], prior["evidence_id"])
        self.assertEqual(latest["credential_revision"], replacement.fingerprint.hex())
        self.assertEqual(previous["credential_revision"], peer.fingerprint.hex())
        self.assertEqual(latest["continuity"], "authorization_changed")
        self.assertEqual(latest["writer_generation"], page["writer_generation"])
        self.assertLess(previous["writer_generation"], page["writer_generation"])


class CounterHistoryPrivateRouteTests(TestCase):
    def test_auth_generation_exact_selector_and_read_transaction(self):
        session = BrokerSession(generation=17, token="a6" * 32)
        app = _create_desktop_app(session)
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "17"}
        with (
            TemporaryDirectory(prefix="drishti-counter-history-") as directory,
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=Path(directory).resolve())),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
            closing(sqlite3.connect(app.state.workspace_database, isolation_level=None)) as writer,
        ):
            peer = _register(writer, app.state.danie_runtime.principal, ec.generate_private_key(ec.SECP256R1()), _NOW)
            selector = {"operation": "counter_history", "endpoint_id": peer.endpoint_id, "before": None}
            self.assertEqual(client.post(_ROUTE, json=selector).status_code, 401)
            self.assertEqual(client.post(_ROUTE, json=selector,
                                         headers={**headers, "X-Drishti-Generation": "18"}).status_code, 409)
            self.assertEqual(client.post(_ROUTE, json={**selector, "limit": 1}, headers=headers).status_code, 400)
            with (
                patch("app.local_runtime.danie_runtime.routes.write_workspace", side_effect=AssertionError("writer opened")),
                patch("app.local_runtime.danie_runtime.routes.time_ns", return_value=(_NOW + 5000) * 1_000_000),
            ):
                reply = client.post(_ROUTE, json=selector, headers=headers)
            self.assertEqual(reply.status_code, 200, reply.text)
            self.assertEqual(reply.json(), {
                "version": 1, "runtime_generation": 17, "endpoint_id": peer.endpoint_id,
                "writer_generation": app.state.danie_runtime.lease.generation,
                "cutoff_ms": _NOW + 5000, "records": [], "next_before": None,
            })
