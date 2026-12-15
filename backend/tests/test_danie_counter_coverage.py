"""
[INPUT]: Disposable leased workspace, enrolled P-256 peer keys, and signed counter windows.
[OUTPUT]: Verifies same-grant coverage warnings and rejection of unsupported gap claims.
[POS]: Exercises the production broker and durable incident reads with synthetic endpoint clocks.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
from base64 import b64encode
from contextlib import closing
from hashlib import sha256
from unittest import TestCase
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_runtime import counter_broker
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.notifications import claim_notifications
from app.local_runtime.danie_runtime.review import incident_evidence, native_review, page_incident_snapshot
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, rotate_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from tests.test_danie_counter_intake import frame_for

_NOW = 1_810_000_000_000


class SignedCounterCoverageTests(TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.db.execute("PRAGMA foreign_keys = ON")
        principals = []
        migrate(self.db, finalize=lambda db: principals.append(initialize_principal(db)))
        self.principal, = principals
        self.runtime = DanieRuntime(self.principal, 1)
        self.runtime.attach(self.db)

    def authorize(self, endpoint, start):
        for action in ("authorize_host", "authorize_endpoint"):
            self.runtime.authorize(self.db, endpoint, action, os_permission="granted",
                                   source_state="counter_only", now_ms=_NOW + start)

    def enroll(self, start):
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        peer = commit_endpoint_peer(self.db, self.principal, der, sha256(der).digest(), enrolled_at_ms=_NOW + start)
        self.authorize(peer.endpoint_id, start)
        return peer, key

    def submit(self, peer, key, sequence, start, *, signer=None):
        received = _NOW + start + 2001
        offer = counter_broker.issue(self.db, self.runtime, peer.endpoint_id, received)
        raw, _ = frame_for(
            endpoint_id=peer.endpoint_id, signer=signer or key, fingerprint=peer.fingerprint,
            sequence=sequence, counts=(10, 10, 1000, 1000), start_ms=_NOW + start, end_ms=received - 1,
            nonce=bytes.fromhex(offer["nonce"]), issued=offer["issued_at_ms"], expires=offer["expires_at_ms"],
            principal=self.principal,
        )
        frame = b64encode(raw).decode("ascii")
        result = counter_broker.submit(self.db, self.runtime, offer["session_id"], frame, received)
        exact_retry = counter_broker.submit(self.db, self.runtime, offer["session_id"], frame, received)
        self.assertEqual(exact_retry, {**result, "duplicated": True})
        return result

    def warning_rows(self):
        return [tuple(row) for row in self.db.execute(
            """SELECT incident_id, device_id, session_id, status, first_evidence_ref, last_evidence_ref
               FROM incidents WHERE kind = 'coverage_warning' ORDER BY opened_at_ms"""
        )]

    def test_signed_gap_is_inbox_only_and_keeps_d_receipts_and_review_state(self):
        peer, key = self.enroll(0)
        before = self.submit(peer, key, 1, 0)
        after = self.submit(peer, key, 2, 70_000)
        self.assertNotEqual(before["session_id"], after["session_id"])
        self.assertEqual(before["authorization_id"], after["authorization_id"])
        warning, = self.warning_rows()
        incident_id, endpoint, grant, status, first, last = warning
        self.assertEqual(
            (endpoint, grant, status, first, last),
            (peer.endpoint_id, after["authorization_id"], "open", after["evidence_id"], after["evidence_id"]),
        )
        self.assertEqual(tuple(self.db.execute(
            """SELECT reason, score, coverage, security_anomaly, verified_indicator, calibration_claim
               FROM alert_decisions WHERE incident_id = ?""", (incident_id,),
        ).fetchone()), ("gap", None, "gap", 0, 0, "not_claimed"))
        self.assertEqual(tuple(self.db.execute(
            "SELECT category, state FROM notification_outbox WHERE incident_id = ?", (incident_id,),
        ).fetchone()), ("coverage", "suppressed"))
        self.assertEqual(claim_notifications(self.db, self.runtime, _NOW + 72_050)["claims"], [])
        snapshot = page_incident_snapshot(self.db, self.runtime, 10, None)
        summary, = snapshot["incidents"]
        self.assertEqual((summary["kind"], summary["reason"], summary["confirmed_attack"]),
                         ("coverage_warning", "gap", False))
        report = incident_evidence(self.db, self.principal.workspace_id, incident_id, first)
        self.assertEqual(report["observation"], {
            "source_kind": "endpoint_counter_v1", "coverage": "observed_complete", "start_ms": _NOW + 70_000,
            "end_ms": _NOW + 72_000, "available_at_ms": _NOW + 72_001,
        })
        self.assertEqual(tuple(self.db.execute(
            """SELECT status, score_milli, notification, incident_id FROM danie_ecrnd_decision
               WHERE evidence_id = ?""", (first,),
        ).fetchone()), ("warming", None, "none", None))

        native_review(self.db, self.runtime, "commit", incident_id, "dismiss", str(uuid4()), _NOW + 72_100)
        self.submit(peer, key, 3, 72_000)
        second_gap = self.submit(peer, key, 4, 80_000)
        self.assertEqual(self.warning_rows(), [
            (incident_id, endpoint, grant, "dismissed", first, second_gap["evidence_id"])
        ])
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM alert_decisions WHERE incident_id = ?", (incident_id,),
        ).fetchone()[0], 2)
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM notification_outbox WHERE incident_id = ?", (incident_id,),
        ).fetchone()[0], 1)

    def test_peer_restart_and_credential_replacement_use_separate_grant_histories(self):
        peer, key = self.enroll(0)
        other, other_key = self.enroll(0)
        self.submit(peer, key, 1, 0)
        original = self.submit(peer, key, 2, 8_000)
        self.submit(other, other_key, 1, 12_000)
        self.assertEqual(len(self.warning_rows()), 1)
        self.submit(other, other_key, 2, 16_000)

        self.runtime.retire(self.db)
        self.runtime = DanieRuntime(self.principal, 2)
        self.runtime.attach(self.db)
        self.authorize(peer.endpoint_id, 20_000)
        self.submit(peer, key, 3, 25_000)
        self.assertEqual(len(self.warning_rows()), 2)
        self.submit(peer, key, 4, 30_000)
        self.assertEqual(len(self.warning_rows()), 3)
        self.assertEqual(self.warning_rows()[0][-1], original["evidence_id"])

        replacement_key = ec.generate_private_key(ec.SECP256R1())
        der = replacement_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        rotated = rotate_endpoint_peer(self.db, self.principal, peer.endpoint_id, peer.fingerprint,
                                       der, sha256(der).digest(), rotated_at_ms=_NOW + 34_000)
        self.authorize(rotated.endpoint_id, 35_000)
        self.submit(rotated, replacement_key, 1, 40_000)
        self.assertEqual(len(self.warning_rows()), 3)
        self.submit(rotated, replacement_key, 2, 44_000)
        rows = self.warning_rows()
        self.assertEqual([row[1] for row in rows], [peer.endpoint_id, other.endpoint_id, peer.endpoint_id, rotated.endpoint_id])
        self.assertEqual(len({row[2] for row in rows}), 4)

    def test_rejected_reports_and_absent_observations_cannot_invent_gap_evidence(self):
        peer, key = self.enroll(0)
        self.submit(peer, key, 1, 0)
        impostor = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaisesRegex(DanieRuntimeError, "counter_submission_rejected"):
            self.submit(peer, key, 2, 12_000, signer=impostor)
        with self.assertRaisesRegex(DanieRuntimeError, "counter_submission_rejected"):
            self.submit(peer, key, 3, 12_000)
        self.assertEqual(self.warning_rows(), [])
        self.submit(peer, key, 2, 2_000)
        self.assertEqual(self.warning_rows(), [])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_authorized_counter").fetchone()[0], 2)
