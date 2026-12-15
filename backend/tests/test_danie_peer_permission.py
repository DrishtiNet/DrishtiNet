"""
[INPUT]: Uses a disposable workspace, synthetic enrolled P-256 credentials and the real writer lease.
[OUTPUT]: Exercises verified permission, counter commit, reference approval, exact retry and scoped retirement.
[POS]: Regresses production broker authorization independently of macOS native consent qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64encode
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from sqlite3 import Row, connect
from tempfile import TemporaryDirectory
from time import sleep, time_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from fastapi.testclient import TestClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_runtime import peer_permission
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.endpoint_counter_store import EndpointCounterReport
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, revoke_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from app.main import _create_desktop_app
from tests.test_danie_counter_intake import frame_for


class EndpointPermissionTests(TestCase):
    now = 1_800_000_000_000

    def setUp(self):
        self.database = connect(":memory:", isolation_level=None)
        self.addCleanup(self.database.close)
        self.database.row_factory = Row
        self.database.execute("PRAGMA foreign_keys = ON")
        migrate(self.database)
        self.database.execute("BEGIN")
        self.principal = initialize_principal(self.database)
        self.database.execute("COMMIT")
        self.runtime = DanieRuntime(self.principal, 1)
        self.runtime.attach(self.database)
        self.key = ec.generate_private_key(ec.SECP256R1())
        public = self.key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.peer = commit_endpoint_peer(self.database, self.principal, public, sha256(public).digest(), enrolled_at_ms=self.now)

    def approve_host(self, time):
        self.runtime.authorize(
            self.database, self.peer.endpoint_id, "authorize_host",
            os_permission="unknown", source_state="unknown", expected_fingerprint=self.peer.fingerprint, now_ms=time,
        )

    def issue(self, time):
        return peer_permission.issue(self.database, self.runtime, self.peer.endpoint_id, time)

    def proof(self, challenge, key=None):
        context = self.runtime.peer_permissions.contexts[challenge["session_id"]]
        return (key or self.key).sign(context.transcript(), ec.ECDSA(hashes.SHA256())).hex()

    def submit(self, challenge, proof, time):
        return peer_permission.submit(self.database, self.runtime, challenge["session_id"], proof, time)

    def retire(self, receipt, time, *, reason="disconnected"):
        return peer_permission.retire(
            self.database, self.runtime, self.peer.endpoint_id, receipt["authorization_id"], receipt["fingerprint"],
            time, reason=reason,
        )

    def test_both_approvals_and_current_peer_key_are_required(self):
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
            self.issue(self.now)
        self.approve_host(self.now)
        challenge = self.issue(self.now + 1)
        invalid = self.proof(challenge, ec.generate_private_key(ec.SECP256R1()))
        with self.assertRaisesRegex(DanieRuntimeError, "peer_permission_signature_invalid"):
            self.submit(challenge, invalid, self.now + 2)
        self.assertFalse(self.runtime.status(self.database, self.peer.endpoint_id)["collecting"])

        valid = self.proof(challenge)
        receipt = self.submit(challenge, valid, self.now + 3)
        self.assertIn("authorization_id", receipt)
        self.assertEqual(self.submit(challenge, valid, self.now + 4), receipt)
        self.assertTrue(self.runtime.status(self.database, self.peer.endpoint_id)["collecting"])
        self.assertEqual(self.runtime.status(self.database, self.peer.endpoint_id)["source_state"], "counter_only")
        alternate = self.proof(challenge)
        with self.assertRaisesRegex(DanieRuntimeError, "peer_permission_replayed"):
            self.submit(challenge, alternate, self.now + 5)

    def test_reconnect_stays_in_period_and_retirement_rejects_old_context(self):
        self.approve_host(self.now)
        first = self.issue(self.now + 1)
        unused = self.issue(self.now + 2)
        receipt = self.submit(first, self.proof(first), self.now + 3)
        reconnect = self.issue(self.now + 4)
        self.assertEqual(reconnect["authorization_id"], receipt["authorization_id"])
        self.assertEqual(self.submit(reconnect, self.proof(reconnect), self.now + 5)["authorization_id"], receipt["authorization_id"])
        retired = self.retire(receipt, self.now + 6)
        self.assertEqual(self.retire(receipt, self.now + 7), retired)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
            self.issue(self.now + 8)
        self.approve_host(self.now + 9)
        with self.assertRaisesRegex(DanieRuntimeError, "peer_permission_approval_changed"):
            self.submit(unused, self.proof(unused), self.now + 10)
        next_challenge = self.issue(self.now + 11)
        next_period = self.submit(next_challenge, self.proof(next_challenge), self.now + 12)["authorization_id"]
        self.assertNotEqual(receipt["authorization_id"], next_period)
        self.assertEqual(self.retire(receipt, self.now + 13), retired)
        self.assertEqual(self.runtime.status(self.database, self.peer.endpoint_id)["authorization_id"], next_period)

    def test_foreign_expired_and_revoked_endpoints_are_refused(self):
        self.approve_host(self.now)
        challenge = self.issue(self.now + 1)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
            peer_permission.issue(self.database, self.runtime, str(uuid4()), self.now + 2)
        with self.assertRaisesRegex(DanieRuntimeError, "peer_permission_expired"):
            self.submit(challenge, self.proof(challenge), challenge["expires_at_ms"])
        revoke_endpoint_peer(self.database, self.principal, self.peer.endpoint_id, revoked_at_ms=self.now + 3)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
            self.submit(challenge, self.proof(challenge), self.now + 4)


    def test_reference_approval_excludes_counters_from_the_previous_period(self):
        endpoint_id = self.peer.endpoint_id

        def authorize(at):
            self.approve_host(at)
            challenge = self.issue(at + 1)
            return self.submit(challenge, self.proof(challenge), at + 2)

        def commit(grant, sequence, at):
            report = EndpointCounterReport(endpoint_id, self.peer.fingerprint, sequence, at, at + 100, 10, 10, 1000, 1000)
            self.runtime.ingest_counter(
                self.database, report, digest=b"r" * 32, authorization_id=grant["authorization_id"],
                source_session_id=self.runtime.session_id, now_ms=report.end_ms,
            )

        first = authorize(self.now)
        commit(first, 1, self.now + 10)
        self.retire(first, self.now + 120)
        second = authorize(self.now + 125)
        commit(second, 2, self.now + 130)
        approve = self.runtime.approve_reference
        with self.assertRaisesRegex(DanieRuntimeError, "reference_authorization_mismatch"):
            approve(self.database, endpoint_id, 1, authorization_id=first["authorization_id"])
        with self.assertRaisesRegex(DanieRuntimeError, "missing_reference_cutoff"):
            approve(self.database, endpoint_id, 1, authorization_id=second["authorization_id"])
        self.assertEqual(approve(self.database, endpoint_id, 2, authorization_id=second["authorization_id"]), 1)
        self.assertEqual(approve(self.database, endpoint_id, 2, authorization_id=second["authorization_id"]), 0)
        self.assertEqual([row[0] for row in self.database.execute("SELECT sequence FROM danie_behaviour_sample")], [2])

    def test_source_permission_loss_retires_the_period(self):
        self.approve_host(self.now)
        challenge = self.issue(self.now + 1)
        receipt = self.submit(challenge, self.proof(challenge), self.now + 2)
        self.retire(receipt, self.now + 5, reason="permission_revoked")
        view = self.runtime.status(self.database, self.peer.endpoint_id)
        self.assertEqual(view["state"], "permission_revoked")
        self.assertFalse(view["collecting"])
        self.assertFalse(view["endpoint_authorized"])
        self.assertFalse(view["host_authorized"])
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
            self.issue(self.now + 6)


class BrokerPermissionRouteTests(TestCase):
    def test_signed_permission_unlocks_commit_and_retirement_fences_counter_retries(self):
        session = BrokerSession(generation=1, token="d6" * 32)
        app = _create_desktop_app(session)
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "1"}
        permission_path = "/desktop/v1/danie/peer-permission"
        counter_path = "/desktop/v1/danie/counters"
        reference_path = "/desktop/v1/danie/reference"
        signer = ec.generate_private_key(ec.SECP256R1())
        der = signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        fingerprint = sha256(der).digest()
        with (
            TemporaryDirectory(prefix="drishti-peer-permission-") as directory,
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=Path(directory).resolve())),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
            closing(connect(app.state.workspace_database, isolation_level=None)) as writer,
        ):
            runtime = app.state.danie_runtime
            now = time_ns() // 1_000_000
            peer = commit_endpoint_peer(writer, runtime.principal, der, fingerprint, enrolled_at_ms=now)
            selector = {"operation": "challenge", "endpoint_id": peer.endpoint_id}
            self.assertEqual(client.post(permission_path, json=selector).status_code, 401)
            self.assertEqual(client.post(permission_path, json=selector, headers=headers).status_code, 409)
            runtime.authorize(
                writer, peer.endpoint_id, "authorize_host", os_permission="unknown", source_state="unknown",
                now_ms=now, expected_fingerprint=fingerprint,
            )
            response = client.post(permission_path, json=selector, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            permission = response.json()
            context = runtime.peer_permissions.contexts[permission["session_id"]]
            signature = signer.sign(context.transcript(), ec.ECDSA(hashes.SHA256())).hex()
            response = client.post(permission_path, headers=headers, json={
                "operation": "submit", "session_id": permission["session_id"], "signature": signature,
            })
            self.assertEqual(response.status_code, 200, response.text)
            grant = response.json()
            start = time_ns() // 1_000_000
            sleep(0.015)
            response = client.post(counter_path, json=selector, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            challenge = response.json()
            self.assertEqual(challenge["authorization_id"], grant["authorization_id"])
            raw, _ = frame_for(
                signer=signer, endpoint_id=peer.endpoint_id, principal=runtime.principal,
                fingerprint=fingerprint, nonce=bytes.fromhex(challenge["nonce"]),
                issued=challenge["issued_at_ms"], expires=challenge["expires_at_ms"],
                sequence=1, start_ms=start, end_ms=start + 1,
            )
            report = {
                "operation": "submit", "session_id": challenge["session_id"], "frame": b64encode(raw).decode(),
            }
            response = client.post(counter_path, json=report, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            receipt = response.json()
            self.assertEqual(writer.execute(
                "SELECT authorization_id FROM danie_authorized_counter WHERE evidence_id = ?",
                (receipt["evidence_id"],),
            ).fetchone(), (grant["authorization_id"],))
            self.assertEqual(client.post(counter_path, json=report, headers=headers).json(), dict(receipt, duplicated=True))
            selector = {"endpoint_id": peer.endpoint_id, "authorization_id": grant["authorization_id"], "through_sequence": 1}
            self.assertEqual(client.post(reference_path, json=selector).status_code, 401)
            self.assertEqual(client.post(
                reference_path, json=selector, headers={**headers, "X-Drishti-Generation": "2"},
            ).status_code, 409)
            self.assertEqual(client.post(reference_path, json={**selector, "through_sequence": 2}, headers=headers).status_code, 409)
            result = client.post(reference_path, json=selector, headers=headers)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json(), {**selector, "runtime_generation": 1, "admitted": 1})
            self.assertEqual(client.post(reference_path, json=selector, headers=headers).json(), {**result.json(), "admitted": 0})
            response = client.post(permission_path, headers=headers, json={
                "operation": "retire", "endpoint_id": peer.endpoint_id, "fingerprint": fingerprint.hex(),
                "authorization_id": grant["authorization_id"], "reason": "source_unavailable",
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(response.json()["retired"])
            self.assertEqual(client.post(counter_path, json=report, headers=headers).status_code, 409)
            self.assertEqual(client.post(reference_path, json=selector, headers=headers).status_code, 409)
