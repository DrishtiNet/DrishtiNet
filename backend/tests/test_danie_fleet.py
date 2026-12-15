"""
[INPUT]: Disposable leased workspaces, enrolled P-256 peers and signed telemetry fixtures.
[OUTPUT]: Fleet coverage regressions for independent consent, freshness, attribution and lease expiry.
[POS]: Exercises the fleet projection against production evidence admission and registry state.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64encode
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_runtime import counter_broker, endpoint_flow, flow_grants, monitoring_renewal
from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.errors import DanieRuntimeError
from app.local_runtime.danie_runtime.fleet import read_fleet_coverage
from app.local_runtime.endpoint_peer_registry import revoke_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from app.main import _create_desktop_app
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _fixture_window, _INTERFACE, _LOCAL, _proof, _register

_NOW = 1_810_000_000_000


class FleetCoverageTests(TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.db.execute("PRAGMA foreign_keys = ON")
        principals = []
        migrate(self.db, finalize=lambda connection: principals.append(initialize_principal(connection)))
        self.runtime = DanieRuntime(principals[0], 17)
        self.runtime.attach(self.db)

    def enroll(self, at=0):
        key = ec.generate_private_key(ec.SECP256R1())
        return _register(self.db, self.runtime.principal, key, _NOW + at), key

    def counter_grant(self, peer, *, both=True):
        actions = ("authorize_host", "authorize_endpoint") if both else ("authorize_host",)
        for offset, action in enumerate(actions, 1):
            self.runtime.authorize(self.db, peer.endpoint_id, action, os_permission="granted",
                                   source_state="counter_only", now_ms=_NOW + offset)
        if both:
            return self.runtime._active_period(self.db, peer.endpoint_id)[0]
        return None

    def counter_report(self, peer, key, start, *, lease_id=None):
        issued = counter_broker.issue(self.db, self.runtime, peer.endpoint_id, _NOW + start, lease_id=lease_id)
        raw, _ = frame_for(
            endpoint_id=peer.endpoint_id, signer=key, fingerprint=peer.fingerprint, sequence=1,
            counts=(100, 200, 6000, 12000), start_ms=_NOW + start, end_ms=_NOW + start + 2000,
            nonce=bytes.fromhex(issued["nonce"]), issued=issued["issued_at_ms"],
            expires=issued["expires_at_ms"], principal=self.runtime.principal,
        )
        return counter_broker.submit(self.db, self.runtime, issued["session_id"], b64encode(raw).decode("ascii"),
                                     _NOW + start + 2001, lease_id=lease_id)

    def flow_grant(self, peer, key, *, both=True):
        grant = flow_grants.approve_host(self.db, self.runtime, peer.endpoint_id, peer.fingerprint.hex(), _NOW + 5)
        if both:
            context = self.runtime.flow_challenges.get(self.runtime, grant["session_id"], _NOW + 6, report=False)
            signature = _proof(key, context.permission_transcript(_INTERFACE, _LOCAL))
            flow_grants.approve_endpoint(self.db, self.runtime, grant["session_id"], signature, _INTERFACE, _LOCAL,
                                        _NOW + 6)
        return grant

    def flow_report(self, peer, key, *, partial=False, start=3000):
        offer = flow_grants.issue(self.db, self.runtime, peer.endpoint_id, _NOW + start, report=True)
        context = self.runtime.flow_challenges.get(self.runtime, offer["session_id"], _NOW + start, report=True)
        window = _fixture_window(offer, _NOW + start, partial=partial)
        raw = json.dumps(window, separators=(",", ":")).encode()
        proof = _proof(key, context.report_transcript(window["seq"], sha256(raw).digest()))
        return endpoint_flow.submit(self.db, self.runtime, offer["session_id"], proof, b64encode(raw).decode("ascii"),
                                    window["end_ms"] + 1)

    def snapshot(self, at, *, connection=None):
        connection = self.db if connection is None else connection
        connection.execute("BEGIN")
        try:
            return read_fleet_coverage(connection, self.runtime, _NOW + at)
        finally:
            connection.rollback()

    def test_enrollment_does_not_create_coverage_and_consent_is_independent(self):
        counter_peer, _ = self.enroll()
        flow_peer, flow_key = self.enroll()
        idle, _ = self.enroll()
        self.enroll(at=60)
        self.counter_grant(counter_peer, both=False)
        self.flow_grant(flow_peer, flow_key, both=False)
        view = self.snapshot(10)
        self.assertEqual(view["schema"], "danie-fleet-coverage-v1")
        self.assertEqual(view["coverage"], {"total_devices": 3,
                                           "counters": {"enrolled": 2, "awaiting_consent": 1},
                                           "flows": {"enrolled": 2, "awaiting_consent": 1}})
        by_id = {row["endpoint_id"]: row for row in view["devices"]}
        self.assertIsNone(by_id[idle.endpoint_id]["counters"]["latest"])
        self.assertEqual(by_id[counter_peer.endpoint_id]["flows"]["state"], "enrolled")
        self.assertEqual(by_id[flow_peer.endpoint_id]["counters"]["state"], "enrolled")

    def test_freshness_partial_coverage_cutoff_and_repeated_read(self):
        counter_peer, counter_key = self.enroll()
        flow_peer, flow_key = self.enroll()
        self.counter_grant(counter_peer)
        self.flow_grant(flow_peer, flow_key)
        counter = self.counter_report(counter_peer, counter_key, 4000)
        flow = self.flow_report(flow_peer, flow_key, partial=True)
        early = self.snapshot(8000)
        self.assertEqual(early["coverage"]["flows"], {"enrolled": 1, "awaiting_observation": 1})
        current = self.snapshot(8001)
        self.assertEqual(self.snapshot(8001), current)
        self.assertEqual(current["coverage"], {"total_devices": 2, "counters": {"monitoring": 1, "enrolled": 1},
                                               "flows": {"partial": 1, "enrolled": 1}})
        by_id = {row["endpoint_id"]: row for row in current["devices"]}
        self.assertEqual(by_id[counter_peer.endpoint_id]["counters"]["latest"]["evidence_id"], counter["evidence_id"])
        self.assertEqual(by_id[flow_peer.endpoint_id]["flows"]["latest"]["evidence_id"], flow["evidence_id"])
        self.assertEqual(self.snapshot(30_000)["coverage"], {"total_devices": 2, "counters": {"stale": 1, "enrolled": 1},
                                                             "flows": {"stale": 1, "enrolled": 1}})

    def test_lease_expiry_and_revocation_hold_separate_source_state(self):
        peer, key = self.enroll()
        authorization = self.counter_grant(peer)
        grant = self.flow_grant(peer, key)
        requested = {"operation": "renewal_offer", "source": "counter", "endpoint_id": peer.endpoint_id,
                     "authorization_id": authorization, "prior_lease_id": None, "approval_id": str(uuid4()),
                     "absolute_deadline_ms": _NOW + 500_000, "lease_ms": 60_000, "interface_index": _INTERFACE,
                     "local_addresses": _LOCAL, "host_address": "127.0.0.1"}
        offer = monitoring_renewal.run(self.db, self.runtime, requested, _NOW + 10)
        pending = self.snapshot(11)["devices"][0]
        self.assertEqual(pending["counters"]["state"], "awaiting_consent")
        policy = monitoring_renewal.Policy.read(self.db, self.runtime, authorization)
        row = self.db.execute(f"SELECT {monitoring_renewal._LEASE_COLUMNS} FROM danie_monitor_lease WHERE offer_id = ?",
                              (offer["offer_id"],)).fetchone()
        transcript = monitoring_renewal.Lease(*row).transcript(self.runtime.principal, policy)
        receipt = monitoring_renewal.run(self.db, self.runtime, {
            "operation": "renewal_commit", "offer_id": offer["offer_id"], "signature": _proof(key, transcript),
        }, _NOW + 20)
        cutoff = receipt["lease_expires_at_ms"] - _NOW
        self.counter_report(peer, key, cutoff - 2050, lease_id=receipt["lease_id"])
        self.flow_report(peer, key, start=cutoff - 5050)
        active = self.snapshot(cutoff - 1)["devices"][0]
        self.assertEqual(active["counters"]["state"], "monitoring")
        self.assertEqual(active["flows"]["state"], "monitoring")

        expired = self.snapshot(cutoff)["devices"][0]
        self.assertEqual(expired["counters"]["state"], "expired")
        self.assertIsNone(expired["counters"]["latest"])
        self.assertEqual(expired["flows"]["state"], "monitoring")
        self.assertEqual(expired["flows"]["authorization_id"], grant["authorization_id"])
        revoke_endpoint_peer(self.db, self.runtime.principal, peer.endpoint_id, revoked_at_ms=_NOW + cutoff + 1)
        revoked = self.snapshot(cutoff + 1)["devices"][0]
        self.assertEqual(revoked["counters"]["state"], "revoked")
        self.assertEqual(revoked["flows"]["state"], "revoked")
        self.assertIsNone(revoked["flows"]["latest"])

    def test_read_requires_the_pinned_workspace_and_active_writer(self):
        with self.assertRaisesRegex(DanieRuntimeError, "workspace_transaction_required"):
            read_fleet_coverage(self.db, self.runtime, _NOW)
        other = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        migrate(other, finalize=initialize_principal)
        with self.assertRaisesRegex(DanieEvidenceError, "lease_rejected"):
            self.snapshot(1000, connection=other)


class FleetPrivateRoutesTests(TestCase):
    def test_fleet_snapshot_requires_authentication_and_uses_the_read_connection(self):
        session = BrokerSession(generation=17, token="d6" * 32)
        app = _create_desktop_app(session)
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "17"}
        request = {"operation": "fleet_coverage"}
        url = "/desktop/v1/danie/monitoring"
        with (
            TemporaryDirectory(prefix="drishti-fleet-") as directory,
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=Path(directory).resolve())),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
            closing(sqlite3.connect(app.state.workspace_database, isolation_level=None)) as writer,
        ):
            peer = _register(writer, app.state.danie_runtime.principal, ec.generate_private_key(ec.SECP256R1()), _NOW)
            self.assertEqual(client.post(url, json=request).status_code, 401)
            self.assertEqual(client.post(url, json=request, headers={**headers, "X-Drishti-Generation": "18"}).status_code, 409)
            self.assertEqual(client.post(url, json={**request, "cutoff_ms": _NOW + 10}, headers=headers).status_code, 400)
            with (
                patch("app.local_runtime.danie_runtime.routes.write_workspace", side_effect=AssertionError("writer opened")),
                patch("app.local_runtime.danie_runtime.routes.time_ns", return_value=(_NOW + 20) * 1_000_000),
            ):
                response = client.post(url, json=request, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            view = response.json()
            self.assertEqual(view["cutoff_ms"], _NOW + 20)
            self.assertEqual(view["devices"][0]["endpoint_id"], peer.endpoint_id)
            self.assertEqual(view["coverage"]["counters"], {"enrolled": 1})
