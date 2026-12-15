"""
[INPUT]: Disposable SQLite workspaces and ephemeral enrolled P-256 keys.
[OUTPUT]: Regressions for scoped renewal, exact replay, expiration, and source retirement.
[POS]: Exercises broker authority and both evidence intake paths with synthetic times.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64encode
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_runtime import counter_broker, endpoint_flow, flow_grants
from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.errors import DanieRuntimeError
from app.local_runtime.danie_runtime.monitoring_renewal import (
    Lease, Policy, _LEASE_COLUMNS, require_lease, run,
)
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, revoke_endpoint_peer, rotate_endpoint_peer
from app.local_runtime.identity import LocalPrincipal, initialize_principal
from app.local_runtime.migrations import migrate
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _fixture_window

_NOW = 1_810_000_000_000
_LOCAL = ["192.0.2.7", "2001:db8::7"]
_INTERFACE = 3


def _key_fingerprint(key):
    der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, sha256(der).digest()


class MonitoringRenewalTests(TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        self.path = Path(temporary) / "workspace.sqlite3"
        self.db = self.enterContext(closing(sqlite3.connect(self.path, isolation_level=None)))
        saved = []
        migrate(self.db, finalize=lambda connection: saved.append(initialize_principal(connection)))
        self.principal, = saved
        self.runtime = DanieRuntime(self.principal, 17)
        self.runtime.attach(self.db)
        self.key = ec.generate_private_key(ec.SECP256R1())
        der, self.fingerprint = _key_fingerprint(self.key)
        self.peer = commit_endpoint_peer(self.db, self.principal, der, self.fingerprint, enrolled_at_ms=_NOW)
        self.endpoint = self.peer.endpoint_id

    def sign(self, transcript, key=None):
        return (key or self.key).sign(transcript, ec.ECDSA(hashes.SHA256())).hex()

    def counter(self):
        for i, action in enumerate(("authorize_host", "authorize_endpoint"), 1):
            self.runtime.authorize(self.db, self.endpoint, action, os_permission="granted",
                                   source_state="counter_only", now_ms=_NOW + i)
        return self.runtime._active_period(self.db, self.endpoint)[0]

    def flow(self):
        offer = flow_grants.approve_host(self.db, self.runtime, self.endpoint, self.fingerprint.hex(), _NOW + 1)
        session_id = offer["session_id"]
        context = self.runtime.flow_challenges.get(self.runtime, session_id, _NOW + 2, report=False)
        signature = self.sign(context.permission_transcript(_INTERFACE, _LOCAL))
        flow_grants.approve_endpoint(self.db, self.runtime, session_id, signature, _INTERFACE, _LOCAL, _NOW + 2)
        return context.period.authorization_id

    def selector(self, source, auth, *, deadline=240_000, lease_ms=60_000):
        return {
            "operation": "renewal_offer", "source": source, "endpoint_id": self.endpoint,
            "authorization_id": auth, "prior_lease_id": None, "approval_id": str(uuid4()),
            "absolute_deadline_ms": _NOW + deadline, "lease_ms": lease_ms, "interface_index": _INTERFACE,
            "local_addresses": _LOCAL, "host_address": "127.0.0.1",
        }

    def offer(self, selector, at=100, **changes):
        return run(self.db, self.runtime, {**selector, **changes}, _NOW + at)

    def proof(self, offer, *, key=None, mutate=None):
        policy = Policy.read(self.db, self.runtime, offer["authorization_id"])
        row = self.db.execute(
            f"SELECT {_LEASE_COLUMNS} FROM danie_monitor_lease WHERE offer_id = ?", (offer["offer_id"],),
        ).fetchone()
        lease = Lease(*row)
        if mutate:
            lease = replace(lease, **mutate)
        return {"operation": "renewal_commit", "offer_id": offer["offer_id"],
                "signature": self.sign(lease.transcript(self.principal, policy), key)}

    def start(self, selector, *, at=100):
        offer = self.offer(selector, at)
        return run(self.db, self.runtime, self.proof(offer), _NOW + at + 1)

    def fence(self, source, auth, lease_id, at, **bounds):
        return require_lease(self.db, self.runtime, source, auth, lease_id, _NOW + at, **bounds)

    def test_exact_commit_concurrency_and_replaced_lease_fencing(self):
        auth = self.counter()
        selector = self.selector("counter", auth)
        self.assertIsNone(self.fence("counter", auth, None, 90))
        first = self.offer(selector)
        self.assertEqual(self.offer(selector, 102), first)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_required"):
            self.fence("counter", auth, None, 102)
        submission = self.proof(first)

        def commit(at):
            with closing(sqlite3.connect(self.path, isolation_level=None)) as worker:
                return run(worker, self.runtime, submission, _NOW + at)

        with ThreadPoolExecutor(max_workers=2) as workers:
            receipts = list(workers.map(commit, (104, 104)))
        self.assertEqual(receipts[0], receipts[1])
        self.assertEqual(commit(25_002), receipts[0])
        current = first["lease_id"]
        self.assertEqual(self.fence("counter", auth, current, 25_002), first["lease_expires_at_ms"])
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_renewal_too_early"):
            self.offer(selector, 29_999, prior_lease_id=current)
        next_lease = self.offer(selector, 30_200, prior_lease_id=current)
        second = self.proof(next_lease)
        renewed = run(self.db, self.runtime, second, _NOW + 30_210)
        self.assertEqual((renewed["renewal_generation"], renewed["prior_lease_id"]), (1, current))
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_stale_lease"):
            commit(30_250)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.fence("counter", auth, current, 30_220)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.fence("counter", auth, renewed["lease_id"], 30_220, challenge_issued_at_ms=_NOW + 30_209)
        self.assertEqual(self.fence("counter", auth, renewed["lease_id"], 30_220), _NOW + 90_200)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_stale_lease"):
            self.offer(selector, 90_200, prior_lease_id=renewed["lease_id"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_monitor_lease WHERE retired_at_ms IS NOT NULL").fetchone()[0], 1)

    def test_exact_scope_and_signature_rejection_are_bounded(self):
        auth = self.flow()
        selector = self.selector("flow", auth, deadline=3_600_000)
        for scope in [
            {"interface_index": _INTERFACE + 1}, {"local_addresses": [*_LOCAL, "203.0.113.1"]},
        ]:
            with self.subTest(scope=scope), self.assertRaisesRegex(DanieRuntimeError, "monitoring_scope_changed"):
                self.offer(selector, **scope)
        offer = self.offer(selector)
        impostor = ec.generate_private_key(ec.SECP256R1())
        altered = self.proof(offer, mutate={"lease_expires_at_ms": offer["lease_expires_at_ms"] + 1})
        alternate = self.proof(offer, key=impostor)
        for request in (altered, alternate, alternate):
            with self.assertRaisesRegex(DanieRuntimeError, "monitoring_renewal_signature_invalid"):
                run(self.db, self.runtime, request, _NOW + 110)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_renewal_expired"):
            run(self.db, self.runtime, self.proof(offer), _NOW + 110)
        next_offer = self.offer(selector, 111)
        self.assertNotEqual(offer["offer_id"], next_offer["offer_id"])
        valid = run(self.db, self.runtime, self.proof(next_offer), _NOW + 112)
        self.assertEqual(
            self.db.execute("SELECT expires_at_ms FROM danie_flow_period WHERE authorization_id = ?", (auth,)).fetchone()[0],
            selector["absolute_deadline_ms"],
        )
        for change in [
            {"source": "counter"}, {"approval_id": str(uuid4())}, {"host_address": "192.0.2.40"},
            {"absolute_deadline_ms": selector["absolute_deadline_ms"] + 100}, {"lease_ms": 90_000},
        ]:
            with self.subTest(change=change), self.assertRaisesRegex(
                DanieRuntimeError, "monitoring_scope_changed|monitoring_lease_inactive",
            ):
                self.offer(selector, 30_250, prior_lease_id=valid["lease_id"], **change)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.fence("counter", auth, valid["lease_id"], 30_250)

    def test_absolute_deadline_and_source_retirement(self):
        counter_auth, flow_auth = self.counter(), self.flow()
        counter = self.selector("counter", counter_auth, deadline=90_000)
        flow = self.selector("flow", flow_auth)
        first_counter = self.start(counter)
        first_flow = self.start(flow)
        pending = self.offer(counter, 30_200, prior_lease_id=first_counter["lease_id"])
        self.assertEqual(pending["lease_expires_at_ms"], _NOW + 90_000)
        active = run(self.db, self.runtime, self.proof(pending), _NOW + 30_201)
        self.assertEqual(self.fence("counter", counter_auth, active["lease_id"], 89_999), _NOW + 90_000)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.fence("counter", counter_auth, active["lease_id"], 90_000)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.offer(counter, 90_000, prior_lease_id=active["lease_id"])

        flow_grants.retire(self.db, self.runtime, self.endpoint, flow_auth, self.fingerprint.hex(), "paused", _NOW + 55_000)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.fence("flow", flow_auth, first_flow["lease_id"], 55_001)
        self.assertEqual(self.fence("counter", counter_auth, active["lease_id"], 55_001), _NOW + 90_000)

    def test_revoke_rotate_and_runtime_restart_fence_pending_proof(self):
        for event in ("rotation", "revocation", "restart"):
            with self.subTest(event=event):
                self.setUp()
                auth = self.counter()
                selector = self.selector("counter", auth)
                first = self.start(selector)
                pending = self.offer(selector, 31_000, prior_lease_id=first["lease_id"])
                signature = self.proof(pending)
                if event == "rotation":
                    der, fingerprint = _key_fingerprint(ec.generate_private_key(ec.SECP256R1()))
                    rotate_endpoint_peer(self.db, self.principal, self.endpoint, self.fingerprint, der,
                                         fingerprint, rotated_at_ms=_NOW + 31_005)
                elif event == "revocation":
                    revoke_endpoint_peer(self.db, self.principal, self.endpoint, revoked_at_ms=_NOW + 31_005)
                else:
                    self.runtime = DanieRuntime(self.principal, 18)
                    self.runtime.attach(self.db)
                with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
                    run(self.db, self.runtime, signature, _NOW + 31_010)

    def test_clocked_challenge_rollover_cannot_extend_lease_expiry(self):
        auth = self.counter()
        lease = self.start(self.selector("counter", auth))
        expiry = lease["lease_expires_at_ms"]
        current = self.runtime.issue_counter_challenge(
            self.db, self.endpoint, _NOW + 200, with_clock=True, lease_id=lease["lease_id"],
        )
        self.assertEqual(current.challenge.expires_at_ms, expiry)
        last = self.runtime.issue_counter_challenge(
            self.db, self.endpoint, expiry - 1, with_clock=True, lease_id=lease["lease_id"],
        )
        self.assertEqual(last, current)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_inactive"):
            self.runtime.issue_counter_challenge(
                self.db, self.endpoint, expiry, with_clock=True, lease_id=lease["lease_id"],
            )

    def test_lease_bound_on_real_intake_rejects_old_and_legacy_challenges(self):
        counter_auth, flow_auth = self.counter(), self.flow()
        old_counter = counter_broker.issue(self.db, self.runtime, self.endpoint, _NOW + 50)
        old_flow = flow_grants.issue(self.db, self.runtime, self.endpoint, _NOW + 50, report=True)
        counter = self.start(self.selector("counter", counter_auth))
        flow = self.start(self.selector("flow", flow_auth))
        at = _NOW + 10_000
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_required"):
            self.runtime.issue_counter_challenge(self.db, self.endpoint, at)
        with self.assertRaisesRegex(DanieRuntimeError, "monitoring_lease_required"):
            flow_grants.issue(self.db, self.runtime, self.endpoint, at, report=True)
        current_counter = self.runtime.issue_counter_challenge(self.db, self.endpoint, at, lease_id=counter["lease_id"])
        self.assertNotEqual(current_counter.source_session_id, old_counter["session_id"])
        current_flow = flow_grants.issue(self.db, self.runtime, self.endpoint, at, report=True, lease_id=flow["lease_id"])
        self.assertNotEqual(current_flow["session_id"], old_flow["session_id"])

        raw, _ = frame_for(
            endpoint_id=self.endpoint, signer=self.key, fingerprint=self.fingerprint, sequence=1,
            counts=(2, 4, 120, 240), start_ms=at, end_ms=at + 2000,
            nonce=current_counter.challenge.nonce, issued=current_counter.challenge.issued_at_ms,
            expires=current_counter.challenge.expires_at_ms, principal=self.principal,
        )
        receipt = counter_broker.submit(self.db, self.runtime, current_counter.source_session_id,
                                        b64encode(raw).decode("ascii"), at + 2001, lease_id=counter["lease_id"])
        self.assertFalse(receipt["duplicated"])
        context = self.runtime.flow_challenges.get(self.runtime, current_flow["session_id"], at, report=True)
        window = _fixture_window(current_flow, at)
        raw = json.dumps(window, separators=(",", ":")).encode("ascii")
        signature = self.sign(context.report_transcript(window["seq"], sha256(raw).digest()))
        receipt = endpoint_flow.submit(self.db, self.runtime, current_flow["session_id"], signature,
                                       b64encode(raw).decode("ascii"), at + 5001, lease_id=flow["lease_id"])
        self.assertFalse(receipt["duplicated"])
