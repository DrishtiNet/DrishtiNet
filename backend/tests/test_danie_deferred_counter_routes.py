"""
[INPUT]: A disposable desktop lifespan, two enrolled P-256 peers, and synthetic signed counters.
[OUTPUT]: Verifies durable capture acknowledgment, historical receipt reads, and v1 isolation.
[POS]: Covers the macOS private broker and background worker through authenticated ASGI requests.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import asyncio
from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import time_ns
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, skipUnless
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from httpx import ASGITransport, AsyncClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_runtime import deferred_counter_scoring
from app.local_runtime.workspace import write_workspace
from app.main import _create_desktop_app
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _register

_V1 = "/desktop/v1/danie/counters"
_V2 = "/desktop/v1/danie/counters-deferred"


@skipUnless(sys.platform == "darwin", "Deferred counter broker is macOS only.")
class DeferredCounterRouteTests(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="danie-deferred-routes-"))).resolve()
        session = BrokerSession(generation=17, token="d1" * 32)
        self.app = _create_desktop_app(session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)))
        await self.enterAsyncContext(self.app.router.lifespan_context(self.app))
        self.runtime = self.app.state.danie_runtime
        self.database = self.app.state.workspace_database
        self.client = await self.enterAsyncContext(AsyncClient(
            transport=ASGITransport(app=self.app, client=("127.0.0.1", 40000)), base_url="http://127.0.0.1",
            headers={"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "17"},
        ))
        self.started = time_ns() // 1_000_000 - 24_000
        self.consent_expires_at_ms = self.started + 120_000
        self.signer, self.peer = self.register()
        self.legacy_signer, self.legacy_peer = self.register()
        self.challenge = await self.issue(_V2, self.peer.endpoint_id)
        self.legacy_challenge = await self.issue(_V1, self.legacy_peer.endpoint_id)

    def register(self):
        signer = ec.generate_private_key(ec.SECP256R1())
        with write_workspace(self.database) as connection:
            peer = _register(connection, self.runtime.principal, signer, self.started)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(connection, peer.endpoint_id, action, os_permission="granted",
                                       source_state="counter_only", now_ms=self.started)
        return signer, peer

    async def issue(self, route, endpoint_id):
        payload = {"operation": "clock_challenge", "endpoint_id": endpoint_id}
        if route == _V2:
            payload["consent_expires_at_ms"] = self.consent_expires_at_ms
        response = await self.client.post(route, json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def payload(self, sequence, *, legacy=False):
        challenge, peer, signer = ((self.legacy_challenge, self.legacy_peer, self.legacy_signer) if legacy
                                    else (self.challenge, self.peer, self.signer))
        start = self.started + (sequence - 1) * 2_000
        raw, _ = frame_for(
            endpoint_id=peer.endpoint_id, signer=signer, fingerprint=peer.fingerprint, sequence=sequence,
            counts=(10, 10, 1000, 1000), start_ms=start, end_ms=start + 2_000,
            nonce=bytes.fromhex(challenge["nonce"]), issued=challenge["issued_at_ms"],
            expires=challenge["expires_at_ms"], principal=self.runtime.principal,
        )
        return {"operation": "submit", "session_id": challenge["session_id"], "frame": b64encode(raw).decode("ascii")}, raw

    async def receipt(self, selector, *, session_id=None):
        response = await self.client.post(_V2, json={
            "operation": "receipt", "current_session_id": session_id or self.challenge["session_id"], "selector": selector,
        })
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["receipt"]

    def park(self):
        entered, release = Event(), Event()
        self.addCleanup(release.set)
        score = deferred_counter_scoring._score

        def scoring(observation, *args, **kwargs):
            if observation.endpoint_id == self.peer.endpoint_id and observation.sequence == 1:
                entered.set()
                if not release.wait(4):
                    raise AssertionError("fixture did not release deferred D")
            return score(observation, *args, **kwargs)

        self.enterContext(patch.object(deferred_counter_scoring, "_score", side_effect=scoring))
        return entered, release

    async def test_capture_and_receipt_continue_while_d_is_parked(self):
        entered, release = self.park()
        payload, raw = self.payload(1)
        try:
            first = await self.client.post(_V2, json=payload)
            self.assertEqual(first.status_code, 200, first.text)
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            acknowledgment = first.json()
            selector = acknowledgment["selector"]
            self.assertEqual(selector["frame_sha256"], sha256(raw).hexdigest())
            self.assertEqual(selector["sequence"], 1)
            self.assertFalse(acknowledgment["duplicated"])
            pending = await self.receipt(selector)
            self.assertEqual(pending, {"evidence_id": acknowledgment["evidence_id"], "d_state": {"status": "pending"}})
            self.assertIsNone(await self.receipt({**selector, "frame_sha256": "0" * 64}))
            self.assertEqual((await self.client.post(_V2, json=payload)).json(), {**acknowledgment, "duplicated": True})
            second = await self.client.post(_V2, json=self.payload(2)[0])
            self.assertEqual(second.status_code, 200, second.text)
            self.assertEqual((await self.receipt(second.json()["selector"]))["d_state"], {"status": "pending"})
            legacy = await self.client.post(_V1, json=self.payload(1, legacy=True)[0])
            self.assertEqual(legacy.status_code, 200, legacy.text)
            self.assertEqual(legacy.json()["version"], 1)
            with write_workspace(self.database) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM endpoint_counter_intervals").fetchone()[0], 3)
            denied = await self.client.post(_V1, json={"operation": "challenge", "endpoint_id": self.peer.endpoint_id})
            self.assertEqual(denied.status_code, 409)
            self.assertEqual(denied.json()["error"]["code"], "counter_protocol_mismatch")
        finally:
            release.set()
        for _ in range(100):
            terminal = await self.receipt(selector)
            if terminal["d_state"]["status"] != "pending":
                break
            await asyncio.sleep(0.02)
        self.assertEqual(terminal["d_state"]["status"], "decided")
        self.assertRegex(terminal["d_state"]["decision_id"], r"^[0-9a-f]{64}$")

        sessions = self.runtime.counter_challenges
        with sessions._lock:
            old = sessions._by_period[selector["authorization_id"]]
            sessions._by_period[selector["authorization_id"]] = replace(
                old, challenge=replace(old.challenge, expires_at_ms=time_ns() // 1_000_000 - 1),
            )
        rotated = await self.issue(_V2, self.peer.endpoint_id)
        self.assertNotEqual(rotated["session_id"], selector["session_id"])
        self.assertEqual(await self.receipt(selector, session_id=rotated["session_id"]), terminal)
        rejected = await self.client.post(_V2, json={
            "operation": "receipt", "current_session_id": self.legacy_challenge["session_id"], "selector": selector,
        })
        self.assertEqual(rejected.status_code, 400)

    async def test_authenticated_deferred_challenge_cannot_extend_the_native_deadline(self):
        payload = {"operation": "clock_challenge", "endpoint_id": self.peer.endpoint_id}
        missing = await self.client.post(_V2, json=payload)
        self.assertEqual(missing.status_code, 400)
        changed = await self.client.post(_V2, json={**payload, "consent_expires_at_ms": self.consent_expires_at_ms + 1})
        self.assertEqual(changed.status_code, 409)
        self.assertEqual(changed.json()["error"]["code"], "counter_protocol_mismatch")

        _, other_peer = self.register()
        now = time_ns() // 1_000_000
        expires = now + 25_000
        bounded = await self.client.post(_V2, json={
            **payload, "endpoint_id": other_peer.endpoint_id, "consent_expires_at_ms": expires,
        })
        self.assertEqual(bounded.status_code, 200, bounded.text)
        self.assertEqual(bounded.json()["expires_at_ms"], expires)

    async def test_negative_receipt_only_rebases_when_the_old_session_has_expired_below_the_watermark(self):
        _, raw = self.payload(1)
        authorization = self.challenge["authorization_id"]
        original = self.challenge["session_id"]
        selector = {"authorization_id": authorization, "session_id": original,
                    "sequence": 1, "frame_sha256": sha256(raw).hexdigest()}
        sessions = self.runtime.counter_challenges
        with sessions._lock:
            old = sessions._by_period[authorization]
            sessions._by_period[authorization] = replace(
                old, challenge=replace(old.challenge, expires_at_ms=time_ns() // 1_000_000 + 400),
            )
        rotated = await self.issue(_V2, self.peer.endpoint_id)
        self.assertNotEqual(rotated["session_id"], original)
        request = {"operation": "receipt", "current_session_id": rotated["session_id"], "selector": selector}
        early = await self.client.post(_V2, json=request)
        self.assertEqual(early.status_code, 200, early.text)
        self.assertIsNone(early.json()["receipt"])
        self.assertFalse(early.json()["can_resample"])

        with sessions._lock:
            prior = sessions._previous[authorization]
            sessions._previous[authorization] = replace(
                prior, challenge=replace(prior.challenge, expires_at_ms=time_ns() // 1_000_000 - 1),
            )
        expired = await self.client.post(_V2, json=request)
        self.assertEqual(expired.status_code, 200, expired.text)
        self.assertIsNone(expired.json()["receipt"])
        self.assertTrue(expired.json()["can_resample"])
        with sessions._lock:
            self.assertNotIn(authorization, sessions._previous)
        self.challenge = rotated
        saved = await self.client.post(_V2, json=self.payload(1)[0])
        self.assertEqual(saved.status_code, 200, saved.text)
        after_commit = await self.client.post(_V2, json=request)
        self.assertEqual(after_commit.status_code, 200, after_commit.text)
        self.assertIsNone(after_commit.json()["receipt"])
        self.assertFalse(after_commit.json()["can_resample"])

    async def test_one_full_d_queue_leaves_other_peer_and_durable_watermark_intact(self):
        entered, release = self.park()
        try:
            first = await self.client.post(_V2, json=self.payload(1)[0])
            self.assertEqual(first.status_code, 200, first.text)
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            for sequence in range(2, 9):
                admitted = await self.client.post(_V2, json=self.payload(sequence)[0])
                self.assertEqual(admitted.status_code, 200, admitted.text)
            payload, _ = self.payload(9)
            full = await self.client.post(_V2, json=payload)
            self.assertEqual(full.status_code, 429)
            self.assertEqual(full.json()["error"]["code"], "counter_admission_timeout")
            legacy = await self.client.post(_V1, json=self.payload(1, legacy=True)[0])
            self.assertEqual(legacy.status_code, 200, legacy.text)
            with write_workspace(self.database) as connection:
                saved = connection.execute(
                    "SELECT committed_through_seq FROM endpoint_counter_checkpoint WHERE endpoint_id = ?",
                    (self.peer.endpoint_id,),
                ).fetchone()[0]
                self.assertEqual(saved, 8)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_deferred_counter_job").fetchone()[0], 8)
        finally:
            release.set()
        for _ in range(100):
            if (await self.receipt(first.json()["selector"]))["d_state"]["status"] != "pending":
                break
            await asyncio.sleep(0.02)
        retried = await self.client.post(_V2, json=payload)
        self.assertEqual(retried.status_code, 200, retried.text)
        self.assertFalse(retried.json()["duplicated"])
