"""
[INPUT]: Disposable desktop workspaces, an authenticated private HTTP client, and enrolled P-256 signers.
[OUTPUT]: Exercises bounded admission, cancellation, and receipt recovery after forecast storage failure.
[POS]: Runs the production broker and SQLite receipt path without a live collector.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import asyncio
import sqlite3
from base64 import b64encode
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, get_ident
from time import time_ns
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from httpx import ASGITransport, AsyncClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_runtime import counter_admission, counter_broker
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock
from app.local_runtime.workspace import write_workspace
from app.main import _create_desktop_app
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _register

_PATH = "/desktop/v1/danie/counters"
_URL = "http://127.0.0.1"
_COLLECTION = "fe" * 16


class CounterAdmissionQueueTests(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishti-counter-queue-"))
        root = Path(directory).resolve()
        self.session = BrokerSession(generation=17, token="e2" * 32)
        self.app = _create_desktop_app(self.session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)))
        await self.enterAsyncContext(self.app.router.lifespan_context(self.app))
        self.runtime = self.app.state.danie_runtime
        self.database = self.app.state.workspace_database
        self.headers = {"Authorization": f"Bearer {self.session.token}", "X-Drishti-Generation": "17"}
        self.client = await self.enterAsyncContext(AsyncClient(
            transport=ASGITransport(app=self.app, client=("127.0.0.1", 40000)), base_url=_URL,
        ))

    async def signed_report(self, *, with_clock=False):
        signer = ec.generate_private_key(ec.SECP256R1())
        started = time_ns() // 1_000_000 - 3000
        with write_workspace(self.database) as connection:
            peer = _register(connection, self.runtime.principal, signer, started)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(connection, peer.endpoint_id, action, os_permission="granted",
                                       source_state="counter_only", now_ms=started)
        action = "clock_challenge" if with_clock else "challenge"
        reply = await self.client.post(_PATH, json={"operation": action, "endpoint_id": peer.endpoint_id},
                                       headers=self.headers)
        self.assertEqual(reply.status_code, 200, reply.text)
        context = reply.json()
        raw, _ = frame_for(
            endpoint_id=peer.endpoint_id, signer=signer, fingerprint=peer.fingerprint, sequence=1,
            counts=(10, 10, 1000, 1000), start_ms=started, end_ms=started + 2000,
            nonce=bytes.fromhex(context["nonce"]), issued=context["issued_at_ms"],
            expires=context["expires_at_ms"], principal=self.runtime.principal,
        )
        payload = {"operation": "submit", "session_id": context["session_id"],
                   "frame": b64encode(raw).decode("ascii")}
        if with_clock:
            probe = self.runtime.counter_clocks.probes[context["session_id"]]
            endpoint_ms = started + 2000
            transcript = probe.transcript(endpoint_ms, 2000, _COLLECTION)
            payload["clock"] = {"nonce": probe.nonce.hex(), "endpoint_ms": endpoint_ms, "elapsed_ms": 2000,
                                "collection_session_id": _COLLECTION,
                                "signature": signer.sign(transcript, ec.ECDSA(hashes.SHA256())).hex()}
        return peer.endpoint_id, payload

    async def send(self, payload):
        return await self.client.post(_PATH, json=payload, headers=self.headers)

    def block_first_writer(self, watched):
        entered, release = Event(), Event()
        self.addCleanup(release.set)
        selections = []
        real_submit = counter_broker.submit
        real_admit = self.runtime.counter_admission.run

        def submit(connection, runtime, session_id, *args, **kwargs):
            selections.append(session_id)
            if not entered.is_set():
                entered.set()
                if not release.wait(3):
                    raise AssertionError("SQLite fixture did not release the active worker")
            return real_submit(connection, runtime, session_id, *args, **kwargs)

        async def admit(endpoint_id, work):
            if endpoint_id in watched:
                watched[endpoint_id].set()
            return await real_admit(endpoint_id, work)

        self.enterContext(patch.object(counter_broker, "submit", side_effect=submit))
        self.enterContext(patch.object(self.runtime.counter_admission, "run", side_effect=admit))
        return entered, release, selections

    async def wait_for_writer(self, event):
        self.assertTrue(await asyncio.to_thread(event.wait, 2), "fixture writer did not start")

    async def test_authenticated_routes_dispatch_four_endpoints_in_order_and_replay_exact_ack(self):
        peers = [await self.signed_report() for _ in range(5)]
        waiting = {endpoint: asyncio.Event() for endpoint, _ in peers}
        entered, release, selections = self.block_first_writer(waiting)
        self.enterContext(patch.object(counter_admission, "_QUEUE_WAIT_SECONDS", 1))
        reports = [payload for _, payload in peers]
        unauthenticated = await self.client.post(_PATH, json=reports[0])
        self.assertEqual(unauthenticated.status_code, 401)
        self.assertFalse(waiting[peers[0][0]].is_set())
        jobs = []
        try:
            for endpoint, report in peers[:4]:
                jobs.append(asyncio.create_task(self.send(report)))
                await asyncio.wait_for(waiting[endpoint].wait(), 1)
                if len(jobs) == 1:
                    await self.wait_for_writer(entered)
            for rejected in (reports[0], reports[4]):
                reply = await self.send(rejected)
                self.assertEqual(reply.status_code, 429, reply.text)
                self.assertEqual(reply.json()["error"]["code"], "counter_admission_busy")
        finally:
            release.set()
            replies = await asyncio.gather(*jobs)
        self.assertEqual(selections, [report["session_id"] for report in reports[:4]])
        self.assertTrue(all(reply.status_code == 200 for reply in replies), [reply.text for reply in replies])
        receipt = replies[0].json()
        retry = await self.send(reports[0])
        self.assertEqual(retry.json(), {**receipt, "duplicated": True})
        later = await self.send(reports[4])
        self.assertEqual(later.status_code, 200, later.text)

    async def test_timed_out_and_cancelled_waiters_do_not_write_and_an_active_lost_reply_keeps_its_slot(self):
        (_, first), (second_endpoint, second), (third_endpoint, third) = [
            await self.signed_report() for _ in range(3)
        ]
        waiting = {second_endpoint: asyncio.Event(), third_endpoint: asyncio.Event()}
        entered, release, selections = self.block_first_writer(waiting)
        self.enterContext(patch.object(counter_admission, "_QUEUE_WAIT_SECONDS", 0.05))
        active = asyncio.create_task(self.send(first))
        try:
            await self.wait_for_writer(entered)
            cancelled = asyncio.create_task(self.send(second))
            await asyncio.wait_for(waiting[second_endpoint].wait(), 1)
            cancelled.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await cancelled

            expired = await self.send(third)
            self.assertEqual(expired.status_code, 429, expired.text)
            self.assertEqual(expired.json()["error"]["code"], "counter_admission_timeout")

            active.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await active
            overlapping = await self.send(first)
            self.assertEqual(overlapping.status_code, 429, overlapping.text)
            self.assertEqual(selections, [first["session_id"]])
        finally:
            release.set()
        reply = await self.send(second)
        self.assertEqual(reply.status_code, 200, reply.text)
        retry = await self.send(first)
        self.assertTrue(retry.json()["duplicated"], retry.text)
        self.assertEqual(selections, [first["session_id"], second["session_id"], first["session_id"]])

    async def test_http_disconnect_retires_waiting_submission_before_the_writer_is_released(self):
        _, first = await self.signed_report()
        endpoint, second = await self.signed_report()
        waiting = {endpoint: asyncio.Event()}
        entered, release, selections = self.block_first_writer(waiting)
        disconnected = asyncio.Event()

        async def disconnected_request(scope, receive, send):
            complete = False

            async def receive_then_disconnect():
                nonlocal complete
                if complete:
                    await disconnected.wait()
                    return {"type": "http.disconnect"}
                message = await receive()
                complete = message["type"] == "http.request" and not message.get("more_body", False)
                return message

            await self.app(scope, receive_then_disconnect, send)

        self.enterContext(patch.object(counter_admission, "_QUEUE_WAIT_SECONDS", 1))
        first_job = asyncio.create_task(self.send(first))
        try:
            await self.wait_for_writer(entered)
            async with AsyncClient(transport=ASGITransport(app=disconnected_request, client=("127.0.0.1", 40000)),
                                   base_url=_URL) as client:
                peer = asyncio.create_task(client.post(_PATH, json=second, headers=self.headers))
                await asyncio.wait_for(waiting[endpoint].wait(), 1)
                disconnected.set()
                result = await asyncio.wait_for(peer, 1)
                self.assertEqual(result.status_code, 499)
                self.assertEqual(result.json()["error"]["code"], "counter_client_disconnected")
                self.assertEqual(selections, [first["session_id"]])
        finally:
            disconnected.set()
            release.set()
            self.assertEqual((await first_job).status_code, 200)
        self.assertEqual(selections, [first["session_id"]])
        committed = await self.send(second)
        self.assertEqual(committed.status_code, 200, committed.text)
        self.assertFalse(committed.json()["duplicated"])

    async def test_queued_signed_clock_uses_authenticated_ingress_and_fresh_commit_time(self):
        _, first = await self.signed_report()
        endpoint, clocked = await self.signed_report(with_clock=True)
        probe = self.runtime.counter_clocks.probes[clocked["session_id"]]
        ingress = BrokerClock(probe.sent.utc_ms + 4, probe.sent.monotonic_ns + 4_000_000)
        dispatch = BrokerClock(probe.sent.utc_ms + 704, probe.sent.monotonic_ns + 704_000_000)
        loop_thread = get_ident()
        waiting = {endpoint: asyncio.Event()}
        entered, release, _ = self.block_first_writer(waiting)
        jobs = []
        with (
            patch.object(BrokerClock, "read", side_effect=lambda: ingress if get_ident() == loop_thread else dispatch),
            patch("app.local_runtime.danie_runtime.routes.time_ns", return_value=dispatch.utc_ms * 1_000_000),
        ):
            try:
                jobs.append(asyncio.create_task(self.send(first)))
                await self.wait_for_writer(entered)
                jobs.append(asyncio.create_task(self.send(clocked)))
                await asyncio.wait_for(waiting[endpoint].wait(), 1)
            finally:
                release.set()
                replies = await asyncio.gather(*jobs)
        self.assertTrue(all(reply.status_code == 200 for reply in replies), [reply.text for reply in replies])
        with write_workspace(self.database) as connection:
            evidence = connection.execute("SELECT available_at_ms FROM danie_evidence WHERE commit_evidence_id = ?",
                                          (replies[1].json()["evidence_id"],)).fetchone()
        self.assertEqual(evidence, (dispatch.utc_ms,))
        _, observation = self.runtime.counter_clocks.observations[(probe.counter.authorization_id, _COLLECTION)]
        self.assertEqual(observation.received, ingress)

    async def test_forecast_sqlite_failure_does_not_erase_committed_counter_receipt(self):
        endpoint, payload = await self.signed_report(with_clock=True)
        real_advance = counter_broker.advance
        denied = []

        def fail_forecast_read(action, table, _column, _database, _trigger):
            if action == sqlite3.SQLITE_READ and table == "danie_counter_timing":
                denied.append(table)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        def advance(connection, runtime, evidence_id):
            self.assertFalse(connection.in_transaction)
            self.assertIsNotNone(connection.execute(
                "SELECT 1 FROM danie_ecrnd_decision WHERE evidence_id = ?", (evidence_id,),
            ).fetchone())
            connection.set_authorizer(fail_forecast_read)
            try:
                real_advance(connection, runtime, evidence_id)
            finally:
                connection.set_authorizer(None)

        with patch.object(counter_broker, "advance", side_effect=advance):
            accepted = await self.send(payload)
            retry = await self.send(payload)
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.assertEqual(retry.status_code, 200, retry.text)
        receipt = accepted.json()
        self.assertFalse(receipt["duplicated"])
        self.assertEqual(retry.json(), {**receipt, "duplicated": True})
        self.assertEqual(len(denied), 2)
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT evidence_id FROM danie_authorized_counter").fetchall(),
                             [(receipt["evidence_id"],)])
            self.assertEqual(connection.execute("SELECT evidence_id FROM danie_ecrnd_decision").fetchall(),
                             [(receipt["evidence_id"],)])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_counter_forecast").fetchone(), (0,))
        shadow = await self.client.post("/desktop/v1/danie/prediction", headers=self.headers,
                                        json={"operation": "counter_shadow", "endpoint_id": endpoint})
        self.assertEqual(shadow.status_code, 200, shadow.text)
        self.assertEqual(shadow.json()["state"], "unavailable")
        self.assertEqual(shadow.json()["reason"], "no_eligible_forecast")
        self.assertEqual(shadow.json()["records"], [])
        _, next_payload = await self.signed_report()
        next_receipt = await self.send(next_payload)
        self.assertEqual(next_receipt.status_code, 200, next_receipt.text)
        self.assertFalse(next_receipt.json()["duplicated"])

    async def test_runtime_retirement_fences_active_and_queued_signed_observations(self):
        _, first = await self.signed_report()
        endpoint, second = await self.signed_report()
        waiting = {endpoint: asyncio.Event()}
        entered, release, selections = self.block_first_writer(waiting)
        jobs = []
        try:
            jobs.append(asyncio.create_task(self.send(first)))
            await self.wait_for_writer(entered)
            jobs.append(asyncio.create_task(self.send(second)))
            await asyncio.wait_for(waiting[endpoint].wait(), 1)
            with write_workspace(self.database) as connection:
                self.runtime.retire(connection)
        finally:
            release.set()
            replies = await asyncio.gather(*jobs)
        self.assertEqual([reply.status_code for reply in replies], [503, 503])
        self.assertEqual(selections, [first["session_id"]])
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone(), (0,))

    async def test_dispatch_rejects_a_challenge_that_expired_in_the_queue(self):
        _, first = await self.signed_report()
        endpoint, second = await self.signed_report()
        before = BrokerClock.read().utc_ms
        second_context = self.runtime.counter_challenges.get(second["session_id"], before)
        dispatch_times = [before, second_context.challenge.expires_at_ms]
        waiting = {endpoint: asyncio.Event()}
        entered, release, _ = self.block_first_writer(waiting)
        jobs = []
        with patch("app.local_runtime.danie_runtime.routes.time_ns",
                   side_effect=lambda: dispatch_times.pop(0) * 1_000_000):
            try:
                jobs.append(asyncio.create_task(self.send(first)))
                await self.wait_for_writer(entered)
                jobs.append(asyncio.create_task(self.send(second)))
                await asyncio.wait_for(waiting[endpoint].wait(), 1)
            finally:
                release.set()
                replies = await asyncio.gather(*jobs)
        self.assertEqual([reply.status_code for reply in replies], [200, 400])
        self.assertEqual(replies[1].json()["error"]["code"], "counter_session_expired")
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone(), (1,))
