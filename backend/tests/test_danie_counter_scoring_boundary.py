"""
[INPUT]: An authenticated private client, a disposable leased workspace, signed counters, and a sealed laboratory artifact.
[OUTPUT]: Verifies unlocked D computation, locked input rechecks, and commit-bound v1 receipts.
[POS]: Regresses built-in and custom D scoring through the signed admission route.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import asyncio
from base64 import b64encode
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
from time import time_ns
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from httpx import ASGITransport, AsyncClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_runtime import counter_broker, counter_scoring
from app.local_runtime.danie_runtime.model_activation import LaboratoryCohort, ModelActivation
from app.local_runtime.danie_runtime.reference import load_reference
from app.local_runtime.workspace import write_workspace
from app.main import _create_desktop_app
from ml_engine.adaptive_network.bundle import export_bundle, load_bundle
from ml_engine.adaptive_network.contract import contract_sha256
from ml_engine.adaptive_network.features import counter_mapping, dump_counter, parse_counter_document
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _register

_PATH = "/desktop/v1/danie/counters"


class CounterScoringBoundaryTests(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="danie-score-workspace-"))).resolve()
        session = BrokerSession(generation=17, token="d1" * 32)
        app = _create_desktop_app(session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)))
        await self.enterAsyncContext(app.router.lifespan_context(app))
        self.runtime = app.state.danie_runtime
        self.database = app.state.workspace_database
        self.client = await self.enterAsyncContext(AsyncClient(
            transport=ASGITransport(app=app, client=("127.0.0.1", 40000)), base_url="http://127.0.0.1",
            headers={"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "17"},
        ))
        self.signer = ec.generate_private_key(ec.SECP256R1())
        self.started = time_ns() // 1_000_000 - 10_000
        with write_workspace(self.database) as connection:
            self.peer = _register(connection, self.runtime.principal, self.signer, self.started)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(connection, self.peer.endpoint_id, action, os_permission="granted",
                                       source_state="counter_only", now_ms=self.started)
        reply = await self.client.post(_PATH, json={"operation": "challenge", "endpoint_id": self.peer.endpoint_id})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.challenge = reply.json()

    def payload(self, sequence):
        challenge = self.challenge
        start = self.started + (sequence - 1) * 2_000
        frame, _ = frame_for(
            endpoint_id=self.peer.endpoint_id, signer=self.signer, fingerprint=self.peer.fingerprint,
            sequence=sequence, counts=(10, 10, 1000, 1000), start_ms=start, end_ms=start + 2_000,
            nonce=bytes.fromhex(challenge["nonce"]), issued=challenge["issued_at_ms"],
            expires=challenge["expires_at_ms"], principal=self.runtime.principal,
        )
        return {"operation": "submit", "session_id": challenge["session_id"], "frame": b64encode(frame).decode("ascii")}

    def park_evaluator(self):
        entered, release = Event(), Event()
        self.addCleanup(release.set)
        reference_counts = []
        evaluate = counter_scoring.evaluate

        def park(*args, **kwargs):
            decision, cursor = evaluate(*args, **kwargs)
            reference_counts.append(decision.reference_sample_count)
            if not entered.is_set():
                entered.set()
                if not release.wait(3):
                    raise AssertionError("fixture did not release D scoring")
            return decision, cursor

        self.enterContext(patch.object(counter_scoring, "evaluate", side_effect=park))
        return entered, release, reference_counts

    def activate_custom_artifact(self):
        memory = ReferenceMemory()
        for index in range(memory.config.min_reference):
            observation = parse_counter_document(dump_counter(counter_mapping(
                endpoint_id=self.peer.endpoint_id, evidence_id=f"{index + 1:064x}", sequence=index + 1,
                interval_start_ms=self.started - 500_000 + index * 2_000, duration_ms=2_000,
                credential_revision=self.peer.fingerprint.hex(), scope_revision=counter_scoring.POLICY,
                rx_bytes=1000, tx_bytes=1000, rx_packets=10, tx_packets=10,
            )))
            self.assertEqual(memory.admit(observation, approved=True).status, "admitted")
        raw = export_bundle(memory)
        bundle = load_bundle(raw)
        cohort = []
        for index in range(40):
            at = self.started - 110_000 + index * 2_000
            cohort.append((replace(
                bundle.observations[-1], evidence_id=f"{index + 1000:064x}", sequence=index + 1000,
                interval_start_ms=at, interval_end_ms=at + 1_000, available_at_ms=at + 1_000,
            ), "event" if index >= 35 else "benign"))
        activation = ModelActivation(LaboratoryCohort(tuple(cohort[:30]), tuple(cohort[30:])))
        with write_workspace(self.database) as connection:
            # Fix only the lab metrics. Staging still supplies the exact artifact and mints its normal seal.
            with patch("app.local_runtime.danie_runtime.model_activation._evaluate", return_value={
                "accepted": True, "evaluator": "danie-independent-lab-v1", "candidate_digest": bundle.digest,
            }):
                digest = activation.stage(connection, self.runtime, raw, self.started)
            offer = activation.prepare(connection, self.runtime, "activate", digest, self.started)
            receipt = activation.commit(connection, self.runtime, offer["approval_id"], self.started)
            self.assertEqual(receipt["active_digest"], bundle.digest)
        return activation, bundle

    async def test_custom_score_releases_the_writer_and_replays_its_exact_receipt(self):
        _, bundle = self.activate_custom_artifact()
        entered, release, reference_counts = self.park_evaluator()
        payload = self.payload(1)
        pending = asyncio.create_task(self.client.post(_PATH, json=payload))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                other = _register(
                    connection, self.runtime.principal, ec.generate_private_key(ec.SECP256R1()), self.started,
                )
                self.assertNotEqual(other.endpoint_id, self.peer.endpoint_id)
                self.assertIsNone(connection.execute("SELECT 1 FROM danie_ecrnd_decision").fetchone())
            self.assertFalse(pending.done())
        finally:
            release.set()
        response = await pending
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(reference_counts, [bundle.reference_count])
        self.assertFalse(response.json()["duplicated"])
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute(
                "SELECT model_digest, status, score_milli FROM danie_ecrnd_decision WHERE evidence_id = ?",
                (response.json()["evidence_id"],),
            ).fetchone(), (bundle.digest, "normal_score", 0))
        retry = await self.client.post(_PATH, json=payload)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertEqual(retry.json(), {**response.json(), "duplicated": True})
        self.assertEqual(reference_counts, [bundle.reference_count])

    async def test_custom_score_is_recomputed_when_the_model_pointer_changes(self):
        activation, bundle = self.activate_custom_artifact()
        entered, release, reference_counts = self.park_evaluator()
        pending = asyncio.create_task(self.client.post(_PATH, json=self.payload(1)))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                offer = activation.prepare(connection, self.runtime, "rollback", None, self.started)
                rollback = activation.commit(connection, self.runtime, offer["approval_id"], self.started)
                self.assertEqual(rollback["active_digest"], contract_sha256())
        finally:
            release.set()
        response = await pending
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(reference_counts, [bundle.reference_count, 0])
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT model_digest FROM danie_ecrnd_decision").fetchall(),
                             [(contract_sha256(),)])

    async def test_custom_score_is_recomputed_when_the_policy_predecessor_changes(self):
        _, bundle = self.activate_custom_artifact()
        first = await self.client.post(_PATH, json=self.payload(1))
        self.assertEqual(first.status_code, 200, first.text)
        entered, release, reference_counts = self.park_evaluator()
        pending = asyncio.create_task(self.client.post(_PATH, json=self.payload(2)))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                self.assertEqual(connection.execute(
                    "UPDATE danie_ecrnd_cursor SET recent_json = '[true]' WHERE endpoint_id = ?",
                    (self.peer.endpoint_id,),
                ).rowcount, 1)
        finally:
            release.set()
        response = await pending
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(reference_counts, [bundle.reference_count, bundle.reference_count])
        with write_workspace(self.database) as connection:
            self.assertEqual(json.loads(connection.execute(
                "SELECT recent_json FROM danie_ecrnd_cursor WHERE endpoint_id = ?", (self.peer.endpoint_id,),
            ).fetchone()[0]), [True, False])

    async def test_changed_artifact_bytes_block_custom_score_publication(self):
        _, bundle = self.activate_custom_artifact()
        await self.check_custom_artifact_mutation(
            "UPDATE danie_model_bundle SET canonical_json = '{}' WHERE digest = ?",
            (bundle.digest,), "invalid_model_artifact",
        )

    async def test_removed_evaluation_seal_blocks_custom_score_publication(self):
        _, bundle = self.activate_custom_artifact()
        await self.check_custom_artifact_mutation(
            "DELETE FROM danie_evaluation_seal WHERE workspace_id = ? AND candidate_digest = ? AND accepted = 1",
            (self.runtime.principal.workspace_id, bundle.digest), "model_artifact_unavailable",
        )

    async def check_custom_artifact_mutation(self, statement, parameters, code):
        entered, release, _ = self.park_evaluator()
        pending = asyncio.create_task(self.client.post(_PATH, json=self.payload(1)))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                self.assertEqual(connection.execute(statement, parameters).rowcount, 1)
        finally:
            release.set()
        response = await pending
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(response.json()["error"]["code"], code)
        self.assert_no_counter()

    async def test_reference_write_completes_during_scoring_and_stale_result_is_recomputed(self):
        first = await self.client.post(_PATH, json=self.payload(1))
        self.assertEqual(first.status_code, 200, first.text)
        entered, release, reference_counts = self.park_evaluator()
        payload = self.payload(2)
        pending = asyncio.create_task(self.client.post(_PATH, json=payload))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                self.assertEqual(connection.execute("SELECT sequence FROM danie_ecrnd_decision").fetchall(), [(1,)])
                self.assertEqual(self.runtime.approve_reference(connection, self.peer.endpoint_id, 1), 1)
            self.assertFalse(pending.done())
        finally:
            release.set()
        response = await pending
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(reference_counts, [0, 1])
        self.assertEqual(response.json()["sequence"], 2)
        retry = await self.client.post(_PATH, json=payload)
        self.assertEqual(retry.json(), {**response.json(), "duplicated": True})
        self.assertEqual(reference_counts, [0, 1])
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT sequence FROM danie_ecrnd_decision ORDER BY sequence").fetchall(),
                             [(1,), (2,)])

    async def test_persisted_reference_history_can_exceed_working_memory(self):
        config = MemoryConfig(min_reference=2, max_reference=2)
        self.runtime.memory = ReferenceMemory(config)
        approved_ids = []
        for sequence in (1, 2, 3):
            result = await self.client.post(_PATH, json=self.payload(sequence))
            self.assertEqual(result.status_code, 200, result.text)
            approved_ids.append(result.json()["evidence_id"])
            with write_workspace(self.database) as connection:
                self.assertEqual(self.runtime.approve_reference(connection, self.peer.endpoint_id, sequence), 1)
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_behaviour_sample").fetchone(), (3,))
            expected_memory = load_reference(
                connection, self.runtime.principal.workspace_id, config,
                endpoint_id=self.peer.endpoint_id, credential_revision=self.peer.fingerprint.hex(),
            )

        evaluate = counter_scoring.evaluate
        with patch.object(counter_scoring, "evaluate", wraps=evaluate) as scorer:
            accepted = await self.client.post(_PATH, json=self.payload(4))
        self.assertEqual(accepted.status_code, 200, accepted.text)
        scorer.assert_called_once()
        observation, memory, cursor = scorer.call_args.args
        self.assertEqual(memory.state_token(), expected_memory.state_token())
        self.assertEqual(memory.evidence_ids(observation.context), tuple(approved_ids[-2:]))
        expected, _ = evaluate(observation, expected_memory, cursor, **scorer.call_args.kwargs)
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute(
                "SELECT status, score_milli FROM danie_ecrnd_decision WHERE evidence_id = ?",
                (accepted.json()["evidence_id"],),
            ).fetchone(), (expected.status, round(expected.score * 1000)))

    async def test_repeated_reference_changes_apply_backpressure_without_publishing(self):
        for sequence in (1, 2):
            result = await self.client.post(_PATH, json=self.payload(sequence))
            self.assertEqual(result.status_code, 200, result.text)
        evaluate = counter_scoring.evaluate
        attempts = []

        def update_reference(*args, **kwargs):
            scored = evaluate(*args, **kwargs)
            attempts.append(scored[0].reference_sample_count)
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                self.assertEqual(self.runtime.approve_reference(connection, self.peer.endpoint_id, len(attempts)), 1)
            return scored

        pending = self.payload(3)
        with patch.object(counter_scoring, "evaluate", side_effect=update_reference):
            busy = await self.client.post(_PATH, json=pending)
        self.assertEqual(busy.status_code, 429, busy.text)
        self.assertEqual(busy.json()["error"]["code"], "counter_admission_timeout")
        self.assertEqual(attempts, [0, 1])
        with write_workspace(self.database) as connection:
            self.assertEqual(connection.execute("SELECT committed_through_seq FROM endpoint_counter_checkpoint").fetchone(), (2,))
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone(), (2,))
        retry = await self.client.post(_PATH, json=pending)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertFalse(retry.json()["duplicated"])

    async def test_pause_while_d_computes_fences_publication(self):
        entered, release, _ = self.park_evaluator()
        pending = asyncio.create_task(self.client.post(_PATH, json=self.payload(1)))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            with write_workspace(self.database) as connection:
                connection.execute("PRAGMA busy_timeout = 100")
                self.runtime.authorize(connection, self.peer.endpoint_id, "pause", os_permission="granted",
                                       source_state="counter_only", now_ms=time_ns() // 1_000_000)
        finally:
            release.set()
        response = await pending
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()["error"]["code"], "monitoring_not_authorized")
        self.assert_no_counter()

    async def test_challenge_expiry_while_d_computes_fences_publication(self):
        entered, release, _ = self.park_evaluator()
        now = time_ns()
        with patch.object(counter_broker, "time_ns", side_effect=lambda: now):
            pending = asyncio.create_task(self.client.post(_PATH, json=self.payload(1)))
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                now = self.challenge["expires_at_ms"] * 1_000_000
            finally:
                release.set()
            response = await pending
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(response.json()["error"]["code"], "counter_session_expired")
        self.assert_no_counter()

    async def test_failed_atomic_publication_preserves_original_exact_retry(self):
        payload = self.payload(1)
        persist = self.runtime._persist_decision

        def interrupt(*args):
            persist(*args)
            raise sqlite3.OperationalError("injected decision storage failure")

        with patch.object(self.runtime, "_persist_decision", side_effect=interrupt):
            rejected = await self.client.post(_PATH, json=payload)
        self.assertEqual(rejected.status_code, 503, rejected.text)
        self.assertEqual(rejected.json()["error"]["code"], "workspace_unavailable")
        self.assert_no_counter()
        committed = await self.client.post(_PATH, json=payload)
        self.assertEqual(committed.status_code, 200, committed.text)
        self.assertFalse(committed.json()["duplicated"])
        retry = await self.client.post(_PATH, json=payload)
        self.assertEqual(retry.json(), {**committed.json(), "duplicated": True})

    def assert_no_counter(self):
        with write_workspace(self.database) as connection:
            self.assertIsNone(connection.execute("SELECT 1 FROM endpoint_counter_checkpoint").fetchone())
            self.assertIsNone(connection.execute("SELECT 1 FROM danie_authorized_counter").fetchone())
            self.assertIsNone(connection.execute("SELECT 1 FROM danie_ecrnd_decision").fetchone())
