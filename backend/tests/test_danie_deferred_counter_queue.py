"""
[INPUT]: A disposable migrated workspace with active DANIE leases, authorized intervals, and retained evidence.
[OUTPUT]: Checks exact durable pending receipts, ordered completion, bounds, and retention cascades.
[POS]: Exercises the dormant queue store and current D scorer without registering another admission route.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from app.local_runtime.danie_evidence.schema import DanieEvidenceError, immediate
from app.local_runtime.danie_runtime import counter_scoring, deferred_counter_queue as queue, monitoring_renewal
from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.danie_runtime.errors import DanieRuntimeError
from app.local_runtime.danie_runtime.reference import read_scoring_reference
from app.local_runtime.endpoint_counter_store import EndpointCounterReport, persist_endpoint_counter_report
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import CURRENT_SCHEMA_VERSION, migrate
from ml_engine.adaptive_network.contract import FIXTURE_POLICY_NAME, contract_sha256
from tests.test_danie_endpoint_flow import _register

_ORIGIN = 1_800_000_000_000


def _digest(value):
    return sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")).hexdigest()


class DeferredCounterQueueTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="danie-deferred-queue-")))
        self.path = root / "workspace.sqlite3"
        self.connection = self.open_database()
        self.assertEqual(migrate(self.connection), CURRENT_SCHEMA_VERSION)
        with immediate(self.connection, None):
            self.principal = initialize_principal(self.connection)
        self.runtime = DanieRuntime(self.principal, 17)
        self.runtime.attach(self.connection)
        self.signers = {}
        self.peer, self.period, self.session = self.register()

    def open_database(self):
        connection = self.enterContext(closing(sqlite3.connect(self.path, isolation_level=None)))
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def register(self):
        signer = ec.generate_private_key(ec.SECP256R1())
        peer = _register(self.connection, self.principal, signer, _ORIGIN)
        for action in ("authorize_host", "authorize_endpoint"):
            state = self.runtime.authorize(self.connection, peer.endpoint_id, action, os_permission="granted",
                                           source_state="counter_only", now_ms=_ORIGIN)
        self.signers[peer.endpoint_id] = signer
        with immediate(self.connection, self.runtime.lease):
            queue.bind_deferred_consent(self.connection, state["authorization_id"],
                                        expires_at_ms=_ORIGIN + 30 * 60 * 1_000, now_ms=_ORIGIN)
        return peer, state["authorization_id"], str(uuid4())

    def store_inputs(self, sequence, *, source=None, lease_id=None, observation_offset=0):
        peer, period, session = source or (self.peer, self.period, self.session)
        start = _ORIGIN + observation_offset + (sequence - 1) * 2_000
        report = EndpointCounterReport(peer.endpoint_id, peer.fingerprint, sequence,
                                       start, start + 2_000, 10, 10, 1000, 1000)
        digest = sha256(peer.fingerprint + sequence.to_bytes(8, "big")).digest()
        submission = counter_scoring.CounterSubmission(
            report, digest, period, session, report.end_ms, None, lease_id, None, None, None,
        )
        counter_scoring._require_admission(self.connection, self.runtime, self.runtime.lease, submission)
        queue.claim_counter_protocol(self.connection, period, version=2, sequence=sequence)
        replay, inserted = persist_endpoint_counter_report(
            self.connection, self.principal, report, digest=digest, now_ms=submission.now_ms,
        )
        self.assertTrue(inserted)
        mapped = self.runtime._record_counter_evidence(self.connection, submission, replay)
        documents = read_scoring_reference(
            self.connection, self.principal.workspace_id, peer.endpoint_id, peer.fingerprint.hex(),
        )
        binding = queue.DeferredCounterBinding(
            mapped["commit_evidence_id"], period, session, self.runtime.generation, self.runtime.lease.generation,
            lease_id, replay, digest, contract_sha256(), 0, _digest(documents),
            _digest({"config": asdict(self.runtime.memory.config), "policy": FIXTURE_POLICY_NAME}),
        )
        return binding, submission, mapped

    def admit(self, sequence, **kwargs):
        with immediate(self.connection, self.runtime.lease):
            binding, submission, mapped = self.store_inputs(sequence, **kwargs)
            job = queue.persist_deferred_counter(
                self.connection, self.principal, self.runtime.lease, binding, now_ms=submission.now_ms,
            )
        return job, submission, mapped

    def heads(self):
        self.connection.execute("BEGIN")
        try:
            return queue.pending_deferred_counter_heads(self.connection, self.principal, self.runtime.lease)
        finally:
            self.connection.rollback()

    def record_counts(self):
        tables = ("endpoint_counter_intervals", "danie_evidence", "danie_authorized_counter", "danie_deferred_counter_job",
                  "danie_ecrnd_decision", "incidents", "notification_outbox")
        return tuple(self.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in tables)

    def test_pending_and_exact_retry_survive_reopen_without_score_or_payload_copy(self):
        original, submission, _ = self.admit(1)
        self.assertEqual(original.outcome, "pending")
        self.assertEqual((original.decision_id, original.finished_at_ms, original.unavailable_reason), (None, None, None))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)

        reopened = self.open_database()
        with immediate(reopened, self.runtime.lease):
            self.assertEqual(queue.read_deferred_counter(reopened, self.principal, self.runtime.lease,
                                                        original.binding.evidence_id), original)
            repeat = queue.persist_deferred_counter(reopened, self.principal, self.runtime.lease, original.binding,
                                                    now_ms=submission.now_ms + 60_000)
            self.assertEqual(repeat, original)
            for conflict in ({"reference_digest": "f" * 64}, {"configuration_digest": "f" * 64}, {"model_revision": 1}):
                with self.subTest(conflict=conflict), self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_conflict$"):
                    queue.persist_deferred_counter(reopened, self.principal, self.runtime.lease,
                                                   replace(original.binding, **conflict), now_ms=submission.now_ms)
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))

    def test_receipt_lookup_requires_exact_authenticated_credential_and_original_frame(self):
        job, _, _ = self.admit(1)
        selector = {"endpoint_id": self.peer.endpoint_id, "fingerprint": self.peer.fingerprint,
                    "authorization_id": self.period, "source_session_id": self.session,
                    "sequence": 1, "frame_digest": job.binding.frame_digest}
        with immediate(self.connection, self.runtime.lease):
            self.assertEqual(queue.select_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                                           **selector), job)
            for changed in ({"fingerprint": b"a" * 32}, {"source_session_id": str(uuid4())}, {"sequence": 2},
                            {"frame_digest": job.binding.replay_digest}, {"authorization_id": str(uuid4())}):
                with self.subTest(changed=changed):
                    self.assertIsNone(queue.select_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                                                    **(selector | changed)))
            with self.assertRaisesRegex(DanieRuntimeError, "^counter_protocol_mismatch$"):
                queue.claim_counter_protocol(self.connection, self.period, version=1, sequence=1)

    def test_concurrent_credentials_have_deterministic_independent_heads(self):
        candidate = self.register()
        first, _, _ = self.admit(1)
        second, submission, _ = self.admit(2)
        other, _, _ = self.admit(1, source=candidate)
        self.assertEqual(self.heads(), tuple(sorted((first, other), key=lambda job: job.endpoint_id)))
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_not_head$"):
            with immediate(self.connection, self.runtime.lease):
                queue.finish_deferred_counter(self.connection, self.principal, self.runtime.lease, second.binding,
                                              now_ms=submission.now_ms, unavailable_reason="predecessor_missing")
        self.assertEqual(self.heads(), tuple(sorted((first, other), key=lambda job: job.endpoint_id)))

    def test_only_real_decision_can_complete_and_terminal_receipt_retries_exactly(self):
        original, submission, mapped = self.admit(1)
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_decision_mismatch$"):
            with immediate(self.connection, self.runtime.lease):
                queue.finish_deferred_counter(self.connection, self.principal, self.runtime.lease, original.binding,
                                              now_ms=submission.now_ms, decision_id="a" * 64)

        with immediate(self.connection, self.runtime.lease):
            scored = counter_scoring._score_in_transaction(self.connection, self.runtime, mapped, submission)
            published = counter_scoring._publish(self.connection, self.runtime, scored, submission)
            self.assertEqual(published["status"], "warming")
            receipt = queue.finish_deferred_counter(
                self.connection, self.principal, self.runtime.lease, original.binding,
                now_ms=submission.now_ms, decision_id=published["decision_id"],
            )
        self.assertEqual((receipt.outcome, receipt.decision_id), ("decided", published["decision_id"]))
        self.assertEqual(self.heads(), ())
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 1, 0, 0))
        with immediate(self.connection, self.runtime.lease):
            retries = (
                queue.finish_deferred_counter(self.connection, self.principal, self.runtime.lease, original.binding,
                                              now_ms=submission.now_ms + 5, decision_id=published["decision_id"]),
                queue.persist_deferred_counter(self.connection, self.principal, self.runtime.lease, original.binding,
                                               now_ms=submission.now_ms + 5),
            )
            self.assertEqual(retries, (receipt, receipt))
            with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_conflict$"):
                queue.finish_deferred_counter(self.connection, self.principal, self.runtime.lease, original.binding,
                                              now_ms=submission.now_ms, unavailable_reason="reference_changed")

    def test_retired_epoch_cannot_publish_and_current_writer_can_record_unavailable(self):
        original, submission, mapped = self.admit(1)
        retired = self.runtime
        self.runtime = DanieRuntime(self.principal, retired.generation + 1)
        self.runtime.attach(self.connection)
        self.assertEqual(self.heads(), (original,))

        with self.assertRaisesRegex(DanieEvidenceError, "^lease_rejected$"):
            with immediate(self.connection, retired.lease):
                self.fail("Previous writer entered a transaction.")
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_authority_stale$"):
            with immediate(self.connection, self.runtime.lease):
                scored = counter_scoring._score_in_transaction(self.connection, self.runtime, mapped, submission)
                published = counter_scoring._publish(self.connection, self.runtime, scored, submission)
                queue.finish_deferred_counter(
                    self.connection, self.principal, self.runtime.lease, original.binding,
                    now_ms=submission.now_ms + 5, decision_id=published["decision_id"],
                )
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))

        with immediate(self.connection, self.runtime.lease):
            abandoned = queue.finish_deferred_counter(
                self.connection, self.principal, self.runtime.lease, original.binding,
                now_ms=submission.now_ms + 5, unavailable_reason="authority_changed",
            )
        self.assertEqual((abandoned.outcome, abandoned.decision_id, abandoned.unavailable_reason),
                         ("unavailable", None, "authority_changed"))
        self.assertEqual(self.heads(), ())
        with immediate(self.connection, self.runtime.lease):
            repeated = queue.finish_deferred_counter(
                self.connection, self.principal, self.runtime.lease, original.binding,
                now_ms=submission.now_ms + 10, unavailable_reason="authority_changed",
            )
        self.assertEqual(repeated, abandoned)

    def test_signed_monitoring_lease_expiry_fences_terminal_decision(self):
        offer = monitoring_renewal.run(self.connection, self.runtime, {
            "operation": "renewal_offer", "source": "counter", "endpoint_id": self.peer.endpoint_id,
            "authorization_id": self.period, "prior_lease_id": None, "approval_id": str(uuid4()),
            "absolute_deadline_ms": _ORIGIN + 180_000, "lease_ms": 60_000, "interface_index": 3,
            "local_addresses": ["192.0.2.7"], "host_address": "127.0.0.1",
        }, _ORIGIN + 10)
        policy = monitoring_renewal.Policy.read(self.connection, self.runtime, self.period)
        row = self.connection.execute(
            f"SELECT {monitoring_renewal._LEASE_COLUMNS} FROM danie_monitor_lease WHERE offer_id = ?",
            (offer["offer_id"],),
        ).fetchone()
        pending_lease = monitoring_renewal.Lease(*row)
        signer = self.signers[self.peer.endpoint_id]
        signature = signer.sign(pending_lease.transcript(self.principal, policy), ec.ECDSA(hashes.SHA256())).hex()
        lease = monitoring_renewal.run(self.connection, self.runtime, {
            "operation": "renewal_commit", "offer_id": offer["offer_id"], "signature": signature,
        }, _ORIGIN + 20)
        original, submission, mapped = self.admit(1, lease_id=lease["lease_id"], observation_offset=100)
        deadline = lease["lease_expires_at_ms"]
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_authority_stale$"):
            with immediate(self.connection, self.runtime.lease):
                scored = counter_scoring._score_in_transaction(self.connection, self.runtime, mapped, submission)
                published = counter_scoring._publish(self.connection, self.runtime, scored, submission)
                queue.finish_deferred_counter(
                    self.connection, self.principal, self.runtime.lease, original.binding,
                    now_ms=deadline, decision_id=published["decision_id"],
                )
        self.assertEqual(self.heads(), (original,))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))
        with immediate(self.connection, self.runtime.lease):
            receipt = queue.finish_deferred_counter(
                self.connection, self.principal, self.runtime.lease, original.binding,
                now_ms=deadline, unavailable_reason="authority_changed",
            )
        self.assertEqual((receipt.outcome, receipt.decision_id), ("unavailable", None))

    def test_native_consent_expiry_fences_terminal_decision_before_the_grant_is_retired(self):
        original, submission, mapped = self.admit(1)
        deadline = _ORIGIN + 30 * 60 * 1_000
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_authority_stale$"):
            with immediate(self.connection, self.runtime.lease):
                scored = counter_scoring._score_in_transaction(self.connection, self.runtime, mapped, submission)
                published = counter_scoring._publish(self.connection, self.runtime, scored, submission)
                queue.finish_deferred_counter(
                    self.connection, self.principal, self.runtime.lease, original.binding,
                    now_ms=deadline, decision_id=published["decision_id"],
                )
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))
        self.assertIsNotNone(self.runtime._active_period(self.connection, self.peer.endpoint_id))
        with immediate(self.connection, self.runtime.lease):
            receipt = queue.finish_deferred_counter(self.connection, self.principal, self.runtime.lease, original.binding,
                                                    now_ms=deadline, unavailable_reason="authority_changed")
        self.assertEqual(receipt.outcome, "unavailable")
        self.assertEqual(self.heads(), ())

    def test_pending_caps_rollback_counter_admission_and_exact_replay_still_works(self):
        source_b = self.register()
        source_c = self.register()
        with patch.object(queue, "_MAX_PENDING", 2), patch.object(queue, "_MAX_PENDING_PER_ENDPOINT", 1):
            first, submission, _ = self.admit(1)
            with self.assertRaisesRegex(DanieRuntimeError, "^counter_admission_timeout$"):
                self.admit(2)
            self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))
            other, _, _ = self.admit(1, source=source_b)
            self.assertEqual(self.record_counts(), (2, 2, 2, 2, 0, 0, 0))
            with self.assertRaisesRegex(DanieRuntimeError, "^counter_admission_timeout$"):
                self.admit(1, source=source_c)
            with immediate(self.connection, self.runtime.lease):
                repeated = queue.persist_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                                          first.binding, now_ms=submission.now_ms)
                self.assertEqual(repeated, first)
                queue.finish_deferred_counter(self.connection, self.principal, self.runtime.lease, first.binding,
                                              now_ms=submission.now_ms, unavailable_reason="authority_changed")
            next_job, _, _ = self.admit(2)
        self.assertEqual(next_job.sequence, 2)
        self.assertEqual(self.heads(), tuple(sorted((other, next_job), key=lambda job: job.endpoint_id)))

    def test_scope_and_exact_retained_evidence_are_required_and_deletions_cascade(self):
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_evidence_missing$"):
            with immediate(self.connection, self.runtime.lease):
                binding, submission, _ = self.store_inputs(1)
                queue.persist_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                               replace(binding, replay_digest=b"x" * 32), now_ms=submission.now_ms)
        self.assertEqual(self.record_counts(), (0, 0, 0, 0, 0, 0, 0))
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_model_stale$"):
            with immediate(self.connection, self.runtime.lease):
                binding, submission, _ = self.store_inputs(1)
                queue.persist_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                               replace(binding, model_revision=1), now_ms=submission.now_ms)
        self.assertEqual(self.record_counts(), (0, 0, 0, 0, 0, 0, 0))

        first, _, _ = self.admit(1)
        other, _, _ = self.admit(2)
        with immediate(self.connection, self.runtime.lease):
            with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_scope_mismatch$"):
                queue.read_deferred_counter(self.connection, replace(self.principal, workspace_id=str(uuid4())),
                                            self.runtime.lease, first.binding.evidence_id)
            self.connection.execute("DELETE FROM danie_evidence WHERE commit_evidence_id = ?",
                                    (first.binding.evidence_id,))
            self.assertIsNone(queue.read_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                                         first.binding.evidence_id))
            self.connection.execute("DELETE FROM endpoint_counter_intervals WHERE endpoint_id = ? AND seq = ?",
                                    (other.endpoint_id, other.sequence))
            self.assertIsNone(queue.read_deferred_counter(self.connection, self.principal, self.runtime.lease,
                                                         other.binding.evidence_id))
            self.assertEqual(self.connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.record_counts(), (1, 1, 1, 0, 0, 0, 0))
