"""
[INPUT]: Real retained counter jobs in a disposable leased workspace and a deterministic worker clock.
[OUTPUT]: Proves unlocked D math, rechecked authority and reference inputs, and atomic terminal publication.
[POS]: Exercises the worker callable without starting a background worker or registering a transport.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import replace
import json
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from app.local_runtime.danie_evidence.schema import DanieEvidenceError, immediate
from app.local_runtime.danie_runtime import deferred_counter_queue as queue, deferred_counter_scoring as worker
from app.local_runtime.danie_runtime.errors import DanieRuntimeError
from app.local_runtime.danie_runtime.reference import read_scoring_reference
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory
from tests import test_danie_deferred_counter_queue as fixtures


class DeferredCounterScoringTests(TestCase):
    setUp = fixtures.DeferredCounterQueueTests.setUp
    open_database = fixtures.DeferredCounterQueueTests.open_database
    register = fixtures.DeferredCounterQueueTests.register
    admit = fixtures.DeferredCounterQueueTests.admit
    heads = fixtures.DeferredCounterQueueTests.heads
    record_counts = fixtures.DeferredCounterQueueTests.record_counts

    def store_inputs(self, sequence, **kwargs):
        binding, submission, mapped = fixtures.DeferredCounterQueueTests.store_inputs(self, sequence, **kwargs)
        documents = read_scoring_reference(
            self.connection, self.principal.workspace_id, submission.report.endpoint_id, submission.report.fingerprint.hex(),
        )
        config_digest, references = worker.deferred_scoring_digests(self.runtime.memory.config, documents)
        return replace(binding, configuration_digest=config_digest, reference_digest=references), submission, mapped

    def score(self, job, *, at=None):
        clock = job.queued_at_ms + 25_000 if at is None else at
        return worker.score_deferred_counter(self.connection, self.runtime, job, clock_ms=lambda: clock)

    def decision_rows(self):
        return self.connection.execute(
            "SELECT endpoint_id, sequence, evidence_id, status, score_milli FROM danie_ecrnd_decision ORDER BY endpoint_id, sequence",
        ).fetchall()

    def p_rows(self):
        return tuple(self.connection.execute(f"SELECT * FROM {table}").fetchall()
                     for table in ("danie_counter_forecast", "danie_counter_forecast_input"))

    def test_digest_framing_preserves_order_and_binds_exact_configuration(self):
        config = MemoryConfig()
        first = worker.deferred_scoring_digests(config, ("a", "bc"))
        self.assertEqual(first, worker.deferred_scoring_digests(config, ("a", "bc")))
        self.assertNotEqual(first[1], worker.deferred_scoring_digests(config, ("bc", "a"))[1])
        self.assertNotEqual(first[1], worker.deferred_scoring_digests(config, ("ab", "c"))[1])
        self.assertNotEqual(first[0], worker.deferred_scoring_digests(replace(config, min_reference=1), ("a", "bc"))[0])

    def test_real_score_runs_outside_sqlite_and_uses_the_original_observation_cutoff(self):
        job, _, _ = self.admit(1)
        initial_p = self.p_rows()
        secondary = self.open_database()
        primary_score = worker._score
        published_at = job.queued_at_ms + 30_000
        completion_at = published_at + 4

        def unlocked(observation, memory, cursor, digest, **options):
            self.assertFalse(self.connection.in_transaction)
            self.assertEqual(observation.available_at_ms, job.queued_at_ms)
            with immediate(secondary, self.runtime.lease):
                self.assertEqual(secondary.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone()[0], 0)
            return primary_score(observation, memory, cursor, digest, **options)

        clock = iter((job.queued_at_ms + 1, published_at, completion_at))
        with patch.object(worker, "_score", side_effect=unlocked) as evaluated, patch.object(
            worker, "_publish", wraps=worker._publish,
        ) as published:
            receipt = worker.score_deferred_counter(self.connection, self.runtime, job, clock_ms=lambda: next(clock))
            self.assertEqual(receipt.outcome, "decided")
            self.assertEqual(receipt.finished_at_ms, completion_at)
            self.assertEqual(published.call_args.args[-1].now_ms, published_at)
            self.assertEqual(self.score(job), receipt)
        evaluated.assert_called_once()
        self.assertEqual(self.decision_rows(), [(job.endpoint_id, 1, job.binding.evidence_id, "warming", None)])
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 1, 0, 0))
        self.assertEqual(self.p_rows(), initial_p)

    def test_reference_changes_during_compute_abort_and_next_job_recovers(self):
        self.runtime.memory = ReferenceMemory(MemoryConfig(min_reference=1))
        first, _, _ = self.admit(1)
        self.assertEqual(self.score(first).outcome, "decided")
        pending, _, _ = self.admit(2)
        primary_score = worker._score
        secondary = self.open_database()

        def with_new_approval(*args, **kwargs):
            result = primary_score(*args, **kwargs)
            self.assertEqual(self.runtime.approve_reference(secondary, self.peer.endpoint_id, 1), 1)
            return result

        with patch.object(worker, "_score", side_effect=with_new_approval):
            receipt = self.score(pending)
        self.assertEqual((receipt.outcome, receipt.unavailable_reason, receipt.decision_id),
                         ("unavailable", "reference_changed", None))
        self.assertEqual(self.record_counts(), (2, 2, 2, 2, 1, 0, 0))
        next_job, _, _ = self.admit(3)
        self.assertEqual(self.score(next_job).outcome, "decided")
        self.assertEqual(self.decision_rows()[-1],
                         (next_job.endpoint_id, 3, next_job.binding.evidence_id, "normal_score", 0))

    def test_active_model_changed_by_a_concurrent_writer_aborts_without_publishing(self):
        job, _, _ = self.admit(1)
        secondary = self.open_database()
        primary_score = worker._score

        def change_model(*args, **kwargs):
            result = primary_score(*args, **kwargs)
            # The pointer names a custom artifact the deferred worker must never evaluate.
            with immediate(secondary, self.runtime.lease):
                secondary.execute("INSERT INTO danie_model_bundle VALUES (?, ?)", ("a" * 64, "{}"))
                secondary.execute("INSERT INTO danie_active_model VALUES (?, ?)", (self.principal.workspace_id, "a" * 64))
            return result

        with patch.object(worker, "_score", side_effect=change_model):
            receipt = self.score(job)
        self.assertEqual((receipt.outcome, receipt.unavailable_reason, receipt.decision_id),
                         ("unavailable", "model_changed", None))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))

    def test_config_change_before_compute_abstains_without_cpu_scoring(self):
        job, _, _ = self.admit(1)
        self.runtime.memory = ReferenceMemory(MemoryConfig(min_reference=1))
        with patch.object(worker, "_score", wraps=worker._score) as scorer:
            receipt = self.score(job)
        scorer.assert_not_called()
        self.assertEqual((receipt.outcome, receipt.unavailable_reason), ("unavailable", "reference_changed"))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))

    def test_credential_heads_are_independent_and_prior_deletion_fences_late_result(self):
        other_source = self.register()
        first, _, _ = self.admit(1)
        second, _, _ = self.admit(2)
        other, _, _ = self.admit(1, source=other_source)
        with self.assertRaisesRegex(DanieRuntimeError, "^deferred_counter_not_head$"):
            self.score(second)
        self.assertEqual(self.score(other).outcome, "decided")
        predecessor = self.score(first)
        secondary = self.open_database()
        primary_score = worker._score

        def delete_predecessor(*args, **kwargs):
            result = primary_score(*args, **kwargs)
            with immediate(secondary, self.runtime.lease):
                secondary.execute("DELETE FROM danie_ecrnd_decision WHERE decision_id = ?", (predecessor.decision_id,))
            return result

        with patch.object(worker, "_score", side_effect=delete_predecessor):
            receipt = self.score(second)
        self.assertEqual((receipt.outcome, receipt.unavailable_reason), ("unavailable", "predecessor_missing"))
        self.assertEqual(self.decision_rows(), [(other.endpoint_id, 1, other.binding.evidence_id, "warming", None)])
        self.assertEqual(self.record_counts(), (3, 3, 3, 2, 1, 0, 0))

    def test_revoked_authority_during_compute_has_no_score_or_side_effect(self):
        job, _, _ = self.admit(1)
        secondary = self.open_database()
        primary_score = worker._score

        def retire_authority(*args, **kwargs):
            result = primary_score(*args, **kwargs)
            self.runtime.authorize(secondary, self.peer.endpoint_id, "pause", os_permission="granted",
                                   source_state="counter_only", now_ms=job.queued_at_ms + 100)
            return result

        with patch.object(worker, "_score", side_effect=retire_authority):
            receipt = self.score(job)
        self.assertEqual((receipt.outcome, receipt.unavailable_reason), ("unavailable", "authority_changed"))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))

    def test_counter_projection_mismatch_denies_before_scoring_and_leaves_evidence(self):
        job, _, projection = self.admit(1)
        projection["fields"]["rx_bytes"] = "999"
        with immediate(self.connection, self.runtime.lease):
            self.connection.execute("UPDATE danie_evidence SET projection_json = ? WHERE commit_evidence_id = ?",
                                    (json.dumps(projection), job.binding.evidence_id))
        with patch.object(worker, "_score", wraps=worker._score) as scorer:
            receipt = self.score(job)
        scorer.assert_not_called()
        self.assertEqual((receipt.outcome, receipt.unavailable_reason), ("unavailable", "authority_changed"))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))

    def test_publication_storage_failure_rolls_back_and_keeps_pending_retryable(self):
        job, _, _ = self.admit(1)
        real_publish = worker._publish

        def fail_after_insert(*args, **kwargs):
            real_publish(*args, **kwargs)
            raise sqlite3.OperationalError("fixture determined storage fault")

        with patch.object(worker, "_publish", side_effect=fail_after_insert), self.assertRaises(DanieEvidenceError):
            self.score(job)
        self.assertEqual(self.heads(), (job,))
        self.assertEqual(self.record_counts(), (1, 1, 1, 1, 0, 0, 0))
        self.assertEqual(self.score(job).outcome, "decided")
