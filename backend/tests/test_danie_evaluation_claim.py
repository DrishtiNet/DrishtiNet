"""
[INPUT]: Disposable leased workspaces and synthetic warm reference and laboratory holdout fixtures.
[OUTPUT]: Verifies pre-score claim durability, unlocked scoring, interruption and final publication fences.
[POS]: Exercises the production model gate through real SQLite writer and recovery transactions.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.local_runtime.danie_evidence.schema import DanieEvidenceError, immediate, rebind_writer_lease
from app.local_runtime.danie_runtime import model_activation
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from ml_engine.adaptive_network.bundle import export_bundle, load_bundle
from ml_engine.adaptive_network.memory import ReferenceMemory
from tests import test_danie_prospective_runtime as prospective


class EvaluationClaimTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.db = self.open()
        principal = []
        migrate(self.db, finalize=lambda db: principal.append(initialize_principal(db)))
        self.runtime = DanieRuntime(principal[0], 1)
        self.runtime.attach(self.db)
        fixture = prospective.ProspectiveBrokerTests()
        fixture.enroll_counter_peer(self.db, self.runtime)
        fixture.warm()
        self.raw = export_bundle(self.runtime.memory)
        self.bundle = load_bundle(self.raw)
        self.cohort = prospective.independent_cohort(self.bundle.observations)
        self.activation = model_activation.ModelActivation(self.cohort)
        self.now = prospective.BASE + 130_000
        self.accepted = {"accepted": True, "evaluator": model_activation._EVALUATOR}

    def open(self, name="workspace.db"):
        connection = self.enterContext(closing(sqlite3.connect(self.directory / name, isolation_level=None)))
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return connection

    def assert_claim_only(self, connection):
        self.assertEqual(connection.execute(
            "SELECT implementation_version, accepted FROM danie_evaluation_seal",
        ).fetchall(), [(model_activation._EVALUATION_CLAIM, 0)])
        for table in ("danie_model_bundle", "danie_active_model"):
            self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone(), (0,))

    def test_active_artifact_baseline_cannot_supply_a_future_reference(self):
        with patch.object(model_activation, "_evaluate", return_value=self.accepted) as evaluate:
            digest = self.activation.stage(self.db, self.runtime, self.raw, self.now)
            offer = self.activation.prepare(self.db, self.runtime, "activate", digest, self.now)
            self.activation.commit(self.db, self.runtime, offer["approval_id"], self.now)
            old_enough = ReferenceMemory()
            for observation in self.bundle.observations[:-1]:
                self.assertEqual(old_enough.admit(observation, approved=True).status, "admitted")
            earlier = model_activation.ModelActivation(
                prospective.independent_cohort(self.bundle.observations, prospective.BASE + 7_000),
            )
            with self.assertRaisesRegex(DanieRuntimeError, "invalid_evaluation_cohort"):
                earlier.stage(self.db, self.runtime, export_bundle(old_enough), self.now)
            evaluate.assert_called_once()
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM danie_evaluation_seal WHERE implementation_version = ?", (model_activation._EVALUATOR,),
        ).fetchone(), (1,))

    def test_interrupted_claim_survives_backup_and_cannot_resume(self):
        observer = self.open()
        backup = self.open("backup.db")

        def interrupt(*_args):
            self.assertFalse(self.db.in_transaction)
            with immediate(observer, self.runtime.lease):
                self.assert_claim_only(observer)
            with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                self.activation.stage(observer, self.runtime, self.raw, self.now)
            observer.backup(backup)
            raise RuntimeError("injected interruption")

        with patch.object(model_activation, "_evaluate", side_effect=interrupt) as evaluate:
            with self.assertRaisesRegex(RuntimeError, "injected interruption"):
                self.activation.stage(self.db, self.runtime, self.raw, self.now)
            evaluate.assert_called_once()
        self.assert_claim_only(self.db)

        restarted = DanieRuntime(self.runtime.principal, 2)
        restarted.attach(backup)
        self.assert_claim_only(backup)
        last_observation, label = self.cohort.heldout[-1]
        overlap = replace(self.cohort, heldout=(
            *self.cohort.heldout[:-1], (replace(last_observation, evidence_id="b" * 64), label),
        ))
        with patch.object(model_activation, "_evaluate") as evaluate:
            for cohort in (self.cohort, overlap):
                with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                    model_activation.ModelActivation(cohort).stage(backup, restarted, self.raw, self.now)
            with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
                self.activation.prepare(backup, restarted, "activate", self.bundle.digest, self.now)
            evaluate.assert_not_called()

    def test_failed_result_insert_keeps_claim_and_rolls_back_artifact(self):
        self.db.execute(f"""CREATE TEMP TRIGGER refuse_evaluation_result BEFORE INSERT ON danie_evaluation_seal
                           WHEN NEW.implementation_version = '{model_activation._EVALUATOR}'
                           BEGIN SELECT RAISE(ABORT, 'injected result failure'); END""")
        with patch.object(model_activation, "_evaluate", return_value=self.accepted) as evaluate:
            with self.assertRaises(DanieEvidenceError):
                self.activation.stage(self.db, self.runtime, self.raw, self.now)
            self.assert_claim_only(self.db)
            self.db.execute("DROP TRIGGER refuse_evaluation_result")
            with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                self.activation.stage(self.db, self.runtime, self.raw, self.now)
            evaluate.assert_called_once()

    def test_terminal_retries_accept_legacy_records_without_a_claim(self):
        for accepted in (False, True):
            now = self.now + (100_000 if accepted else 0)
            cohort = prospective.independent_cohort(self.bundle.observations, now - 110_000)
            activation = model_activation.ModelActivation(cohort)

            def replay():
                if accepted:
                    self.assertEqual(activation.stage(self.db, self.runtime, self.raw, now), self.bundle.digest)
                else:
                    with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_rejected"):
                        activation.stage(self.db, self.runtime, self.raw, now)

            with patch.object(model_activation, "_evaluate", return_value={**self.accepted, "accepted": accepted}):
                replay()
            seal_id, payload = self.db.execute(
                "SELECT seal_id, report_json FROM danie_evaluation_seal WHERE accepted = ? AND implementation_version = ?",
                (int(accepted), model_activation._EVALUATOR),
            ).fetchone()
            legacy = json.loads(payload)
            self.db.execute("DELETE FROM danie_evaluation_seal WHERE seal_id = ?", (legacy.pop("claim_id"),))
            del legacy["baseline_witness_digest"], legacy["baseline_cutoff_ms"]
            payload = model_activation.json_bytes(legacy)
            self.db.execute(
                "UPDATE danie_evaluation_seal SET seal_id = ?, report_json = ? WHERE seal_id = ?",
                (sha256(payload).hexdigest(), payload.decode("ascii"), seal_id),
            )
            with patch.object(model_activation, "_evaluate") as evaluate:
                replay()
                evaluate.assert_not_called()

    def test_changed_pre_cutoff_witness_discards_the_result(self):
        observer = self.open()

        def change_witness(*_args):
            with immediate(observer, self.runtime.lease):
                observer.execute(
                    "UPDATE danie_reference_approval SET commit_observed_at_ms = commit_observed_at_ms + 1",
                )
            return self.accepted

        with patch.object(model_activation, "_evaluate", side_effect=change_witness):
            with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
                self.activation.stage(self.db, self.runtime, self.raw, self.now)
        self.assert_claim_only(self.db)

    def test_rebound_writer_lease_discards_the_result(self):
        observer = self.open()

        def replace_lease(*_args):
            rebind_writer_lease(observer, self.runtime.principal.workspace_id)
            return self.accepted

        with patch.object(model_activation, "_evaluate", side_effect=replace_lease):
            with self.assertRaisesRegex(DanieEvidenceError, "lease_rejected"):
                self.activation.stage(self.db, self.runtime, self.raw, self.now)
        self.assert_claim_only(self.db)

    def test_expired_scoring_deadline_keeps_claim_without_a_result(self):
        elapsed = 0.0

        def exceed_budget(*_args):
            nonlocal elapsed
            elapsed = model_activation._EVALUATION_SECONDS + 0.1
            return self.accepted

        with (
            patch.object(model_activation, "monotonic", side_effect=lambda: elapsed),
            patch.object(model_activation, "_evaluate", side_effect=exceed_budget),
        ):
            with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_cancelled"):
                self.activation.stage(self.db, self.runtime, self.raw, self.now)
        self.assert_claim_only(self.db)
