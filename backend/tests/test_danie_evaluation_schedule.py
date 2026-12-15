"""
[INPUT]: Disposable signed counter references, governed training consent, and separately frozen synthetic laboratory cohorts.
[OUTPUT]: Verifies explicit opt-in, cadence, cancellation, lease and scope fencing, and one-use candidate outcomes.
[POS]: Exercises scheduler ticks and the production evaluation gate with an injected UTC clock.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import asyncio
import json
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch
from uuid import UUID

from app.local_runtime.danie_evidence.schema import rebind_writer_lease
from app.local_runtime.danie_runtime import model_activation
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.evaluation_schedule import (
    MIN_CADENCE_MS, AuthorizedEvaluationPool, CandidateEvaluation, EvaluationSchedule,
)
from app.local_runtime.danie_runtime.evaluation_schedule_routes import schedule_action
from app.local_runtime.danie_runtime.evaluation_schedule_worker import EvaluationScheduleWorker
from app.local_runtime.danie_runtime.training import training_action
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from tests import test_danie_prospective_runtime as prospective

BASE = prospective.BASE
ARMED_AT = BASE + 700_000
EXPIRES_AT = BASE + 820_000
FIRST_DUE = ARMED_AT + MIN_CADENCE_MS
UNSEEN_ENDPOINT = "00000000-0000-4000-8000-000000000001"


class EvaluationScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.seed = cls.enterClassContext(closing(cls.connect("seed.db")))
        principals = []
        migrate(cls.seed, finalize=lambda db: principals.append(initialize_principal(db)))
        cls.principal = principals[0]
        runtime = DanieRuntime(cls.principal, 1)
        runtime.attach(cls.seed)
        cls.lease = runtime.lease
        fixture = prospective.ProspectiveBrokerTests()
        fixture.enroll_counter_peer(cls.seed, runtime)

        for first, last in ((1, 120), (121, 243)):
            for sequence in range(first, last + 1):
                end = sequence * 2000
                frame = fixture.frame(sequence, counts=(18, 24, 4096, 6144))
                fixture.submit(sequence, frame, end=end)
            witnessed = last * 2000 + 200
            with patch.object(prospective.BrokerClock, "read", side_effect=[
                prospective.clock(witnessed), prospective.clock(witnessed + 1),
            ]):
                runtime.approve_reference(cls.seed, fixture.endpoint, last)

        approved = training_action(cls.seed, runtime, {
            "operation": "training_approve", "endpoint_id": fixture.endpoint,
            "fingerprint": fixture.fingerprint.hex(), "cutoff_ms": BASE + 486_301,
        }, BASE + 486_305)
        consent = {"endpoint_id": fixture.endpoint, "consent_id": approved["consent_id"]}
        training_action(cls.seed, runtime, {"operation": "training_manifest", **consent}, BASE + 486_306)
        built = training_action(cls.seed, runtime, {"operation": "training_build", **consent}, BASE + 486_307)["manifest"]
        cls.selection = CandidateEvaluation(**consent, manifest_id=built["id"], candidate_digest=built["candidate_digest"])
        raw, = cls.seed.execute("SELECT candidate_blob FROM danie_training_artifact").fetchone()
        observations = model_activation.load_bundle(raw).observations
        first = prospective.independent_cohort(observations, BASE + 500_000)
        rejected = replace(first, heldout=tuple((replace(row, endpoint_id=UNSEEN_ENDPOINT), label)
                                                 for row, label in first.heldout))
        accepted = prospective.independent_cohort(observations, BASE + 600_000)
        cls.pool = AuthorizedEvaluationPool(cls.selection, "a" * 64, (rejected, accepted))

    @classmethod
    def connect(cls, name):
        connection = sqlite3.connect(cls.directory / name, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return connection

    def setUp(self):
        self.filename = self._testMethodName + ".db"
        self.db = self.enterContext(closing(self.connect(self.filename)))
        self.seed.backup(self.db)
        self.runtime = DanieRuntime(self.principal, 1)
        self.runtime.lease = self.lease
        self.current_ms = ARMED_AT
        self.schedule = EvaluationSchedule(clock_ms=lambda: self.current_ms)

    def arm(self, **overrides):
        params = {"selection": self.selection, "pool": self.pool, "cadence_ms": MIN_CADENCE_MS,
                  "expires_at_ms": EXPIRES_AT, **overrides}
        return self.schedule.arm(self.db, self.runtime, **params)

    def ticks_at(self, value):
        self.current_ms = value
        return self.schedule.tick(self.db, self.runtime)

    def seals(self):
        return self.db.execute(
            "SELECT implementation_version, accepted FROM danie_evaluation_seal ORDER BY rowid",
        ).fetchall()

    def test_explicit_opt_in_runs_two_disjoint_real_cycles_without_activation(self):
        before = model_activation.model_pointer(self.db, self.principal.workspace_id)
        self.assertEqual(self.ticks_at(ARMED_AT)["state"], "off")
        self.assertEqual(self.arm()["next_at_ms"], FIRST_DUE)
        self.assertEqual(self.ticks_at(FIRST_DUE - 1)["started_count"], 0)
        first = self.ticks_at(FIRST_DUE)
        self.assertEqual((first["state"], first["cycles"][0]["outcome"]), ("scheduled", "rejected"))
        self.assertEqual(self.ticks_at(FIRST_DUE)["started_count"], 1)

        finished = self.ticks_at(FIRST_DUE + MIN_CADENCE_MS)
        self.assertEqual(finished["state"], "complete")
        self.assertEqual([row["outcome"] for row in finished["cycles"]], ["rejected", "accepted"])
        self.assertNotEqual(finished["cycles"][0]["cohort_digest"], finished["cycles"][1]["cohort_digest"])
        self.assertEqual(self.ticks_at(EXPIRES_AT), finished)
        self.assertEqual(self.seals(), [
            (model_activation._EVALUATION_CLAIM, 0), (model_activation._EVALUATOR, 0),
            (model_activation._EVALUATION_CLAIM, 0), (model_activation._EVALUATOR, 1),
        ])
        self.assertEqual(model_activation.model_pointer(self.db, self.principal.workspace_id), before)
        self.assertFalse(self.runtime.model_activation.has_independent_cohort())
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_model_change_receipt").fetchone(), (0,))
        records = [json.loads(row[0])["schedule"] for row in self.db.execute(
            "SELECT report_json FROM danie_evaluation_seal ORDER BY rowid",
        )]
        plan_id = finished["plan"]["schedule_id"]
        self.assertEqual(records, [
            {"schedule_id": plan_id, "plan_sha256": self.pool.plan_sha256, "cycle": cycle}
            for cycle in (1, 1, 2, 2)
        ])

    def test_private_schedule_requires_the_exact_reviewed_offer_and_stop_id(self):
        self.runtime.evaluation_schedule = self.schedule
        selection = {"endpoint_id": self.selection.endpoint_id}

        def call(operation, **fields):
            return schedule_action(self.db, self.runtime, {"operation": operation, **selection, **fields}, ARMED_AT,
                                   worker_ready=True)

        self.assertIsNone(call("evaluation_schedule_status")["offer"])
        self.runtime.evaluation_pool = self.pool
        offer = call("evaluation_schedule_status")["offer"]
        self.assertEqual(offer["candidate_digest"], self.selection.candidate_digest)
        fields = {key: value for key, value in offer.items() if key != "operation_count"}
        self.db.execute("""UPDATE danie_reference_approval SET commit_observed_at_ms = commit_observed_at_ms + 1
                           WHERE evidence_id NOT IN (SELECT evidence_id FROM danie_training_input)""")
        with self.assertRaisesRegex(DanieRuntimeError, "stale_evaluation_schedule"):
            call("evaluation_schedule_arm", **fields)
        refreshed = call("evaluation_schedule_status")["offer"]
        self.assertNotEqual(offer["baseline_sha256"], refreshed["baseline_sha256"])
        reviewed = {key: value for key, value in refreshed.items() if key != "operation_count"}
        scheduled = call("evaluation_schedule_arm", **reviewed)["schedule"]
        self.assertEqual(scheduled["plan"]["offer"], refreshed)
        with self.assertRaisesRegex(DanieRuntimeError, "stale_evaluation_schedule"):
            call("evaluation_schedule_stop", schedule_id=UNSEEN_ENDPOINT)
        self.assertEqual(self.schedule.status()["state"], "scheduled")
        stopped = call("evaluation_schedule_stop", schedule_id=scheduled["plan"]["schedule_id"])["schedule"]
        self.assertEqual(stopped["state"], "stopped")
        self.assertEqual(self.seals(), [])

    def test_worker_wakes_for_an_opted_in_cycle_and_stops_before_runtime_retirement(self):
        self.runtime.evaluation_schedule = self.schedule

        async def journey():
            called = asyncio.Event()
            loop = asyncio.get_running_loop()
            original = self.schedule.tick

            def observe(connection, runtime):
                result = original(connection, runtime)
                loop.call_soon_threadsafe(called.set)
                return result

            with (patch.object(self.schedule, "tick", side_effect=observe) as tick,
                  patch("app.local_runtime.danie_runtime.evaluation_schedule_worker.time_ns",
                        side_effect=lambda: self.current_ms * 1_000_000)):
                worker = EvaluationScheduleWorker(self.directory / self.filename, self.runtime)
                try:
                    worker.notify()
                    await asyncio.sleep(0)
                    tick.assert_not_called()
                    self.arm()
                    self.current_ms = FIRST_DUE
                    worker.notify()
                    await asyncio.wait_for(called.wait(), timeout=5)
                    self.assertEqual(self.schedule.status()["cycles"][0]["outcome"], "rejected")
                finally:
                    await worker.close()
                tick.assert_called_once()

        asyncio.run(journey())
        self.assertEqual(self.schedule.status()["state"], "stopped")
        self.assertEqual(len(self.seals()), 2)

    def test_requires_approved_fresh_cohorts_and_a_bounded_window(self):
        first, second = self.pool.cohorts
        used_row, label = second.validation[0]
        overlap = replace(second, validation=((replace(used_row, evidence_id=first.heldout[0][0].evidence_id), label),
                                              *second.validation[1:]))
        cases = (
            ("independent_evaluation_pool_required", {"pool": None}),
            ("invalid_evaluation_schedule_pool", {"pool": replace(self.pool, cohorts=(first,))}),
            ("evaluation_cohort_already_used", {"pool": replace(self.pool, cohorts=(first, overlap))}),
            ("invalid_evaluation_schedule_window", {"cadence_ms": MIN_CADENCE_MS - 1}),
            ("invalid_evaluation_schedule_window", {"expires_at_ms": FIRST_DUE + MIN_CADENCE_MS}),
            ("invalid_evaluation_schedule_window", {"expires_at_ms": BASE + 1_500_000}),
        )
        for reason, fields in cases:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DanieRuntimeError, reason):
                    self.arm(**fields)
                self.assertEqual(self.schedule.status()["state"], "off")
        self.assertEqual(self.seals(), [])

    def test_expired_stopped_and_revoked_plans_cannot_start_a_cycle(self):
        self.arm()
        self.assertEqual(self.ticks_at(EXPIRES_AT)["state"], "expired")
        self.current_ms = ARMED_AT
        self.arm()
        self.assertEqual(self.schedule.stop()["state"], "stopped")
        self.assertEqual(self.ticks_at(FIRST_DUE)["started_count"], 0)
        self.current_ms = ARMED_AT
        self.arm()
        training_action(self.db, self.runtime, {"operation": "training_revoke", "endpoint_id": self.selection.endpoint_id},
                        ARMED_AT + 1)
        status = self.ticks_at(FIRST_DUE)
        self.assertEqual((status["state"], status["reason"]), ("failed", "training_not_authorized"))
        self.assertEqual(self.seals(), [])

    def test_elapsed_clock_cannot_rearm_or_extend_an_existing_plan(self):
        self.arm()
        self.assertEqual(self.ticks_at(ARMED_AT - 1)["reason"], "evaluation_schedule_clock_regressed")
        self.assertEqual(self.ticks_at(FIRST_DUE)["started_count"], 0)
        self.assertEqual(EvaluationSchedule(clock_ms=lambda: FIRST_DUE).status()["state"], "off")
        self.assertEqual(self.seals(), [])

    def test_delayed_stop_cannot_stop_a_replacement_arm(self):
        first = self.arm()["plan"]["schedule_id"]
        self.assertEqual(UUID(first).version, 4)
        self.assertEqual(self.schedule.stop(schedule_id=first)["state"], "stopped")
        second = self.arm()["plan"]["schedule_id"]
        self.assertNotEqual(first, second)
        with self.assertRaisesRegex(DanieRuntimeError, "stale_evaluation_schedule"):
            self.schedule.stop(schedule_id=first)
        self.assertEqual(self.schedule.status()["state"], "scheduled")
        self.assertEqual(self.schedule.stop(schedule_id=second)["state"], "stopped")

    def test_rebound_writer_and_changed_comparator_block_before_claim(self):
        self.arm()
        self.db.execute("""UPDATE danie_reference_approval SET commit_observed_at_ms = commit_observed_at_ms + 1
                           WHERE evidence_id NOT IN (SELECT evidence_id FROM danie_training_input)""")
        status = self.ticks_at(FIRST_DUE)
        self.assertEqual((status["state"], status["reason"]), ("failed", "stale_model_evaluation"))
        self.arm()
        rebind_writer_lease(self.db, self.principal.workspace_id)
        status = self.ticks_at(FIRST_DUE + MIN_CADENCE_MS)
        self.assertEqual((status["state"], status["reason"]), ("failed", "lease_rejected"))
        self.assertEqual(self.seals(), [])

    def test_competing_ticks_and_stop_while_scoring_keep_only_one_spent_claim(self):
        self.arm()
        entered, resume = Event(), Event()

        def score(*_args):
            entered.set()
            if not resume.wait(5):
                self.fail("evaluation was not released")
            return {"accepted": True, "evaluator": model_activation._EVALUATOR}

        def tick():
            with closing(self.connect(self.filename)) as connection:
                return self.schedule.tick(connection, self.runtime)

        self.current_ms = FIRST_DUE
        with patch.object(model_activation, "_evaluate", side_effect=score) as evaluate:
            with ThreadPoolExecutor(max_workers=1) as threads:
                pending = threads.submit(tick)
                try:
                    self.assertTrue(entered.wait(5))
                    competing = self.schedule.tick(self.db, self.runtime)
                    self.assertEqual((competing["state"], competing["started_count"]), ("running", 1))
                    self.assertEqual(self.schedule.stop()["state"], "stopped")
                finally:
                    resume.set()
                stopped = pending.result(timeout=5)
            evaluate.assert_called_once()
        self.assertEqual((stopped["state"], stopped["cycles"][0]["outcome"]), ("stopped", "cancelled"))
        self.assertEqual(self.ticks_at(FIRST_DUE + MIN_CADENCE_MS), stopped)
        self.assertEqual(self.seals(), [(model_activation._EVALUATION_CLAIM, 0)])
        with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
            self.arm(expires_at_ms=EXPIRES_AT + MIN_CADENCE_MS)

    def test_stop_between_reservation_and_claim_leaves_no_exposure(self):
        self.arm()
        stage = model_activation.ModelActivation.stage

        def stop_then_stage(activation, *args, **kwargs):
            self.schedule.stop()
            return stage(activation, *args, **kwargs)

        with (
            patch.object(model_activation.ModelActivation, "stage", autospec=True, side_effect=stop_then_stage),
            patch.object(model_activation, "_evaluate") as evaluate,
        ):
            self.assertEqual(self.ticks_at(FIRST_DUE)["state"], "stopped")
            evaluate.assert_not_called()
        self.assertEqual(self.seals(), [])

    def test_interrupted_cycle_remains_spent_when_a_new_kernel_is_created(self):
        self.arm()
        with patch.object(model_activation, "_evaluate", side_effect=RuntimeError("injected interruption")):
            with self.assertRaisesRegex(RuntimeError, "injected interruption"):
                self.ticks_at(FIRST_DUE)
        self.assertEqual(self.schedule.status()["cycles"][0]["outcome"], "interrupted")
        self.assertEqual(self.seals(), [(model_activation._EVALUATION_CLAIM, 0)])
        self.schedule = EvaluationSchedule(clock_ms=lambda: self.current_ms)
        self.assertEqual(self.schedule.status()["state"], "off")
        with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
            self.arm()

    def test_manual_use_after_arm_blocks_instead_of_replaying_a_scheduled_result(self):
        self.arm()
        raw, = self.db.execute("SELECT candidate_blob FROM danie_training_artifact").fetchone()
        manual = model_activation.ModelActivation(self.pool.cohorts[0])
        with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_rejected"):
            manual.stage(self.db, self.runtime, raw, ARMED_AT + 1, training_manifest_id=self.selection.manifest_id)
        with patch.object(model_activation, "_evaluate") as evaluate:
            status = self.ticks_at(FIRST_DUE)
            evaluate.assert_not_called()
        self.assertEqual((status["state"], status["reason"]), ("failed", "evaluation_cohort_already_used"))
        self.assertEqual(self.seals(), [(model_activation._EVALUATION_CLAIM, 0), (model_activation._EVALUATOR, 0)])
