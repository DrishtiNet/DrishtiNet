"""Exercise the frozen DANIE offline evaluator with synthetic counter evidence.

[INPUT]: Positive local fixture and controlled mutations of its bound input documents.
[OUTPUT]: Checks replay metrics, split-local policies, paired resampling and CLI output.
[POS]: Guards the offline runner from leakage and fabricated metric files.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from ml_engine.danie_qualification.evaluation import run_evaluation
from ml_engine.danie_qualification.evaluation_input import EvaluationError, validate_evaluation
from ml_engine.danie_qualification.evaluation_metrics import Outcome
from ml_engine.danie_qualification.ewma_experiment import forecasts
from ml_engine.danie_qualification.flow_experiment import flow_partitions, graph_point
from ml_engine.danie_qualification.paired_uncertainty import paired_uncertainty

_REPO = Path(__file__).resolve().parents[2]
_FIXTURES = _REPO / "backend/ml_engine/danie_qualification/fixtures"
_CLI = _REPO / "scripts/qualification/danie_manifest.py"
_PLAN_DIGEST = "6abc8aaac7e2212a518e92d621d65ce04bb61bb75dc2df952390a3a7f6defec2"
_CALIBRATION_PLAN_DIGEST = "09bc8f749d294d2bdcd51baf511354904bc83a664cd046667c6263730fb37ce3"
_ALIGNED_PLAN_DIGEST = "b501b9a8e3beccc4f103fbbdd2355c8ed93bb0f486c0a1561598c761089bca0a"


def _fixture(name: str) -> Path:
    return _FIXTURES / f"evaluation_synthetic_{name}.json"


class DanieEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.manifest_bytes = _fixture("manifest").read_bytes()
        self.observation_bytes = _fixture("observations").read_bytes()
        self.plan_bytes = _fixture("plan").read_bytes()
        self.manifest = json.loads(self.manifest_bytes)
        self.observations = json.loads(self.observation_bytes)
        self.plan = json.loads(self.plan_bytes)

    def _locked(self, *, measure=False):
        return run_evaluation(
            self.manifest_bytes, plan_raw=self.plan_bytes, plan_sha256=_PLAN_DIGEST,
            observations_raw=self.observation_bytes, measure=measure,
        )

    def _pinned_bytes(self):
        manifest = json.dumps(self.manifest).encode()
        observations = json.dumps(self.observations).encode()
        self.plan["manifest_sha256"] = sha256(manifest).hexdigest()
        self.plan["observations_sha256"] = sha256(observations).hexdigest()
        plan = json.dumps(self.plan).encode()
        return manifest, observations, plan

    def _run_mutated(self):
        manifest, observations, plan = self._pinned_bytes()
        return run_evaluation(
            manifest, plan_raw=plan, plan_sha256=sha256(plan).hexdigest(),
            observations_raw=observations,
        )

    def _add_calibration_exposure(self):
        self.plan = json.loads(_fixture("calibration_plan").read_bytes())
        declaration = self.manifest["nonoverlap_declaration"]
        rows = self.observations["windows"]
        for row in rows:
            counter = row["counter"]
            if counter["evidence_id"] in declaration["test_ids"]:
                for timestamp in ("interval_start_ms", "interval_end_ms", "available_at_ms"):
                    counter[timestamp] += 30_000
                if counter["endpoint_id"] == "device-a":
                    counter["sequence"] += 5
        template = rows[7]
        for step in range(1, 6):
            row = deepcopy(template)
            counter = row["counter"]
            counter["evidence_id"] = f"extra-calibration-{step}"
            counter["sequence"] = 9 + step
            for timestamp in ("interval_start_ms", "interval_end_ms", "available_at_ms"):
                counter[timestamp] += (step + 1) * 5_000
            declaration["calibration_ids"].append(counter["evidence_id"])
            rows.append(row)
        calibration = self.plan["calibration"]
        calibration.update(min_benign_decisions=3, min_benign_device_ms=15_000)
        calibration["candidates"]["static_tx_rate"] = [
            {"alert_bps": 5000, "clear_bps": 1000},
            {"alert_bps": 5000, "clear_bps": 2500},
            {"alert_bps": 1, "clear_bps": 0},
        ]
        return calibration

    def _add_aligned_flow_fixture(self):
        self.plan = json.loads(_fixture("calibration_plan").read_bytes())
        self.plan["schema_version"] = 3
        candidates = self.plan["calibration"]["candidates"]
        for profile in (*candidates, "G", "D+G", "D+P+G"):
            candidates[profile] = [{"alert_bps": 10_000, "clear_bps": 9000}]
        self.plan["calibration"]["min_benign_coverage_bps"] = 1000
        self.manifest["split_id"] = "synthetic-aligned-flow-v1"
        declaration = self.manifest["nonoverlap_declaration"]
        original = self.observations["windows"]
        windows = original[:7]
        start = windows[0]["counter"]["interval_start_ms"]
        companion = {}
        for partition, base, first_sequence in (("calibration", start + 60_000, 8), ("test", start + 140_000, 30)):
            devices = ("device-a",) if partition == "calibration" else ("device-a", "device-b")
            selected_ids = []
            flows, pairs = [], []
            for device in devices:
                calibration = partition == "calibration"
                fixture_flow = device == "device-a"
                flow_ids = {j: f"flow-{partition}-{j}" for j in range(8)}
                if fixture_flow:
                    for index, flow_id in flow_ids.items():
                        begin = base + index * 5_000
                        flows.append({
                            "evidence_id": flow_id, "endpoint_id": device, "credential_revision": "cred-1",
                            "writer_epoch": "writer-1", "grant_id": f"grant-{partition}", "collection_id": "collection-1",
                            "policy_revision": "policy-1", "sequence": index + 1, "interval_start_ms": begin,
                            "interval_end_ms": begin + 5_000, "available_at_ms": begin + 5_000,
                            "lower_offset_ms": 0, "upper_offset_ms": 0, "authorized": True, "complete": True,
                            "categories": ["outbound_tcp"] if index < 5 else ["inbound_udp"],
                        })
                for index in range(18 if fixture_flow else 4):
                    event = fixture_flow and not calibration and 10 <= index < 12
                    row = deepcopy(original[11 if event else 0])
                    counter = row["counter"]
                    begin = base + index * 2_000
                    evidence_id = f"counter-{partition}-{device}-{index}"
                    counter.update(endpoint_id=device, evidence_id=evidence_id, sequence=first_sequence + index,
                                   interval_start_ms=begin, interval_end_ms=begin + 2_000, available_at_ms=begin + 2_000)
                    row["reference_approved"] = False
                    selected_ids.append(evidence_id)
                    windows.append(row)
                    offset = index * 2_000
                    if fixture_flow and offset // 5_000 >= 3 and offset % 5_000 <= 3_000:
                        pairs.append({
                            "counter_evidence_id": evidence_id, "flow_evidence_id": flow_ids[offset // 5_000],
                            "writer_epoch": "writer-1", "lower_offset_ms": 0, "upper_offset_ms": 0,
                            "cutoff_ms": base + (offset // 5_000 + 1) * 5_000,
                        })
            companion[partition] = {"flows": flows, "pairs": pairs}
            declaration[partition + "_ids"] = selected_ids
        self.observations = {"schema_version": 2, "windows": windows, "synthetic_flow": companion}
        return companion

    def _paired_outcomes(self, event_devices, *, device_count=5):
        inputs = validate_evaluation(self.manifest_bytes, plan_raw=self.plan_bytes, plan_sha256=_PLAN_DIGEST,
                                     observations_raw=self.observation_bytes)
        template = inputs.partitions["test"][0]
        devices = {f"device-{index}" for index in range(device_count)}
        baseline, candidate = [], []
        for index, device in enumerate(sorted(devices)):
            for category in ("benign", "event") if index < event_devices else ("benign",):
                event_id = f"event-{device}" if category == "event" else None
                counter = replace(template.observation, endpoint_id=device, evidence_id=f"{category}-{device}")
                row = replace(template, observation=counter, label=event_id is not None, event_id=event_id)
                outcome = Outcome(row, 0.5, False, False, None, True)
                baseline.append(outcome)
                candidate.append(replace(outcome, anomalous=True, started_alert=True) if index < 2 else outcome)
        return {"D": baseline, "P": candidate, "D+P": list(baseline)}, devices

    def test_fixture_reports_actual_outcomes_and_unknown_evidence(self):
        result = self._locked()
        self.assertEqual(result["state"], "fixture_verified")
        self.assertEqual(result["empirical_qualification"], "blocked_empirical")
        self.assertFalse(result["promoted"])
        self.assertEqual(result["probability_calibration"], "inapplicable")
        self.assertEqual(result["split_counts"], {"train": 3, "validation": 4, "calibration": 2, "test": 12})
        d = result["profiles"]["D"]["overall"]
        self.assertEqual(d["windows"]["confusion"], {
            "tp": 1, "fp": 1, "tn": 4, "fn": 1, "abstain_event": 4, "abstain_benign": 1,
        })
        self.assertAlmostEqual(d["windows"]["effective_recall_including_abstention"], 1 / 6)
        self.assertAlmostEqual(d["windows"]["macro_f1_including_abstention"], (2 / 8 + 8 / 11) / 2)
        self.assertEqual(d["windows"]["evidence_coverage"], 10 / 12)
        self.assertEqual(d["events"]["recall"], 1 / 4)
        self.assertEqual(d["events"]["detection_delay_seconds"], {"count": 1, "median": 10, "max": 10})
        self.assertEqual(d["events"]["false_alerts_per_benign_device_hour"], 120)
        self.assertIn("roc_auc", d["windows"]["ranking"])
        self.assertNotIn("brier_score", d["windows"])
        no_history = result["profiles"]["D"]["by_cohort"]["heldout_devices"]["windows"]
        self.assertEqual(no_history["abstention_reasons"], {"immature_reference": 3})
        self.assertIsNone(no_history["ranking"]["roc_auc"])
        self.assertEqual(result["profiles"]["static_tx_rate"]["overall"]["events"]["detected"], 2)
        self.assertEqual(result["profiles"]["P"]["overall"]["prediction"]["count"], 7)
        for profile in result["profiles"].values():
            gap = profile["by_scenario"]["coverage-gap"]["windows"]
            self.assertEqual(gap["abstention_reasons"], {"gap": 1})
            unauthorized = profile["by_scenario"]["unauthorized"]["windows"]
            self.assertEqual(unauthorized["abstention_reasons"], {"unauthorized": 1})
        self.assertEqual(result["unavailable_profiles"]["D+P+G"], "no_attributable_flow_evidence")

    def test_approval_and_holdout_labels_cannot_change_fitted_models(self):
        original = self._locked()
        self.assertEqual(original["reference_admission"]["validation"], {
            "admitted": 2, "contaminated_approval_excluded": 1, "unauthorized": 1,
        })
        for row in self.observations["windows"][7:]:
            row["reference_approved"] = not row["reference_approved"]
        self.observations["windows"][10]["label"] = "benign"
        self.observations["windows"][10]["event_id"] = None
        mutated = self._run_mutated()
        self.assertEqual(
            original["experiment"]["fitted_model_sha256"], mutated["experiment"]["fitted_model_sha256"],
        )
        self.assertNotEqual(original["profiles"]["D"]["overall"], mutated["profiles"]["D"]["overall"])

    def test_contaminated_validation_values_cannot_change_replay(self):
        original = self._locked()
        for row in self.observations["windows"][5:7]:
            row["counter"].update(rx_bytes=900_000, tx_bytes=1_000_000, rx_packets=600, tx_packets=700)
        mutated = self._run_mutated()
        self.assertEqual(original["experiment"]["fitted_model_sha256"], mutated["experiment"]["fitted_model_sha256"])
        self.assertEqual(original["profiles"], mutated["profiles"])

        frozen = original["profiles"]["D"]["by_scenario"]["legitimate-drift"]
        updated = original["profiles"]["D_approved_update"]["by_scenario"]["legitimate-drift"]
        self.assertEqual((frozen["windows"]["confusion"]["fp"], frozen["events"]["false_alerts"]), (1, 1))
        self.assertEqual((updated["windows"]["confusion"]["fp"], updated["events"]["false_alerts"]), (3, 0))

    def test_changed_plan_and_observations_rejected(self):
        with self.assertRaisesRegex(EvaluationError, "^frozen_plan_digest_mismatch$"):
            run_evaluation(
                self.manifest_bytes, plan_raw=self.plan_bytes + b" ", plan_sha256=_PLAN_DIGEST,
                observations_raw=self.observation_bytes,
            )
        with self.assertRaisesRegex(EvaluationError, "^observations_digest_mismatch$"):
            run_evaluation(
                self.manifest_bytes, plan_raw=self.plan_bytes, plan_sha256=_PLAN_DIGEST,
                observations_raw=self.observation_bytes + b" ",
            )
        with self.assertRaisesRegex(EvaluationError, "^manifest_digest_mismatch$"):
            run_evaluation(
                self.manifest_bytes + b" ", plan_raw=self.plan_bytes, plan_sha256=_PLAN_DIGEST,
                observations_raw=self.observation_bytes,
            )

    def test_partition_chronology_and_device_leakage_rejected(self):
        declaration = self.manifest["nonoverlap_declaration"]
        declaration["train_ids"][0], declaration["test_ids"][0] = (
            declaration["test_ids"][0], declaration["train_ids"][0]
        )
        with self.assertRaisesRegex(EvaluationError, "^partition_chronology_violation$"):
            self._run_mutated()
        self.manifest = json.loads(self.manifest_bytes)
        self.plan["holdout_devices"] = ["device-a", "device-b"]
        with self.assertRaisesRegex(EvaluationError, "^device_holdout_mismatch$"):
            self._run_mutated()

    def test_duplicate_overlap_and_cross_partition_event_rejected(self):
        self.observations["windows"].append(self.observations["windows"][0])
        with self.assertRaisesRegex(EvaluationError, "^duplicate_observation_id$"):
            self._run_mutated()
        self.observations["windows"].pop()
        counter = self.observations["windows"][1]["counter"]
        counter["interval_start_ms"] -= 1
        with self.assertRaisesRegex(EvaluationError, "^overlapping_device_windows$"):
            self._run_mutated()
        counter["interval_start_ms"] += 1
        self.observations["windows"][5]["event_id"] = "event-a"
        with self.assertRaisesRegex(EvaluationError, "^event_group_overlap$"):
            self._run_mutated()

    def test_planted_metrics_and_unverified_external_labels_rejected(self):
        self.observations["auroc"] = 100
        with self.assertRaisesRegex(EvaluationError, "^invalid_observations$"):
            self._run_mutated()
        del self.observations["auroc"]
        self.manifest["source"]["kind"] = "external"
        with self.assertRaisesRegex(EvaluationError, "^independent_labels_required$"):
            self._run_mutated()

    def test_row_order_independent_and_measurement_is_explicit(self):
        expected = self._locked()
        self.observations["windows"].reverse()
        reordered = self._run_mutated()
        self.assertEqual(expected["profiles"], reordered["profiles"])
        self.assertEqual(
            expected["experiment"]["fitted_model_sha256"], reordered["experiment"]["fitted_model_sha256"],
        )
        self.assertIsNone(expected["resources"])
        measured = self._locked(measure=True)
        self.assertGreater(measured["resources"]["wall_seconds"], 0)
        self.assertGreater(measured["resources"]["process_cpu_seconds"], 0)
        self.assertGreater(measured["resources"]["peak_python_traced_bytes"], 0)
        self.assertEqual(measured["profiles"], expected["profiles"])

    def test_cli_repeats_exact_bytes_with_the_pinned_fixture(self):
        args = [
            sys.executable, "-B", str(_CLI), str(_fixture("manifest")), "--evaluate",
            str(_fixture("plan")), str(_fixture("observations")), "--plan-sha256", _PLAN_DIGEST,
        ]
        first = subprocess.run(args, cwd=_REPO, check=True, capture_output=True)
        second = subprocess.run(args, cwd=_REPO, check=True, capture_output=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.stderr, b"")
        self.assertEqual(json.loads(first.stdout)["state"], "fixture_verified")

    def test_v2_selects_only_a_predeclared_policy_with_a_measured_benign_budget(self):
        self._add_calibration_exposure()
        report = self._run_mutated()
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["state"], "fixture_verified")
        self.assertEqual(report["empirical_qualification"], "blocked_empirical")
        self.assertFalse(report["promoted"])
        self.assertEqual(report["probability_calibration"], "inapplicable")
        calibration = report["experiment"]["operating_point_calibration"]
        self.assertEqual(calibration["partition"], "calibration")
        static = calibration["profiles"]["static_tx_rate"]
        self.assertEqual(static["state"], "selected")
        self.assertEqual(static["selected_policy"], {"alert_bps": 5000, "clear_bps": 2500})
        self.assertEqual(static["benign_windows"], 6)
        self.assertEqual(static["benign_policy_windows"], 5)
        self.assertEqual(static["benign_policy_device_ms"], 25_000)
        self.assertEqual(static["benign_policy_coverage"], 5 / 6)
        self.assertEqual(static["candidates"][0], {
            "alert_bps": 1, "clear_bps": 0, "false_alerts": 1,
            "false_alerts_per_benign_device_hour": 144, "within_budget": False,
        })
        self.assertEqual(report["profiles"]["static_tx_rate"]["overall"]["windows"]["scored"], 10)
        self.assertEqual(report["unavailable_profiles"]["D+P+G"], "no_attributable_flow_evidence")

    def test_holdout_mutation_never_changes_the_calibration_partition_or_policy(self):
        self._add_calibration_exposure()
        original = self._run_mutated()
        heldout = self.observations["windows"][11]
        self.assertIn(heldout["counter"]["evidence_id"], self.manifest["nonoverlap_declaration"]["test_ids"])
        heldout["label"] = "benign"
        heldout["event_id"] = None
        heldout["counter"].update(tx_bytes=500, tx_packets=4)
        mutated = self._run_mutated()
        field = "operating_point_calibration"
        self.assertEqual(original["experiment"][field], mutated["experiment"][field])
        self.assertNotEqual(original["experiment"]["plan_sha256"], mutated["experiment"]["plan_sha256"])
        self.assertNotEqual(original["profiles"], mutated["profiles"])
        self.observations["windows"][7]["counter"]["tx_bytes"] = 1400
        recalibrated = self._run_mutated()
        self.assertNotEqual(mutated["experiment"][field]["calibration_partition_sha256"],
                            recalibrated["experiment"][field]["calibration_partition_sha256"])
        self.assertEqual(mutated["experiment"]["fitted_model_sha256"], recalibrated["experiment"]["fitted_model_sha256"])

    def test_profile_abstains_when_budget_or_coverage_fails(self):
        settings = self._add_calibration_exposure()
        settings["candidates"]["static_tx_rate"] = [{"alert_bps": 1, "clear_bps": 0}]
        report = self._run_mutated()
        self.assertEqual(report["experiment"]["operating_point_calibration"]["profiles"]["static_tx_rate"]["reason"],
                         "alert_budget_exceeded")
        windows = report["profiles"]["static_tx_rate"]["overall"]["windows"]
        self.assertEqual(windows["scored"], 0)
        self.assertEqual(windows["abstention_reasons"]["calibration_unavailable"], 10)
        settings["min_benign_coverage_bps"] = 9000
        report = self._run_mutated()
        self.assertEqual(report["experiment"]["operating_point_calibration"]["profiles"]["static_tx_rate"]["reason"],
                         "insufficient_benign_coverage")

    def test_insufficient_calibration_fixture_is_reproducibly_unavailable_in_cli(self):
        plan = _fixture("calibration_plan")
        args = [
            sys.executable, "-B", str(_CLI), str(_fixture("manifest")), "--evaluate",
            str(plan), str(_fixture("observations")), "--plan-sha256", _CALIBRATION_PLAN_DIGEST,
        ]
        first = subprocess.run(args, cwd=_REPO, check=True, capture_output=True)
        second = subprocess.run(args, cwd=_REPO, check=True, capture_output=True)
        self.assertEqual(first.stdout, second.stdout)
        report = json.loads(first.stdout)
        for profile in report["experiment"]["operating_point_calibration"]["profiles"].values():
            self.assertIsNone(profile["selected_policy"])
            self.assertEqual(profile["reason"], "insufficient_benign_exposure")
            self.assertEqual(profile["benign_policy_device_ms"], 0)
        self.assertFalse(report["promoted"])

    def test_v2_rejects_unbounded_duplicate_and_invalid_policy_inputs(self):
        settings = self._add_calibration_exposure()
        original = settings["candidates"]["D"]
        for grid, error in (
            (original * 2, "duplicate_calibration_policy"),
            (original * 17, "invalid_calibration_candidate_count"),
            ([{"alert_bps": 5000, "clear_bps": 5000}], "invalid_clear_threshold"),
            ([{"alert_bps": False, "clear_bps": 0}], "invalid_alert_threshold"),
        ):
            with self.subTest(error=error):
                settings["candidates"]["D"] = grid
                with self.assertRaisesRegex(EvaluationError, f"^{error}$"):
                    self._run_mutated()

    def test_v3_compares_six_profiles_over_one_cutoff_bound_cohort(self):
        self._add_aligned_flow_fixture()
        report = self._run_mutated()
        self.assertFalse(report["promoted"])
        self.assertEqual(report["empirical_qualification"], "blocked_empirical")
        matched = report["synthetic_aligned_flow"]["matched_cohort"]
        self.assertEqual(matched["policy_state"], "available")
        self.assertEqual(matched["counter_windows"], 22)
        self.assertEqual(matched["aligned_flow_windows"], matched["common_scored_windows"])
        self.assertEqual(matched["common_scored_windows"], 8)
        self.assertEqual(matched["distinct_target_flow_windows"], 4)
        self.assertEqual(matched["common_evidence_sha256"], "5b07e90f599f18f48bcbbe054fec201d2aadffa15c2673c8c63129917eaedb4c")
        self.assertEqual(set(matched["profiles"]), {"D", "P", "G", "D+P", "D+G", "D+P+G"})
        for profile in matched["profiles"].values():
            overall = profile["overall"]
            self.assertEqual(overall["windows"]["scored"], matched["common_scored_windows"])
            self.assertEqual(overall["windows"]["abstention_reasons"],
                             {"outside_matched_cohort": matched["counter_windows"] - matched["common_scored_windows"]})
            self.assertEqual(profile["by_cohort"]["heldout_devices"]["windows"]["scored"], 0)
        hours = {profile["overall"]["events"]["benign_device_hours"] for profile in matched["profiles"].values()}
        self.assertEqual(len(hours), 1)
        self.assertEqual(report["profiles"]["G"]["overall"]["windows"]["scored"], matched["aligned_flow_windows"])
        uncertainty = matched["paired_uncertainty"]
        self.assertEqual((uncertainty["state"], uncertainty["reason"], uncertainty["eligible_device_count"]),
                         ("unavailable", "insufficient_eligible_devices", 1))
        self.assertEqual(uncertainty["comparisons"], {})
        self.assertEqual(set(matched["supplemental_profiles"]), {"static_tx_rate", "global_median_mad", "D_approved_update"})
        for profile in matched["supplemental_profiles"].values():
            self.assertEqual(profile["metrics"]["overall"]["windows"]["count"], 8)

    def test_v3_supplemental_missing_policy_does_not_change_six_profile_cohort(self):
        self._add_aligned_flow_fixture()
        original = self._run_mutated()["synthetic_aligned_flow"]["matched_cohort"]
        self.plan["calibration"]["candidates"]["static_tx_rate"] = [{"alert_bps": 1, "clear_bps": 0}]
        changed = self._run_mutated()["synthetic_aligned_flow"]["matched_cohort"]
        for key in ("profiles", "paired_uncertainty", "common_evidence_sha256", "common_scored_windows"):
            self.assertEqual(original[key], changed[key])
        self.assertEqual(changed["supplemental_profiles"]["static_tx_rate"], {
            "state": "missing_profile_policy", "metrics": None,
        })

    def test_v3_supplemental_delay_keeps_event_start_outside_matched_windows(self):
        self._add_aligned_flow_fixture()
        self.plan["calibration"]["candidates"]["static_tx_rate"] = [{"alert_bps": 8000, "clear_bps": 1000}]
        original = self._run_mutated()["synthetic_aligned_flow"]["matched_cohort"]

        early, first_matched = [
            next(row for row in self.observations["windows"]
                 if row["counter"]["endpoint_id"] == "device-a" and row["counter"]["sequence"] == sequence)
            for sequence in (37, 40)
        ]
        early.update(label="event", event_id=first_matched["event_id"], scenario=first_matched["scenario"])
        changed = self._run_mutated()["synthetic_aligned_flow"]["matched_cohort"]
        self.assertEqual(changed["common_evidence_sha256"], original["common_evidence_sha256"])
        self.assertEqual(changed["common_scored_windows"], 8)

        before = original["supplemental_profiles"]["static_tx_rate"]["metrics"]
        after = changed["supplemental_profiles"]["static_tx_rate"]["metrics"]
        self.assertEqual(after["overall"]["windows"], before["overall"]["windows"])
        self.assertEqual(after["overall"]["events"]["count"], 1)
        self.assertEqual(before["overall"]["events"]["detection_delay_seconds"], {"count": 1, "median": 5.0, "max": 5.0})
        expected_delay = {"count": 1, "median": 11.0, "max": 11.0}
        self.assertEqual(after["overall"]["events"]["detection_delay_seconds"], expected_delay)
        self.assertEqual(after["by_device"]["device-a"]["events"]["detection_delay_seconds"], expected_delay)

    def test_paired_uncertainty_resamples_whole_devices_with_shared_draws(self):
        outcomes, devices = self._paired_outcomes(event_devices=5)
        report = paired_uncertainty(outcomes, devices, policies_available=True)
        self.assertEqual(report, paired_uncertainty(dict(reversed(list(outcomes.items()))), devices,
                                                    policies_available=True))
        self.assertEqual(report["state"], "available")
        self.assertEqual(report["metric_support_devices"], {"event": 5, "benign": 5})
        self.assertEqual(report["resampling_sha256"], "e5678c6d941ad3997f7a7ddfc6ab39adfcefd0ab8e4c0ded1f26bf89aadf68ec")
        differences = report["comparisons"]
        self.assertEqual(differences["P"]["event_recall"], {
            "estimate": 0.4, "interval": [0.0, 0.8], "defined_resamples": 512, "reason": None,
        })
        for metric in differences["D+P"].values():
            self.assertEqual(metric, {"estimate": 0.0, "interval": [0.0, 0.0],
                                      "defined_resamples": 512, "reason": None})
        for comparison in differences["P"].values():
            self.assertEqual(comparison["defined_resamples"], 512)
        outcomes["P"] = outcomes["P"][1:]
        with self.assertRaisesRegex(EvaluationError, "^paired_uncertainty_mismatched_cohort$"):
            paired_uncertainty(outcomes, devices, policies_available=True)

    def test_paired_uncertainty_requires_metric_support_and_policies(self):
        outcomes, devices = self._paired_outcomes(event_devices=1)
        report = paired_uncertainty(outcomes, devices, policies_available=True)
        self.assertEqual(report["metric_support_devices"], {"event": 1, "benign": 5})
        comparison = report["comparisons"]["P"]
        for metric in ("event_recall", "window_macro_f1"):
            self.assertEqual(comparison[metric]["reason"], "insufficient_event_devices")
            self.assertIsNone(comparison[metric]["interval"])
        self.assertIsNotNone(comparison["false_alerts_per_benign_device_hour"]["interval"])
        no_policy = paired_uncertainty({}, devices, policies_available=False)
        self.assertEqual(no_policy["reason"], "missing_profile_policy")
        self.assertEqual(no_policy["eligible_device_count"], 5)
        self.assertIsNone(no_policy["resampling_sha256"])

        rare, many_devices = self._paired_outcomes(event_devices=2, device_count=50)
        recall = paired_uncertainty(rare, many_devices, policies_available=True)["comparisons"]["P"]["event_recall"]
        self.assertEqual(recall["estimate"], 1.0)
        self.assertEqual(recall["reason"], "insufficient_defined_resamples")
        self.assertIsNone(recall["interval"])

    def test_v3_full_replay_pairs_the_same_five_devices_for_all_six_profiles(self):
        fixture = self._add_aligned_flow_fixture()
        declaration = self.manifest["nonoverlap_declaration"]
        rows = tuple(row for row in self.observations["windows"] if row["counter"]["endpoint_id"] == "device-a")
        partition_keys = {identifier: key for key, identifiers in declaration.items() if key.endswith("_ids")
                          for identifier in identifiers}
        companion = deepcopy(fixture)
        for suffix in ("c", "d", "e", "f"):
            self.manifest["device_ids"].append(f"device-{suffix}")
            for source in rows:
                row = deepcopy(source)
                identifier = row["counter"]["evidence_id"]
                row["counter"].update(endpoint_id=f"device-{suffix}", evidence_id=f"{identifier}-{suffix}")
                if row["event_id"] is not None:
                    row["event_id"] += f"-{suffix}"
                declaration[partition_keys[identifier]].append(row["counter"]["evidence_id"])
                self.observations["windows"].append(row)
            for partition, sources in companion.items():
                for flow in sources["flows"]:
                    fixture[partition]["flows"].append({**flow, "endpoint_id": f"device-{suffix}",
                                                       "evidence_id": flow["evidence_id"] + f"-{suffix}"})
                for pair in sources["pairs"]:
                    fixture[partition]["pairs"].append({**pair,
                                                       "counter_evidence_id": pair["counter_evidence_id"] + f"-{suffix}",
                                                       "flow_evidence_id": pair["flow_evidence_id"] + f"-{suffix}"})
        report = self._run_mutated()["synthetic_aligned_flow"]["matched_cohort"]
        self.assertEqual(report["common_scored_windows"], 40)
        uncertainty = report["paired_uncertainty"]
        self.assertEqual(uncertainty["state"], "available")
        self.assertEqual(uncertainty["eligible_device_count"], 5)
        self.assertEqual(uncertainty["metric_support_devices"], {"event": 5, "benign": 5})
        self.assertEqual(set(uncertainty["comparisons"]), {"P", "G", "D+P", "D+G", "D+P+G"})
        self.assertEqual(uncertainty, self._run_mutated()["synthetic_aligned_flow"]["matched_cohort"]["paired_uncertainty"])

    def test_v3_future_or_partial_flow_abstains_without_backfilling_from_other_windows(self):
        fixture = self._add_aligned_flow_fixture()
        original = self._run_mutated()
        point = fixture["test"]["pairs"][0]
        point["cutoff_ms"] -= 1
        target = fixture["test"]["flows"][4]
        target["complete"] = False
        changed = self._run_mutated()
        reasons = changed["profiles"]["G"]["overall"]["windows"]["abstention_reasons"]
        self.assertEqual(reasons["flow_after_cutoff"], 1)
        self.assertGreater(reasons["incomplete_flow_window"], 0)
        self.assertGreater(reasons["incomplete_flow_reference"], 0)
        field = "operating_point_calibration"
        self.assertEqual(original["experiment"][field], changed["experiment"][field])
        self.assertEqual(original["profiles"]["D"], changed["profiles"]["D"])
        self.assertLess(changed["synthetic_aligned_flow"]["matched_cohort"]["common_scored_windows"],
                        original["synthetic_aligned_flow"]["matched_cohort"]["common_scored_windows"])

    def test_v3_flow_window_must_cover_the_entire_counter_and_match_credential(self):
        fixture = self._add_aligned_flow_fixture()
        first = fixture["test"]["pairs"][0]
        first["lower_offset_ms"] = -1001
        first["upper_offset_ms"] = -1001
        later = fixture["test"]["flows"][4]
        later["credential_revision"] = "stale-credential"
        report = self._run_mutated()
        reasons = report["profiles"]["G"]["overall"]["windows"]["abstention_reasons"]
        self.assertEqual(reasons["flow_does_not_cover_counter"], 1)
        self.assertGreater(reasons["incompatible_flow_scope"], 0)
        first["lower_offset_ms"] = 0
        first["upper_offset_ms"] = 101
        with self.assertRaisesRegex(EvaluationError, "^invalid_flow_clock$"):
            self._run_mutated()

    def test_v3_rejects_impossible_projected_counter_order_even_with_unique_evidence(self):
        fixture = self._add_aligned_flow_fixture()
        for partition in ("calibration", "test"):
            with self.subTest(partition=partition):
                _, second, third = fixture[partition]["pairs"][:3]
                # The second counter projects onto the same interval as the first.
                second.update(lower_offset_ms=-2000, upper_offset_ms=-2000)
                with self.assertRaisesRegex(EvaluationError, "^incompatible_aligned_counter_chronology$"):
                    self._run_mutated()

                # Each adjacent pair can be ordered alone, but no full schedule can.
                second.update(lower_offset_ms=-50, upper_offset_ms=50)
                third.update(lower_offset_ms=-100, upper_offset_ms=-50)
                with self.assertRaisesRegex(EvaluationError, "^incompatible_aligned_counter_chronology$"):
                    self._run_mutated()
                second.update(lower_offset_ms=0, upper_offset_ms=0)
                third.update(lower_offset_ms=0, upper_offset_ms=0)

    def test_v3_plausible_but_overlapping_clock_envelopes_reduce_only_aligned_exposure(self):
        fixture = self._add_aligned_flow_fixture()
        baseline = self._run_mutated()
        first, second = fixture["test"]["pairs"][:2]
        first.update(lower_offset_ms=0, upper_offset_ms=50)
        second.update(lower_offset_ms=-50, upper_offset_ms=0)
        report = self._run_mutated()

        self.assertEqual(report["profiles"]["D"], baseline["profiles"]["D"])
        self.assertEqual(report["profiles"]["P"], baseline["profiles"]["P"])
        graph = report["profiles"]["G"]["overall"]
        previous = baseline["profiles"]["G"]["overall"]
        self.assertEqual(graph["windows"]["abstention_reasons"]["ambiguous_counter_chronology"], 1)
        self.assertEqual(graph["windows"]["evidence_eligible_seconds"], previous["windows"]["evidence_eligible_seconds"] - 2)
        self.assertEqual(report["synthetic_aligned_flow"]["matched_cohort"]["common_scored_windows"], 7)
        self.assertEqual(report["empirical_qualification"], "blocked_empirical")

    def test_v3_missing_or_late_reference_remains_unknown_and_no_promotion_occurs(self):
        fixture = self._add_aligned_flow_fixture()
        first_three = fixture["test"]["flows"][:3]
        first_three[-1]["available_at_ms"] += 1
        report = self._run_mutated()
        reasons = report["profiles"]["G"]["overall"]["windows"]["abstention_reasons"]
        self.assertEqual(reasons["insufficient_flow_reference"], 2)
        fixture["test"]["pairs"] = []
        missing = self._run_mutated()
        self.assertEqual(missing["profiles"]["G"]["overall"]["windows"]["scored"], 0)
        self.assertEqual(missing["unavailable_profiles"]["G"], "no_eligible_aligned_observations")
        self.assertEqual(missing["synthetic_aligned_flow"]["matched_cohort"]["common_scored_windows"], 0)
        self.assertEqual(missing["synthetic_aligned_flow"]["matched_cohort"]
                         ["supplemental_profiles"]["static_tx_rate"]["state"], "no_eligible_matched_windows")
        self.assertFalse(missing["promoted"])

    def test_v3_writer_epoch_and_collection_scope_do_not_share_evidence(self):
        fixture = self._add_aligned_flow_fixture()
        first_target = fixture["test"]["flows"][3]
        first_target["collection_id"] = "collection-2"
        fixture["test"]["pairs"][0]["writer_epoch"] = "writer-2"
        report = self._run_mutated()
        reasons = report["profiles"]["G"]["overall"]["windows"]["abstention_reasons"]
        self.assertEqual(reasons["incompatible_flow_scope"], 1)
        self.assertEqual(reasons["insufficient_flow_reference"], 1)

    def test_v3_rejects_cross_partition_reference_and_external_data(self):
        fixture = self._add_aligned_flow_fixture()
        selector = fixture["calibration"]["pairs"][0]
        flow_id = selector["flow_evidence_id"]
        selector["flow_evidence_id"] = fixture["test"]["flows"][0]["evidence_id"]
        with self.assertRaisesRegex(EvaluationError, "^flow_selector_outside_partition$"):
            self._run_mutated()
        selector["flow_evidence_id"] = flow_id
        self.manifest["source"]["kind"] = "external"
        self.manifest["label_availability"]["independent"] = True
        with self.assertRaisesRegex(EvaluationError, "^aligned_experiment_requires_synthetic_fixture$"):
            self._run_mutated()

    def test_v3_opt_in_ewma_compares_priors_at_the_pinned_cadence(self):
        self._add_aligned_flow_fixture()
        declaration = self.manifest["nonoverlap_declaration"]
        for section in ("train", "validation"):
            counters = [
                row["counter"] for row in self.observations["windows"]
                if row["counter"]["evidence_id"] in declaration[f"{section}_ids"]
            ]
            start = counters[0]["interval_start_ms"]
            for index, counter in enumerate(counters):
                counter.update(interval_start_ms=start + 2000 * index,
                               interval_end_ms=start + 2000 * (index + 1),
                               available_at_ms=start + 2000 * (index + 1))
        self.plan["ewma"] = dict(frozen_alpha_bps=2_000, approved_update_alpha_bps=5_000,
                                 horizon_ms=2000, min_fit_residuals=2)
        report = self._run_mutated()
        result = report["synthetic_ewma"]
        self.assertEqual(result["verified_horizon_ms"], 2000)
        self.assertEqual(result["matched_counter_windows"], 20)
        self.assertEqual(result["profiles"]["ewma_train_only"]["fit_residual_count"], 2)
        self.assertEqual(result["profiles"]["ewma_approved_update"]["fit_residual_count"], 3)
        self.assertEqual(result, self._run_mutated()["synthetic_ewma"])
        self.assertFalse(report["promoted"])

        manifest, observations, plan = self._pinned_bytes()
        rows = validate_evaluation(
            manifest, plan_raw=plan, plan_sha256=sha256(plan).hexdigest(), observations_raw=observations,
        ).partitions["test"]
        first = rows[0]
        target = next(row for row in rows if row.observation.endpoint_id == first.observation.endpoint_id
                      and row.observation.sequence == first.observation.sequence + 1)
        pair = (first, target)
        before, after = forecasts(pair, alpha_bps=2_000, horizon_ms=2000)
        self.assertEqual(before.reason, "no_prior")
        changed_target = replace(target, observation=replace(target.observation, tx_bytes=100_000))
        changed = forecasts((first, changed_target), alpha_bps=2_000, horizon_ms=2000)[1]
        self.assertEqual(after.prediction, changed.prediction)
        self.assertNotEqual(after.measured, changed.measured)
        late = replace(first, observation=replace(first.observation,
                       available_at_ms=target.observation.interval_start_ms + 1))
        self.assertEqual(forecasts((late, target), alpha_bps=2_000, horizon_ms=2000)[1].reason, "late_prior")
        denied = replace(first, authorized=False)
        self.assertEqual(forecasts((denied, target), alpha_bps=2_000, horizon_ms=2000)[1].reason, "prior_ineligible")

    def test_v3_cli_replays_pinned_fixture_and_exact_aligned_flow_lineage(self):
        self._add_aligned_flow_fixture()
        manifest, observations, plan = self._pinned_bytes()
        self.assertEqual(sha256(plan).hexdigest(), _ALIGNED_PLAN_DIGEST)
        evidence = validate_evaluation(manifest, plan_raw=plan, plan_sha256=_ALIGNED_PLAN_DIGEST,
                                       observations_raw=observations)
        flow = flow_partitions(evidence)["test"]
        target = next(row for row in evidence.partitions["test"]
                      if row.observation.evidence_id == "counter-test-device-a-13")
        point = graph_point(target, flow)
        self.assertAlmostEqual(point.score, 0.9)
        self.assertEqual(point.flow_evidence_id, "flow-test-5")
        self.assertEqual(point.reference_evidence_ids, tuple(f"flow-test-{index}" for index in range(5)))
        with TemporaryDirectory(prefix="danie-evaluation-test-") as directory:
            paths = [Path(directory) / name for name in ("manifest.json", "plan.json", "observations.json")]
            for path, raw in zip(paths, (manifest, plan, observations), strict=True):
                path.write_bytes(raw)
            command = [
                sys.executable, "-B", str(_CLI), str(paths[0]), "--evaluate", str(paths[1]), str(paths[2]),
                "--plan-sha256", _ALIGNED_PLAN_DIGEST,
            ]
            first = subprocess.run(command, cwd=_REPO, check=True, capture_output=True)
            second = subprocess.run(command, cwd=_REPO, check=True, capture_output=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.stderr, b"")
        self.assertEqual(json.loads(first.stdout)["state"], "fixture_verified")
