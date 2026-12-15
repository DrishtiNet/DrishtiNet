"""
[INPUT]: Synthetic counter manifests, plans, observations and separately pinned review records.
[OUTPUT]: Tests exact review bindings, split validation and redacted preflight results without scoring.
[POS]: Exercises the local custodian workflow with disposable data.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from ml_engine.danie_qualification.evaluation_input import EvaluationError
from ml_engine.danie_qualification.holdout_review import HOLDOUT_REVIEW_LIMIT, preflight_holdout

_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES = _ROOT / "backend/ml_engine/danie_qualification/fixtures"
_CLI = _ROOT / "scripts/qualification/danie_manifest.py"
_REFERENCES = {
    "rights_ref": "fixture-rights",
    "native_receipts_ref": "fixture-native-receipts",
    "independent_labels_ref": "fixture-independent-labels",
    "leakage_review_ref": "fixture-leakage-review",
    "custodian_access_ref": "fixture-custodian-access",
}


def _fixture(name):
    return json.loads((_FIXTURES / f"evaluation_synthetic_{name}.json").read_bytes())


def _bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def _digest(raw):
    return sha256(raw).hexdigest()


class HoldoutReviewTests(TestCase):
    def setUp(self):
        self.manifest = _fixture("manifest")
        self.plan = _fixture("calibration_plan")
        self.observations = _fixture("observations")
        self.manifest["source"]["kind"] = "external"
        self.manifest["label_availability"]["independent"] = True

    def _inputs(self):
        manifest, observations = _bytes(self.manifest), _bytes(self.observations)
        self.plan.update(manifest_sha256=_digest(manifest), observations_sha256=_digest(observations))
        plan = _bytes(self.plan)
        review = {"schema_version": 1, "plan_sha256": _digest(plan), **_REFERENCES,
                  "manifest_sha256": _digest(manifest), "observations_sha256": _digest(observations)}
        raw = _bytes(review)
        return dict(manifest_raw=manifest, plan_raw=plan, plan_sha256=_digest(plan),
                    observations_raw=observations, review_raw=raw, review_sha256=_digest(raw))

    def _alter_review(self, **changes):
        arguments = self._inputs()
        review = {**json.loads(arguments["review_raw"]), **changes}
        raw = _bytes(review)
        return {**arguments, "review_raw": raw, "review_sha256": _digest(raw)}

    def test_structural_success_reports_only_digests_and_counts(self):
        arguments = self._inputs()
        result = preflight_holdout(**arguments)
        planned = json.loads(arguments["plan_raw"])
        self.assertEqual(result, {
            "schema_version": 1,
            "state": "holdout_preflight_validated",
            "manifest_sha256": planned["manifest_sha256"],
            "plan_sha256": arguments["plan_sha256"],
            "observations_sha256": planned["observations_sha256"],
            "review_sha256": arguments["review_sha256"],
            "split_counts": {"train": 3, "validation": 4, "calibration": 2, "test": 12},
            "unseen_device_count": 1,
            "empirical_qualification": "blocked_empirical",
            "promoted": False,
        })

    def test_added_bytes_fail_independent_review_pin(self):
        arguments = self._inputs()
        arguments["review_raw"] += b"\n"
        with self.assertRaisesRegex(EvaluationError, "^holdout_review_digest_mismatch$"):
            preflight_holdout(**arguments)

    def test_pinned_review_rejects_duplicate_fields_and_oversized_payload(self):
        arguments = self._inputs()
        duplicate = arguments["review_raw"].replace(b"{", b'{"schema_version":1,', 1)
        for raw in (duplicate, b" " * (HOLDOUT_REVIEW_LIMIT + 1)):
            with self.subTest(size=len(raw)), self.assertRaisesRegex(EvaluationError, "^invalid_holdout_review$"):
                preflight_holdout(**{**arguments, "review_raw": raw, "review_sha256": _digest(raw)})

    def test_review_refuses_another_manifest_plan_or_observation_digest(self):
        for key in ("manifest_sha256", "plan_sha256", "observations_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(EvaluationError, "^holdout_review_input_mismatch$"):
                preflight_holdout(**self._alter_review(**{key: "f" * 64}))

    def test_review_references_are_opaque_and_distinct(self):
        for value, error in (("private/path.json", "invalid_holdout_review_reference"),
                             (_REFERENCES["rights_ref"].upper(), "duplicate_holdout_review_reference")):
            with self.subTest(error=error), self.assertRaisesRegex(EvaluationError, f"^{error}$"):
                preflight_holdout(**self._alter_review(custodian_access_ref=value))

    def test_preflight_reuses_the_frozen_chronological_split_checks(self):
        declaration = self.manifest["nonoverlap_declaration"]
        declaration["train_ids"][0], declaration["test_ids"][0] = (
            declaration["test_ids"][0], declaration["train_ids"][0],
        )
        with self.assertRaisesRegex(EvaluationError, "^partition_chronology_violation$"):
            preflight_holdout(**self._inputs())

    def test_known_devices_alone_do_not_qualify_for_preflight(self):
        self.manifest["device_ids"].remove("device-b")
        self.plan["holdout_devices"] = []
        rows = self.observations["windows"]
        excluded_ids = {row["counter"]["evidence_id"] for row in rows if row["counter"]["endpoint_id"] == "device-b"}
        self.observations["windows"] = [row for row in rows if row["counter"]["evidence_id"] not in excluded_ids]
        declaration = self.manifest["nonoverlap_declaration"]
        declaration["test_ids"] = [row_id for row_id in declaration["test_ids"] if row_id not in excluded_ids]
        with self.assertRaisesRegex(EvaluationError, "^unseen_holdout_device_required$"):
            preflight_holdout(**self._inputs())

    def test_synthetic_mode_and_nonindependent_labels_do_not_qualify_for_preflight(self):
        self.manifest["label_availability"]["independent"] = False
        with self.assertRaisesRegex(EvaluationError, "^independent_labels_required$"):
            preflight_holdout(**self._inputs())
        self.manifest["source"]["kind"] = "synthetic"
        with self.assertRaisesRegex(EvaluationError, "^external_holdout_required$"):
            preflight_holdout(**self._inputs())

    def test_cli_requires_a_review_pin_and_keeps_preflight_results_redacted(self):
        arguments = self._inputs()
        with TemporaryDirectory() as directory:
            paths = {key: Path(directory) / f"{key}.json" for key in ("manifest", "plan", "observations", "review")}
            for key, path in paths.items():
                path.write_bytes(arguments[f"{key}_raw"])
            command = [sys.executable, "-B", str(_CLI), str(paths["manifest"]), "--holdout-preflight",
                       str(paths["plan"]), str(paths["observations"]), str(paths["review"]),
                       "--plan-sha256", arguments["plan_sha256"]]
            missing = subprocess.run(command, cwd=_ROOT, capture_output=True, timeout=15)
            self.assertEqual(missing.returncode, 2)
            self.assertIn(b"--holdout-preflight requires --review-sha256", missing.stderr)
            read = subprocess.run(command + ["--review-sha256", arguments["review_sha256"]],
                                  cwd=_ROOT, capture_output=True, check=True, timeout=15)
            self.assertEqual(read.stderr, b"")
            self.assertEqual(json.loads(read.stdout), preflight_holdout(**arguments))
            for key, path in paths.items():
                self.assertEqual(path.read_bytes(), arguments[f"{key}_raw"])
