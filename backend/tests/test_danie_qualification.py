"""
[INPUT]: Uses the synthetic DANIE manifests and in-memory records. No external dataset is read.
[OUTPUT]: Exercises manifest rejection, the blocked empirical runner, measurement gates, negative controls, and the release summary.
[POS]: DN-Q01 through DN-Q05 fixture tests. They do not report detection performance.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from ml_engine.danie_qualification.comparative import run_comparison
from ml_engine.danie_qualification.manifest import ManifestError, decode_manifest, validate_manifest
from ml_engine.danie_qualification.measurement import MeasurementError, validate_measurement_record
from ml_engine.danie_qualification.negative_controls import (
    NATIVE_PERMISSION_QUALIFICATION,
    NegativeControlError,
    reject_foreign_workspace,
    reject_tampered_manifest,
    training_rows,
)
from ml_engine.danie_qualification.release_gate import gate_summary

_REPO = Path(__file__).resolve().parents[2]
_PACKAGE = _REPO / "backend/ml_engine/danie_qualification"
_VALID = _PACKAGE / "fixtures/synthetic_valid.json"
_INVALID = _PACKAGE / "fixtures/synthetic_invalid.json"
_CLI = _REPO / "scripts/qualification/danie_manifest.py"
_NATIVE_SENTENCE = "Full-system native permission qualification is separate and not claimed."


def _document(path: Path) -> dict:
    return decode_manifest(path.read_bytes())


def _unmeasured_record() -> dict:
    return {
        "hardware": {"description": "not measured"},
        "duration": {"seconds": None, "measured": False},
        "counts": {"measured": None},
        "coverage": {"note": "not measured"},
        "limitations": ["No benchmark was run. Throughput is not claimed."],
    }


class DanieQualificationTests(unittest.TestCase):
    def test_integer_conversion_limit_reports_invalid_json(self):
        previous_limit = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(4300)
        self.addCleanup(sys.set_int_max_str_digits, previous_limit)
        raw = b'{"schema_version":' + b"1" * 5000 + b"}"
        with self.assertRaises(ManifestError) as caught:
            decode_manifest(raw)
        self.assertEqual(caught.exception.code, "invalid_json")

    def test_valid_synthetic_fixture_validates_without_external_dataset(self):
        manifest = validate_manifest(_document(_VALID))
        self.assertEqual(manifest.schema_version, 1)
        self.assertEqual(manifest.source_kind, "synthetic")
        self.assertEqual(manifest.split_id, "synthetic-split-1")
        self.assertFalse(manifest.independent_labels)
        self.assertFalse(manifest.external_dataset)

    def test_missing_rights_fails(self):
        document = _document(_VALID)
        del document["rights"]
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(document)
        self.assertEqual(caught.exception.code, "missing_rights")

    def test_null_rights_fails(self):
        document = _document(_VALID)
        document["rights"] = None
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(document)
        self.assertEqual(caught.exception.code, "missing_rights")

    def test_overlapping_train_and_test_ids_fail(self):
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(_document(_INVALID))
        self.assertEqual(caught.exception.code, "overlapping_train_test_ids")

    def test_undeclared_nonoverlap_fails(self):
        document = _document(_VALID)
        document["nonoverlap_declaration"]["declared"] = False
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(document)
        self.assertEqual(caught.exception.code, "nonoverlap_not_declared")

    def test_other_partition_overlap_fails(self):
        document = _document(_VALID)
        document["nonoverlap_declaration"]["validation_ids"] = ["train-1"]
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(document)
        self.assertEqual(caught.exception.code, "overlapping_partition_ids")

    def test_synthetic_comparison_blocks_empirical_and_does_not_promote(self):
        result = run_comparison(_document(_VALID))
        self.assertEqual(result, {
            "state": "blocked_empirical",
            "promoted": False,
            "accuracy": None,
            "message": "empirical result is blocked",
            "reason": "synthetic fixture has no external dataset",
        })
        self.assertNotIn("auroc", result)

    def test_external_manifest_without_inputs_emits_no_accuracy(self):
        document = _document(_VALID)
        document["source"] = {
            "kind": "external",
            "provenance": "declared external for the refusal test, not a stored dataset",
        }
        result = run_comparison(document, inputs_dir=None)
        self.assertEqual(result["state"], "blocked_empirical")
        self.assertFalse(result["promoted"])
        self.assertIsNone(result["accuracy"])
        self.assertEqual(result["reason"], "independent input directory is absent")
        self.assertNotIn("auroc", result)

    def test_planted_score_file_is_not_reported(self):
        document = _document(_VALID)
        document["source"] = {
            "kind": "external",
            "provenance": "declared external for the refusal test, not a stored dataset",
        }
        with self.subTest("directory"):
            import tempfile
            temporary = tempfile.TemporaryDirectory(prefix="drishtinet-danie-q02-")
            self.addCleanup(temporary.cleanup)
            planted = Path(temporary.name) / "result.json"
            planted.write_text('{"auroc": 0.99, "accuracy": 0.99}\n', encoding="utf-8")
            result = run_comparison(document, inputs_dir=Path(temporary.name))
        self.assertEqual(result["state"], "blocked_empirical")
        self.assertFalse(result["promoted"])
        self.assertIsNone(result["accuracy"])
        self.assertEqual(result["reason"], "no measured outcomes; accuracy not emitted")
        self.assertNotIn("auroc", result)
        self.assertNotIn(0.99, result.values())

    def test_invalid_manifest_comparison_raises_and_has_no_score(self):
        with self.assertRaises(ManifestError) as caught:
            run_comparison(_document(_INVALID))
        self.assertEqual(caught.exception.code, "overlapping_train_test_ids")

    def test_unmeasured_record_publishes_no_benchmark(self):
        result = validate_measurement_record(_unmeasured_record())
        self.assertEqual(result, {"accepted": True, "benchmark_published": False})

    def test_throughput_without_measured_count_is_rejected(self):
        record = _unmeasured_record()
        record["throughput_per_second"] = 1
        with self.assertRaises(MeasurementError) as caught:
            validate_measurement_record(record)
        self.assertEqual(caught.exception.code, "throughput_without_measured_count")

    def test_throughput_with_a_measured_count_still_publishes_no_benchmark(self):
        # Schema gate only. Zero is not a benchmark result.
        record = _unmeasured_record()
        record["counts"] = {"measured": 0}
        record["throughput_per_second"] = 0
        self.assertEqual(
            validate_measurement_record(record),
            {"accepted": True, "benchmark_published": False},
        )

    def test_tampered_manifest_is_rejected(self):
        expected = _VALID.read_bytes()
        presented = expected.replace(b"synthetic-split-1", b"synthetic-split-9", 1)
        self.assertNotEqual(expected, presented)
        reject_tampered_manifest(expected, expected)
        with self.assertRaises(NegativeControlError) as caught:
            reject_tampered_manifest(expected, presented)
        self.assertEqual(caught.exception.code, "tampered_manifest")

    def test_foreign_workspace_is_rejected(self):
        expected = "workspace-local"
        reject_foreign_workspace(expected, expected)
        with self.assertRaises(NegativeControlError) as caught:
            reject_foreign_workspace(expected, "workspace-other")
        self.assertEqual(caught.exception.code, "foreign_workspace")

    def test_revoked_consent_yields_zero_training_rows(self):
        rows = [{"record_id": "train-1"}]
        self.assertEqual(training_rows(rows, consent="revoked"), ())
        self.assertEqual(training_rows(rows, consent="granted"), ({"record_id": "train-1"},))
        self.assertEqual(rows, [{"record_id": "train-1"}])
        self.assertEqual(NATIVE_PERMISSION_QUALIFICATION, _NATIVE_SENTENCE)
        self.assertIn(_NATIVE_SENTENCE, Path(training_rows.__code__.co_filename).read_text(encoding="utf-8"))

    def test_package_does_not_import_danie_adaptation(self):
        for path in _PACKAGE.rglob("*.py"):
            self.assertNotIn("danie_adaptation", path.read_text(encoding="utf-8"))

    def test_gate_blocks_every_flag_combination_and_does_not_release(self):
        for native_journey in (False, True):
            for notarization in (False, True):
                for independent_labels in (False, True):
                    result = gate_summary(
                        native_journey=native_journey,
                        notarization=notarization,
                        independent_labels=independent_labels,
                    )
                    self.assertEqual(result["state"], "blocked")
                    self.assertIs(result["released"], False)
                    self.assertNotEqual(result["state"], "released")
                    absent = []
                    if not native_journey:
                        absent.append("native_journey")
                    if not notarization:
                        absent.append("notarization")
                    if not independent_labels:
                        absent.append("independent_labels")
                    self.assertEqual(result["absent"], absent)
                    if absent:
                        self.assertEqual(result["reason"], "required qualification input is absent")
                    else:
                        self.assertEqual(result["reason"], "caller flags are not native release evidence")

    def test_research_doc_keeps_claim_limits(self):
        text = (_REPO / "docs/danie/RESEARCH_AND_CLAIMS.md").read_text(encoding="utf-8")
        for phrase in (
            "research proposal",
            "not a proved new law",
            "not AGI",
            "not certified IDS",
            "not a guaranteed horizon",
            "Implemented fixture mechanics",
            "Unevaluated real-world performance",
            _NATIVE_SENTENCE,
            "backend/ml_engine/danie_qualification/manifest.py",
            "scripts/qualification/danie_manifest.py",
        ):
            self.assertIn(phrase, text)

    def _cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(_CLI), *args],
            cwd=_REPO,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_on_synthetic_fixture_exits_blocked(self):
        completed = self._cli(str(_VALID))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        lines = completed.stdout.splitlines()
        self.assertEqual(lines[0], "blocked_empirical")
        self.assertEqual(lines[1], "empirical result is blocked")
        payload = json.loads(lines[2])
        self.assertEqual(payload["state"], "blocked_empirical")
        self.assertIs(payload["promoted"], False)
        self.assertIsNone(payload["accuracy"])
        self.assertNotIn("auroc", payload)
        self.assertNotIn("auroc", completed.stdout.lower())
        self.assertNotIn("promoted\":true", completed.stdout.replace(" ", ""))
        self.assertEqual(completed.stderr, "")

    def test_cli_on_invalid_fixture_exits_invalid(self):
        completed = self._cli(str(_INVALID))
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(completed.stdout, "")
        self.assertIn("overlapping_train_test_ids", completed.stderr)
        self.assertNotIn("blocked_empirical", completed.stdout)
        self.assertNotIn("auroc", completed.stderr.lower())

    def test_cli_imports_only_the_local_package(self):
        text = _CLI.read_text(encoding="utf-8")
        for name in ("numpy", "torch", "requests", "pydantic", "click"):
            self.assertNotIn(name, text)


if __name__ == "__main__":
    unittest.main()
