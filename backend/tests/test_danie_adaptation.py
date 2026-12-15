"""Fixture checks for evaluation-gated adaptation.

[INPUT]: Disposable observations and a temporary SQLite file. No dataset and no network.
[OUTPUT]: Pass or fail for consent, drift, the gate, promotion, and two local cycles.
[POS]: DN-R01 through DN-R05. A passing test is not a native workflow qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from ml_engine.danie_adaptation.drift import build_candidate, flag_drift
from ml_engine.danie_adaptation.gate import MIN_VALIDATION, Seal, evaluate
from ml_engine.danie_adaptation.governance import SOURCE_CAP, Governance, Observation
from ml_engine.danie_adaptation.promotion import PromotionError, PromotionStore

_PACKAGE = Path(__file__).resolve().parents[1] / "ml_engine" / "danie_adaptation"


def _observation(identifier: str, value: float, **flags: bool) -> Observation:
    return Observation(
        identifier,
        "endpoint-a",
        value,
        authorized=flags.get("authorized", True),
        poisoned=flags.get("poisoned", False),
        revoked=flags.get("revoked", False),
        partial=flags.get("partial", False),
        stale=flags.get("stale", False),
    )


def _ids(prefix: str, count: int) -> list[str]:
    return [f"{prefix}-{index}" for index in range(count)]


def _passing_gate(artifact: bytes, seal: Seal | None = None) -> dict[str, object]:
    return evaluate(
        artifact,
        train_ids=_ids("train", 40),
        validation_ids=_ids("val", MIN_VALIDATION),
        calibration_ids=_ids("cal", 10),
        test_ids=_ids("test", 10),
        frozen_false_alerts=2,
        candidate_false_alerts=2,
        coverage=0.9,
        cpu_ms=10,
        memory_bytes=1024,
        seal=seal or Seal(),
    )


class GovernanceTests(unittest.TestCase):
    def test_denied_consent_stores_nothing(self):
        governance = Governance(consent=False)
        self.assertEqual(governance.admit(_observation("e1", 1.0)), "consent_denied")
        self.assertEqual(governance.training_rows(), ())
        self.assertEqual(governance.manifest()["admitted_count"], 0)
        self.assertFalse(governance.manifest()["values_included"])

    def test_exclusions_cap_duplicate_and_tombstone(self):
        governance = Governance(consent=True)
        self.assertEqual(governance.admit(_observation("poison", 1.0, poisoned=True)), "poisoned")
        self.assertEqual(governance.admit(_observation("revoked", 1.0, revoked=True)), "revoked")
        self.assertEqual(governance.admit(_observation("open", 1.0, authorized=False)), "unauthorized")
        self.assertEqual(governance.admit(_observation("partial", 1.0, partial=True)), "partial")
        self.assertEqual(governance.admit(_observation("stale", 1.0, stale=True)), "stale")
        self.assertEqual(governance.admit(_observation("kept", 1.0)), "admitted")
        self.assertEqual(governance.admit(_observation("kept", 1.0)), "duplicate")
        for index in range(SOURCE_CAP - 1):
            self.assertEqual(governance.admit(_observation(f"more-{index}", 1.0)), "admitted")
        self.assertEqual(governance.admit(_observation("over-cap", 1.0)), "source_cap")
        governance.delete("kept")
        self.assertEqual(governance.admit(_observation("kept", 1.0)), "deleted")
        self.assertNotIn("kept", [row.evidence_id for row in governance.training_rows()])
        manifest = governance.manifest()
        self.assertNotIn("value", manifest)
        self.assertEqual(manifest["digest"], governance.manifest()["digest"])


class DriftAndGateTests(unittest.TestCase):
    def test_shift_is_flagged_without_authorization(self):
        report = flag_drift([1.0] * 20, [10.0] * 20)
        self.assertTrue(report["flagged"])
        self.assertFalse(report["authorizes_adaptation"])

    def test_cancel_and_nonfinite_leave_no_artifact(self):
        rows = (_observation("e1", 1.0),)
        self.assertFalse(build_candidate(rows, cancel=True)["ok"])
        self.assertFalse(build_candidate((_observation("e1", float("inf")),))["ok"])
        self.assertFalse(build_candidate(rows, max_iterations=0)["ok"])

    def test_gate_rejects_defined_failures_and_seals_retune(self):
        artifact = build_candidate(tuple(_observation(f"e{index}", 1.0) for index in range(4)))
        self.assertTrue(artifact["ok"])
        raw = artifact["artifact"]
        assert isinstance(raw, bytes)
        seal = Seal()
        accepted = _passing_gate(raw, seal)
        self.assertTrue(accepted["accepted"])
        self.assertEqual(accepted["digest"], artifact["digest"])
        again = _passing_gate(raw, seal)
        self.assertEqual(again, accepted)

        other = build_candidate(tuple(_observation(f"z{index}", 2.0) for index in range(4)))
        assert isinstance(other["artifact"], bytes)
        with self.assertRaises(Exception) as raised:
            _passing_gate(other["artifact"], seal)
        self.assertEqual(getattr(raised.exception, "code", None), "retune")

        contaminated = dict(
            train_ids=["shared", *_ids("train", 39)],
            validation_ids=["shared", *_ids("val", MIN_VALIDATION - 1)],
            calibration_ids=_ids("cal", 10),
            test_ids=_ids("test", 10),
        )
        rejected = evaluate(
            raw,
            frozen_false_alerts=2,
            candidate_false_alerts=4,
            coverage=0.1,
            cpu_ms=5000,
            memory_bytes=1024,
            seal=Seal(),
            **contaminated,
        )
        self.assertFalse(rejected["accepted"])
        self.assertIn("contamination", rejected["reasons"])
        self.assertIn("regression", rejected["reasons"])
        self.assertIn("low_coverage", rejected["reasons"])
        short = evaluate(
            raw,
            train_ids=_ids("train", 5),
            validation_ids=_ids("val", 2),
            calibration_ids=_ids("cal", 2),
            test_ids=_ids("held", 2),
            frozen_false_alerts=1,
            candidate_false_alerts=1,
            coverage=0.9,
            cpu_ms=1,
            memory_bytes=1,
            seal=Seal(),
        )
        self.assertIn("insufficient_validation", short["reasons"])


class PromotionCycleTests(unittest.TestCase):
    def test_two_cycles_crash_points_and_rollback(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = PromotionStore(Path(temporary) / "adapt.sqlite3")
            initial = build_candidate(tuple(_observation(f"base-{index}", 1.0) for index in range(8)))
            assert isinstance(initial["artifact"], bytes)
            store.install_initial(initial["artifact"])
            store.add_decision("window-1", "normal_score")
            before_decisions = store.decisions()
            active = store.pointer()

            failed = build_candidate(tuple(_observation(f"bad-{index}", 3.0) for index in range(8)))
            assert isinstance(failed["artifact"], bytes)
            failed_report = evaluate(
                failed["artifact"],
                train_ids=_ids("train", 40),
                validation_ids=_ids("val", MIN_VALIDATION),
                calibration_ids=_ids("cal", 10),
                test_ids=_ids("fail-test", 10),
                frozen_false_alerts=1,
                candidate_false_alerts=5,
                coverage=0.9,
                cpu_ms=10,
                memory_bytes=100,
                seal=Seal(),
            )
            self.assertFalse(failed_report["accepted"])
            failed_report["bound_generation"] = active["generation"]
            with self.assertRaises(PromotionError) as refused:
                store.promote(
                    failed["artifact"],
                    failed_report,
                    approved=True,
                    expected_generation=active["generation"],
                )
            self.assertEqual(refused.exception.code, "gate_rejected")
            self.assertEqual(store.pointer(), active)

            passed = build_candidate(tuple(_observation(f"good-{index}", 1.0) for index in range(8)))
            assert isinstance(passed["artifact"], bytes)
            report = _passing_gate(passed["artifact"])
            report["bound_generation"] = active["generation"]
            self.assertEqual(store.pointer(), active)
            with self.assertRaises(PromotionError) as unapproved:
                store.promote(
                    passed["artifact"],
                    report,
                    approved=False,
                    expected_generation=active["generation"],
                )
            self.assertEqual(unapproved.exception.code, "not_approved")

            crashed = store.promote(
                passed["artifact"],
                report,
                approved=True,
                expected_generation=active["generation"],
                crash="before_swap",
            )
            self.assertEqual(crashed["active_digest"], active["active_digest"])
            promoted = store.promote(
                passed["artifact"],
                report,
                approved=True,
                expected_generation=active["generation"],
                crash="after_swap",
            )
            self.assertEqual(promoted["active_digest"], passed["digest"])
            self.assertEqual(promoted["previous_digest"], active["active_digest"])
            self.assertEqual(store.decisions(), before_decisions)

            stale = dict(report)
            stale["bound_generation"] = active["generation"]
            with self.assertRaises(PromotionError) as stale_error:
                store.promote(
                    passed["artifact"],
                    stale,
                    approved=True,
                    expected_generation=active["generation"],
                )
            self.assertEqual(stale_error.exception.code, "stale_or_concurrent")

            tampered = bytearray(passed["artifact"])
            tampered[0] ^= 1
            with self.assertRaises(PromotionError) as tamper_error:
                store.promote(
                    bytes(tampered),
                    report,
                    approved=True,
                    expected_generation=promoted["generation"],
                )
            self.assertEqual(tamper_error.exception.code, "tampered")

            cancelled = dict(report)
            cancelled["bound_generation"] = promoted["generation"]
            cancelled["cancelled"] = True
            with self.assertRaises(PromotionError) as cancel_error:
                store.promote(
                    passed["artifact"],
                    cancelled,
                    approved=True,
                    expected_generation=promoted["generation"],
                )
            self.assertEqual(cancel_error.exception.code, "cancelled")

            restored = store.rollback()
            self.assertEqual(restored["active_digest"], active["active_digest"])
            self.assertEqual(store.decisions(), before_decisions)
            reopened = store.reopen()
            self.addCleanup(reopened.close)
            self.assertEqual(reopened.pointer()["active_digest"], active["active_digest"])

    def test_incompatible_rollback_keeps_the_active_pointer(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = PromotionStore(Path(temporary) / "adapt.sqlite3")
            initial = build_candidate(tuple(_observation(f"base-{index}", 1.0) for index in range(4)))
            assert isinstance(initial["artifact"], bytes)
            store.install_initial(initial["artifact"])
            store._connection.execute(
                "INSERT INTO bundles(digest, body) VALUES (?, ?)",
                ("bad", '{"schema":"other","median":1,"sigma":1,"epsilon":1}'),
            )
            store._connection.execute("UPDATE pointer SET previous_digest = 'bad'")
            store._connection.commit()
            before = store.pointer()["active_digest"]
            with self.assertRaises(PromotionError) as error:
                store.rollback()
            self.assertEqual(error.exception.code, "incompatible_rollback")
            self.assertEqual(store.pointer()["active_digest"], before)
            store.close()


class SourceBoundaryTests(unittest.TestCase):
    def test_package_does_not_import_network_modules(self):
        forbidden = {"socket", "urllib", "http", "requests", "pickle"}
        for path in _PACKAGE.glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = {alias.name.split(".", 1)[0] for alias in node.names}
                    self.assertTrue(names.isdisjoint(forbidden), path.name)
                if isinstance(node, ast.ImportFrom):
                    root = (node.module or "").split(".", 1)[0]
                    self.assertNotIn(root, forbidden, path.name)


class PairwiseGateTests(unittest.TestCase):
    def test_validation_and_test_overlap_and_negative_metrics_are_rejected(self):
        artifact = build_candidate(tuple(_observation(f"e{index}", 1.0) for index in range(4)))
        raw = artifact["artifact"]
        overlapped = evaluate(
            raw,
            train_ids=_ids("train", 40),
            validation_ids=["shared", *_ids("val", MIN_VALIDATION - 1)],
            calibration_ids=_ids("cal", 10),
            test_ids=["shared", *_ids("test", 4)],
            frozen_false_alerts=1,
            candidate_false_alerts=1,
            coverage=0.9,
            cpu_ms=1,
            memory_bytes=1,
            seal=Seal(),
        )
        self.assertIn("validation_test_overlap", overlapped["reasons"])
        self.assertFalse(overlapped["accepted"])
        negative = evaluate(
            raw,
            train_ids=_ids("train", 40),
            validation_ids=_ids("val", MIN_VALIDATION),
            calibration_ids=_ids("cal", 10),
            test_ids=_ids("neg", 5),
            frozen_false_alerts=-1,
            candidate_false_alerts=0,
            coverage=0.9,
            cpu_ms=1,
            memory_bytes=1,
            seal=Seal(),
        )
        self.assertIn("invalid_metric", negative["reasons"])
        self.assertFalse(negative["accepted"])

    def test_controlled_evaluator_rejects_shared_devices_and_promotes_without_a_caller_metric(self):
        from ml_engine.danie_adaptation.gate import evaluate_sealed
        from ml_engine.danie_adaptation.promotion import PromotionStore

        def rows_for(prefix: str, count: int, start: int, device: str, scenario: str):
            return [
                {
                    "id": f"{prefix}-{index}",
                    "device": f"{device}-{index}",
                    "scenario": f"{scenario}-{index}",
                    "observed_at_ms": start + index,
                    "label": "benign",
                    "frozen_prediction": "clear",
                    "candidate_prediction": "clear",
                }
                for index in range(count)
            ]

        rows = [
            *rows_for("train", 40, 1_000, "train-device", "train-scenario"),
            *rows_for("val", MIN_VALIDATION, 2_000, "val-device", "val-scenario"),
            *rows_for("cal", 10, 3_000, "cal-device", "cal-scenario"),
            *rows_for("test", 10, 4_000, "test-device", "test-scenario"),
        ]
        artifact = build_candidate(tuple(_observation(f"kept-{index}", 1.0) for index in range(4)))
        raw = artifact["artifact"]
        shared = [dict(rows[-1], device=rows[0]["device"])]
        shared_rows = rows[:-1] + shared
        rejected = evaluate_sealed(
            raw,
            rows=shared_rows,
            train_ids=[row["id"] for row in rows if row["id"].startswith("train")],
            validation_ids=[row["id"] for row in rows if row["id"].startswith("val")],
            calibration_ids=[row["id"] for row in rows if row["id"].startswith("cal")],
            test_ids=[row["id"] for row in rows if row["id"].startswith("test")],
            baseline_digest="ab" * 32,
            feature_contract="danie-counter-v1",
            policy_revision="fixture-k-of-n-v1",
            workspace_id="11111111-1111-4111-8111-111111111111",
            seal=Seal(),
        )
        self.assertIn("device_overlap", rejected["reasons"])
        self.assertFalse(rejected["caller_metrics_accepted"])
        self.assertFalse(rejected["accepted"])

        with tempfile.TemporaryDirectory() as temporary:
            store = PromotionStore(Path(temporary) / "adapt.sqlite3")
            initial = build_candidate(tuple(_observation(f"base-{index}", 1.0) for index in range(4)))
            store.install_initial(initial["artifact"])
            promoted = store.promote_controlled(
                raw,
                rows=rows,
                train_ids=[row["id"] for row in rows if row["id"].startswith("train")],
                validation_ids=[row["id"] for row in rows if row["id"].startswith("val")],
                calibration_ids=[row["id"] for row in rows if row["id"].startswith("cal")],
                test_ids=[row["id"] for row in rows if row["id"].startswith("test")],
                baseline_digest=initial["digest"],
                feature_contract="danie-counter-v1",
                policy_revision="fixture-k-of-n-v1",
                workspace_id="11111111-1111-4111-8111-111111111111",
                expected_generation=1,
                authorization="native_operator",
                seal=Seal(),
            )
            self.assertEqual(promoted["active_digest"], artifact["digest"])
            self.assertNotEqual(promoted["previous_digest"], promoted["active_digest"])


if __name__ == "__main__":
    unittest.main()
