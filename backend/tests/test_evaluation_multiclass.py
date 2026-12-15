"""
[INPUT]: Uses synthetic observed and predicted classes with hand-computed outcomes.
[OUTPUT]: Exercises multiclass counts, denominator rules, and input rejection.
[POS]: Covers the pure offline evaluator without loading captures or a model.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import unittest

from ml_engine.evaluation_multiclass import compute_multiclass_metrics


class EvaluationMulticlassTests(unittest.TestCase):
    def test_imbalanced_classes_use_ordered_confusion_axes_and_equal_macro_weights(self):
        labels = ("scan", "normal", "flood")
        observations = ["normal"] * 8 + ["scan", "scan", "flood"]
        predictions = ["normal"] * 6 + ["scan", "flood", "scan", "normal", "flood"]

        report = compute_multiclass_metrics(labels, observations, predictions, benign_label="normal")

        self.assertEqual(report["labels"], list(labels))
        self.assertEqual(report["benign_label"], "normal")
        self.assertEqual(report["confusion_matrix"], [[1, 1, 0], [1, 6, 1], [0, 0, 1]])
        self.assertEqual(report["per_class"], {
            "scan": {"support": 2, "abstentions": 0, "precision": 1 / 2, "recall": 1 / 2, "f1": 1 / 2},
            "normal": {"support": 8, "abstentions": 0, "precision": 6 / 7, "recall": 3 / 4, "f1": 4 / 5},
            "flood": {"support": 1, "abstentions": 0, "precision": 1 / 2, "recall": 1, "f1": 2 / 3},
        })
        self.assertAlmostEqual(report["macro_f1"], 59 / 90)
        self.assertEqual(report["benign_false_alert_count"], 2)
        self.assertEqual(report["benign_false_alert_rate"], 1 / 4)
        self.assertEqual((report["count"], report["scored_count"], report["abstentions"]), (11, 11, 0))

    def test_abstentions_remain_in_support_and_benign_denominator(self):
        report = compute_multiclass_metrics(
            ["normal", "scan"],
            iter(["normal", "normal", "normal", "scan", "scan"]),
            iter(["normal", "scan", None, "scan", None]),
            benign_label="normal",
        )

        self.assertEqual(report["confusion_matrix"], [[1, 1], [0, 1]])
        self.assertEqual(report["per_class"], {
            "normal": {"support": 3, "abstentions": 1, "precision": 1, "recall": 1 / 3, "f1": 1 / 2},
            "scan": {"support": 2, "abstentions": 1, "precision": 1 / 2, "recall": 1 / 2, "f1": 1 / 2},
        })
        self.assertEqual(report["macro_f1"], 1 / 2)
        self.assertEqual(report["benign_false_alert_count"], 1)
        self.assertEqual(report["benign_false_alert_rate"], 1 / 3)
        self.assertEqual((report["count"], report["scored_count"], report["abstentions"]), (5, 3, 2))

    def test_absent_classes_remain_in_the_report(self):
        report = compute_multiclass_metrics(
            ["normal", "scan", "flood"], ["scan", "scan"], ["scan", "flood"], benign_label="normal",
        )

        self.assertEqual(report["confusion_matrix"], [[0, 0, 0], [0, 1, 1], [0, 0, 0]])
        self.assertEqual(report["per_class"], {
            "normal": {"support": 0, "abstentions": 0, "precision": None, "recall": None, "f1": None},
            "scan": {"support": 2, "abstentions": 0, "precision": 1, "recall": 1 / 2, "f1": 2 / 3},
            "flood": {"support": 0, "abstentions": 0, "precision": 0, "recall": None, "f1": 0},
        })
        self.assertAlmostEqual(report["macro_f1"], 1 / 3)
        self.assertEqual(report["benign_false_alert_count"], 0)
        self.assertIsNone(report["benign_false_alert_rate"])

    def test_all_abstentions_yield_zero_recall_and_undefined_precision(self):
        report = compute_multiclass_metrics(["normal", "scan"], ["normal"], [None], benign_label="normal")

        self.assertEqual(report["per_class"]["normal"], {
            "support": 1, "abstentions": 1, "precision": None, "recall": 0, "f1": 0,
        })
        self.assertEqual(report["macro_f1"], 0)
        self.assertEqual(report["benign_false_alert_rate"], 0)
        self.assertEqual((report["count"], report["scored_count"], report["abstentions"]), (1, 0, 1))

    def test_empty_cohort_yields_undefined_aggregate_rates(self):
        report = compute_multiclass_metrics(["normal", "scan"], [], [], benign_label="normal")

        self.assertEqual(report["confusion_matrix"], [[0, 0], [0, 0]])
        self.assertEqual((report["count"], report["scored_count"], report["abstentions"]), (0, 0, 0))
        self.assertIsNone(report["macro_f1"])
        self.assertIsNone(report["benign_false_alert_rate"])

    def test_rejects_unknown_labels_and_misaligned_observations(self):
        for observations, predictions, error in (
            (["unknown"], ["normal"], "Unknown observation label"),
            ([None], ["normal"], "Unknown observation label"),
            (["normal"], ["unknown"], "Unknown prediction label"),
            (["normal"], [], "zip"),
            ([], ["normal"], "zip"),
        ):
            with self.subTest(observations=observations, predictions=predictions):
                with self.assertRaisesRegex(ValueError, error):
                    compute_multiclass_metrics(["normal", "scan"], observations, predictions, benign_label="normal")

    def test_rejects_invalid_class_vocabulary(self):
        for labels, benign_label in (
            ([], "normal"),
            (["normal", "normal"], "normal"),
            (["normal", ""], "normal"),
            (["normal", None], "normal"),
            ({"normal", "scan"}, "normal"),
            ("normal", "normal"),
            (["scan", "flood"], "normal"),
        ):
            with self.subTest(labels=labels, benign_label=benign_label):
                with self.assertRaises(ValueError):
                    compute_multiclass_metrics(labels, [], [], benign_label=benign_label)
