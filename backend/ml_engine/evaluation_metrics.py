"""
[INPUT]: depends on paired unit-interval scores and binary labels for one model step
[OUTPUT]: provides compute_step_metrics for JSON-serializable offline evaluation
[POS]: computes ranking and reliability metrics for raw or calibrated step outputs
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from bisect import bisect_right
from collections.abc import Iterable
from itertools import groupby
from math import fsum
from operator import itemgetter


_BIN_EDGES = tuple(index / 10 for index in range(11))
_BIN_CUTS = _BIN_EDGES[1:-1]


def _ranking_metrics(
    pairs: list[tuple[float, int]], positives: int, negatives: int
) -> tuple[float, float]:
    ranked = sorted(pairs, key=itemgetter(0), reverse=True)
    seen_positives = 0
    seen_count = 0
    twice_concordant = 0
    precision_terms = []

    for _, group in groupby(ranked, key=itemgetter(0)):
        labels = [label for _, label in group]
        tied_positives = sum(labels)
        tied_negatives = len(labels) - tied_positives
        # Higher-scored positives get full credit, with half credit for ties.
        twice_concordant += tied_negatives * (2 * seen_positives + tied_positives)
        seen_positives += tied_positives
        seen_count += len(labels)
        precision_terms.append(tied_positives * (seen_positives / seen_count))

    return (
        twice_concordant / (2 * positives * negatives),
        fsum(precision_terms) / positives,
    )


def compute_step_metrics(scores: Iterable[float], labels: Iterable[int]) -> dict:
    """Evaluate one model step using equally long score and label iterables.

    Scores are finite ints or floats in [0, 1]. Labels are integer 0 or 1.
    Invalid values and unequal lengths raise ValueError.

    Use the same function on raw scores or calibrated probabilities. Metrics
    on raw scores are diagnostics and do not establish probability calibration.
    Keep the score source and model-step index alongside the result.

    Average precision sums precision weighted by recall gains at distinct
    score thresholds. Ranking metrics require both classes for this report.
    Brier score and expected calibration error use any nonempty input.
    Status is "ok", "one_class", or "empty". Undefined metrics are None.
    Reliability uses ten equal-width bins, left-closed and right-open except
    that the final bin includes 1. Empty bins have None means and rates.
    """
    pairs = []
    bin_scores = [[] for _ in _BIN_EDGES[:-1]]
    bin_positives = [0] * len(bin_scores)

    for index, (score, label) in enumerate(zip(scores, labels, strict=True)):
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
            raise ValueError(f"Score at index {index} must be a finite number in [0, 1]")
        if type(label) is not int or label not in (0, 1):
            raise ValueError(f"Label at index {index} must be integer 0 or 1")

        prediction = float(score)
        pairs.append((prediction, label))
        bin_index = bisect_right(_BIN_CUTS, prediction)
        bin_scores[bin_index].append(prediction)
        bin_positives[bin_index] += label

    count = len(pairs)
    positives = sum(bin_positives)
    negatives = count - positives
    auroc = average_precision = None
    if positives and negatives:
        auroc, average_precision = _ranking_metrics(pairs, positives, negatives)

    reliability = []
    calibration_terms = []
    for index, predictions in enumerate(bin_scores):
        bin_count = len(predictions)
        mean_prediction = observed_rate = None
        if bin_count:
            mean_prediction = fsum(predictions) / bin_count
            observed_rate = bin_positives[index] / bin_count
            calibration_terms.append(bin_count * abs(mean_prediction - observed_rate))
        reliability.append({
            "lower_bound": _BIN_EDGES[index],
            "upper_bound": _BIN_EDGES[index + 1],
            "count": bin_count,
            "mean_prediction": mean_prediction,
            "observed_rate": observed_rate,
        })

    if not count:
        status = "empty"
    elif not positives or not negatives:
        status = "one_class"
    else:
        status = "ok"

    return {
        "status": status,
        "count": count,
        "positives": positives,
        "auroc": auroc,
        "average_precision": average_precision,
        "brier_score": fsum((score - label) ** 2 for score, label in pairs) / count if count else None,
        "reliability": reliability,
        "expected_calibration_error": fsum(calibration_terms) / count if count else None,
    }
