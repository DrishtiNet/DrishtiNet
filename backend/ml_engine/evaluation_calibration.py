"""Fit and apply offline isotonic calibration.

[INPUT]: Accepts paired scalar scores and binary labels from one calibration partition and model step.
[OUTPUT]: Exposes fit_isotonic, apply_isotonic, and the JSON-compatible IsotonicCalibration type.
[POS]: Provides calibration for offline evaluation with no serving dependencies.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from bisect import bisect_left
from collections.abc import Iterable, Mapping, Set
from math import isfinite
from typing import Literal, TypedDict


class IsotonicCalibration(TypedDict):
    schema_version: Literal[1]
    method: Literal["isotonic"]
    score_thresholds: list[float]
    probabilities: list[float]


_FIT_ERROR = "isotonic fit requires paired finite scores and both binary labels"


def _finite_score(score: float) -> float:
    if type(score) not in (int, float):
        raise ValueError("calibration score must be a finite floating-point value")
    try:
        value = float(score)
    except OverflowError:
        raise ValueError("calibration score must be a finite floating-point value") from None
    if not isfinite(value) or value != score:
        raise ValueError("calibration score must be a finite floating-point value")
    # Use the same serialized threshold for positive and negative zero.
    return value + 0.0


def fit_isotonic(scores: Iterable[float], labels: Iterable[int]) -> IsotonicCalibration:
    """Fit one model step using only its calibration scores and aligned labels."""
    totals_by_score: dict[float, tuple[int, int]] = {}
    positive_count = 0
    sample_count = 0
    try:
        unordered_or_text = (Mapping, Set, str, bytes, bytearray)
        if isinstance(scores, unordered_or_text) or isinstance(labels, unordered_or_text):
            raise ValueError(_FIT_ERROR)
        for score, label in zip(scores, labels, strict=True):
            score = _finite_score(score)
            if not 0 <= score <= 1 or type(label) is not int or label not in (0, 1):
                raise ValueError(_FIT_ERROR)
            positive = label
            positives, count = totals_by_score.get(score, (0, 0))
            totals_by_score[score] = (positives + positive, count + 1)
            positive_count += positive
            sample_count += 1
    except (TypeError, ValueError):
        raise ValueError(_FIT_ERROR) from None
    if not 0 < positive_count < sample_count:
        raise ValueError(_FIT_ERROR)

    thresholds = sorted(totals_by_score)
    blocks: list[tuple[int, int, int]] = []
    for score in thresholds:
        positives, count = totals_by_score[score]
        blocks.append((1, positives, count))
        while len(blocks) > 1:
            left_scores, left_positives, left_count = blocks[-2]
            right_scores, right_positives, right_count = blocks[-1]
            # Compare the weighted means exactly before pooling adjacent blocks.
            if left_positives * right_count <= right_positives * left_count:
                break
            blocks.pop()
            blocks[-1] = (
                left_scores + right_scores,
                left_positives + right_positives,
                left_count + right_count,
            )

    probabilities: list[float] = []
    for score_count, positives, count in blocks:
        probabilities.extend([positives / count] * score_count)
    return {
        "schema_version": 1,
        "method": "isotonic",
        "score_thresholds": thresholds,
        "probabilities": probabilities,
    }


def apply_isotonic(calibration: IsotonicCalibration, score: float) -> float:
    """Apply a fitted or JSON-round-tripped mapping to a single finite score."""
    if calibration.get("schema_version") != 1 or calibration.get("method") != "isotonic":
        raise ValueError("unsupported isotonic calibration mapping")
    score = _finite_score(score)
    if not 0 <= score <= 1:
        raise ValueError("calibration score must be in [0, 1]")
    thresholds = calibration["score_thresholds"]
    probabilities = calibration["probabilities"]
    right = bisect_left(thresholds, score)
    if right == 0:
        return probabilities[0]
    if right == len(thresholds):
        return probabilities[-1]
    if score == thresholds[right]:
        return probabilities[right]

    lower_score, upper_score = thresholds[right - 1], thresholds[right]
    fraction = (score - lower_score) / (upper_score - lower_score)
    lower_probability, upper_probability = probabilities[right - 1], probabilities[right]
    probability = lower_probability + fraction * (upper_probability - lower_probability)
    return min(1.0, max(0.0, probability))
