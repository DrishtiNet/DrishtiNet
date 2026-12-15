"""
[INPUT]: Uses development-capture labels and the temporal feature order for the verified checkpoint.
[OUTPUT]: Provides development_prevalence and last_window_input.
[POS]: Supplies offline evaluation inputs for the empirical baseline and paired temporal ablation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

from .forecast_contract import TEMPORAL_FEATURE_ORDER

if TYPE_CHECKING:
    from torch import Tensor

_STEP_COUNT = 5


def development_prevalence(development_labels: Iterable[Sequence[int]]) -> dict[int, float]:
    """Fit step 1–5 prevalence using one ordered row of integer 0/1 labels per development capture."""
    positive_counts = [0] * _STEP_COUNT
    capture_count = 0
    for capture_count, labels in enumerate(development_labels, start=1):
        if (
            not isinstance(labels, Sequence)
            or isinstance(labels, (str, bytes, bytearray, memoryview))
            or len(labels) != _STEP_COUNT
        ):
            raise ValueError("Each development capture must have five ordered step labels")
        for index, label in enumerate(labels):
            if type(label) is not int or label not in (0, 1):
                raise ValueError("Each development step label must be the integer 0 or 1")
            positive_counts[index] += label

    if capture_count == 0:
        raise ValueError("At least one development capture is required")
    return {step: count / capture_count for step, count in enumerate(positive_counts, start=1)}


def last_window_input(sequence: Tensor) -> Tensor:
    """Keep the last temporal window from the same input used for the full rollout."""
    from torch import Tensor

    if not isinstance(sequence, Tensor):
        raise TypeError("Temporal input must be a tensor")
    if (
        sequence.ndim != 3
        or sequence.shape[0] != 1
        or sequence.shape[1] == 0
        or sequence.shape[2] != len(TEMPORAL_FEATURE_ORDER)
    ):
        raise ValueError("Temporal input must have shape (1, windows, 32) with at least one window")
    return sequence[:, -1:, :]
