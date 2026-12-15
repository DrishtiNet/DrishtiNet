"""
[INPUT]: Ordered behaviour windows or frozen predictions with compatible residual scales.
[OUTPUT]: Persistence predictions, reusable residuals, abstentions, and baseline metrics with denominators.
[POS]: Owns DN-G03 residual arithmetic. Callers establish the temporal and evidence contract.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from math import exp, fsum, isfinite
from typing import Literal

from .common import LIMITS, finite_number, utc_datetime, valid_id

Z_CAP = 12.0
SCALE_FLOOR = 1e-6


@dataclass(frozen=True, slots=True)
class BehaviourWindow:
    observation_id: str
    workspace_id: str
    device_id: str
    generation: str
    schema: str
    start: datetime
    end: datetime
    available_at: datetime
    values: tuple[float, ...]
    mask: tuple[bool, ...] | None = None


@dataclass(frozen=True, slots=True)
class WindowDecision:
    observation_id: str
    state: Literal["predicted", "abstain"]
    reason: str | None
    prediction: tuple[float, ...] | None
    target_values: tuple[float, ...] | None
    prior_observation_id: str | None
    score: float | None
    absolute_errors: tuple[float | None, ...] | None
    window_start: datetime
    window_end: datetime


@dataclass(frozen=True, slots=True)
class BehaviourResidual:
    score: float | None
    absolute_errors: tuple[float | None, ...]
    contributions: tuple[float | None, ...]


@dataclass(frozen=True, slots=True)
class PersistenceReplay:
    schema_version: Literal[1]
    predictor: Literal["persistence"]
    ewma: Literal["not_fitted"]
    score_kind: Literal["next_window_behaviour_residual"]
    eligible_windows: int
    abstained_windows: int
    mean_score: float | None
    mean_score_denominator: int
    mean_absolute_error: tuple[float, ...] | None
    mean_absolute_error_denominator: int
    feature_denominators: tuple[int, ...]
    horizon_windows: Literal[1]
    horizon_seconds: float | None
    metrics_state: Literal["ok", "unavailable"]
    scale_floor: float
    z_cap: float
    threshold_note: Literal["not_a_validated_threshold"]
    decisions: tuple[WindowDecision, ...]
    limits: tuple[str, ...] = LIMITS


def _positive(value: object, label: str) -> float:
    number = finite_number(value)
    if number <= 0:
        raise ValueError(f"{label} must be positive")
    return number


def _scales(values: Sequence[float]) -> tuple[float, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence) or len(values) == 0:
        raise ValueError("Residual scales are required")
    scales = tuple(finite_number(value) for value in values)
    if any(scale < 0 for scale in scales):
        raise ValueError("Residual scales must be non-negative")
    return scales


def _weights(values: Sequence[float] | None, width: int) -> tuple[float, ...]:
    if values is None:
        return (1.0,) * width
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence) or len(values) != width:
        raise ValueError("Residual weights must match the scale width")
    weights = tuple(finite_number(value) for value in values)
    if any(weight < 0 for weight in weights):
        raise ValueError("Residual weights must be non-negative")
    return weights


def _residual(prediction, measured, scales, eligible, weights, floor, cap) -> BehaviourResidual:
    errors = []
    contributions = []
    parts = []
    used_weights = []
    for predicted, actual, scale, available, weight in zip(prediction, measured, scales, eligible, weights, strict=True):
        if not available:
            errors.append(None)
            contributions.append(None)
            continue
        error = abs(actual - predicted)
        normalized = 1.0 - exp(-min(error / max(scale, floor), cap))
        errors.append(error)
        contributions.append(normalized)
        parts.append(weight * normalized)
        used_weights.append(weight)
    weight_sum = fsum(used_weights)
    score = fsum(parts) / weight_sum if weight_sum > 0 else None
    return BehaviourResidual(score, tuple(errors), tuple(contributions))


def score_frozen_prediction(
    prediction: Sequence[float], measured: Sequence[float], *,
    scales: Sequence[float], epsilon: float = SCALE_FLOOR, z_cap: float = Z_CAP,
    weights: Sequence[float] | None = None,
) -> BehaviourResidual:
    """Score two compatible, complete vectors after the caller matches their provenance."""
    scales = _scales(scales)
    if len(prediction) != len(measured) or len(prediction) != len(scales):
        raise ValueError("incompatible_width")
    prediction = tuple(finite_number(value) for value in prediction)
    measured = tuple(finite_number(value) for value in measured)
    result = _residual(
        prediction, measured, scales, (True,) * len(scales), _weights(weights, len(scales)),
        _positive(epsilon, "Scale floor"), _positive(z_cap, "Residual cap"),
    )
    if any(error is not None and not isfinite(error) for error in result.absolute_errors):
        raise ValueError("nonfinite_residual")
    return result


def _structure(window: BehaviourWindow) -> str | None:
    if not all(valid_id(value) for value in (
        window.observation_id, window.workspace_id, window.device_id, window.generation, window.schema,
    )):
        return "invalid_identity"
    if utc_datetime(window.start) is None or utc_datetime(window.end) is None or utc_datetime(window.available_at) is None:
        return "invalid_time"
    if window.end <= window.start or window.available_at < window.end:
        return "invalid_interval"
    if isinstance(window.values, (str, bytes)) or not isinstance(window.values, tuple) or len(window.values) == 0:
        return "invalid_value"
    try:
        numbers = tuple(finite_number(value) for value in window.values)
    except ValueError:
        return "invalid_value"
    if numbers != window.values and any(type(value) is not float and float(value) != value for value in window.values):
        return "invalid_value"
    if window.mask is not None:
        if not isinstance(window.mask, tuple) or len(window.mask) != len(window.values):
            return "invalid_mask"
        if any(type(flag) is not bool for flag in window.mask):
            return "invalid_mask"
    return None


def _abstain(
    window: BehaviourWindow,
    reason: str,
    *,
    prior_id: str | None = None,
    target: tuple[float, ...] | None = None,
) -> WindowDecision:
    return WindowDecision(
        observation_id=window.observation_id,
        state="abstain",
        reason=reason,
        prediction=None,
        target_values=target,
        prior_observation_id=prior_id,
        score=None,
        absolute_errors=None,
        window_start=window.start,
        window_end=window.end,
    )


def predict_next(
    prior: BehaviourWindow | None,
    target: BehaviourWindow,
    *,
    scales: Sequence[float],
    epsilon: float = SCALE_FLOOR,
    z_cap: float = Z_CAP,
    weights: Sequence[float] | None = None,
) -> WindowDecision:
    """Predict `target` with the prior window only when that prior is contiguous and same-schema.

    `prediction` is copied from the prior values before the target values are read.
    A gap, schema change, or prior that was not yet available abstains.
    """
    if not isinstance(target, BehaviourWindow):
        raise ValueError("Target window is required")
    scale_tuple = _scales(scales)
    weight_tuple = _weights(weights, len(scale_tuple))
    floor = _positive(epsilon, "Scale floor")
    cap = _positive(z_cap, "Residual cap")
    target_problem = _structure(target)
    if target_problem is not None:
        return _abstain(target, target_problem)
    if prior is None:
        return _abstain(target, "no_prior", target=target.values)
    if not isinstance(prior, BehaviourWindow):
        raise ValueError("Prior window is required")
    prior_problem = _structure(prior)
    if prior_problem is not None:
        return _abstain(target, "invalid_prior", prior_id=prior.observation_id, target=target.values)
    if prior.workspace_id != target.workspace_id or prior.device_id != target.device_id:
        return _abstain(target, "foreign_state", prior_id=prior.observation_id, target=target.values)
    if prior.generation != target.generation:
        return _abstain(target, "stale_generation", prior_id=prior.observation_id, target=target.values)
    if prior.observation_id == target.observation_id:
        return _abstain(target, "same_window", prior_id=prior.observation_id, target=target.values)
    if prior.schema != target.schema:
        return _abstain(target, "schema_mismatch", prior_id=prior.observation_id, target=target.values)
    if prior.end < target.start:
        return _abstain(target, "gap", prior_id=prior.observation_id, target=target.values)
    if prior.end > target.start:
        return _abstain(target, "overlap", prior_id=prior.observation_id, target=target.values)
    if prior.available_at > target.start:
        return _abstain(target, "late_prior", prior_id=prior.observation_id, target=target.values)
    if len(prior.values) != len(target.values) or len(prior.values) != len(scale_tuple):
        return _abstain(target, "incompatible_width", prior_id=prior.observation_id, target=target.values)

    prediction = tuple(float(value) for value in prior.values)
    measured = tuple(float(value) for value in target.values)
    prior_mask = prior.mask if prior.mask is not None else (True,) * len(prediction)
    target_mask = target.mask if target.mask is not None else (True,) * len(measured)
    residual = _residual(
        prediction, measured, scale_tuple,
        (previous and current for previous, current in zip(prior_mask, target_mask, strict=True)),
        weight_tuple, floor, cap,
    )
    if residual.score is None:
        return _abstain(target, "no_eligible_feature", prior_id=prior.observation_id, target=measured)
    if residual.score < 0.0 or residual.score > 1.0:
        return _abstain(target, "invalid_score", prior_id=prior.observation_id, target=measured)
    return WindowDecision(
        observation_id=target.observation_id,
        state="predicted",
        reason=None,
        prediction=prediction,
        target_values=measured,
        prior_observation_id=prior.observation_id,
        score=residual.score,
        absolute_errors=residual.absolute_errors,
        window_start=target.start,
        window_end=target.end,
    )


def _contradictions(windows: Sequence[BehaviourWindow]) -> set[str]:
    blocked: set[str] = set()
    first: dict[str, BehaviourWindow] = {}
    for window in windows:
        previous = first.get(window.observation_id)
        if previous is None:
            first[window.observation_id] = window
        elif previous != window:
            blocked.add(window.observation_id)
    intervals: dict[tuple[str, str, str, datetime, datetime], list[BehaviourWindow]] = {}
    for window in first.values():
        if window.observation_id in blocked:
            continue
        key = (window.workspace_id, window.device_id, window.generation, window.start, window.end)
        intervals.setdefault(key, []).append(window)
    for group in intervals.values():
        signatures = {(window.schema, window.values, window.mask) for window in group}
        if len(signatures) > 1:
            blocked.update(window.observation_id for window in group)
    return blocked


def replay_persistence(
    windows: Sequence[BehaviourWindow],
    *,
    scales: Sequence[float],
    epsilon: float = SCALE_FLOOR,
    z_cap: float = Z_CAP,
    weights: Sequence[float] | None = None,
) -> PersistenceReplay:
    """Replay persistence over each device series and report errors only on eligible windows.

    The denominator of each mean is the count of eligible windows. Zero eligible
    windows leave the metrics unavailable instead of reporting zero error.
    EWMA is not fitted: no approved coefficients are supplied.
    """
    scale_tuple = _scales(scales)
    weight_tuple = _weights(weights, len(scale_tuple))
    floor = _positive(epsilon, "Scale floor")
    cap = _positive(z_cap, "Residual cap")
    if isinstance(windows, (str, bytes)) or not isinstance(windows, Sequence):
        raise ValueError("Windows must be a sequence")
    typed: list[BehaviourWindow] = []
    for index, window in enumerate(windows):
        if not isinstance(window, BehaviourWindow):
            raise ValueError(f"Window {index} is not a behaviour window")
        typed.append(window)
    blocked = _contradictions(typed)
    unique: list[BehaviourWindow] = []
    seen: set[str] = set()
    for window in typed:
        if window.observation_id in seen:
            continue
        seen.add(window.observation_id)
        unique.append(window)
    unique.sort(key=lambda window: (
        window.workspace_id, window.device_id, window.generation, window.start, window.end, window.observation_id,
    ))
    series: dict[tuple[str, str, str], list[BehaviourWindow]] = {}
    for window in unique:
        series.setdefault((window.workspace_id, window.device_id, window.generation), []).append(window)

    decisions: list[WindowDecision] = []
    for key in sorted(series):
        group = series[key]
        for index, window in enumerate(group):
            if window.observation_id in blocked:
                decisions.append(_abstain(window, "contradictory_window", target=window.values))
                continue
            prior = group[index - 1] if index else None
            if prior is not None and prior.observation_id in blocked:
                decisions.append(_abstain(
                    window, "invalid_prior", prior_id=prior.observation_id, target=window.values,
                ))
                continue
            decisions.append(predict_next(
                prior,
                window,
                scales=scale_tuple,
                epsilon=floor,
                z_cap=cap,
                weights=weight_tuple,
            ))

    eligible = [decision for decision in decisions if decision.state == "predicted"]
    width = len(scale_tuple)
    sums = [0.0] * width
    counts = [0] * width
    uniform = True
    for decision in eligible:
        errors = decision.absolute_errors or ()
        if len(errors) != width or any(error is None for error in errors):
            uniform = False
        for index in range(min(width, len(errors))):
            error = errors[index]
            if error is None:
                continue
            sums[index] += error
            counts[index] += 1
    denominator = len(eligible)
    if denominator == 0 or not uniform:
        mae = None
        mae_denominator = 0 if denominator == 0 else denominator
        metrics_state: Literal["ok", "unavailable"] = "unavailable" if denominator == 0 else "ok"
        mean_score = None if denominator == 0 else fsum(decision.score or 0.0 for decision in eligible) / denominator
    else:
        mae = tuple(sums[index] / denominator for index in range(width))
        mae_denominator = denominator
        mean_score = fsum(decision.score or 0.0 for decision in eligible) / denominator
        metrics_state = "ok"
    durations = {(decision.window_end - decision.window_start).total_seconds() for decision in eligible}
    horizon = durations.pop() if len(durations) == 1 else None
    return PersistenceReplay(
        schema_version=1,
        predictor="persistence",
        ewma="not_fitted",
        score_kind="next_window_behaviour_residual",
        eligible_windows=denominator,
        abstained_windows=len(decisions) - denominator,
        mean_score=mean_score,
        mean_score_denominator=denominator,
        mean_absolute_error=mae,
        mean_absolute_error_denominator=mae_denominator if uniform else 0,
        feature_denominators=tuple(counts),
        horizon_windows=1,
        horizon_seconds=horizon,
        metrics_state="unavailable" if denominator == 0 else metrics_state,
        scale_floor=floor,
        z_cap=cap,
        threshold_note="not_a_validated_threshold",
        decisions=tuple(decisions),
    )
