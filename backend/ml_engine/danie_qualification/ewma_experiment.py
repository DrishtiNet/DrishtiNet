"""Compare causal next-window counter predictors in a pinned synthetic experiment.

[INPUT]: Chronological counter partitions and opt-in EWMA coefficients, cadence, and fit bounds.
[OUTPUT]: Frozen and approved-update residual diagnostics with exact prediction and exposure denominators.
[POS]: Offline comparator only. Shared DANIE residual arithmetic scores complete observed vectors.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from statistics import fmean

from ml_engine.adaptive_network.contract import FEATURE_ORDER
from ml_engine.adaptive_network.features import CounterObservation, classify_observation, transform_observation
from ml_engine.adaptive_network.jsonutil import canonical_json
from ml_engine.adaptive_network.score import robust_deviation
from ml_engine.danie_graph.prediction import score_frozen_prediction

from .evaluation_input import EvaluationInput, LabeledWindow


@dataclass(frozen=True, slots=True)
class Forecast:
    evidence_id: str
    prior_id: str | None
    prediction: tuple[float, ...] | None
    measured: tuple[float, ...] | None
    reason: str | None


def _digest(document: object) -> str:
    return sha256(canonical_json(document)).hexdigest()


def _observation_reason(row: LabeledWindow, horizon_ms: int, fitting: bool) -> str | None:
    if not row.authorized:
        return "unauthorized"
    counter = row.observation
    status, reasons = classify_observation(counter)
    if status != "eligible":
        return reasons[0]
    if counter.interval_end_ms - counter.interval_start_ms != horizon_ms:
        return "incompatible_duration"
    if fitting and (row.label or not row.reference_approved):
        return "unapproved_fit_observation"
    return None


def _chain_reason(prior: CounterObservation, target: CounterObservation, have_state: bool) -> str | None:
    if prior.context != target.context:
        return "incompatible_context"
    if prior.interval_end_ms != target.interval_start_ms:
        return "gap"
    if prior.sequence + 1 != target.sequence:
        return "sequence_gap"
    if not have_state:
        return "prior_ineligible"
    if prior.available_at_ms > target.interval_start_ms:
        return "late_prior"
    return None


def forecasts(
    rows: tuple[LabeledWindow, ...], *, alpha_bps: int, horizon_ms: int, fitting: bool = False,
) -> list[Forecast]:
    """Freeze each prediction from prior available state before reading the target vector."""
    alpha = alpha_bps / 10_000
    previous: dict[str, CounterObservation] = {}
    values_by_device: dict[str, tuple[float, ...]] = {}
    result = []
    for row in rows:
        counter = row.observation
        device = counter.endpoint_id
        prior = previous.get(device)
        previous[device] = counter
        reason = _observation_reason(row, horizon_ms, fitting)
        if reason is not None:
            values_by_device.pop(device, None)
            result.append(Forecast(counter.evidence_id, None, None, None, reason))
            continue
        reason = "no_prior" if prior is None else _chain_reason(prior, counter, device in values_by_device)
        prediction = values_by_device[device] if reason is None else None
        measured = transform_observation(counter).values
        result.append(Forecast(counter.evidence_id, prior.evidence_id if prediction is not None else None,
                               prediction, measured, reason))
        values_by_device[device] = measured if prediction is None else tuple(
            old + alpha * (new - old) for old, new in zip(prediction, measured, strict=True)
        )
    return result


def _fit_scales(
    decisions: list[Forecast], minimum: int, maximum: int,
) -> tuple[tuple[float, ...] | None, int, str]:
    residuals = [
        (item.evidence_id, item.prior_id, tuple(new - old for old, new in zip(item.prediction, item.measured, strict=True)))
        for item in decisions if item.prediction is not None and item.measured is not None
    ][-maximum:]
    scales = None
    if len(residuals) >= minimum:
        vectors = tuple(vector for _, _, vector in residuals)
        scales = tuple(component.sigma for component in robust_deviation(vectors[-1], vectors).contributions)
    return scales, len(residuals), _digest(residuals)


def _metrics(scores: list[tuple[float, tuple[float, ...]] | None]) -> dict:
    scored = [score for score in scores if score is not None]
    return {
        "target_windows": len(scores),
        "scored_windows": len(scored),
        "coverage": len(scored) / len(scores) if scores else None,
        "mean_score": fmean(value for value, _ in scored) if scored else None,
        "mean_score_denominator": len(scored),
        "mean_absolute_error_by_feature": (
            {feature: fmean(errors[index] for _, errors in scored) for index, feature in enumerate(FEATURE_ORDER)}
            if scored else None
        ),
        "absolute_error_denominators_by_feature": dict.fromkeys(FEATURE_ORDER, len(scored)),
    }


def evaluate_ewma(evidence: EvaluationInput) -> dict:
    config = evidence.plan["ewma"]
    horizon = config["horizon_ms"]
    profiles, test_scores = {}, {}
    for method, alpha, fit_partitions in (
        ("persistence_train_only", 10_000, ("train",)),
        ("ewma_train_only", config["frozen_alpha_bps"], ("train",)),
        ("ewma_approved_update", config["approved_update_alpha_bps"], ("train", "validation")),
    ):
        fitted = [item for partition in fit_partitions for item in forecasts(
            evidence.partitions[partition], alpha_bps=alpha, horizon_ms=horizon, fitting=True,
        )]
        scales, fit_count, fit_digest = _fit_scales(fitted, config["min_fit_residuals"], evidence.plan["max_reference"])
        decisions = forecasts(evidence.partitions["test"], alpha_bps=alpha, horizon_ms=horizon)
        scores = []
        reasons: Counter[str] = Counter()
        for item in decisions:
            if item.prediction is None or item.measured is None or scales is None:
                reasons[item.reason or "insufficient_fit_residuals"] += 1
                scores.append(None)
                continue
            residual = score_frozen_prediction(item.prediction, item.measured, scales=scales)
            if residual.score is None or any(error is None for error in residual.absolute_errors):
                reasons["unavailable_residual"] += 1
                scores.append(None)
                continue
            scores.append((residual.score, tuple(error for error in residual.absolute_errors if error is not None)))
        test_scores[method] = scores
        fit = {"alpha_bps": alpha, "fit_partitions": fit_partitions, "fit_residual_count": fit_count,
               "fit_residuals_sha256": fit_digest, "fitted_scales": scales}
        profiles[method] = {
            **fit,
            "model_sha256": _digest({"method": method, "horizon_ms": horizon, **fit}),
            "predictions_sha256": _digest([(item.evidence_id, item.prior_id, item.prediction, item.reason)
                                           for item in decisions]),
            "abstention_reasons": dict(sorted(reasons.items())),
            "metrics": _metrics(scores),
        }
    common = [index for index, values in enumerate(zip(*test_scores.values(), strict=True))
              if all(score is not None for score in values)]
    return {
        "protocol": "synthetic_next_counter_ewma_v1",
        "horizon_windows": 1,
        "configured_horizon_ms": horizon,
        "verified_horizon_ms": horizon if common else None,
        "profiles": profiles,
        "matched_counter_windows": len(common),
        "match_sha256": _digest([evidence.partitions["test"][index].observation.evidence_id for index in common]),
        "matched_metrics": {method: _metrics([scores[index] for index in common])
                            for method, scores in test_scores.items()},
    }
