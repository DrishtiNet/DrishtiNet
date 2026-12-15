"""
[INPUT]: Accepts a counter observation, a reference snapshot, and the fixture policy cursor.
[OUTPUT]: Provides D, per-feature contributions, coverage, and a separate decision status.
[POS]: DN-E03 interpretable score. The fixture K-of-N policy is unqualified.
[PROTOCOL]: Update this header on change, then check AGENTS.md

D is a bounded robust deviation, not a threat probability. Coverage is not
multiplied into D. An immature reference, a zero weight denominator, a source
mismatch, or invalid coverage yields score None. Scoring does not admit evidence.
"""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass

from ml_engine.adaptive_network.contract import (
    EPSILONS,
    FEATURE_ORDER,
    FIXTURE_ALERT,
    FIXTURE_CLEAR,
    FIXTURE_K,
    FIXTURE_N,
    FIXTURE_POLICY_NAME,
    MAD_SCALE,
    PROFILE_D,
    SCORE_SEMANTICS,
    TX_RATE_FEATURES,
    UNIFORM_WEIGHTS,
    Z_CAP,
    contract_sha256,
)
from ml_engine.adaptive_network.features import (
    CounterObservation,
    FeatureRejection,
    FeatureVector,
    classify_observation,
    graph_features_for_counter,
    parse_counter_document,
    transform_observation,
)
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory, ReferenceSnapshot


@dataclass(frozen=True, slots=True)
class FixturePolicy:
    """Unqualified lab policy. ``clear_threshold`` is strictly below ``alert_threshold``."""

    k: int = FIXTURE_K
    n: int = FIXTURE_N
    alert_threshold: float = FIXTURE_ALERT
    clear_threshold: float = FIXTURE_CLEAR
    name: str = FIXTURE_POLICY_NAME
    qualified: bool = False

    def __post_init__(self) -> None:
        if self.qualified is not False:
            raise ValueError("unsupported_policy")
        if type(self.k) is not int or type(self.n) is not int or not 1 <= self.k <= self.n <= 32:
            raise ValueError("invalid_persistence")
        if type(self.alert_threshold) is not float or type(self.clear_threshold) is not float:
            raise ValueError("invalid_threshold")
        if not math.isfinite(self.alert_threshold) or not math.isfinite(self.clear_threshold):
            raise ValueError("nonfinite_parameter")
        if not 0.0 <= self.clear_threshold < self.alert_threshold <= 1.0:
            raise ValueError("invalid_threshold")


@dataclass(frozen=True, slots=True)
class PolicyCursor:
    """Persistence memory for one context. A gap replaces ``recent_above`` with empty."""

    recent_above: tuple[bool, ...] = ()
    incident_open: bool = False


@dataclass(frozen=True, slots=True)
class FeatureContribution:
    feature: str
    x: float
    mu: float
    sigma: float
    signed_residual: float
    z: float
    d: float
    weight: float
    contribution: float
    direction: str
    eligible: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "feature": self.feature,
            "x": self.x,
            "mu": self.mu,
            "sigma": self.sigma,
            "signed_residual": self.signed_residual,
            "z": self.z,
            "d": self.d,
            "weight": self.weight,
            "contribution": self.contribution,
            "direction": self.direction,
            "eligible": self.eligible,
        }


@dataclass(frozen=True, slots=True)
class RobustScore:
    score: float
    contributions: tuple[FeatureContribution, ...]
    sample_count: int


@dataclass(frozen=True, slots=True)
class DetectionDecision:
    status: str
    score: float | None
    coverage_state: str
    coverage_reasons: tuple[str, ...]
    eligible: bool
    above_threshold: bool | None
    threshold: float | None
    clear_threshold: float | None
    incident_open: bool
    notification: str
    persistence_above: int
    persistence_window: int
    persistence_k: int
    persistence_n: int
    contributions: tuple[FeatureContribution, ...] | None
    features: tuple[float, ...] | None
    reference_sample_count: int | None
    reference_age_ms: int | None
    reasons: tuple[str, ...]
    evidence_id: str | None
    endpoint_id: str | None
    contract_sha256: str
    model_digest: str | None = None
    graph_features: None = None
    severity: None = None
    confidence: None = None
    profile: str = PROFILE_D

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "score": self.score,
            "score_semantics": SCORE_SEMANTICS,
            "profile": self.profile,
            "components": {"D": self.score},
            "fusion": {"profile": self.profile, "score": self.score, "weights": {"D": 1}},
            "coverage": {
                "state": self.coverage_state,
                "reasons": list(self.coverage_reasons),
                "eligible": self.eligible,
            },
            "decision": {
                "status": self.status,
                "threshold": self.threshold,
                "clear_threshold": self.clear_threshold,
                "above_threshold": self.above_threshold,
                "incident_open": self.incident_open,
                "notification": self.notification,
                "persistence": {
                    "k": self.persistence_k,
                    "n": self.persistence_n,
                    "above": self.persistence_above,
                    "window": self.persistence_window,
                },
                "reasons": list(self.reasons),
                "severity": self.severity,
                "confidence": self.confidence,
            },
            "contributions": None
            if self.contributions is None
            else [item.as_dict() for item in self.contributions],
            "features": None if self.features is None else list(self.features),
            "feature_order": list(FEATURE_ORDER),
            "reference": {
                "sample_count": self.reference_sample_count,
                "age_ms": self.reference_age_ms,
            },
            "evidence_id": self.evidence_id,
            "endpoint_id": self.endpoint_id,
            "graph_features": self.graph_features,
            "contract_sha256": self.contract_sha256,
            "model_digest": self.model_digest,
        }


def robust_deviation(
    values: tuple[float, ...] | list[float],
    reference_rows: tuple[tuple[float, ...], ...] | list[list[float]] | list[tuple[float, ...]],
    *,
    weights: tuple[float, ...] | tuple[int, ...] = UNIFORM_WEIGHTS,
    epsilon: tuple[float, ...] = EPSILONS,
    z_cap: float = float(Z_CAP),
    mad_scale: float = MAD_SCALE,
    mask: tuple[bool, ...] = (True, True, True, True, True),
) -> RobustScore | None:
    """Median/MAD deviation. ``None`` means abstain, including a zero denominator."""
    width = len(FEATURE_ORDER)
    if len(values) != width or len(weights) != width or len(epsilon) != width or len(mask) != width:
        return None
    if not reference_rows:
        return None
    if any(len(row) != width for row in reference_rows):
        return None
    if not math.isfinite(z_cap) or z_cap <= 0.0 or not math.isfinite(mad_scale) or mad_scale <= 0.0:
        return None
    weight_values = tuple(float(item) for item in weights)
    if any(not math.isfinite(item) or item < 0.0 for item in weight_values):
        return None
    if any(not math.isfinite(item) or item <= 0.0 for item in epsilon):
        return None
    if any(not math.isfinite(item) for item in values):
        return None

    parts: list[FeatureContribution] = []
    numerator = 0.0
    denominator = 0.0
    for index, name in enumerate(FEATURE_ORDER):
        column = [float(row[index]) for row in reference_rows]
        if any(not math.isfinite(item) for item in column):
            return None
        center = statistics.median(column)
        deviation = statistics.median([abs(item - center) for item in column])
        sigma = max(mad_scale * deviation, epsilon[index])
        residual = float(values[index]) - center
        if not math.isfinite(center) or not math.isfinite(sigma) or sigma <= 0.0 or not math.isfinite(residual):
            return None
        eligible = bool(mask[index]) and weight_values[index] > 0.0
        if not eligible:
            parts.append(
                FeatureContribution(
                    name, float(values[index]), center, sigma, residual, 0.0, 0.0,
                    weight_values[index], 0.0, _direction(residual), False,
                )
            )
            continue
        z_value = min(z_cap, abs(residual) / sigma)
        if not math.isfinite(z_value):
            return None
        component = 1.0 - math.exp(-z_value)
        numerator += weight_values[index] * component
        denominator += weight_values[index]
        parts.append(
            FeatureContribution(
                name, float(values[index]), center, sigma, residual, z_value, component,
                weight_values[index], 0.0, _direction(residual), True,
            )
        )
    if denominator == 0.0 or not math.isfinite(denominator) or not math.isfinite(numerator):
        return None
    score = numerator / denominator
    if not math.isfinite(score) or score < 0.0 or score > 1.0:
        return None
    contributions = tuple(
        FeatureContribution(
            item.feature, item.x, item.mu, item.sigma, item.signed_residual, item.z, item.d,
            item.weight, (item.weight * item.d / denominator) if item.eligible else 0.0,
            item.direction, item.eligible,
        )
        for item in parts
    )
    return RobustScore(score, contributions, len(reference_rows))


def advance_policy(
    cursor: PolicyCursor,
    score: float,
    policy: FixturePolicy,
) -> tuple[str, str, PolicyCursor]:
    """Apply K-of-N persistence. The returned cursor is new; ``cursor`` is unchanged."""
    if not math.isfinite(score) or score < 0.0 or score > 1.0:
        raise ValueError("invalid_score")
    above = score >= policy.alert_threshold
    recent = cursor.recent_above + (above,)
    if len(recent) > policy.n:
        recent = recent[-policy.n :]
    incident = cursor.incident_open
    opened = False
    cleared = False
    if incident:
        if score < policy.clear_threshold:
            incident = False
            cleared = True
            status = "normal_score"
        else:
            status = "anomaly_candidate"
    elif len(recent) >= policy.n and sum(recent) >= policy.k:
        incident = True
        opened = True
        status = "anomaly_candidate"
    else:
        status = "normal_score"
    if opened:
        notification = "open"
    elif incident and cursor.incident_open:
        notification = "suppressed"
    elif cleared:
        notification = "cleared"
    else:
        notification = "none"
    return status, notification, PolicyCursor(recent, incident)


def reset_run(cursor: PolicyCursor) -> PolicyCursor:
    """Drop the consecutive eligible run. An open incident stays open across a gap."""
    return PolicyCursor((), cursor.incident_open)


def evaluate(
    document: bytes | CounterObservation,
    memory: ReferenceMemory,
    cursor: PolicyCursor | None = None,
    *,
    policy: FixturePolicy | None = None,
    cutoff_ms: int | None = None,
    active_credentials: dict[tuple[str, str], str] | None = None,
    model_digest: str | None = None,
) -> tuple[DetectionDecision, PolicyCursor]:
    """Score one document against its own context. Does not admit, seal, or merge baselines."""
    policy = policy or FixturePolicy()
    cursor = cursor or PolicyCursor()
    try:
        observation = document if isinstance(document, CounterObservation) else parse_counter_document(document)
    except FeatureRejection as exc:
        decision = _structural(exc.reason, cursor, model_digest)
        return decision, reset_run(cursor)
    if graph_features_for_counter(observation) is not None:
        decision = _structural("graph_features", cursor, model_digest, observation)
        return decision, reset_run(cursor)
    if active_credentials is not None:
        expected = active_credentials.get((observation.endpoint_id, observation.scope_revision))
        if expected != observation.credential_revision:
            return _coverage_decision(
                observation, "abstain", ("stale_credential",), observation.coverage, cursor, None, None, policy,
                model_digest,
            ), reset_run(cursor)
    if memory.is_late(observation):
        return _coverage_decision(
            observation, "abstain", ("late_evidence",), observation.coverage, cursor, None, None, policy, model_digest,
            advance=False,
        ), cursor
    cutoff = observation.available_at_ms if cutoff_ms is None else cutoff_ms
    if type(cutoff) is not int or cutoff < observation.interval_end_ms or cutoff < observation.available_at_ms:
        return _coverage_decision(
            observation, "abstain", ("not_available_at_cutoff",), observation.coverage, cursor, None, None, policy,
            model_digest,
        ), reset_run(cursor)
    kind, reasons = classify_observation(observation)
    snapshot = memory.snapshot(observation.context, cutoff)
    if kind != "eligible":
        status = "unavailable" if kind == "unavailable" else "abstain"
        return _coverage_decision(
            observation, status, reasons, observation.coverage, cursor, snapshot, None, policy, model_digest,
        ), reset_run(cursor)
    vector = transform_observation(observation)
    return decide_against(
        observation, vector, snapshot, cursor, policy, memory.config, model_digest=model_digest,
    )


def decide_against(
    observation: CounterObservation,
    vector: FeatureVector,
    snapshot: ReferenceSnapshot,
    cursor: PolicyCursor,
    policy: FixturePolicy,
    config: MemoryConfig,
    *,
    model_digest: str | None = None,
) -> tuple[DetectionDecision, PolicyCursor]:
    """Score ``vector`` against one snapshot. A foreign snapshot abstains and is not merged."""
    mismatch = _identity_mismatch(observation, snapshot)
    if mismatch is not None:
        return _coverage_decision(
            observation, "abstain", (mismatch,), observation.coverage, cursor, None, vector.values, policy, model_digest,
        ), reset_run(cursor)
    if snapshot.sample_count < config.min_reference:
        return _coverage_decision(
            observation, "warming", ("immature_reference",), observation.coverage, cursor, snapshot, vector.values,
            policy, model_digest, eligible=False, coverage_reasons=(),
        ), reset_run(cursor)
    scored = robust_deviation(
        vector.values,
        snapshot.values,
        weights=config.weights,
        epsilon=config.epsilon,
        z_cap=config.z_cap,
        mad_scale=config.mad_scale,
    )
    if scored is None:
        return _coverage_decision(
            observation, "abstain", ("undefined_score",), observation.coverage, cursor, snapshot, vector.values,
            policy, model_digest,
        ), reset_run(cursor)
    status, notification, updated = advance_policy(cursor, scored.score, policy)
    above = scored.score >= policy.alert_threshold
    return _decision(
        observation=observation,
        status=status,
        score=scored.score,
        coverage_state=observation.coverage,
        coverage_reasons=(),
        eligible=True,
        above_threshold=above,
        policy=policy,
        incident_open=updated.incident_open,
        notification=notification,
        cursor=updated,
        contributions=scored.contributions,
        features=vector.values,
        snapshot=snapshot,
        reasons=(),
        model_digest=model_digest,
    ), updated


def tx_contributions(decision: DetectionDecision) -> dict[str, float]:
    if decision.contributions is None:
        return {}
    return {
        item.feature: item.contribution
        for item in decision.contributions
        if item.feature in TX_RATE_FEATURES
    }


def _identity_mismatch(observation: CounterObservation, snapshot: ReferenceSnapshot) -> str | None:
    endpoint, source, credential, scope = snapshot.context
    if observation.endpoint_id != endpoint:
        return "endpoint_mismatch"
    if observation.source_contract != source:
        return "incompatible_source"
    if observation.credential_revision != credential:
        return "stale_credential"
    if observation.scope_revision != scope:
        return "scope_mismatch"
    return None


def _direction(residual: float) -> str:
    if residual == 0.0:
        return "level"
    if residual > 0.0:
        return "above"
    return "below"


def _structural(
    reason: str,
    cursor: PolicyCursor,
    model_digest: str | None,
    observation: CounterObservation | None = None,
) -> DetectionDecision:
    return _decision(
        observation=observation,
        status="unavailable",
        score=None,
        coverage_state="unavailable",
        coverage_reasons=(reason,),
        eligible=False,
        above_threshold=None,
        policy=None,
        incident_open=cursor.incident_open,
        notification="none",
        cursor=reset_run(cursor),
        contributions=None,
        features=None,
        snapshot=None,
        reasons=(reason,),
        model_digest=model_digest,
    )


def _coverage_decision(
    observation: CounterObservation,
    status: str,
    reasons: tuple[str, ...],
    coverage_state: str,
    cursor: PolicyCursor,
    snapshot: ReferenceSnapshot | None,
    features: tuple[float, ...] | None,
    policy: FixturePolicy,
    model_digest: str | None,
    *,
    eligible: bool = False,
    advance: bool = True,
    coverage_reasons: tuple[str, ...] | None = None,
) -> DetectionDecision:
    shown = cursor if not advance else reset_run(cursor)
    reported_coverage = reasons if coverage_reasons is None else coverage_reasons
    return _decision(
        observation=observation,
        status=status,
        score=None,
        coverage_state=coverage_state,
        coverage_reasons=reported_coverage,
        eligible=eligible,
        above_threshold=None,
        policy=policy,
        incident_open=shown.incident_open,
        notification="coverage_gap" if "gap" in reasons or "missing_window" in reasons else "none",
        cursor=shown,
        contributions=None,
        features=features,
        snapshot=snapshot,
        reasons=reasons,
        model_digest=model_digest,
    )


def _decision(
    *,
    observation: CounterObservation | None,
    status: str,
    score: float | None,
    coverage_state: str,
    coverage_reasons: tuple[str, ...],
    eligible: bool,
    above_threshold: bool | None,
    policy: FixturePolicy | None,
    incident_open: bool,
    notification: str,
    cursor: PolicyCursor,
    contributions: tuple[FeatureContribution, ...] | None,
    features: tuple[float, ...] | None,
    snapshot: ReferenceSnapshot | None,
    reasons: tuple[str, ...],
    model_digest: str | None,
) -> DetectionDecision:
    return DetectionDecision(
        status=status,
        score=score,
        coverage_state=coverage_state,
        coverage_reasons=coverage_reasons,
        eligible=eligible,
        above_threshold=above_threshold,
        threshold=None if policy is None else policy.alert_threshold,
        clear_threshold=None if policy is None else policy.clear_threshold,
        incident_open=incident_open,
        notification=notification,
        persistence_above=sum(cursor.recent_above),
        persistence_window=len(cursor.recent_above),
        persistence_k=FIXTURE_K if policy is None else policy.k,
        persistence_n=FIXTURE_N if policy is None else policy.n,
        contributions=contributions,
        features=features,
        reference_sample_count=None if snapshot is None else snapshot.sample_count,
        reference_age_ms=None if snapshot is None else snapshot.age_ms,
        reasons=reasons,
        evidence_id=None if observation is None else observation.evidence_id,
        endpoint_id=None if observation is None else observation.endpoint_id,
        contract_sha256=contract_sha256(),
        model_digest=model_digest,
    )
