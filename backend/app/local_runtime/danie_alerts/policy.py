"""
[INPUT]: A supplied component score or an abstain. This module does not compute D, P, or G.
[OUTPUT]: One advisory decision per eligible window, including incident grouping and coverage warnings.
[POS]: Lab fixture threshold policy. Tau here is not a production calibration claim.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import math
import re
import uuid
from dataclasses import dataclass, replace

INCIDENT_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "drishtinet:danie-alerts:v1")
_TOKEN = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_REF = re.compile(r"^[A-Za-z0-9._:|=+-]{1,200}$")
_LABEL = re.compile(r"^[A-Za-z0-9 ._:/-]{1,80}$")
_PROFILES = frozenset({"d_only_lab_fixture", "d_only_shadow", "d_only_calibrated"})
_COVERAGE = frozenset({"complete", "gap", "insufficient", "warming"})
_MAX_COUNT = 1_000_000


class PolicyError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def incident_id_for(
    *,
    scope_id: str,
    device_id: str,
    model_profile: str,
    policy_revision: str,
    episode: int,
    reason: str,
) -> str:
    name = f"{scope_id}|{device_id}|{model_profile}|{policy_revision}|{episode}|{reason}"
    return str(uuid.uuid5(INCIDENT_NAMESPACE, name))


@dataclass(frozen=True, slots=True)
class FixturePolicy:
    """K-of-N fixture rule. The default tau is a lab fixture, not a calibrated production threshold."""

    tau: float = 0.75
    tau_clear: float = 0.25
    k: int = 2
    n: int = 3
    policy_revision: str = "fixture-k2of3-v1"
    calibration_claim: str = "lab_only"

    def __post_init__(self) -> None:
        if self.calibration_claim != "lab_only":
            raise PolicyError("production_calibration_not_claimed")
        if type(self.tau) not in (int, float) or type(self.tau_clear) not in (int, float):
            raise PolicyError("invalid_thresholds")
        if type(self.tau) is bool or type(self.tau_clear) is bool:
            raise PolicyError("invalid_thresholds")
        if not 0.0 <= float(self.tau_clear) < float(self.tau) <= 1.0:
            raise PolicyError("invalid_thresholds")
        if type(self.k) is not int or type(self.n) is not int or not 1 <= self.k <= self.n <= 16:
            raise PolicyError("invalid_persistence")


@dataclass(frozen=True, slots=True)
class Observation:
    scope_id: str
    device_id: str
    window_seq: int
    observed_at_ms: int
    session_id: str | None
    score: float | None
    eligible: bool
    abstain: bool
    gap: bool
    insufficient_evidence: bool
    legitimate_shift: bool
    warm_up: bool
    stale: bool
    source_kind: str
    model_profile: str
    policy_revision: str
    evidence_ref: str
    contributions: tuple[tuple[str, float], ...]
    baseline_label: str
    coverage: str
    reference_count: int
    component: str = "D"
    verified_indicator: bool = False
    scope_epoch: int = 1


@dataclass(frozen=True, slots=True)
class Decision:
    kind: str
    reason: str
    scope_id: str
    device_id: str
    session_id: str | None
    scope_epoch: int
    window_seq: int
    observed_at_ms: int
    score: str | None
    policy_revision: str
    model_profile: str
    calibration_claim: str
    threshold_tau: str
    threshold_clear: str
    evidence_ref: str
    source_kind: str
    coverage: str
    contributions: tuple[tuple[str, float], ...]
    baseline_label: str
    reference_count: int
    persistence: int
    opens_incident: bool
    incident_id: str | None
    incident_action: str
    severity: str
    severity_rationale: str
    security_anomaly: bool
    verified_indicator: bool
    would_alert: bool
    stale: bool
    control_actions: tuple[str, ...] = ()
    native_c05: str = "not_available"


@dataclass
class PolicyCursor:
    buffers: dict[tuple[str, str, str], tuple[bool, ...]]
    open_security: dict[tuple[str, str, str], str]
    open_coverage: dict[tuple[str, str, str, str], str]
    episodes: dict[tuple[str, str, str], int]
    seen: dict[tuple[str, str, str, str, int], tuple[tuple[object, ...], Decision]]


def empty_cursor() -> PolicyCursor:
    return PolicyCursor({}, {}, {}, {}, {})


def interrupt_stream(cursor: PolicyCursor, scope_id: str, device_id: str, model_profile: str) -> None:
    """Drop consecutive-window memory after intake stops. Open incidents stay reviewable."""
    cursor.buffers.pop((scope_id, device_id, model_profile), None)


def reduce_observation(cursor: PolicyCursor, observation: Observation, policy: FixturePolicy) -> Decision:
    if type(policy) is not FixturePolicy or type(observation) is not Observation or type(cursor) is not PolicyCursor:
        raise PolicyError("invalid_observation")
    normalized = _validate(observation, policy)
    key = (
        normalized.scope_id,
        normalized.device_id,
        normalized.model_profile,
        normalized.policy_revision,
        normalized.window_seq,
    )
    fingerprint = _fingerprint(normalized)
    previous = cursor.seen.get(key)
    if previous is not None:
        if previous[0] != fingerprint:
            raise PolicyError("duplicate_conflict")
        return previous[1]

    stream = (normalized.scope_id, normalized.device_id, normalized.model_profile)
    buffer = cursor.buffers.get(stream, ())
    decision, next_buffer, security_id, coverage_key, episode = _decide(cursor, normalized, policy, stream, buffer)
    if decision.control_actions or decision.native_c05 != "not_available":
        raise PolicyError("advisory_only")
    cursor.buffers[stream] = next_buffer
    if decision.kind == "invalid_profile":
        for key in list(cursor.buffers):
            if key[0] == normalized.scope_id and key[1] == normalized.device_id:
                cursor.buffers[key] = ()
    if security_id is None and stream in cursor.open_security and decision.incident_action == "resolve":
        cursor.open_security.pop(stream, None)
    elif security_id is not None and decision.incident_action in {"open", "update"}:
        cursor.open_security[stream] = security_id
    if decision.incident_action == "resolve":
        cursor.episodes[stream] = episode
    if coverage_key is not None and decision.incident_id is not None and decision.incident_action == "open_coverage":
        cursor.open_coverage[coverage_key] = decision.incident_id
    cursor.seen[key] = (fingerprint, decision)
    return decision


def _validate(observation: Observation, policy: FixturePolicy) -> Observation:
    if (
        not _TOKEN.fullmatch(observation.scope_id)
        or not _TOKEN.fullmatch(observation.device_id)
        or not _TOKEN.fullmatch(observation.source_kind)
        or not _TOKEN.fullmatch(observation.model_profile)
        or not _TOKEN.fullmatch(observation.policy_revision)
        or not _TOKEN.fullmatch(observation.component)
        or not _REF.fullmatch(observation.evidence_ref)
        or not _LABEL.fullmatch(observation.baseline_label)
        or observation.coverage not in _COVERAGE
    ):
        raise PolicyError("invalid_observation")
    if observation.session_id is not None and not _TOKEN.fullmatch(observation.session_id):
        raise PolicyError("invalid_observation")
    if (
        type(observation.window_seq) is not int
        or type(observation.observed_at_ms) is not int
        or type(observation.reference_count) is not int
        or type(observation.scope_epoch) is not int
        or not 0 <= observation.window_seq <= _MAX_COUNT
        or not 0 <= observation.observed_at_ms <= _MAX_COUNT * 1000
        or not 0 <= observation.reference_count <= _MAX_COUNT
        or observation.scope_epoch < 1
    ):
        raise PolicyError("invalid_observation")
    for flag in (
        observation.eligible,
        observation.abstain,
        observation.gap,
        observation.insufficient_evidence,
        observation.legitimate_shift,
        observation.warm_up,
        observation.stale,
        observation.verified_indicator,
    ):
        if type(flag) is not bool:
            raise PolicyError("invalid_observation")
    score = _number(observation.score)
    contributions = _contributions(observation.contributions)
    return replace(observation, score=score, contributions=contributions)


def _number(value: float | None) -> float | None:
    if value is None:
        return None
    if type(value) is bool or type(value) not in (int, float):
        raise PolicyError("invalid_score")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise PolicyError("invalid_score")
    return number


def _contributions(values: tuple[tuple[str, float], ...]) -> tuple[tuple[str, float], ...]:
    if type(values) is not tuple or len(values) > 8:
        raise PolicyError("invalid_contribution")
    cleaned: list[tuple[str, float]] = []
    seen: set[str] = set()
    for item in values:
        if type(item) is not tuple or len(item) != 2:
            raise PolicyError("invalid_contribution")
        name, magnitude = item
        if type(name) is not str or not _TOKEN.fullmatch(name) or name in seen:
            raise PolicyError("invalid_contribution")
        if type(magnitude) is bool or type(magnitude) not in (int, float):
            raise PolicyError("invalid_contribution")
        number = float(magnitude)
        if not math.isfinite(number) or not -1.0 <= number <= 1.0:
            raise PolicyError("invalid_contribution")
        seen.add(name)
        cleaned.append((name, number))
    return tuple(cleaned)


def _fingerprint(observation: Observation) -> tuple[object, ...]:
    return (
        observation.scope_id,
        observation.device_id,
        observation.window_seq,
        observation.observed_at_ms,
        None if observation.score is None else format(observation.score, ".6f"),
        observation.eligible,
        observation.abstain,
        observation.gap,
        observation.insufficient_evidence,
        observation.legitimate_shift,
        observation.warm_up,
        observation.stale,
        observation.source_kind,
        observation.model_profile,
        observation.policy_revision,
        observation.evidence_ref,
        observation.contributions,
        observation.baseline_label,
        observation.coverage,
        observation.reference_count,
        observation.component,
        observation.verified_indicator,
    )


def _decide(
    cursor: PolicyCursor,
    observation: Observation,
    policy: FixturePolicy,
    stream: tuple[str, str, str],
    buffer: tuple[bool, ...],
) -> tuple[Decision, tuple[bool, ...], str | None, tuple[str, str, str, str] | None, int]:
    episode = cursor.episodes.get(stream, 1)
    if observation.stale:
        return _decision(observation, policy, kind="stale_rejected", reason="stale", buffer=(), persistence=0), (), None, None, episode
    invalid = (
        observation.model_profile not in _PROFILES
        or observation.component != "D"
        or observation.policy_revision != policy.policy_revision
    )
    if invalid:
        return (
            _decision(observation, policy, kind="invalid_profile", reason="invalid_profile", buffer=(), persistence=0),
            (),
            None,
            None,
            episode,
        )
    if observation.warm_up:
        return (
            _decision(observation, policy, kind="warming", reason="warming", buffer=buffer, persistence=sum(buffer)),
            buffer,
            None,
            None,
            episode,
        )
    if observation.gap:
        return _coverage(cursor, observation, policy, "gap", (), episode)
    if observation.insufficient_evidence:
        return _coverage(cursor, observation, policy, "insufficient_evidence", buffer, episode)
    if observation.model_profile == "d_only_calibrated":
        return (
            _decision(
                observation,
                policy,
                kind="abstain",
                reason="calibration_unavailable",
                buffer=buffer,
                persistence=sum(buffer),
                claim="not_claimed",
            ),
            buffer,
            None,
            None,
            episode,
        )
    if observation.abstain or observation.score is None or not observation.eligible:
        reason = "abstain" if observation.abstain or observation.score is None else "ineligible"
        return (
            _decision(observation, policy, kind="abstain", reason=reason, buffer=buffer, persistence=sum(buffer)),
            buffer,
            None,
            None,
            episode,
        )
    if observation.legitimate_shift:
        return (
            _decision(
                observation,
                policy,
                kind="legitimate_shift",
                reason="legitimate_shift",
                buffer=buffer,
                persistence=sum(buffer),
            ),
            buffer,
            None,
            None,
            episode,
        )

    assert observation.score is not None
    high = observation.score >= policy.tau
    updated = (buffer + (high,))[-policy.n :]
    persistence = sum(1 for item in updated if item)
    open_id = cursor.open_security.get(stream)
    claim = "lab_only" if observation.model_profile == "d_only_lab_fixture" else "not_claimed"
    if high and persistence >= policy.k:
        if observation.model_profile == "d_only_shadow":
            return (
                _decision(
                    observation,
                    policy,
                    kind="shadow_recorded",
                    reason="repeated_candidate",
                    buffer=updated,
                    persistence=persistence,
                    claim=claim,
                    would_alert=True,
                ),
                updated,
                None,
                None,
                episode,
            )
        if open_id is None:
            open_id = incident_id_for(
                scope_id=observation.scope_id,
                device_id=observation.device_id,
                model_profile=observation.model_profile,
                policy_revision=observation.policy_revision,
                episode=episode,
                reason="repeated_candidate",
            )
            action = "open"
            opens = True
        else:
            action = "update"
            opens = False
        return (
            _decision(
                observation,
                policy,
                kind="security_anomaly",
                reason="repeated_candidate",
                buffer=updated,
                persistence=persistence,
                claim=claim,
                opens_incident=opens,
                incident_id=open_id,
                incident_action=action,
                security_anomaly=True,
                would_alert=True,
                severity=_severity(observation.score, persistence, observation.verified_indicator),
            ),
            updated,
            open_id,
            None,
            episode,
        )
    if high:
        return (
            _decision(
                observation,
                policy,
                kind="candidate",
                reason="controlled_high_deviation",
                buffer=updated,
                persistence=persistence,
                claim=claim,
            ),
            updated,
            None,
            None,
            episode,
        )
    if open_id is not None and observation.score < policy.tau_clear:
        return (
            _decision(
                observation,
                policy,
                kind="clear",
                reason="clear",
                buffer=updated,
                persistence=persistence,
                claim=claim,
                incident_id=open_id,
                incident_action="resolve",
            ),
            updated,
            None,
            None,
            episode + 1,
        )
    if open_id is not None:
        return (
            _decision(
                observation,
                policy,
                kind="hold",
                reason="hysteresis_hold",
                buffer=updated,
                persistence=persistence,
                claim=claim,
                incident_id=open_id,
            ),
            updated,
            open_id,
            None,
            episode,
        )
    return (
        _decision(observation, policy, kind="normal", reason="normal", buffer=updated, persistence=persistence, claim=claim),
        updated,
        None,
        None,
        episode,
    )


def _coverage(
    cursor: PolicyCursor,
    observation: Observation,
    policy: FixturePolicy,
    reason: str,
    buffer: tuple[bool, ...],
    episode: int,
) -> tuple[Decision, tuple[bool, ...], str | None, tuple[str, str, str, str], int]:
    stream = (observation.scope_id, observation.device_id, observation.model_profile)
    key = (*stream, reason)
    existing = cursor.open_coverage.get(key)
    if existing is None:
        incident_id = incident_id_for(
            scope_id=observation.scope_id,
            device_id=observation.device_id,
            model_profile=observation.model_profile,
            policy_revision=observation.policy_revision,
            episode=0,
            reason=reason,
        )
        action = "open_coverage"
        opens = True
    else:
        incident_id = existing
        action = "update_coverage"
        opens = False
    decision = _decision(
        observation,
        policy,
        kind="coverage_warning",
        reason=reason,
        buffer=buffer,
        persistence=sum(buffer),
        claim="not_claimed" if observation.model_profile != "d_only_lab_fixture" else "lab_only",
        opens_incident=opens,
        incident_id=incident_id,
        incident_action=action,
        severity=("info", "coverage loss is not a security anomaly"),
    )
    return decision, buffer, None, key, episode


def _severity(score: float, persistence: int, verified: bool) -> tuple[str, str]:
    if persistence >= 2 and score >= 0.875:
        level = "high"
    elif persistence >= 2:
        level = "elevated"
    else:
        level = "info"
    corroboration = "recorded_indicator" if verified else "none"
    rationale = (
        f"magnitude={score:.3f}; persistence={persistence}; corroboration={corroboration}; "
        "not an attack probability"
    )
    return level, rationale


def _decision(
    observation: Observation,
    policy: FixturePolicy,
    *,
    kind: str,
    reason: str,
    buffer: tuple[bool, ...],
    persistence: int,
    claim: str | None = None,
    opens_incident: bool = False,
    incident_id: str | None = None,
    incident_action: str = "none",
    security_anomaly: bool = False,
    would_alert: bool = False,
    severity: tuple[str, str] | None = None,
) -> Decision:
    del buffer
    level, rationale = severity or ("info", "no security anomaly")
    score = None if observation.score is None else format(observation.score, ".6f")
    return Decision(
        kind=kind,
        reason=reason,
        scope_id=observation.scope_id,
        device_id=observation.device_id,
        session_id=observation.session_id,
        scope_epoch=observation.scope_epoch,
        window_seq=observation.window_seq,
        observed_at_ms=observation.observed_at_ms,
        score=score,
        policy_revision=observation.policy_revision,
        model_profile=observation.model_profile,
        calibration_claim=claim or "lab_only",
        threshold_tau=format(float(policy.tau), ".6f"),
        threshold_clear=format(float(policy.tau_clear), ".6f"),
        evidence_ref=observation.evidence_ref,
        source_kind=observation.source_kind,
        coverage=observation.coverage,
        contributions=observation.contributions,
        baseline_label=observation.baseline_label,
        reference_count=observation.reference_count,
        persistence=persistence,
        opens_incident=opens_incident,
        incident_id=incident_id,
        incident_action=incident_action,
        severity=level,
        severity_rationale=rationale,
        security_anomaly=security_anomaly,
        verified_indicator=observation.verified_indicator,
        would_alert=would_alert,
        stale=observation.stale,
    )
