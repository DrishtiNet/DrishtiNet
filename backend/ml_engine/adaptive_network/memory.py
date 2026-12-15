"""
[INPUT]: Accepts eligible counter observations and an explicit approval flag.
[OUTPUT]: Provides isolated, bounded, causal median/MAD reference snapshots.
[POS]: DN-E02 device memory. Scoring must not call admit or seal.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Each context is endpoint, source contract, credential revision, and scope revision.
A sealed cutoff refuses later evidence whose availability is at or before that
cutoff. Duplicate evidence IDs do not enter twice. The positive scale floor keeps
a constant baseline finite.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from ml_engine.adaptive_network.contract import (
    EPSILONS,
    FEATURE_ORDER,
    MAD_SCALE,
    MAX_REFERENCE,
    MIN_REFERENCE,
    UNIFORM_WEIGHTS,
    Z_CAP,
)
from ml_engine.adaptive_network.features import (
    CounterObservation,
    FeatureVector,
    classify_observation,
    transform_observation,
)


ContextKey = tuple[str, str, str, str]


@dataclass(frozen=True, slots=True)
class MemoryConfig:
    """Fixture and shadow defaults. ``min_reference`` is not a validated warm-up."""

    min_reference: int = MIN_REFERENCE
    max_reference: int = MAX_REFERENCE
    epsilon: tuple[float, ...] = EPSILONS
    z_cap: float = float(Z_CAP)
    mad_scale: float = MAD_SCALE
    weights: tuple[float, ...] = tuple(float(item) for item in UNIFORM_WEIGHTS)

    def __post_init__(self) -> None:
        if type(self.min_reference) is not int or type(self.max_reference) is not int:
            raise ValueError("invalid_reference_bound")
        if not 1 <= self.min_reference <= self.max_reference <= MAX_REFERENCE:
            raise ValueError("invalid_reference_bound")
        if len(self.epsilon) != len(FEATURE_ORDER):
            raise ValueError("invalid_epsilon")
        if any(type(item) is not float or not math.isfinite(item) or item <= 0.0 for item in self.epsilon):
            raise ValueError("invalid_epsilon")
        if type(self.z_cap) is not float or not math.isfinite(self.z_cap) or self.z_cap <= 0.0:
            raise ValueError("invalid_z_cap")
        if type(self.mad_scale) is not float or not math.isfinite(self.mad_scale) or self.mad_scale <= 0.0:
            raise ValueError("invalid_mad_scale")
        if len(self.weights) != len(FEATURE_ORDER):
            raise ValueError("invalid_weights")
        converted = tuple(float(item) for item in self.weights)
        if any(not math.isfinite(item) or item < 0.0 for item in converted) or sum(converted) <= 0.0:
            raise ValueError("invalid_weights")
        object.__setattr__(self, "weights", converted)


@dataclass(frozen=True, slots=True)
class AdmitResult:
    status: str
    updated: bool


@dataclass(frozen=True, slots=True)
class _Stored:
    observation: CounterObservation
    vector: FeatureVector


@dataclass(frozen=True, slots=True)
class ReferenceSnapshot:
    """Reference rows visible at one cutoff. The scored window is not included."""

    context: ContextKey
    cutoff_ms: int
    values: tuple[tuple[float, float, float, float, float], ...]
    evidence_ids: tuple[str, ...]
    sample_count: int
    oldest_interval_start_ms: int | None
    newest_interval_end_ms: int | None
    age_ms: int | None
    min_reference: int

    @property
    def mature(self) -> bool:
        return self.sample_count >= self.min_reference


class ReferenceMemory:
    """Bounded chronological memory. ``snapshot`` and scoring do not mutate it."""

    def __init__(self, config: MemoryConfig | None = None) -> None:
        self.config = config or MemoryConfig()
        self._windows: dict[ContextKey, list[_Stored]] = {}
        self._seen: dict[str, str] = {}
        self._sealed: dict[ContextKey, int] = {}

    def contexts(self) -> tuple[ContextKey, ...]:
        return tuple(sorted(self._windows))

    def evidence_ids(self, context: ContextKey) -> tuple[str, ...]:
        return tuple(item.observation.evidence_id for item in self._windows.get(context, ()))

    def sealed_cutoff(self, context: ContextKey) -> int | None:
        return self._sealed.get(context)

    def is_late(self, observation: CounterObservation) -> bool:
        sealed = self._sealed.get(observation.context)
        return sealed is not None and observation.available_at_ms <= sealed

    def seal(self, context: ContextKey, cutoff_ms: int) -> None:
        """Advance the admission cursor. A smaller cutoff does not reopen the past."""
        if type(cutoff_ms) is not int:
            raise ValueError("invalid_cutoff")
        current = self._sealed.get(context)
        if current is None or cutoff_ms > current:
            self._sealed[context] = cutoff_ms

    def admit(self, observation: CounterObservation, *, approved: bool) -> AdmitResult:
        """Insert one explicitly approved reference window. Unapproved calls do not write."""
        if observation.evidence_id in self._seen:
            return AdmitResult("duplicate", False)
        if approved is not True:
            return AdmitResult("not_approved", False)
        kind, _reasons = classify_observation(observation)
        if kind != "eligible":
            self._seen[observation.evidence_id] = "rejected"
            return AdmitResult("ineligible", False)
        if self.is_late(observation):
            self._seen[observation.evidence_id] = "rejected"
            return AdmitResult("late", False)
        vector = transform_observation(observation)
        items = self._windows.setdefault(observation.context, [])
        if any(_overlaps(observation, stored.observation) for stored in items):
            self._seen[observation.evidence_id] = "rejected"
            return AdmitResult("overlap", False)
        items.append(_Stored(observation, vector))
        items.sort(key=_order_key)
        if len(items) > self.config.max_reference:
            items[:] = items[-self.config.max_reference :]
        if observation.evidence_id not in {item.observation.evidence_id for item in items}:
            self._seen[observation.evidence_id] = "rejected"
            return AdmitResult("not_retained", False)
        self._seen[observation.evidence_id] = "admitted"
        return AdmitResult("admitted", True)

    def snapshot(self, context: ContextKey, cutoff_ms: int) -> ReferenceSnapshot:
        """Rows with interval end and availability at or before ``cutoff_ms``."""
        visible = [
            item
            for item in self._windows.get(context, ())
            if item.observation.interval_end_ms <= cutoff_ms and item.observation.available_at_ms <= cutoff_ms
        ]
        values = tuple(item.vector.values for item in visible)
        evidence_ids = tuple(item.observation.evidence_id for item in visible)
        if not visible:
            oldest = None
            newest = None
            age = None
        else:
            oldest = min(item.observation.interval_start_ms for item in visible)
            newest = max(item.observation.interval_end_ms for item in visible)
            age = newest - oldest
        return ReferenceSnapshot(
            context=context,
            cutoff_ms=cutoff_ms,
            values=values,
            evidence_ids=evidence_ids,
            sample_count=len(visible),
            oldest_interval_start_ms=oldest,
            newest_interval_end_ms=newest,
            age_ms=age,
            min_reference=self.config.min_reference,
        )

    def state_token(self) -> tuple[object, ...]:
        """Identity of retained evidence and seals, for side-effect checks."""
        retained = tuple(
            (context, self.evidence_ids(context)) for context in self.contexts()
        )
        seals = tuple(sorted(self._sealed.items()))
        return retained, seals


def _order_key(stored: _Stored) -> tuple[int, int, str]:
    observation = stored.observation
    return (observation.interval_start_ms, observation.interval_end_ms, observation.evidence_id)


def _overlaps(left: CounterObservation, right: CounterObservation) -> bool:
    return left.interval_start_ms < right.interval_end_ms and right.interval_start_ms < left.interval_end_ms
