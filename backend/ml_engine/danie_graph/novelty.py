"""
[INPUT]: A frozen category vocabulary, prior reference events, and one scored window.
[OUTPUT]: A bounded graph-novelty score, or an explicit unavailable component.
[POS]: Implements DN-G02 additive smoothing without treating novelty as attack probability.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from math import exp, fsum, log
from typing import Literal

from .common import LIMITS, finite_number, require_id, require_utc, valid_id

MAX_VOCABULARY = 64
OTHER_CATEGORY = "other"
SMOOTHING_LAMBDA = 1
NOVELTY_KAPPA = 1


@dataclass(frozen=True, slots=True)
class CategoryEvent:
    """One observed communication category. Counter totals are not graph evidence."""

    observation_id: str
    workspace_id: str
    device_id: str
    generation: str
    category: str
    window_start: datetime
    window_end: datetime
    available_at: datetime
    evidence_kind: str


@dataclass(frozen=True, slots=True)
class NoveltyWindow:
    workspace_id: str
    device_id: str
    generation: str
    cutoff: datetime
    window_start: datetime
    window_end: datetime
    available_at: datetime
    complete: bool
    source_present: bool
    observations: tuple[CategoryEvent, ...] = ()


@dataclass(frozen=True, slots=True)
class CategoryScore:
    category: str
    reference_count: int
    probability: float
    novelty: float
    weight: float


@dataclass(frozen=True, slots=True)
class NoveltyResult:
    schema_version: Literal[1]
    state: Literal["scored", "unavailable"]
    reason: str | None
    score: float | None
    score_kind: Literal["graph_category_novelty"]
    vocabulary: tuple[str, ...]
    vocabulary_size: int
    smoothing_lambda: Literal[1]
    kappa: Literal[1]
    reference_total: int
    unknown_category_count: int
    categories: tuple[CategoryScore, ...]
    rejections: tuple[tuple[str, int], ...]
    limits: tuple[str, ...] = LIMITS


def freeze_vocabulary(categories: Sequence[str]) -> tuple[str, ...]:
    """Return the sorted named categories plus the required `other` bucket, capped at 64."""
    if isinstance(categories, (str, bytes)) or not isinstance(categories, Sequence):
        raise ValueError("Vocabulary must be a sequence of category names")
    named: list[str] = []
    seen: set[str] = set()
    has_other = False
    for name in categories:
        if type(name) is not str or not valid_id(name):
            raise ValueError("Vocabulary names must be bounded non-empty strings")
        if name == OTHER_CATEGORY:
            has_other = True
            continue
        if name in seen:
            raise ValueError("Vocabulary names must be unique")
        seen.add(name)
        named.append(name)
    if not has_other:
        raise ValueError("Vocabulary must include the other bucket")
    frozen = tuple(sorted(named))
    if len(frozen) + 1 > MAX_VOCABULARY:
        raise ValueError("Vocabulary exceeds 64 categories")
    return frozen + (OTHER_CATEGORY,)


def _unavailable(
    *,
    reason: str,
    vocabulary: tuple[str, ...],
    rejections: Counter[str] | None = None,
    unknown_category_count: int = 0,
    reference_total: int = 0,
) -> NoveltyResult:
    return NoveltyResult(
        schema_version=1,
        state="unavailable",
        reason=reason,
        score=None,
        score_kind="graph_category_novelty",
        vocabulary=vocabulary,
        vocabulary_size=len(vocabulary),
        smoothing_lambda=SMOOTHING_LAMBDA,
        kappa=NOVELTY_KAPPA,
        reference_total=reference_total,
        unknown_category_count=unknown_category_count,
        categories=(),
        rejections=tuple(sorted((rejections or Counter()).items())),
    )


def _time_problem(event: CategoryEvent) -> str | None:
    if not all(valid_id(value) for value in (
        event.observation_id, event.workspace_id, event.device_id, event.generation,
    )):
        return "invalid_evidence"
    if not valid_id(event.category):
        return "invalid_evidence"
    start = event.window_start
    end = event.window_end
    available = event.available_at
    if require_utc(start, "window start") != start or require_utc(end, "window end") != end:
        return "invalid_time"
    if require_utc(available, "availability") != available:
        return "invalid_time"
    if end <= start or available < end:
        return "invalid_time"
    return None


def _scope_rejection(event: CategoryEvent, window: NoveltyWindow) -> str | None:
    if event.workspace_id != window.workspace_id:
        return "foreign_workspace"
    if event.device_id != window.device_id:
        return "foreign_device"
    if event.generation != window.generation:
        return "stale_generation"
    if event.evidence_kind == "counter":
        return "counter_only"
    if event.evidence_kind != "flow":
        return "unsupported_evidence"
    return None


def _mapped(category: str, named: frozenset[str]) -> str:
    if category == OTHER_CATEGORY or category not in named:
        return OTHER_CATEGORY
    return category


def _probability(count: int, total: int, vocabulary_size: int) -> float:
    numerator = count + SMOOTHING_LAMBDA
    denominator = total + SMOOTHING_LAMBDA * vocabulary_size
    return numerator / denominator


def _novelty(probability: float) -> float:
    # g = 1 - exp(-(-log p) / kappa), with kappa fixed at 1.
    surprise = (-log(probability)) / NOVELTY_KAPPA
    score = 1.0 - exp(-surprise)
    if score < 0.0:
        return 0.0
    if score > 1.0:
        return 1.0
    return score


def score_novelty(
    *,
    vocabulary: Sequence[str],
    window: NoveltyWindow,
    reference: Sequence[CategoryEvent],
    weights: Mapping[str, float] | None = None,
) -> NoveltyResult:
    """Score eligible categories in `window` against earlier reference counts only.

    p = (n + 1) / (sum n + |U|). The scored window is not added to n. An empty
    complete window has no graph component. Counter evidence cannot create one.
    """
    frozen = freeze_vocabulary(vocabulary)
    if not isinstance(window, NoveltyWindow):
        raise ValueError("Novelty window is required")
    if type(window.complete) is not bool or type(window.source_present) is not bool:
        raise ValueError("Window completeness and source presence must be true or false")
    if isinstance(reference, (str, bytes)) or not isinstance(reference, Sequence):
        raise ValueError("Reference events must be a sequence")
    if isinstance(window.observations, (str, bytes)) or not isinstance(window.observations, Sequence):
        raise ValueError("Window observations must be a sequence")
    require_id(window.workspace_id, "Workspace ID")
    require_id(window.device_id, "Device ID")
    require_id(window.generation, "Generation")
    cutoff = require_utc(window.cutoff, "Cutoff")
    start = require_utc(window.window_start, "Window start")
    end = require_utc(window.window_end, "Window end")
    available = require_utc(window.available_at, "Window availability")
    if end <= start or available < end:
        raise ValueError("Novelty window must be a positive interval available at or after it ends")
    named = frozenset(frozen[:-1])
    if window.source_present is False:
        return _unavailable(reason="missing_source", vocabulary=frozen)
    if end > cutoff or available > cutoff or start > cutoff:
        return _unavailable(reason="post_cutoff", vocabulary=frozen)
    if window.complete is False:
        return _unavailable(reason="incomplete_window", vocabulary=frozen)

    rejections: Counter[str] = Counter()
    reference_labels: dict[str, str | None] = {}
    for event in reference:
        if not isinstance(event, CategoryEvent):
            raise ValueError("Each reference event must be a CategoryEvent")
        try:
            time_problem = _time_problem(event)
        except ValueError:
            time_problem = "invalid_time"
        if time_problem is not None:
            rejections[time_problem] += 1
            continue
        scope = _scope_rejection(event, window)
        if scope is not None:
            rejections[scope] += 1
            continue
        if event.window_end > cutoff or event.available_at > cutoff:
            rejections["post_cutoff"] += 1
            continue
        if event.window_end > start:
            rejections["future_window"] += 1
            continue
        if event.available_at > start:
            rejections["late_availability"] += 1
            continue
        label = _mapped(event.category, named)
        if event.observation_id not in reference_labels:
            reference_labels[event.observation_id] = label
        elif reference_labels[event.observation_id] != label:
            reference_labels[event.observation_id] = None

    counts = {category: 0 for category in frozen}
    for observation_id, label in reference_labels.items():
        if label is None:
            rejections["contradictory"] += 1
            continue
        counts[label] += 1
    total = sum(counts.values())

    observed: dict[str, list[str]] = {}
    unknown_raw: set[str] = set()
    seen_observations: dict[str, str | None] = {}
    flow_seen = False
    counter_seen = False
    for event in window.observations:
        if not isinstance(event, CategoryEvent):
            raise ValueError("Each window observation must be a CategoryEvent")
        try:
            time_problem = _time_problem(event)
        except ValueError:
            time_problem = "invalid_time"
        if time_problem is not None:
            rejections[time_problem] += 1
            continue
        scope = _scope_rejection(event, window)
        if scope == "counter_only":
            counter_seen = True
        if scope is not None:
            rejections[scope] += 1
            continue
        flow_seen = True
        if event.window_start < start or event.window_end > end or event.available_at > cutoff:
            rejections["outside_window"] += 1
            continue
        if event.category not in named and event.category != OTHER_CATEGORY:
            unknown_raw.add(event.category)
        label = _mapped(event.category, named)
        if event.observation_id not in seen_observations:
            seen_observations[event.observation_id] = label
        elif seen_observations[event.observation_id] != label:
            seen_observations[event.observation_id] = None
    for observation_id, label in seen_observations.items():
        if label is None:
            rejections["contradictory"] += 1
            continue
        observed.setdefault(label, []).append(observation_id)

    if not observed:
        reason = "counter_only" if counter_seen and not flow_seen else "empty_complete_window"
        return _unavailable(
            reason=reason,
            vocabulary=frozen,
            rejections=rejections,
            unknown_category_count=len(unknown_raw),
            reference_total=total,
        )

    chosen_weights: dict[str, float] = {}
    if weights is None:
        chosen_weights = {category: 1.0 for category in observed}
    else:
        if isinstance(weights, (str, bytes)) or not isinstance(weights, Mapping):
            raise ValueError("Category weights must be a mapping")
        for category in observed:
            if category not in weights:
                return _unavailable(
                    reason="missing_weight",
                    vocabulary=frozen,
                    rejections=rejections,
                    unknown_category_count=len(unknown_raw),
                    reference_total=total,
                )
            weight = finite_number(weights[category])
            if weight < 0:
                raise ValueError("Category weights must be non-negative")
            chosen_weights[category] = weight
    denominator = fsum(chosen_weights.values())
    if denominator <= 0:
        return _unavailable(
            reason="zero_weight",
            vocabulary=frozen,
            rejections=rejections,
            unknown_category_count=len(unknown_raw),
            reference_total=total,
        )

    scored: list[CategoryScore] = []
    weighted_terms: list[float] = []
    for category in sorted(observed):
        probability = _probability(counts[category], total, len(frozen))
        if not 0.0 < probability <= 1.0:
            return _unavailable(reason="invalid_probability", vocabulary=frozen, rejections=rejections)
        novelty = _novelty(probability)
        weight = chosen_weights[category]
        scored.append(CategoryScore(category, counts[category], probability, novelty, weight))
        weighted_terms.append(weight * novelty)
    score = fsum(weighted_terms) / denominator
    if score < 0.0 or score > 1.0:
        return _unavailable(reason="invalid_score", vocabulary=frozen, rejections=rejections)
    return NoveltyResult(
        schema_version=1,
        state="scored",
        reason=None,
        score=score,
        score_kind="graph_category_novelty",
        vocabulary=frozen,
        vocabulary_size=len(frozen),
        smoothing_lambda=SMOOTHING_LAMBDA,
        kappa=NOVELTY_KAPPA,
        reference_total=total,
        unknown_category_count=len(unknown_raw),
        categories=tuple(sorted(scored, key=lambda item: (-item.novelty, item.category))),
        rejections=tuple(sorted(rejections.items())),
    )
