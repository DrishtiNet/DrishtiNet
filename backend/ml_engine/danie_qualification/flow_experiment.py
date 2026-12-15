"""Compare graph and fusion profiles over strictly scoped synthetic observations.

[INPUT]: Hash-pinned synthetic flow windows, exact counter selectors, and chronological partition bounds.
[OUTPUT]: Cutoff-bound novelty scores, selected evidence lineage, and abstention for ambiguous projected chronology.
[POS]: Exercises interval and cohort mechanics in research fixtures without a native certification path.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from ml_engine.adaptive_network.jsonutil import canonical_json
from ml_engine.danie_graph.novelty import CategoryEvent, NoveltyWindow, score_novelty

from .evaluation_input import EvaluationError, EvaluationInput, LabeledWindow, _bounded_int, _object, utc_from_ms

FLOW_INTERVAL_MS = 5_000
COUNTER_INTERVAL_MS = 2_000
COUNTER_TOLERANCE_MS = 250
MAX_CLOCK_WIDTH_MS = 100
VOCABULARY = ("inbound_tcp", "inbound_udp", "outbound_tcp", "outbound_udp", "other")
LOOKBACK_MS = 300_000
MAX_REFERENCES = 8
MIN_REFERENCES = 3
SOURCE = "synthetic-direction-protocol-v1"
COMPARISON_METHODS = ("D", "P", "G", "D+P", "D+G", "D+P+G")

_MAX_WINDOWS = 16_384
_MAX_CLOCK_OFFSET_MS = 86_400_000
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_WORKSPACE = "offline-synthetic-flow-evaluation"


@dataclass(frozen=True, slots=True)
class FlowWindow:
    evidence_id: str
    endpoint_id: str
    credential_revision: str
    writer_epoch: str
    grant_id: str
    collection_id: str
    policy_revision: str
    sequence: int
    interval_start_ms: int
    interval_end_ms: int
    lower_offset_ms: int
    upper_offset_ms: int
    available_at_ms: int
    authorized: bool
    complete: bool
    categories: tuple[str, ...]

    @property
    def scope(self) -> tuple[str, ...]:
        return (self.endpoint_id, self.credential_revision, self.writer_epoch, self.grant_id,
                self.collection_id, self.policy_revision)

    @property
    def earliest(self) -> int:
        return self.interval_start_ms + self.lower_offset_ms

    @property
    def latest(self) -> int:
        return self.interval_end_ms + self.upper_offset_ms

    def covers(self, counter_start: int, counter_end: int) -> bool:
        return (self.interval_start_ms + self.upper_offset_ms <= counter_start
                and counter_end <= self.interval_end_ms + self.lower_offset_ms)


@dataclass(frozen=True, slots=True)
class FlowPair:
    counter_evidence_id: str
    flow_evidence_id: str
    writer_epoch: str
    lower_offset_ms: int
    upper_offset_ms: int
    cutoff_ms: int


@dataclass(frozen=True, slots=True)
class GraphPoint:
    score: float | None
    reason: str | None
    flow_evidence_id: str | None = None
    reference_evidence_ids: tuple[str, ...] = ()
    cutoff_ms: int | None = None
    counter_earliest_ms: int | None = None
    scope_sha256: str | None = None


def digest(value: object) -> str:
    return sha256(canonical_json(value)).hexdigest()


FLOW_MODEL_SHA256 = digest({
    "algorithm": "graph-category-novelty-v1", "source": SOURCE,
    "vocabulary": VOCABULARY, "lookback_ms": LOOKBACK_MS, "max_references": MAX_REFERENCES,
    "min_references": MIN_REFERENCES, "max_clock_width_ms": MAX_CLOCK_WIDTH_MS,
    "flow_interval_ms": FLOW_INTERVAL_MS, "counter_interval_ms": COUNTER_INTERVAL_MS,
    "counter_tolerance_ms": COUNTER_TOLERANCE_MS,
    "counter_chronology": "nonoverlapping_outer_envelopes_v1",
})


def _identifier(value: object) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise EvaluationError("invalid_flow_fixture_identity")
    return value


def _offsets(row: dict) -> tuple[int, int]:
    lower = _bounded_int(row["lower_offset_ms"], -_MAX_CLOCK_OFFSET_MS, _MAX_CLOCK_OFFSET_MS, "invalid_flow_clock")
    upper = _bounded_int(row["upper_offset_ms"], lower, min(lower + MAX_CLOCK_WIDTH_MS, _MAX_CLOCK_OFFSET_MS),
                         "invalid_flow_clock")
    return lower, upper


def _flow(value: object, earliest: int, latest: int) -> FlowWindow:
    row = _object(value, "evidence_id endpoint_id credential_revision writer_epoch grant_id collection_id policy_revision "
                  "sequence interval_start_ms interval_end_ms lower_offset_ms upper_offset_ms available_at_ms "
                  "authorized complete categories", "invalid_flow_fixture_window")
    start = _bounded_int(row["interval_start_ms"], 0, latest, "flow_outside_partition")
    end = _bounded_int(row["interval_end_ms"], start + FLOW_INTERVAL_MS, start + FLOW_INTERVAL_MS, "invalid_flow_interval")
    lower, upper = _offsets(row)
    if not earliest <= start + lower:
        raise EvaluationError("flow_outside_partition")
    available = _bounded_int(row["available_at_ms"], end + upper, latest, "flow_outside_partition")
    categories = row["categories"]
    if (type(categories) is not list or len(categories) > len(VOCABULARY)
            or any(type(label) is not str or label not in VOCABULARY for label in categories)
            or len(set(categories)) != len(categories)):
        raise EvaluationError("invalid_flow_categories")
    if type(row["authorized"]) is not bool or type(row["complete"]) is not bool:
        raise EvaluationError("invalid_flow_fixture_scope")
    return FlowWindow(
        *(_identifier(row[key]) for key in ("evidence_id", "endpoint_id", "credential_revision", "writer_epoch",
                                           "grant_id", "collection_id", "policy_revision")),
        _bounded_int(row["sequence"], 1, (1 << 63) - 1, "invalid_flow_sequence"),
        start, end, lower, upper, available, row["authorized"], row["complete"], tuple(sorted(categories)),
    )


def _pair(value: object, earliest: int, latest: int) -> FlowPair:
    row = _object(value, "counter_evidence_id flow_evidence_id writer_epoch lower_offset_ms upper_offset_ms cutoff_ms",
                  "invalid_flow_fixture_selector")
    return FlowPair(_identifier(row["counter_evidence_id"]), _identifier(row["flow_evidence_id"]),
                    _identifier(row["writer_epoch"]), *_offsets(row),
                    _bounded_int(row["cutoff_ms"], earliest, latest, "flow_cutoff_outside_partition"))


@dataclass(frozen=True, slots=True)
class FlowHistory:
    windows: tuple[FlowWindow, ...]
    starts: tuple[int, ...]
    availability: tuple[int, ...]

    @classmethod
    def bounded(cls, values: list[FlowWindow]) -> FlowHistory:
        ordered = tuple(sorted(values, key=lambda row: row.sequence))
        for earlier, later in zip(ordered, ordered[1:]):
            if (earlier.sequence == later.sequence or earlier.interval_end_ms > later.interval_start_ms
                    or earlier.earliest > later.earliest or earlier.available_at_ms > later.available_at_ms):
                raise EvaluationError("unordered_flow_fixture_scope")
        return cls(ordered, tuple(window.earliest for window in ordered),
                   tuple(window.available_at_ms for window in ordered))

    def visible_priors(self, target: FlowWindow) -> tuple[FlowWindow, ...]:
        end = bisect_right(self.availability, target.earliest)
        start = bisect_left(self.starts, max(0, target.earliest - LOOKBACK_MS))
        return self.windows[max(start, end - MAX_REFERENCES):end]


@dataclass(frozen=True, slots=True)
class FlowPartition:
    digest: str
    flows: dict[str, FlowWindow]
    pairs: dict[str, FlowPair]
    authorized_scopes: dict[tuple[str, ...], FlowHistory]
    ambiguous_pairs: frozenset[str]


def flow_partitions(evidence: EvaluationInput) -> dict[str, FlowPartition]:
    companion = evidence.synthetic_flow
    if companion is None:
        return {}
    calibration = evidence.partitions["calibration"]
    test = evidence.partitions["test"]
    earliest_test = test[0].observation.interval_start_ms
    used_ids = {row.observation.evidence_id for rows in evidence.partitions.values() for row in rows}
    return {
        "calibration": _partition(companion["calibration"], calibration, used_ids,
                                  calibration[0].observation.interval_start_ms, earliest_test),
        "test": _partition(companion["test"], test, used_ids, earliest_test, companion["manifest_end_ms"]),
    }


def _partition(value: object, counters: tuple[LabeledWindow, ...], used_ids: set[str],
               earliest: int, latest: int) -> FlowPartition:
    section = _object(value, "flows pairs", "invalid_flow_fixture_partition")
    if (type(section["flows"]) is not list or len(section["flows"]) > _MAX_WINDOWS
            or type(section["pairs"]) is not list or len(section["pairs"]) > len(counters)):
        raise EvaluationError("flow_fixture_limit")
    devices = {row.observation.endpoint_id for row in counters}
    by_counter = {row.observation.evidence_id: row.observation for row in counters}
    flows, pairs = {}, {}
    scopes: dict[tuple[str, ...], list[FlowWindow]] = defaultdict(list)
    for value in section["flows"]:
        flow = _flow(value, earliest, latest)
        if flow.evidence_id in used_ids:
            raise EvaluationError("duplicate_flow_fixture_id")
        if flow.endpoint_id not in devices:
            raise EvaluationError("flow_endpoint_outside_partition")
        used_ids.add(flow.evidence_id)
        flows[flow.evidence_id] = flow
        if flow.authorized:
            scopes[flow.scope].append(flow)
    for value in section["pairs"]:
        pair = _pair(value, earliest, latest)
        if pair.counter_evidence_id not in by_counter or pair.flow_evidence_id not in flows:
            raise EvaluationError("flow_selector_outside_partition")
        selected = by_counter[pair.counter_evidence_id]
        if selected.interval_start_ms + pair.lower_offset_ms < earliest:
            raise EvaluationError("aligned_counter_outside_partition")
        if pair.counter_evidence_id in pairs:
            raise EvaluationError("ambiguous_flow_fixture_selector")
        pairs[pair.counter_evidence_id] = pair
    latest_by_device: dict[str, int] = {}
    feasible_end_by_device: dict[str, int] = {}
    outer_end_by_device: dict[str, int] = {}
    ambiguous_pairs: set[str] = set()
    for row in counters:
        counter = row.observation
        pair = pairs.get(counter.evidence_id)
        if pair is None:
            continue
        endpoint = counter.endpoint_id
        if pair.cutoff_ms < latest_by_device.get(endpoint, -1):
            raise EvaluationError("out_of_order_flow_fixture_cutoff")
        latest_by_device[endpoint] = pair.cutoff_ms

        earliest_start = counter.interval_start_ms + pair.lower_offset_ms
        latest_start = counter.interval_start_ms + pair.upper_offset_ms
        duration = counter.interval_end_ms - counter.interval_start_ms
        # The earliest feasible schedule leaves the most room for all later counters.
        placed_start = max(earliest_start, feasible_end_by_device.get(endpoint, earliest_start))
        if placed_start > latest_start:
            raise EvaluationError("incompatible_aligned_counter_chronology")
        feasible_end_by_device[endpoint] = placed_start + duration

        previous_outer_end = outer_end_by_device.get(endpoint, earliest_start)
        if previous_outer_end > earliest_start:
            ambiguous_pairs.add(counter.evidence_id)
        outer_end_by_device[endpoint] = max(previous_outer_end, latest_start + duration)
    return FlowPartition(
        digest({"source": SOURCE, "flows": [asdict(flows[key]) for key in sorted(flows)],
                "pairs": [asdict(pairs[key]) for key in sorted(pairs)]}),
        flows, pairs, {key: FlowHistory.bounded(rows) for key, rows in scopes.items()},
        frozenset(ambiguous_pairs),
    )


def _events(flow: FlowWindow, generation: str) -> tuple[CategoryEvent, ...]:
    return tuple(CategoryEvent(
        digest([flow.evidence_id, category]), _WORKSPACE, flow.endpoint_id, generation, category,
        utc_from_ms(flow.earliest), utc_from_ms(flow.latest), utc_from_ms(flow.available_at_ms), "flow",
    ) for category in flow.categories)


def graph_point(row: LabeledWindow, source: FlowPartition) -> GraphPoint:
    counter = row.observation
    pair = source.pairs.get(counter.evidence_id)
    if pair is None:
        return GraphPoint(None, "missing_flow_selector")
    target = source.flows[pair.flow_evidence_id]
    start = counter.interval_start_ms + pair.lower_offset_ms
    end = counter.interval_end_ms + pair.upper_offset_ms
    if (target.endpoint_id, target.credential_revision, target.writer_epoch) != (
        counter.endpoint_id, counter.credential_revision, pair.writer_epoch,
    ):
        return GraphPoint(None, "incompatible_flow_scope")
    if not target.authorized:
        return GraphPoint(None, "flow_unauthorized")
    if max(counter.available_at_ms, end, target.available_at_ms) > pair.cutoff_ms:
        return GraphPoint(None, "flow_after_cutoff")
    if (counter.clock_quality != "known"
            or abs(counter.interval_end_ms - counter.interval_start_ms - COUNTER_INTERVAL_MS) > COUNTER_TOLERANCE_MS
            or not target.covers(start, end)):
        return GraphPoint(None, "flow_does_not_cover_counter")
    if counter.evidence_id in source.ambiguous_pairs:
        return GraphPoint(None, "ambiguous_counter_chronology")
    if not target.complete:
        return GraphPoint(None, "incomplete_flow_window")
    if not target.categories:
        return GraphPoint(None, "empty_complete_flow")
    previous = source.authorized_scopes[target.scope].visible_priors(target)
    if any(not window.complete for window in previous):
        return GraphPoint(None, "incomplete_flow_reference")
    reference = tuple(window for window in previous if window.categories)
    if len(reference) < MIN_REFERENCES:
        return GraphPoint(None, "insufficient_flow_reference")
    generation = digest(target.scope)
    result = score_novelty(
        vocabulary=VOCABULARY,
        reference=tuple(event for window in reference for event in _events(window, generation)),
        window=NoveltyWindow(
            _WORKSPACE, target.endpoint_id, generation, utc_from_ms(pair.cutoff_ms), utc_from_ms(target.earliest),
            utc_from_ms(target.latest), utc_from_ms(target.available_at_ms), True, True, _events(target, generation),
        ),
    )
    return GraphPoint(result.score, result.reason, target.evidence_id,
                      tuple(window.evidence_id for window in reference), pair.cutoff_ms, start, generation)
