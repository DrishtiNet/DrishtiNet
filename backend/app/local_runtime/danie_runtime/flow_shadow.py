"""
[INPUT]: An active runtime and the retained, authenticated flow links for one enrolled endpoint.
[OUTPUT]: A cutoff-bound G shadow score and bounded evidence references for standalone and clock-aligned flow, or an explicit abstention.
[POS]: Reads flow history in one workspace snapshot. It never changes reference memory or the incident policy.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from ml_engine.danie_graph.causal import MAX_GRAPH_EDGES, MAX_GRAPH_NODES
from ml_engine.danie_graph.novelty import CategoryEvent, NoveltyWindow, score_novelty

from ..danie_flows.codec import SAMPLE_INTERVAL_MS
from ..identity import _canonical_uuid
from .counter_cadence import MAX_OFFSET_WIDTH_MS
from .errors import DanieRuntimeError
from .flow_grants import active_flow_period
from .flow_reads import _FLOW_JOIN, _FLOW_SCOPE, _FLOW_TABLES, _MAX_UTC_MS, _when
from .prospective import _digest

_HISTORY_MS = 300_000
_MAX_REFERENCE_WINDOWS = 8
_MIN_REFERENCE_WINDOWS = 3
_VOCABULARY = ("inbound_tcp", "inbound_udp", "outbound_tcp", "outbound_udp", "other")
_ROWS = """SELECT f.evidence_id, f.window_json, e.available_at_ms, e.coverage,
                  e.interval_start_ms, e.interval_end_ms, f.sequence""" + _FLOW_JOIN + """
    AND a.authorization_id = ? AND e.policy_revision = a.policy_revision
    AND e.source_contract = 'endpoint-flow-report/v1' AND e.clock_quality = 'bounded_uncertainty'
    AND e.available_at_ms >= e.interval_end_ms
    AND e.interval_start_ms >= ? AND e.interval_end_ms <= ? AND e.available_at_ms <= ?
"""


_GRAPH_MODEL = _digest({
    "algorithm": "graph-category-novelty-v1", "vocabulary": _VOCABULARY, "smoothing_lambda": 1, "kappa": 1,
    "lookback_ms": _HISTORY_MS, "min_reference": _MIN_REFERENCE_WINDOWS, "max_reference": _MAX_REFERENCE_WINDOWS,
})
_CERTIFIED_ROWS = """
    SELECT f.evidence_id, f.window_json, MAX(e.available_at_ms, t.committed_at_ms, e.interval_end_ms + t.upper_ms),
           e.coverage, e.interval_start_ms + t.lower_ms, e.interval_end_ms + t.upper_ms, f.sequence,
           e.interval_start_ms, e.interval_end_ms, t.lower_ms, t.upper_ms, t.collection_session_id,
           t.before_proof, t.after_proof, t.attested_at_ms, t.attested_monotonic_ns
""" + _FLOW_TABLES + """
    JOIN danie_flow_timing AS t ON t.evidence_id = f.evidence_id
""" + _FLOW_SCOPE + """
    AND a.authorization_id = ? AND e.policy_revision = a.policy_revision
    AND e.source_contract = 'endpoint-flow-report/v1'
    AND e.interval_end_ms - e.interval_start_ms = ?
    AND t.upper_ms BETWEEN t.lower_ms AND t.lower_ms + ?
    AND e.interval_start_ms + t.lower_ms >= a.endpoint_approved_at_ms
    AND e.interval_end_ms + t.upper_ms <= a.expires_at_ms
    AND t.committed_at_ms IS NOT NULL
    AND MAX(e.available_at_ms, t.committed_at_ms, e.interval_end_ms + t.upper_ms) <= ?
"""


@dataclass(frozen=True, slots=True)
class _Window:
    evidence_id: str
    payload: str
    available_at_ms: int
    coverage: str
    start_ms: int
    end_ms: int
    sequence: int
    native_start_ms: int | None = None
    native_end_ms: int | None = None


def _shape(window: _Window) -> tuple[set[str], set[tuple[str, str]]]:
    categories, relations = set(), set()
    for flow in json.loads(window.payload)["flows"]:
        direction = flow["direction"]
        categories.add(f"{direction}_{flow['protocol'].lower()}")
        remote = flow["destination_address"] if direction == "outbound" else flow["source_address"]
        relations.add((direction, remote))
    return categories, relations


def _truncated(relations: set[tuple[str, str]]) -> bool:
    return len({remote for _, remote in relations}) + 1 > MAX_GRAPH_NODES or len(relations) > MAX_GRAPH_EDGES


def _events(window, categories, workspace, endpoint, generation):
    return tuple(CategoryEvent(
        sha256(f"{window.evidence_id}:{category}".encode("ascii")).hexdigest(),
        workspace, endpoint, generation, category,
        _when(window.start_ms), _when(window.end_ms), _when(window.available_at_ms), "flow",
    ) for category in sorted(categories))


def read_graph_shadow(connection, runtime, endpoint_id: str, cutoff_ms: int, now_ms: int) -> dict:
    """Score one retained window against earlier complete windows in its active flow grant."""
    if (
        not _canonical_uuid(endpoint_id) or type(cutoff_ms) is not int
        or not 0 <= cutoff_ms <= min(now_ms, _MAX_UTC_MS)
    ):
        raise DanieRuntimeError("invalid_shadow_selector")
    result = {
        "schema": "danie-g-shadow-v1", "profile": "G", "role": "shadow",
        "source_kind": "endpoint_flow_v1", "category_contract": "flow-direction-protocol-v1",
        "endpoint_id": endpoint_id, "runtime_generation": runtime.generation,
        "cutoff_ms": cutoff_ms, "state": "unavailable", "reason": None, "score": None,
        "calibration_claim": "not_claimed", "authorization_id": None, "credential_revision": None,
        "writer_generation": None, "target": None, "reference_evidence_ids": [],
        "reference_capped": False, "reference_gap_count": None, "graph_truncated": False, "categories": [],
    }
    try:
        period = active_flow_period(connection, runtime, endpoint_id, now_ms)
    except DanieRuntimeError as error:
        if error.code != "flow_not_authorized":
            raise
        return {**result, "reason": "no_current_flow_grant"}
    if period.endpoint_approved_at_ms is None or cutoff_ms < period.endpoint_approved_at_ms:
        return {**result, "reason": "no_current_flow_grant"}

    workspace = runtime.principal.workspace_id
    scope = (workspace, endpoint_id, period.authorization_id)
    result.update(authorization_id=period.authorization_id, credential_revision=period.fingerprint.hex(),
                  writer_generation=runtime.lease.generation)
    earliest = max(period.endpoint_approved_at_ms, cutoff_ms - _HISTORY_MS)
    row = connection.execute(
        _ROWS + " ORDER BY f.sequence DESC LIMIT 1", (*scope, earliest, cutoff_ms, cutoff_ms),
    ).fetchone()
    if row is None:
        return {**result, "reason": "no_cutoff_visible_flow"}
    target = _Window(*row)
    result["target"] = {
        "evidence_id": target.evidence_id, "start_ms": target.start_ms, "end_ms": target.end_ms,
        "available_at_ms": target.available_at_ms, "coverage": target.coverage,
        "clock_quality": "bounded_uncertainty",
    }
    rows = connection.execute(
        _ROWS + " AND f.sequence < ? ORDER BY f.sequence DESC LIMIT ?",
        (*scope, earliest, target.start_ms, target.start_ms, target.sequence, _MAX_REFERENCE_WINDOWS + 1),
    ).fetchall()
    result["reference_capped"] = len(rows) > _MAX_REFERENCE_WINDOWS
    history = [_Window(*row) for row in reversed(rows[:_MAX_REFERENCE_WINDOWS])]
    return _score_windows(runtime, endpoint_id, cutoff_ms, period, target, history, result)


def aligned_graph_shadow(connection, runtime, endpoint_id, cutoff_ms, now_ms, *,
                         counter=None, counter_clock=None, flow_evidence_id=None) -> dict:
    """Score a complete certified envelope or one explicitly named flow window."""
    result = {"state": "unavailable", "reason": None, "score": None, "target": None,
              "reference_evidence_ids": [], "reference_capped": False, "reference_gap_count": None,
              "graph_truncated": False, "categories": [], "model_digest": _GRAPH_MODEL}
    try:
        period = active_flow_period(connection, runtime, endpoint_id, now_ms)
    except DanieRuntimeError as error:
        if error.code != "flow_not_authorized":
            raise
        return {**result, "reason": "no_current_flow_grant"}
    if period.endpoint_approved_at_ms is None or cutoff_ms < period.endpoint_approved_at_ms:
        return {**result, "reason": "no_current_flow_grant"}
    credential = period.fingerprint.hex()
    if counter is not None and counter["credential_revision"] != credential:
        return {**result, "reason": "incompatible_flow_credential"}

    query = _CERTIFIED_ROWS
    scope = (runtime.principal.workspace_id, endpoint_id, period.authorization_id,
             SAMPLE_INTERVAL_MS, MAX_OFFSET_WIDTH_MS)
    if counter is not None:
        query += " AND e.interval_start_ms + t.upper_ms <= ? AND e.interval_end_ms + t.lower_ms >= ?"
        target_args = (counter["outer_start_ms"], counter["outer_end_ms"])
    else:
        query += " AND f.evidence_id = ?"
        target_args = (flow_evidence_id,)
    rows = connection.execute(query + " ORDER BY f.sequence DESC LIMIT 2", (*scope, cutoff_ms, *target_args)).fetchall()
    if len(rows) != 1:
        return {**result, "reason": "ambiguous_flow_window" if rows else "no_cutoff_visible_certified_flow"}
    row, = rows
    target = _Window(*row[:9])
    start, end, lower, upper, collection, before, after, received_ms, received_mono = row[7:]
    if counter_clock is not None and abs(
        (received_ms - counter_clock[0]) * 1_000_000 - (received_mono - counter_clock[1])
    ) > 8_000_000:
        return {**result, "reason": "incompatible_broker_clock"}
    result["target"] = {
        "evidence_id": target.evidence_id, "start_ms": start, "end_ms": end,
        "outer_start_ms": target.start_ms, "outer_end_ms": target.end_ms,
        "guaranteed_start_ms": start + upper, "guaranteed_end_ms": end + lower,
        "available_at_ms": target.available_at_ms, "coverage": target.coverage,
        "lower_offset_ms": lower, "upper_offset_ms": upper, "clock_proof_ids": [before, after],
        "source_session_id": period.source_session_id, "collection_session_id": collection,
        "authorization_id": period.authorization_id, "credential_revision": credential,
        "runtime_generation": runtime.generation, "writer_generation": runtime.lease.generation,
        "policy": period.policy_revision,
    }
    history_rows = connection.execute(
        _CERTIFIED_ROWS + """
            AND t.collection_session_id = ? AND f.sequence < ?
            AND e.interval_start_ms + t.lower_ms >= ?
            AND ABS((? - t.attested_at_ms) * 1000000 - (? - t.attested_monotonic_ns)) <= 8000000
            ORDER BY f.sequence DESC LIMIT ?
        """, (*scope, target.start_ms, collection, target.sequence, max(0, target.start_ms - _HISTORY_MS),
              received_ms, received_mono, _MAX_REFERENCE_WINDOWS + 1),
    ).fetchall()
    result["reference_capped"] = len(history_rows) > _MAX_REFERENCE_WINDOWS
    history = [_Window(*item[:9]) for item in reversed(history_rows[:_MAX_REFERENCE_WINDOWS])]
    result["reference_cutoff_ms"] = target.start_ms
    return _score_windows(runtime, endpoint_id, cutoff_ms, period, target, history, result)


def _score_windows(runtime, endpoint_id, cutoff_ms, period, target, history, result):
    if target.coverage != "observed_complete":
        return {**result, "reason": "incomplete_window"}
    categories, relations = _shape(target)
    if not categories:
        return {**result, "reason": "empty_complete_window"}
    if _truncated(relations):
        return {**result, "reason": "graph_truncated", "graph_truncated": True}
    workspace = runtime.principal.workspace_id
    if len(history) > 1:
        result["reference_gap_count"] = sum(
            prior.sequence + 1 != following.sequence
            or (prior.native_end_ms if prior.native_end_ms is not None else prior.end_ms)
            != (following.native_start_ms if following.native_start_ms is not None else following.start_ms)
            for prior, following in zip(history, history[1:])
        )
    generation = f"{runtime.generation}:{runtime.lease.generation}:{period.authorization_id}"
    reference = []
    for window in history:
        if window.coverage != "observed_complete":
            return {**result, "reason": "incomplete_reference"}
        prior_categories, prior_relations = _shape(window)
        relations.update(prior_relations)
        if _truncated(relations):
            return {**result, "reason": "graph_truncated", "graph_truncated": True}
        if prior_categories:
            reference.extend(_events(window, prior_categories, workspace, endpoint_id, generation))
            result["reference_evidence_ids"].append(window.evidence_id)
    if len(result["reference_evidence_ids"]) < _MIN_REFERENCE_WINDOWS:
        return {**result, "reason": "insufficient_reference"}

    novelty = score_novelty(vocabulary=_VOCABULARY, reference=reference, window=NoveltyWindow(
        workspace, endpoint_id, generation, _when(cutoff_ms), _when(target.start_ms),
        _when(target.end_ms), _when(target.available_at_ms), True, True,
        _events(target, categories, workspace, endpoint_id, generation),
    ))
    return {**result, "state": novelty.state, "reason": novelty.reason, "score": novelty.score,
            "categories": [asdict(category) for category in novelty.categories]}
