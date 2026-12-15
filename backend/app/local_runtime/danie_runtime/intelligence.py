"""
[INPUT]: A leased workspace connection, admitted endpoint flow and counter evidence, and a UTC cutoff.
[OUTPUT]: Read-only graph and prediction status, plus atomic evidence expiry and scoped derived-row cleanup.
[POS]: Uses the existing workspace and causal caps. It does not open a second database or a model checkpoint.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ml_engine.adaptive_network.contract import PROFILE_D, contract_document
from ml_engine.danie_graph.causal import MAX_GRAPH_EDGES, MAX_GRAPH_NODES, build_causal_graph
from ml_engine.danie_graph.common import LIMITS
from ml_engine.danie_graph.fusion import PROFILES

from ..danie_evidence.retention import _expire_evidence
from ..danie_evidence.schema import MAX_TIMESTAMP_MS, SCHEMA_ID, immediate
from ..identity import _canonical_uuid
from .coordinator import PROFILE as RUNTIME_PROFILE
from .coordinator import DanieRuntime, DanieRuntimeError
from .flow_reads import remote_graph

_COUNTER_SOURCE = "endpoint_counter_v1"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True, slots=True)
class _Row:
    evidence_id: str
    source_kind: str
    credential_revision: str
    interval_end_ms: int
    available_at_ms: int | None
    clock_quality: str
    coverage: str


def graph_status(
    connection: sqlite3.Connection,
    workspace_id: str,
    endpoint_id: str,
    cutoff_ms: int,
) -> dict[str, object]:
    """Read cutoff-visible authenticated flow before falling back to the counter summary."""
    _require_graph_args(workspace_id, endpoint_id, cutoff_ms)
    flows = remote_graph(connection, workspace_id, endpoint_id, cutoff_ms)
    if flows is not None:
        return _status(
            state=flows["state"], reason=flows["reason"], workspace_id=workspace_id,
            endpoint_id=endpoint_id, cutoff_ms=cutoff_ms, visible_ids=flows["visible_ids"],
            excluded_ids=[], counts={"unknown": 0, "future": 0, "stale": 0, "partial": flows["partial_count"]},
            nodes=flows["nodes"], edges=flows["edges"], complete=flows["complete"],
            causal_state=flows["causal_state"], causal_reason=flows["causal_reason"],
        )
    rows = _load_rows(connection, workspace_id, endpoint_id)
    retired = _retired_credentials(connection, endpoint_id)
    session_state = _latest_session_state(connection, workspace_id, endpoint_id)
    unknown: list[_Row] = []
    future: list[_Row] = []
    visible: list[_Row] = []
    for row in rows:
        kind = _disposition(row, cutoff_ms)
        if kind == "unknown":
            unknown.append(row)
        elif kind == "future":
            future.append(row)
        else:
            visible.append(row)
    stale = [row for row in visible if _stale_reason(row, retired, session_state) is not None]
    current = [row for row in visible if row not in stale]
    partial = [row for row in current if row.coverage == "observed_partial"]
    counts = _counts(unknown, future, visible, stale, partial)
    visible_ids = _ids(current)
    excluded_ids = _ids([*unknown, *future, *stale])
    if stale and not current:
        reason = "stale_credential" if any(row.credential_revision in retired for row in stale) else "runtime_retired"
        return _status(
            state="stale",
            reason=reason,
            workspace_id=workspace_id,
            endpoint_id=endpoint_id,
            cutoff_ms=cutoff_ms,
            visible_ids=visible_ids,
            excluded_ids=excluded_ids,
            counts=counts,
        )
    if partial:
        return _status(
            state="partial",
            reason="observed_partial",
            workspace_id=workspace_id,
            endpoint_id=endpoint_id,
            cutoff_ms=cutoff_ms,
            visible_ids=visible_ids,
            excluded_ids=excluded_ids,
            counts=counts,
        )
    if not current:
        if unknown:
            return _status(
                state="unknown",
                reason="unknown_time",
                workspace_id=workspace_id,
                endpoint_id=endpoint_id,
                cutoff_ms=cutoff_ms,
            visible_ids=visible_ids,
                excluded_ids=excluded_ids,
                counts=counts,
            )
        reason = "post_cutoff" if future or stale else "no_evidence"
        return _from_causal(
            connection,
            workspace_id=workspace_id,
            endpoint_id=endpoint_id,
            cutoff_ms=cutoff_ms,
            visible_ids=visible_ids,
            excluded_ids=excluded_ids,
            counts=counts,
            empty_state="empty",
            empty_reason=reason,
        )
    return _from_causal(
        connection,
        workspace_id=workspace_id,
        endpoint_id=endpoint_id,
        cutoff_ms=cutoff_ms,
        visible_ids=visible_ids,
        excluded_ids=excluded_ids,
        counts=counts,
        empty_state=None,
        empty_reason=None,
    )


def prediction_status() -> dict[str, object]:
    """Report the served laboratory profile. P and G stay shadow, and no checkpoint is loaded."""
    document = contract_document()
    fusion = {
        name: {
            "role": "d_only_laboratory" if name == "D" else "shadow",
            "served": name == "D",
            "shadow": name != "D",
            "components": list(components),
        }
        for name, components in PROFILES.items()
    }
    return {
        "schema": "danie-prediction-status-v1",
        "active_profile": PROFILE_D,
        "graph_mode": "temporal_only",
        "served_profile": "temporal-only",
        "served_role": "d_only_laboratory",
        "runtime_profile": RUNTIME_PROFILE,
        "laboratory": True,
        "gnn_active": False,
        "checkpoint_loaded": False,
        "graph_features": document["graph_features"],
        "predictive_residual": document["predictive_residual"],
        "profiles": {
            "D": fusion["D"],
            "P": {"role": "shadow", "served": False, "shadow": True, "components": ["P"]},
            "G": {"role": "shadow", "served": False, "shadow": True, "components": ["G"]},
            "temporal": {
                "role": "temporal_only",
                "served": True,
                "shadow": False,
                "gnn_active": False,
            },
        },
        "fusion_profiles": fusion,
        "limits": list(LIMITS),
    }


def retain_endpoint(
    runtime: DanieRuntime,
    connection: sqlite3.Connection,
    endpoint_id: str,
    now_ms: int,
) -> dict[str, object]:
    """Tombstone expired evidence and clear derived rows, including those from earlier tombstones.

    Security replay, model rollback, and revocation state stay in place. Retired
    credentials stay retired.
    """
    if type(runtime) is not DanieRuntime or runtime.retired or (lease := runtime.lease) is None:
        raise DanieRuntimeError("runtime_retired")
    if type(now_ms) is not int or now_ms < 0:
        raise DanieRuntimeError("invalid_clock")
    runtime.status(connection, endpoint_id)
    scope = (lease.workspace_id, endpoint_id)
    with immediate(connection, lease):
        removed = _expire_evidence(connection, lease.workspace_id, endpoint_id, now_ms)
        behaviour = _delete_derived(connection, "danie_behaviour_sample", scope)
        decisions = _delete_derived(connection, "danie_ecrnd_decision", scope)
    return {
        "schema": SCHEMA_ID,
        "removed": removed,
        "behaviour_removed": behaviour,
        "decisions_removed": decisions,
        "replay_preserved": True,
        "rollback_preserved": True,
        "revocation_preserved": True,
    }


def _require_graph_args(workspace_id: str, endpoint_id: str, cutoff_ms: int) -> None:
    if not _canonical_uuid(workspace_id):
        raise DanieRuntimeError("invalid_scope")
    if not _canonical_uuid(endpoint_id):
        raise DanieRuntimeError("invalid_endpoint")
    if type(cutoff_ms) is not int or not 0 <= cutoff_ms <= MAX_TIMESTAMP_MS:
        raise DanieRuntimeError("invalid_clock")


def _load_rows(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str) -> list[_Row]:
    try:
        fetched = connection.execute(
            """SELECT commit_evidence_id, source_kind, credential_revision, interval_end_ms,
                      available_at_ms, clock_quality, coverage
               FROM danie_evidence
               WHERE workspace_id = ? AND endpoint_id = ? AND source_kind = ?
               ORDER BY save_order""",
            (workspace_id, endpoint_id, _COUNTER_SOURCE),
        ).fetchall()
    except sqlite3.Error as error:
        raise DanieRuntimeError("storage_failed") from error
    rows: list[_Row] = []
    for evidence_id, source_kind, credential, end_ms, available, clock, coverage in fetched:
        if type(evidence_id) is not str or type(source_kind) is not str or type(credential) is not str:
            continue
        if type(end_ms) is not int or type(clock) is not str or type(coverage) is not str:
            continue
        if available is not None and type(available) is not int:
            continue
        rows.append(_Row(evidence_id, source_kind, credential, end_ms, available, clock, coverage))
    return rows


def _retired_credentials(connection: sqlite3.Connection, endpoint_id: str) -> set[str]:
    try:
        fetched = connection.execute(
            "SELECT retired_fingerprint FROM endpoint_peer_retirements WHERE endpoint_id = ?",
            (endpoint_id,),
        ).fetchall()
    except sqlite3.Error as error:
        raise DanieRuntimeError("storage_failed") from error
    return {fingerprint.hex() for (fingerprint,) in fetched if type(fingerprint) is bytes}


def _latest_session_state(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str) -> str | None:
    try:
        row = connection.execute(
            """SELECT state FROM danie_monitoring_session
               WHERE workspace_id = ? AND endpoint_id = ?
               ORDER BY runtime_generation DESC LIMIT 1""",
            (workspace_id, endpoint_id),
        ).fetchone()
    except sqlite3.Error as error:
        raise DanieRuntimeError("storage_failed") from error
    if row is None or type(row[0]) is not str:
        return None
    return row[0]


def _snapshot_generation(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str) -> str:
    try:
        row = connection.execute(
            """SELECT MAX(runtime_generation) FROM danie_monitoring_session
               WHERE workspace_id = ? AND endpoint_id = ?""",
            (workspace_id, endpoint_id),
        ).fetchone()
    except sqlite3.Error as error:
        raise DanieRuntimeError("storage_failed") from error
    if row is None or type(row[0]) is not int:
        return "unobserved"
    return str(row[0])


def _disposition(row: _Row, cutoff_ms: int) -> str:
    if row.clock_quality != "known" or row.available_at_ms is None:
        return "unknown"
    if row.available_at_ms < row.interval_end_ms:
        return "unknown"
    if row.interval_end_ms > cutoff_ms or row.available_at_ms > cutoff_ms:
        return "future"
    return "visible"


def _stale_reason(row: _Row, retired: set[str], session_state: str | None) -> str | None:
    if row.credential_revision in retired:
        return "stale_credential"
    if session_state == "runtime_retired":
        return "runtime_retired"
    return None


def _counts(
    unknown: Sequence[_Row],
    future: Sequence[_Row],
    visible: Sequence[_Row],
    stale: Sequence[_Row],
    partial: Sequence[_Row],
) -> dict[str, int]:
    return {
        "unknown": len(unknown),
        "future": len(future),
        "visible": len(visible),
        "stale": len(stale),
        "partial": len(partial),
    }


def _ids(rows: Sequence[_Row]) -> list[str]:
    return sorted(row.evidence_id for row in rows)


def _from_causal(
    connection: sqlite3.Connection,
    *,
    workspace_id: str,
    endpoint_id: str,
    cutoff_ms: int,
    visible_ids: list[str],
    excluded_ids: list[str],
    counts: dict[str, int],
    empty_state: str | None,
    empty_reason: str | None,
) -> dict[str, object]:
    # Peer counters carry totals and coverage without a directed relation.
    graph = build_causal_graph(
        workspace_id=workspace_id,
        generation=_snapshot_generation(connection, workspace_id, endpoint_id),
        cutoff=_EPOCH + timedelta(milliseconds=cutoff_ms),
        source_present=False,
        events=(),
    )
    state = empty_state if empty_state is not None else "unavailable"
    reason = empty_reason if empty_state is not None else "counter_only"
    return _status(
        state=state,
        reason=reason,
        workspace_id=workspace_id,
        endpoint_id=endpoint_id,
        cutoff_ms=cutoff_ms,
        visible_ids=visible_ids,
        excluded_ids=excluded_ids,
        counts=counts,
        complete=False,
        causal_state=graph.state,
        causal_reason=graph.reason,
    )


def _status(
    *,
    state: str,
    reason: str | None,
    workspace_id: str,
    endpoint_id: str,
    cutoff_ms: int,
    visible_ids: list[str],
    excluded_ids: list[str],
    counts: dict[str, int],
    nodes: list[dict[str, object]] | None = None,
    edges: list[dict[str, object]] | None = None,
    complete: bool = False,
    causal_state: str | None = None,
    causal_reason: str | None = None,
) -> dict[str, object]:
    node_list = [] if nodes is None else nodes
    edge_list = [] if edges is None else edges
    return {
        "schema": "danie-graph-status-v1",
        "state": state,
        "reason": reason,
        "workspace_id": workspace_id,
        "endpoint_id": endpoint_id,
        "cutoff_ms": cutoff_ms,
        "read_only": True,
        "exploitability": "not_claimed",
        "complete": complete,
        "node_cap": MAX_GRAPH_NODES,
        "edge_cap": MAX_GRAPH_EDGES,
        "node_count": len(node_list),
        "edge_count": len(edge_list),
        "nodes": node_list,
        "edges": edge_list,
        "visible_evidence_ids": visible_ids,
        "excluded_evidence_ids": excluded_ids,
        "unknown_count": counts["unknown"],
        "future_count": counts["future"],
        "stale_count": counts["stale"],
        "partial_count": counts["partial"],
        "causal_state": causal_state,
        "causal_reason": causal_reason,
        "limits": list(LIMITS),
    }


def _delete_derived(connection: sqlite3.Connection, table: str, scope: tuple[str, str]) -> int:
    return connection.execute(
        f"""DELETE FROM {table}
            WHERE workspace_id = ? AND endpoint_id = ?
              AND evidence_id IN (
                  SELECT evidence_id FROM danie_tombstone
                  WHERE workspace_id = ? AND endpoint_id = ?
              )""",
        (*scope, *scope),
    ).rowcount
