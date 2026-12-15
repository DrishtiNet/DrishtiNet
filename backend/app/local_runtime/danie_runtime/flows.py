"""
[INPUT]: An attached runtime, its leased workspace, and one committed live-flow window.
[OUTPUT]: An unavailable endpoint-flow result for a committed local interface window.
[POS]: Keeps local interface evidence in live_flow_history until an authenticated endpoint source exists.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, _require_lease
from ..danie_flows.source import bpf_qualification
from ..endpoint_peer_registry import _require_scope
from ..identity import _canonical_uuid
from ..live_flow_history import LiveFlowStoreError, _canonical, _validate_window
from .coordinator import DanieRuntime, DanieRuntimeError, _COLLECTING


@dataclass(frozen=True, slots=True)
class FlowWindowProjection:
    """One flow admission. ``score`` stays null; this path does not emit a counter score."""

    status: str
    score: None
    evidence_id: str | None
    duplicated: bool
    source_kind: str | None
    coverage: str | None
    sequence: int | None
    session_id: str | None
    decision_recorded: bool
    bpf_qualification: str


def project_committed_flow_window(
    runtime: DanieRuntime,
    connection: sqlite3.Connection,
    window: dict,
    *,
    endpoint_id: str,
    now_ms: int,
) -> FlowWindowProjection:
    """Reject endpoint attribution for locally collected windows, including exact retries."""
    runtime._live()
    if not _canonical_uuid(endpoint_id):
        raise DanieRuntimeError("invalid_endpoint")
    if type(now_ms) is not int or not 0 <= now_ms <= MAX_TIMESTAMP_MS:
        raise DanieRuntimeError("invalid_clock")
    try:
        _require_scope(connection, runtime.principal)
    except ValueError:
        raise DanieRuntimeError("foreign_workspace") from None
    _require_lease(connection, runtime.lease, allow_retired=False)
    status = runtime.status(connection, endpoint_id)
    if status["state"] == "device_revoked" or status["collecting"] and not runtime._peer_active(connection, endpoint_id):
        raise DanieRuntimeError("device_revoked")
    if status["state"] not in _COLLECTING:
        raise DanieRuntimeError("monitoring_not_authorized")
    validated = _committed_window(connection, runtime, window)
    if validated["generation"] != runtime.generation:
        raise DanieRuntimeError("stale_flow_generation")
    if now_ms < validated["end_ms"]:
        raise DanieRuntimeError("invalid_clock")
    return FlowWindowProjection(
        status="flow_source_unavailable",
        score=None,
        evidence_id=None,
        duplicated=False,
        source_kind=None,
        coverage=None,
        sequence=None,
        session_id=None,
        decision_recorded=False,
        bpf_qualification=bpf_qualification(),
    )


def _committed_window(connection: sqlite3.Connection, runtime: DanieRuntime, window: dict) -> dict:
    try:
        validated = _validate_window(window, None)
    except LiveFlowStoreError as error:
        raise DanieRuntimeError(error.code) from None
    content = _canonical(validated)
    row = connection.execute(
        """SELECT window_json FROM live_flow_windows
           WHERE organization_id = ? AND session_id = ? AND seq = ?""",
        (runtime.principal.organization_id, validated["session_id"], validated["seq"]),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("missing_commit")
    if row[0] != content:
        raise DanieRuntimeError("live_flow_conflict")
    return validated
