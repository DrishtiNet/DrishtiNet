"""
[INPUT]: Reads the current lease, registry, authorization history and committed evidence.
[OUTPUT]: Projects v1 peer status or v2 status with the first retained observation of the active period.
[POS]: Serves the endpoint-only request on the private monitoring route.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3

from .danie_evidence.schema import _require_lease
from .danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from .endpoint_peer_registry import _require_scope
from .identity import _canonical_uuid


def read_peer_monitoring(
    connection: sqlite3.Connection, runtime: DanieRuntime, endpoint_id: str, *, version: int = 1,
) -> dict:
    if not _canonical_uuid(endpoint_id):
        raise DanieRuntimeError("invalid_endpoint")
    runtime._live()
    principal = runtime.principal
    _require_scope(connection, principal)
    _require_lease(connection, runtime.lease, allow_retired=False)
    row = connection.execute(
        """SELECT p.revoked_at_ms, g.state, g.host_authorized, g.endpoint_authorized,
                  g.os_permission, g.source_state, c.committed_through_seq
           FROM main.endpoint_peers AS p
           LEFT JOIN main.danie_monitoring_session AS g ON g.endpoint_id = p.endpoint_id
               AND g.workspace_id = ? AND g.runtime_generation = ?
           LEFT JOIN main.endpoint_counter_checkpoint AS c ON c.organization_id = p.organization_id
               AND c.endpoint_id = p.endpoint_id AND c.fingerprint = p.fingerprint
           WHERE p.organization_id = ? AND p.endpoint_id = ?""",
        (principal.workspace_id, runtime.generation, principal.organization_id, endpoint_id),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("peer_not_found")
    revoked_at, state, host, endpoint, permission, source, committed = row
    grant_recorded = state is not None
    if revoked_at is not None:
        state, host, endpoint, permission, source = "device_revoked", False, False, "unknown", "unknown"
    elif not grant_recorded:
        state, host, endpoint, permission, source = "enrolled_not_authorized", False, False, "unknown", "unknown"
    view = {
        "endpoint_id": endpoint_id,
        "runtime_generation": runtime.generation,
        "grant_recorded": grant_recorded,
        "state": state,
        "host_authorized": bool(host),
        "endpoint_authorized": bool(endpoint),
        "os_permission": permission,
        "source_state": source,
        "interval_state": "empty" if committed is None else "unlinked",
        "first_interval": None,
    }
    if version == 1:
        return view
    period = runtime._active_period(connection, endpoint_id)
    if period is None:
        return {**view, "version": 2, "authorization_id": None}
    interval = connection.execute(
        """SELECT c.sequence, e.interval_start_ms, e.interval_end_ms, e.available_at_ms, c.evidence_id
           FROM danie_authorized_counter AS c
           JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           WHERE c.authorization_id = ? AND e.workspace_id = ? AND e.endpoint_id = ?
             AND e.source_kind = 'endpoint_counter_v1' AND e.credential_revision = ?
           ORDER BY c.sequence LIMIT 1""",
        (period[0], principal.workspace_id, endpoint_id, period[1].hex()),
    ).fetchone()
    if interval is not None:
        view["interval_state"] = "linked"
        view["first_interval"] = dict(zip(
            ("sequence", "start_ms", "end_ms", "available_at_ms", "evidence_id"), interval, strict=True,
        ))
    return {**view, "version": 2, "authorization_id": period[0]}
