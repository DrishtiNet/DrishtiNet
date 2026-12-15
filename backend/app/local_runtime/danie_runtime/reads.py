"""
[INPUT]: A workspace connection, the leased principal, an endpoint UUID, and a runtime generation.
[OUTPUT]: One generation's monitoring grant and the first retained interval linked to its active authorization.
[POS]: Read-only endpoint snapshot. Packet payloads, addresses, fingerprints, and keys stay in the database.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3

from ..identity import LocalPrincipal, _canonical_uuid
from ..endpoint_peer_registry import _require_scope
from .authorization import active_counter_period
from .coordinator import DanieRuntimeError

_MAX_GENERATION = (1 << 63) - 1


def read_endpoint_monitor(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    endpoint_id: str,
    generation: int,
) -> dict[str, object]:
    """Return the generation grant and the earliest counter bounds for one endpoint."""
    if not _canonical_uuid(endpoint_id):
        raise DanieRuntimeError("invalid_endpoint")
    if type(generation) is not int or not 1 <= generation <= _MAX_GENERATION:
        raise DanieRuntimeError("invalid_generation")
    _require_scope(connection, principal)

    grant = connection.execute(
        """SELECT state, source_state, host_authorized, endpoint_authorized, os_permission, identity_valid
           FROM main.danie_monitoring_session
           WHERE workspace_id = ? AND endpoint_id = ? AND runtime_generation = ?""",
        (principal.workspace_id, endpoint_id, generation),
    ).fetchone()
    writer = connection.execute(
        "SELECT generation FROM danie_writer_lease WHERE workspace_id = ? AND retired = 0",
        (principal.workspace_id,),
    ).fetchone()
    period = None if writer is None else active_counter_period(connection, principal, endpoint_id, generation, writer[0])
    interval = None if period is None else connection.execute(
        """SELECT c.sequence, e.interval_end_ms FROM danie_authorized_counter AS c
           JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           WHERE c.authorization_id = ? ORDER BY c.sequence LIMIT 1""",
        (period[0],),
    ).fetchone()
    if grant is None:
        active = connection.execute(
            """SELECT 1 FROM main.endpoint_peers
               WHERE organization_id = ? AND endpoint_id = ? AND revoked_at_ms IS NULL""",
            (principal.organization_id, endpoint_id),
        ).fetchone()
        state = "enrolled_not_authorized" if active is not None else "unenrolled"
        source_state = "unknown"
        host_authorized = False
        endpoint_authorized = False
        os_permission = "unknown"
        identity_valid = active is not None
    else:
        state, source_state, host_authorized, endpoint_authorized, os_permission, identity_valid = grant
        host_authorized = bool(host_authorized)
        endpoint_authorized = bool(endpoint_authorized)
        identity_valid = bool(identity_valid)
    return {
        "state": state,
        "source_state": source_state,
        "host_authorized": host_authorized,
        "endpoint_authorized": endpoint_authorized,
        "os_permission": os_permission,
        "identity_valid": identity_valid,
        "runtime_generation": generation,
        "endpoint_id": endpoint_id,
        "first_sequence": None if interval is None else interval[0],
        "first_end_ms": None if interval is None else interval[1],
        "calibration_claim": "lab_only",
        "confirmed_attack": False,
    }
