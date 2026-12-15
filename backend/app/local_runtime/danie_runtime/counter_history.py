"""
[INPUT]: A pinned primary workspace snapshot, live writer lease, and an enrolled endpoint selector.
[OUTPUT]: A bounded descending page of retained authenticated counter aggregates and original grant provenance.
[POS]: Reads existing evidence and leaves retention, acquisition and consent unchanged.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from ..danie_evidence.mapping import COUNTER_FIELDS, _load_projection
from ..danie_evidence.schema import _require_lease
from .errors import DanieRuntimeError


_PAGE_SIZE = 4
_MAX_CURSOR = (1 << 63) - 1


def read_counter_history(connection, runtime, endpoint_id, before, *, now_ms):
    """Read retained observations newest first, using evidence order rather than endpoint time."""
    runtime._live()
    runtime._endpoint(endpoint_id)
    runtime._clock(now_ms)
    if before is not None and (type(before) is not int or not 1 <= before <= _MAX_CURSOR):
        raise DanieRuntimeError("invalid_counter_history_cursor")
    if not connection.in_transaction:
        raise DanieRuntimeError("workspace_transaction_required")
    _require_lease(connection, runtime.lease, allow_retired=False)
    principal = runtime.principal
    if connection.execute(
        """SELECT 1 FROM endpoint_peers
           WHERE organization_id = ? AND endpoint_id = ? AND enrolled_at_ms <= ?""",
        (principal.organization_id, endpoint_id, now_ms),
    ).fetchone() is None:
        raise DanieRuntimeError("peer_not_found")
    limit = "" if before is None else "AND e.save_order < ?"
    cursor = () if before is None else (before,)
    rows = connection.execute(
        """SELECT e.save_order, e.commit_evidence_id, a.authorization_id, a.runtime_generation, a.writer_generation,
                  e.credential_revision, e.source_session_id, e.policy_revision, c.sequence,
                  e.interval_start_ms, e.interval_end_ms, e.available_at_ms, e.coverage, e.projection_json
           FROM danie_evidence AS e
           JOIN danie_authorized_counter AS c ON c.evidence_id = e.commit_evidence_id
           JOIN danie_authorization_period AS a ON a.authorization_id = c.authorization_id
           WHERE e.workspace_id = ? AND e.endpoint_id = ? AND e.source_kind = 'endpoint_counter_v1'
             AND a.organization_id = ? AND a.workspace_id = e.workspace_id AND a.endpoint_id = e.endpoint_id
             AND a.counter_permitted = 1 AND a.storage_permitted = 1
             AND e.credential_revision = lower(hex(a.fingerprint)) AND e.policy_revision = a.policy_revision
             AND e.source_session_id = c.source_session_id AND e.sequence = CAST(c.sequence AS TEXT)
             AND e.interval_start_ms >= a.started_at_ms AND e.available_at_ms BETWEEN e.interval_end_ms AND ? """
        + limit + " ORDER BY e.save_order DESC LIMIT ?",
        (principal.workspace_id, endpoint_id, principal.organization_id, now_ms, *cursor, _PAGE_SIZE + 1),
    ).fetchall()
    records = [_record(row, principal.workspace_id, endpoint_id) for row in rows]
    for index, record in enumerate(records[:_PAGE_SIZE]):
        previous = records[index + 1] if index + 1 < len(records) else None
        record["continuity"] = _continuity(record, previous)
    return {
        "version": 1,
        "runtime_generation": runtime.generation,
        "writer_generation": runtime.lease.generation,
        "endpoint_id": endpoint_id,
        "cutoff_ms": now_ms,
        "records": records[:_PAGE_SIZE],
        "next_before": str(rows[_PAGE_SIZE - 1][0]) if len(rows) > _PAGE_SIZE else None,
    }


def _record(row, workspace_id, endpoint_id):
    (_, evidence_id, authorization_id, runtime_generation, writer_generation, credential, session, policy,
     sequence, start_ms, end_ms, available_at_ms, coverage, payload) = row
    observed = _load_projection(payload)
    metadata = {
        "commit_evidence_id": evidence_id, "workspace_id": workspace_id, "endpoint_id": endpoint_id,
        "source_kind": "endpoint_counter_v1", "source_session_id": session, "credential_revision": credential,
        "policy_revision": policy, "sequence": str(sequence), "interval_start_ms": start_ms, "interval_end_ms": end_ms,
        "available_at_ms": available_at_ms, "coverage": coverage,
    }
    if any(observed[key] != value for key, value in metadata.items()) or set(observed["fields"]) != set(COUNTER_FIELDS):
        raise DanieRuntimeError("invalid_counter_history_evidence")
    return {
        "evidence_id": evidence_id, "authorization_id": authorization_id, "credential_revision": credential,
        "source_session_id": session, "policy_revision": policy, "runtime_generation": runtime_generation,
        "writer_generation": writer_generation, "sequence": str(sequence), "start_ms": start_ms, "end_ms": end_ms,
        "available_at_ms": available_at_ms, "coverage": coverage, "counts": observed["fields"],
    }


def _continuity(newer, older):
    if older is None:
        return "no_older_retained"
    if newer["authorization_id"] != older["authorization_id"]:
        return "authorization_changed"
    if newer["start_ms"] == older["end_ms"] and int(newer["sequence"]) == int(older["sequence"]) + 1:
        return "contiguous"
    return "gap"
