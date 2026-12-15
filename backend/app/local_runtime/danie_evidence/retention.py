"""
[INPUT]: Leased evidence rows, retention policy, and the caller's logical recovery schema version.
[OUTPUT]: Transaction-scoped evidence expiry, redacted exports, and an unavailable derived-feature report for older schemas.
[POS]: Deletes scoped payloads without removing security replay state or mutating an older recovery.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3

from ..identity import _canonical_uuid

from .mapping import age_cutoff, json_loads
from .schema import (
    MAX_HISTORY_PAGE,
    MAX_TIMESTAMP_MS,
    PROPOSED_SCHEMA_VERSION,
    SCHEMA_ID,
    DanieEvidenceError,
    WriterLease,
    canonical_json,
    immediate,
    require_reader,
)

_EXPORT_DENY = ("PRIVATE KEY", "source_address", "destination_address", "BEGIN ")


def apply_retention(
    connection: sqlite3.Connection, lease: WriterLease, *, endpoint_id: str, now_ms: int,
) -> dict:
    """Tombstone evidence older than the endpoint policy. Replay rows stay in place."""
    if not _canonical_uuid(endpoint_id):
        raise DanieEvidenceError("foreign_endpoint")
    with immediate(connection, lease):
        removed = _expire_evidence(connection, lease.workspace_id, endpoint_id, now_ms)
    return {"schema": SCHEMA_ID, "removed": removed, "replay_preserved": True}


def _expire_evidence(
    connection: sqlite3.Connection, workspace_id: str, endpoint_id: str, now_ms: int,
) -> list[str]:
    """Tombstone expired evidence inside the caller's leased writer transaction."""
    if not connection.in_transaction:
        raise DanieEvidenceError("storage_failed")
    days = _permission_days(connection, workspace_id, endpoint_id, "delete")
    cutoff = age_cutoff(now_ms, days)
    rows = _evidence_rows(connection, workspace_id, endpoint_id, "AND interval_end_ms < ?", (cutoff,))
    return [_tombstone(connection, row, "expired") for row in rows]


def delete_scoped(connection: sqlite3.Connection, lease: WriterLease, *, endpoint_id: str) -> dict:
    """Remove one endpoint's evidence and derived windows. Other endpoints and replay state remain."""
    if not _canonical_uuid(endpoint_id):
        raise DanieEvidenceError("foreign_endpoint")
    with immediate(connection, lease):
        _permission_days(connection, lease.workspace_id, endpoint_id, "delete")
        rows = _evidence_rows(connection, lease.workspace_id, endpoint_id, "", ())
        removed = [_tombstone(connection, row, "deleted") for row in rows]
    return {"schema": SCHEMA_ID, "endpoint_id": endpoint_id, "removed": removed, "replay_preserved": True}


def export_redacted(
    connection: sqlite3.Connection,
    lease: WriterLease,
    *,
    endpoint_id: str,
    limit: int = MAX_HISTORY_PAGE,
    before: int | None = None,
) -> dict:
    """Return a whitelist export. Addresses, credentials, and payloads are not copied."""
    if not _canonical_uuid(endpoint_id) or type(limit) is not int or not 1 <= limit <= MAX_HISTORY_PAGE:
        raise DanieEvidenceError("invalid_page")
    if before is not None and (type(before) is not int or before < 1):
        raise DanieEvidenceError("invalid_page")
    require_reader(connection, lease)
    _permission_days(connection, lease.workspace_id, endpoint_id, "export")
    query = """SELECT save_order, projection_json FROM danie_evidence
               WHERE workspace_id = ? AND endpoint_id = ?"""
    args: list[object] = [lease.workspace_id, endpoint_id]
    if before is not None:
        query += " AND save_order < ?"
        args.append(before)
    query += " ORDER BY save_order DESC LIMIT ?"
    args.append(limit + 1)
    try:
        rows = connection.execute(query, args).fetchall()
        tombstones = connection.execute(
            """SELECT evidence_id, reason FROM danie_tombstone
               WHERE workspace_id = ? AND endpoint_id = ? ORDER BY evidence_id""",
            (lease.workspace_id, endpoint_id),
        ).fetchall()
    except sqlite3.Error as error:
        raise DanieEvidenceError("storage_failed") from error
    page = rows[:limit]
    records = []
    for _save_order, payload in page:
        record = json_loads(payload)
        if type(record) is not dict:
            raise DanieEvidenceError("corrupt_evidence")
        records.append(_redacted_record(connection, lease.workspace_id, record))
    document = {
        "schema": SCHEMA_ID,
        "redacted": True,
        "workspace_id": lease.workspace_id,
        "endpoint_id": endpoint_id,
        "records": records,
        "tombstones": [
            {"evidence_id": evidence_id, "reason": reason, "redacted": True}
            for evidence_id, reason in tombstones
        ],
        "next_cursor": page[-1][0] if len(rows) > limit else None,
    }
    encoded = canonical_json(document)
    if any(token in encoded for token in _EXPORT_DENY):
        raise DanieEvidenceError("invalid_evidence")
    return document


def read_derived_features(
    connection: sqlite3.Connection,
    *,
    observed_schema_version: int,
    workspace_id: str,
    endpoint_id: str,
    lease: WriterLease | None = None,
) -> dict:
    """Older logical recoveries report derived features unavailable and do not write."""
    if type(observed_schema_version) is not int or observed_schema_version < PROPOSED_SCHEMA_VERSION:
        return {
            "schema": SCHEMA_ID,
            "observed_schema_version": observed_schema_version if type(observed_schema_version) is int else None,
            "status": "unavailable",
            "reason": "derived_features_unavailable",
            "decisions": None,
            "features": None,
        }
    if observed_schema_version != PROPOSED_SCHEMA_VERSION:
        raise DanieEvidenceError("unsupported_schema")
    if lease is None or lease.workspace_id != workspace_id:
        raise DanieEvidenceError("lease_required")
    require_reader(connection, lease)
    if not _canonical_uuid(endpoint_id):
        raise DanieEvidenceError("foreign_endpoint")
    try:
        decisions = [
            json_loads(payload)
            for (payload,) in connection.execute(
                """SELECT canonical_json FROM danie_detection_decision
                   WHERE workspace_id = ? AND endpoint_id = ? ORDER BY save_order""",
                (workspace_id, endpoint_id),
            ).fetchall()
        ]
        features = [
            json_loads(payload)
            for (payload,) in connection.execute(
                """SELECT window.canonical_json
                   FROM danie_feature_window AS window
                   JOIN danie_evidence AS evidence ON evidence.commit_evidence_id = window.evidence_id
                   WHERE evidence.workspace_id = ? AND evidence.endpoint_id = ?
                   ORDER BY window.window_id""",
                (workspace_id, endpoint_id),
            ).fetchall()
        ]
    except sqlite3.Error as error:
        raise DanieEvidenceError("storage_failed") from error
    return {
        "schema": SCHEMA_ID,
        "observed_schema_version": observed_schema_version,
        "status": "available",
        "reason": None,
        "decisions": decisions,
        "features": features,
    }


def _permission_days(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str, permission: str) -> int:
    rows = connection.execute(
        """SELECT storage_permitted, export_permitted, delete_permitted, retention_days, revoked
           FROM danie_policy WHERE workspace_id = ? AND endpoint_id = ?""",
        (workspace_id, endpoint_id),
    ).fetchall()
    if not rows:
        raise DanieEvidenceError("unknown_policy")
    live = [row for row in rows if row[4] == 0]
    if not live:
        raise DanieEvidenceError("revoked_policy")
    index = {"storage": 0, "export": 1, "delete": 2}[permission]
    granted = [row for row in live if row[index] == 1]
    if not granted:
        raise DanieEvidenceError("permission_denied")
    return min(row[3] for row in granted)


def _evidence_rows(
    connection: sqlite3.Connection, workspace_id: str, endpoint_id: str, clause: str, args: tuple,
) -> list[tuple]:
    return connection.execute(
        f"""SELECT commit_evidence_id, workspace_id, endpoint_id, source_kind, source_session_id,
                  credential_revision, sequence, source_digest
           FROM danie_evidence
           WHERE workspace_id = ? AND endpoint_id = ? {clause}
           ORDER BY save_order""",
        (workspace_id, endpoint_id, *args),
    ).fetchall()


def _tombstone(connection: sqlite3.Connection, row: tuple, reason: str) -> str:
    evidence_id, workspace_id, endpoint_id, source_kind, session_id, credential, sequence, digest = row
    connection.execute(
        "DELETE FROM danie_feature_window WHERE evidence_id = ?",
        (evidence_id,),
    )
    connection.execute(
        """INSERT INTO danie_tombstone (
               evidence_id, workspace_id, endpoint_id, source_kind, source_session_id,
               credential_revision, sequence, source_digest, reason
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (evidence_id, workspace_id, endpoint_id, source_kind, session_id, credential, sequence, digest, reason),
    )
    deleted = connection.execute(
        "DELETE FROM danie_evidence WHERE commit_evidence_id = ?",
        (evidence_id,),
    )
    if deleted.rowcount != 1:
        raise DanieEvidenceError("storage_failed")
    return evidence_id


def _redacted_record(connection: sqlite3.Connection, workspace_id: str, record: dict) -> dict:
    decision = connection.execute(
        """SELECT status, score FROM danie_detection_decision
           WHERE workspace_id = ? AND evidence_id = ? ORDER BY save_order LIMIT 1""",
        (workspace_id, record.get("commit_evidence_id")),
    ).fetchone()
    exported = {
        "commit_evidence_id": record["commit_evidence_id"],
        "source_kind": record["source_kind"],
        "source_contract": record["source_contract"],
        "sequence": record["sequence"],
        "interval_start_ms": record["interval_start_ms"],
        "interval_end_ms": record["interval_end_ms"],
        "coverage": record["coverage"],
        "coverage_reasons": record["coverage_reasons"],
        "source_limitations": record["source_limitations"],
        "fields": record["fields"],
        "clock_quality": record["clock_quality"],
        "decision": None if decision is None else {"status": decision[0], "score": decision[1]},
    }
    available_at_ms = record.get("available_at_ms")
    if type(available_at_ms) is int and 0 <= available_at_ms <= MAX_TIMESTAMP_MS:
        exported["available_at_ms"] = available_at_ms
    return exported
