"""
[INPUT]: A connection that already contains the inbox incident tables, plus the workspace and review action.
[OUTPUT]: A bounded incident page, one incident with its outbox state, and a review receipt.
[POS]: Uses the existing inbox. Feedback stays off the model, and review does not mark the outbox delivered.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from uuid import uuid4

from ..danie_alerts.inbox import InboxError, persist_incident_review, review_incident
from ..danie_evidence.schema import MAX_TIMESTAMP_MS, immediate
from ..identity import _canonical_uuid
from .coordinator import DanieRuntimeError

_PAGE_MIN = 1
_PAGE_MAX = 50
_PROVENANCE = "native_review"
_REVIEW_STATUS = {
    "acknowledge": "acknowledged", "dismiss": "dismissed", "legitimate": "legitimate", "resolve": "resolved",
}
_COLUMNS = (
    "incident_id, device_id, status, calibration_claim, first_evidence_ref, "
    "policy_revision, model_profile"
)
_FIELDS = (
    "incident_id",
    "device_id",
    "status",
    "calibration_claim",
    "evidence_ref",
    "policy_revision",
    "model_profile",
)


def page_incident_summaries(connection, workspace_id: str, limit: int, before: str | None) -> dict:
    """Preserve the v1 ascending wire order and continue after its last returned ID."""
    _summary_page_args(limit, before)
    return _summary_page(connection, workspace_id, limit, before)


def page_incident_snapshot(connection, runtime, limit: int, cursor: dict | None) -> dict:
    """Page retained workspace rows beneath the first query's insertion watermark."""
    runtime._live()
    workspace_id = runtime.principal.workspace_id
    after = watermark = None
    if cursor is not None:
        if (
            type(cursor) is not dict or set(cursor) != {"after", "snapshot_rowid", "runtime_generation"}
            or type(cursor["runtime_generation"]) is not int or cursor["runtime_generation"] != runtime.generation
            or type(cursor["snapshot_rowid"]) is not int or not 1 <= cursor["snapshot_rowid"] <= MAX_TIMESTAMP_MS
            or type(cursor["after"]) is not str
        ):
            raise DanieRuntimeError("invalid_page")
        after, watermark = cursor["after"], cursor["snapshot_rowid"]
    _summary_page_args(limit, after)
    with immediate(connection, runtime.lease):
        if watermark is None:
            watermark = connection.execute(
                "SELECT COALESCE(MAX(rowid), 0) FROM incidents WHERE scope_id = ?", (workspace_id,),
            ).fetchone()[0]
        total = connection.execute(
            "SELECT COUNT(*) FROM incidents WHERE scope_id = ? AND rowid <= ?", (workspace_id, watermark),
        ).fetchone()[0]
        page = _summary_page(connection, workspace_id, limit, after, watermark)
    return {
        "version": 2, "runtime_generation": runtime.generation, "incidents": page["incidents"],
        "next": {
            "after": page["next"], "snapshot_rowid": watermark, "runtime_generation": runtime.generation,
        } if page["next"] is not None else None,
        "count": {"value": total, "complete": True},
    }


def _summary_page_args(limit: int, after: str | None) -> None:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise DanieRuntimeError("invalid_page")
    if after is not None and (type(after) is not str or not 1 <= len(after) <= 80):
        raise DanieRuntimeError("invalid_page")


def _summary_page(connection, workspace_id: str, limit: int, after: str | None, watermark: int | None = None) -> dict:
    _prepare(connection)
    query = """SELECT incident_id, device_id, kind, reason, status, calibration_claim, opened_at_ms
               FROM incidents WHERE scope_id = ?"""
    args: list[object] = [workspace_id]
    if after is not None:
        query += " AND incident_id > ?"
        args.append(after)
    if watermark is not None:
        query += " AND rowid <= ?"
        args.append(watermark)
    query += " ORDER BY incident_id ASC LIMIT ?"
    args.append(limit + 1)
    rows = connection.execute(query, args).fetchall()
    page = rows[:limit]
    return {
        "incidents": [{**dict(row), "confirmed_attack": False} for row in page],
        "next": page[-1]["incident_id"] if len(rows) > limit else None,
    }


def incident_page(
    connection: sqlite3.Connection,
    workspace_id: str,
    limit: int,
    before: str | None,
) -> list[dict[str, object]]:
    """Return at most `limit` inbox incidents for this workspace.

    Records list the incident id, device, status, calibration claim, first evidence
    reference, policy revision, and model profile. Evidence payloads are omitted.
    `before` is an incident id. The page contains only lower ids, highest first.
    """
    _prepare(connection)
    workspace = _workspace(workspace_id)
    bounded = _limit(limit)
    cursor = _cursor(before)
    query = f"SELECT {_COLUMNS} FROM incidents WHERE scope_id = ?"
    parameters: list[object] = [workspace]
    if cursor is not None:
        query += " AND incident_id < ?"
        parameters.append(cursor)
    query += " ORDER BY incident_id DESC LIMIT ?"
    parameters.append(bounded)
    rows = _all(connection, query, tuple(parameters))
    return [_project(row) for row in rows[:bounded]]


def incident_detail(
    connection: sqlite3.Connection,
    workspace_id: str,
    incident_id: str,
) -> dict[str, object]:
    """Return one inbox incident plus its notification outbox state.

    `delivered` is true only when that state is exactly `delivered`.
    """
    _prepare(connection)
    workspace = _workspace(workspace_id)
    identity = _incident_id(incident_id)
    row = _one(
        connection,
        f"SELECT {_COLUMNS}, scope_id FROM incidents WHERE incident_id = ?",
        (identity,),
    )
    if row is None:
        raise DanieRuntimeError("missing_incident")
    if row["scope_id"] != workspace:
        raise DanieRuntimeError("cross_scope")
    state = _notification_state(connection, workspace, identity)
    detail = _project(row)
    detail["notification_state"] = state
    detail["delivered"] = state == "delivered"
    return detail


def incident_evidence(connection, workspace_id: str, incident_id: str, evidence_ref: str) -> dict:
    """Resolve a saved incident reference inside its workspace and endpoint scope."""
    if type(evidence_ref) is not str or not 1 <= len(evidence_ref) <= 200:
        raise DanieRuntimeError("invalid_evidence_reference")
    incident = connection.execute(
        """SELECT device_id FROM incidents WHERE scope_id = ? AND incident_id = ?
           AND ? IN (first_evidence_ref, last_evidence_ref)""",
        (workspace_id, incident_id, evidence_ref),
    ).fetchone()
    if incident is None:
        raise DanieRuntimeError("missing_evidence_reference")
    row = connection.execute(
        """SELECT e.source_kind, e.coverage, e.interval_start_ms, e.interval_end_ms, e.available_at_ms
           FROM danie_evidence AS e JOIN danie_authorized_counter AS c ON e.commit_evidence_id = c.evidence_id
           JOIN danie_authorization_period AS a ON a.authorization_id = c.authorization_id
           JOIN workspace_meta AS w ON w.workspace_id = a.workspace_id AND w.organization_id = a.organization_id
           WHERE e.workspace_id = ? AND e.endpoint_id = ? AND e.commit_evidence_id = ?
             AND e.source_kind = 'endpoint_counter_v1' AND a.endpoint_id = e.endpoint_id
             AND a.workspace_id = e.workspace_id AND lower(hex(a.fingerprint)) = e.credential_revision
             AND a.policy_revision = e.policy_revision AND a.counter_permitted = 1 AND a.storage_permitted = 1""",
        (workspace_id, incident[0], evidence_ref),
    ).fetchone()
    summary = None if row is None else dict(zip(
        ("source_kind", "coverage", "start_ms", "end_ms", "available_at_ms"), row, strict=True,
    ))
    return {"incident_id": incident_id, "evidence_ref": evidence_ref, "observation": summary}


def native_review(connection, runtime, operation, incident_id, action, feedback_id, now_ms):
    """Commit or recover a receipt bound to the native installation and exact review."""
    runtime._live()
    runtime._clock(now_ms)
    if (
        operation not in ("commit", "receipt") or type(action) is not str or action not in _REVIEW_STATUS
        or not _canonical_uuid(feedback_id) or not _canonical_uuid(incident_id) or incident_id[14] != "5"
    ):
        raise DanieRuntimeError("invalid_review")
    workspace = runtime.principal.workspace_id
    actor = f"local-operator:{runtime.principal.installation_id}"
    _prepare(connection)
    with immediate(connection, runtime.lease):
        existing = connection.execute(
            """SELECT f.scope_id, f.incident_id, f.action, f.actor, f.provenance
               FROM incident_feedback AS f JOIN incidents AS i USING (incident_id, scope_id)
               WHERE f.feedback_id = ?""",
            (feedback_id,),
        ).fetchone()
        if existing is not None:
            if tuple(existing) != (workspace, incident_id, action, actor, _PROVENANCE):
                raise DanieRuntimeError("review_receipt_conflict")
        elif operation == "receipt":
            raise DanieRuntimeError("missing_review_receipt")
        else:
            incident = connection.execute(
                "SELECT scope_epoch FROM incidents WHERE scope_id = ? AND incident_id = ?", (workspace, incident_id),
            ).fetchone()
            if incident is None:
                raise DanieRuntimeError("missing_incident")
            persist_incident_review(
                connection, scope_id=workspace, incident_id=incident_id, action=action, actor=actor,
                provenance=_PROVENANCE, feedback_id=feedback_id, now_ms=now_ms, reader_epoch=incident[0],
            )
        return {
            "incident_id": incident_id, "action": action, "status": _REVIEW_STATUS[action],
            "feedback_id": feedback_id, "applied_to_model": False,
        }


def commit_review(
    connection: sqlite3.Connection,
    workspace_id: str,
    incident_id: str,
    action: str,
    actor: str,
    now_ms: int,
    reader_epoch: int,
) -> dict[str, object]:
    """Store one native review through `review_incident` and leave the outbox unchanged."""
    _prepare(connection)
    workspace = _workspace(workspace_id)
    feedback_id = str(uuid4())
    try:
        status = review_incident(
            connection,
            scope_id=workspace,
            incident_id=incident_id,
            action=action,
            actor=actor,
            provenance=_PROVENANCE,
            feedback_id=feedback_id,
            now_ms=now_ms,
            reader_epoch=reader_epoch,
        )
    except InboxError as error:
        raise DanieRuntimeError(error.code) from error
    applied = _one(
        connection,
        "SELECT applied_to_model FROM incident_feedback WHERE feedback_id = ?",
        (feedback_id,),
    )
    if applied is None:
        raise DanieRuntimeError("storage_failed")
    return {
        "incident_id": incident_id,
        "status": status,
        "feedback_id": feedback_id,
        "applied_to_model": bool(applied["applied_to_model"]),
        "notification_state": _notification_state(connection, workspace, incident_id),
    }


def _prepare(connection: sqlite3.Connection) -> None:
    if connection.row_factory is not sqlite3.Row:
        connection.row_factory = sqlite3.Row


def _workspace(workspace_id: object) -> str:
    if type(workspace_id) is not str or not workspace_id:
        raise DanieRuntimeError("invalid_scope")
    return workspace_id


def _incident_id(incident_id: object) -> str:
    if type(incident_id) is not str or not incident_id:
        raise DanieRuntimeError("missing_incident")
    return incident_id


def _limit(limit: object) -> int:
    if type(limit) is not int or not _PAGE_MIN <= limit <= _PAGE_MAX:
        raise DanieRuntimeError("invalid_page")
    return limit


def _cursor(before: object) -> str | None:
    if before is None:
        return None
    if type(before) is not str or not before:
        raise DanieRuntimeError("invalid_page")
    return before


def _project(row: sqlite3.Row) -> dict[str, object]:
    values = {field: row[field] for field in _FIELDS if field != "evidence_ref"}
    values["evidence_ref"] = row["first_evidence_ref"]
    return {field: values[field] for field in _FIELDS}


def _notification_state(
    connection: sqlite3.Connection,
    workspace_id: str,
    incident_id: str,
) -> str | None:
    row = _one(
        connection,
        """
        SELECT state FROM notification_outbox
        WHERE incident_id = ? AND scope_id = ?
        ORDER BY category
        LIMIT 1
        """,
        (incident_id, workspace_id),
    )
    if row is None or type(row["state"]) is not str:
        return None
    return row["state"]


def _one(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple[object, ...],
) -> sqlite3.Row | None:
    try:
        return connection.execute(query, parameters).fetchone()
    except sqlite3.Error as error:
        raise DanieRuntimeError("storage_failed") from error


def _all(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple[object, ...],
) -> list[sqlite3.Row]:
    try:
        return connection.execute(query, parameters).fetchall()
    except sqlite3.Error as error:
        raise DanieRuntimeError("storage_failed") from error
