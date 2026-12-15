"""
[INPUT]: Uses the leased SQLite workspace, native-approved monitor scope, and native verification receipt.
[OUTPUT]: Defines additive pause audit DDL, exact retries, interruption recovery and scoped terminal expiry.
[POS]: Records the native broker's pause attempt and verified outcome in the local workspace.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from time import time_ns
from typing import Literal

from .identity import LocalPrincipal, _canonical_uuid

_MAX_U64 = (1 << 64) - 1
_TERMINAL_RETENTION_MS = 30 * 24 * 60 * 60 * 1000
_RETENTION_BATCH = 64
_FAILED_REASONS = ("stale_scope", "cancelled", "deadline_expired", "handler_failed", "verification_failed")
_UNCERTAIN_REASONS = ("interrupted", "deadline_expired", "worker_exit_unconfirmed", "audit_unavailable")

MONITOR_PAUSE_AUDIT_DDL: tuple[str, ...] = (
    f"""
    CREATE TABLE monitor_pause_audit (
        workspace_id TEXT NOT NULL CHECK (length(workspace_id) = 36),
        operation_id TEXT NOT NULL CHECK (length(operation_id) = 36),
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        installation_id TEXT NOT NULL CHECK (length(installation_id) = 36),
        generation TEXT NOT NULL CHECK (length(generation) BETWEEN 1 AND 20),
        monitor_epoch TEXT NOT NULL CHECK (length(monitor_epoch) BETWEEN 1 AND 20),
        journal_session_id TEXT NOT NULL CHECK (length(journal_session_id) = 36),
        requested_at_ms INTEGER NOT NULL CHECK (requested_at_ms >= 0),
        state TEXT NOT NULL CHECK (state IN ('requested', 'completed', 'failed', 'uncertain')),
        finished_at_ms INTEGER CHECK (finished_at_ms >= requested_at_ms),
        reason TEXT,
        receipt_id TEXT CHECK (length(receipt_id) = 36),
        PRIMARY KEY (workspace_id, operation_id),
        CHECK (
            (state = 'requested' AND finished_at_ms IS NULL AND reason IS NULL AND receipt_id IS NULL)
            OR (finished_at_ms IS NOT NULL AND (
                (state = 'completed' AND reason IS NULL AND receipt_id IS NOT NULL)
                OR (state = 'failed' AND reason IS NOT NULL AND reason IN {_FAILED_REASONS} AND receipt_id IS NULL)
                OR (state = 'uncertain' AND reason IS NOT NULL AND reason IN {_UNCERTAIN_REASONS} AND receipt_id IS NULL)
            ))
        )
    )
    """,
    """
    CREATE UNIQUE INDEX ix_monitor_pause_audit_open_workspace
        ON monitor_pause_audit (workspace_id) WHERE state = 'requested'
    """,
)

MonitorPauseTerminalState = Literal["completed", "failed", "uncertain"]


class MonitorPauseAuditError(ValueError):
    """A fixed audit error code safe to return to the native broker."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class MonitorPauseScope:
    principal: LocalPrincipal
    generation: int
    monitor_epoch: int
    journal_session_id: str


@dataclass(frozen=True, slots=True)
class MonitorPauseWorkerExitReceipt:
    """Native verification that the admitted worker exited and entered the successor pause."""

    scope: MonitorPauseScope
    operation_id: str
    paused_epoch: int
    receipt_id: str


@dataclass(frozen=True, slots=True)
class MonitorPauseRecord:
    scope: MonitorPauseScope
    operation_id: str
    requested_at_ms: int
    state: Literal["requested", "completed", "failed", "uncertain"]
    finished_at_ms: int | None
    reason: str | None
    receipt_id: str | None


def _uuid(value: object) -> bool:
    return type(value) is str and len(value) == 36 and _canonical_uuid(value)


def _u64(value: object) -> bool:
    return type(value) is int and 1 <= value <= _MAX_U64


def _validate_scope(scope: MonitorPauseScope, operation_id: str) -> None:
    if (
        type(scope) is not MonitorPauseScope
        or type(scope.principal) is not LocalPrincipal
        or not _u64(scope.generation)
        or not _u64(scope.monitor_epoch)
        or not _uuid(scope.journal_session_id)
        or not _uuid(operation_id)
    ):
        raise MonitorPauseAuditError("invalid_monitor_pause_scope")


def _require_workspace(connection: sqlite3.Connection, principal: LocalPrincipal) -> None:
    if type(principal) is not LocalPrincipal or connection.execute(
        """
        SELECT 1 FROM main.workspace_meta
        WHERE singleton = 1 AND workspace_id = ? AND organization_id = ? AND installation_id = ?
        """,
        (principal.workspace_id, principal.organization_id, principal.installation_id),
    ).fetchone() is None:
        raise MonitorPauseAuditError("stale_monitor_pause_scope")


@contextmanager
def _write(connection: sqlite3.Connection, principal: LocalPrincipal) -> Iterator[None]:
    if connection.in_transaction:
        raise MonitorPauseAuditError("monitor_pause_audit_unavailable")
    try:
        connection.execute("BEGIN IMMEDIATE")
        try:
            _require_workspace(connection, principal)
            yield
            connection.execute("COMMIT")
        finally:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
    except sqlite3.Error:
        raise MonitorPauseAuditError("monitor_pause_audit_unavailable") from None


def _find(
    connection: sqlite3.Connection,
    scope: MonitorPauseScope,
    operation_id: str,
) -> MonitorPauseRecord | None:
    row = connection.execute(
        """
        SELECT organization_id, installation_id, generation, monitor_epoch, journal_session_id,
               requested_at_ms, state, finished_at_ms, reason, receipt_id
        FROM main.monitor_pause_audit WHERE workspace_id = ? AND operation_id = ?
        """,
        (scope.principal.workspace_id, operation_id),
    ).fetchone()
    if row is None:
        return None
    # Decimal text preserves the full native u64 range in SQLite.
    if tuple(row[:5]) != (
        scope.principal.organization_id, scope.principal.installation_id,
        str(scope.generation), str(scope.monitor_epoch), scope.journal_session_id,
    ):
        raise MonitorPauseAuditError("stale_monitor_pause_scope")
    return MonitorPauseRecord(scope, operation_id, *row[5:])


def _expire_terminal(connection: sqlite3.Connection, principal: LocalPrincipal, now_ms: int) -> None:
    connection.execute(
        """
        DELETE FROM main.monitor_pause_audit WHERE rowid IN (
            SELECT rowid FROM main.monitor_pause_audit
            WHERE workspace_id = ? AND organization_id = ? AND installation_id = ?
              AND state != 'requested' AND finished_at_ms <= ?
            ORDER BY finished_at_ms, operation_id LIMIT ?
        )
        """,
        (principal.workspace_id, principal.organization_id, principal.installation_id,
         now_ms - _TERMINAL_RETENTION_MS, _RETENTION_BATCH),
    )


def request_monitor_pause(
    connection: sqlite3.Connection,
    approved_scope: MonitorPauseScope,
    operation_id: str,
    *,
    current_scope: MonitorPauseScope | None,
) -> bool:
    """Return True after a new admission commits, or False for an exact duplicate.

    The native caller supplies the current running scope and consumes the approval.
    After any write error, reconcile by reading the operation without readmitting it.
    """
    _validate_scope(approved_scope, operation_id)
    if current_scope is not None:
        _validate_scope(current_scope, operation_id)
    if approved_scope != current_scope:
        raise MonitorPauseAuditError("stale_monitor_pause_scope")
    principal = approved_scope.principal
    with _write(connection, principal):
        if _find(connection, approved_scope, operation_id) is not None:
            return False
        if connection.execute(
            "SELECT 1 FROM main.monitor_pause_audit WHERE workspace_id = ? AND state = 'requested'",
            (principal.workspace_id,),
        ).fetchone() is not None:
            raise MonitorPauseAuditError("monitor_pause_audit_pending")
        now_ms = time_ns() // 1_000_000
        _expire_terminal(connection, principal, now_ms)
        connection.execute(
            """
            INSERT INTO main.monitor_pause_audit (
                workspace_id, operation_id, organization_id, installation_id, generation,
                monitor_epoch, journal_session_id, requested_at_ms, state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'requested')
            """,
            (
                principal.workspace_id, operation_id, principal.organization_id, principal.installation_id,
                str(approved_scope.generation), str(approved_scope.monitor_epoch), approved_scope.journal_session_id,
                now_ms,
            ),
        )
    return True


def _terminal_receipt_id(
    scope: MonitorPauseScope,
    operation_id: str,
    state: MonitorPauseTerminalState,
    reason: str | None,
    receipt: MonitorPauseWorkerExitReceipt | None,
) -> str | None:
    if type(state) is str and state == "completed":
        if (
            reason is not None
            or type(receipt) is not MonitorPauseWorkerExitReceipt
            or not _u64(receipt.paused_epoch)
            or receipt.paused_epoch != scope.monitor_epoch + 1
            or not _uuid(receipt.receipt_id)
        ):
            raise MonitorPauseAuditError("invalid_monitor_pause_receipt")
        _validate_scope(receipt.scope, receipt.operation_id)
        if receipt.scope != scope or receipt.operation_id != operation_id:
            raise MonitorPauseAuditError("stale_monitor_pause_scope")
        return receipt.receipt_id
    if type(state) is str and type(reason) is str and receipt is None and (
        (state == "failed" and reason in _FAILED_REASONS)
        or (state == "uncertain" and reason in _UNCERTAIN_REASONS)
    ):
        return None
    raise MonitorPauseAuditError("invalid_monitor_pause_outcome")


def finish_monitor_pause(
    connection: sqlite3.Connection,
    scope: MonitorPauseScope,
    operation_id: str,
    *,
    state: MonitorPauseTerminalState,
    reason: str | None = None,
    receipt: MonitorPauseWorkerExitReceipt | None = None,
) -> MonitorPauseRecord:
    """Commit one terminal outcome, or return the stored outcome for an exact retry.

    The trusted native caller supplies a receipt only after independent verification.
    """
    _validate_scope(scope, operation_id)
    receipt_id = _terminal_receipt_id(scope, operation_id, state, reason, receipt)
    with _write(connection, scope.principal):
        record = _find(connection, scope, operation_id)
        if record is None:
            raise MonitorPauseAuditError("monitor_pause_not_requested")
        if record.state != "requested":
            if (record.state, record.reason, record.receipt_id) != (state, reason, receipt_id):
                raise MonitorPauseAuditError("monitor_pause_outcome_conflict")
            return record
        finished_at_ms = max(record.requested_at_ms, time_ns() // 1_000_000)
        connection.execute(
            """
            UPDATE main.monitor_pause_audit
            SET state = ?, finished_at_ms = ?, reason = ?, receipt_id = ?
            WHERE workspace_id = ? AND operation_id = ?
            """,
            (state, finished_at_ms, reason, receipt_id, scope.principal.workspace_id, operation_id),
        )
    return replace(record, state=state, finished_at_ms=finished_at_ms, reason=reason, receipt_id=receipt_id)


def read_monitor_pause(
    connection: sqlite3.Connection,
    scope: MonitorPauseScope,
    operation_id: str,
) -> MonitorPauseRecord | None:
    """Read the exact scoped operation to reconcile an uncertain commit."""
    _validate_scope(scope, operation_id)
    try:
        _require_workspace(connection, scope.principal)
        return _find(connection, scope, operation_id)
    except sqlite3.Error:
        raise MonitorPauseAuditError("monitor_pause_audit_unavailable") from None


def interrupt_requested_monitor_pauses(connection: sqlite3.Connection, principal: LocalPrincipal) -> int:
    """Mark an unfinished admission uncertain after the broker quiesces it and prune old terminal rows."""
    with _write(connection, principal):
        now_ms = time_ns() // 1_000_000
        _expire_terminal(connection, principal, now_ms)
        updated = connection.execute(
            """
            UPDATE main.monitor_pause_audit
            SET state = 'uncertain', reason = 'interrupted', finished_at_ms = MAX(requested_at_ms, ?)
            WHERE workspace_id = ? AND organization_id = ? AND installation_id = ? AND state = 'requested'
            """,
            (now_ms, principal.workspace_id, principal.organization_id, principal.installation_id),
        ).rowcount
    return updated
