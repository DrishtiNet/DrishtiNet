"""
[INPUT]: Uses the workspace writer connection and verified organization and sensor scope.
[OUTPUT]: Marks active telemetry sessions interrupted and returns the count committed.
[POS]: Runs after spool replay and before a fresh monitoring session.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from threading import Lock

from .workspace import WorkspaceError


_RECOVERY_FAILED = "telemetry_recovery_failed"


class RecoveryCursor:
    """Fence delayed retries within the authenticated engine generation."""

    def __init__(self):
        self._lock = Lock()
        self._last_id = 0
        self._count = 0

    def recover(self, recovery_id: int, operation) -> int:
        with self._lock:
            if recovery_id < self._last_id:
                return 0
            if recovery_id > self._last_id:
                self._count = operation()
                self._last_id = recovery_id
            return self._count


def interrupt_open_sessions(
    connection: sqlite3.Connection,
    organization_id: str,
    sensor_id: str,
) -> int:
    """Close active sessions on an idle connection under the workspace writer lease."""
    try:
        if connection.in_transaction:
            raise WorkspaceError(_RECOVERY_FAILED)
        connection.execute("BEGIN IMMEDIATE")
        try:
            updated = connection.execute(
                """
                UPDATE main.telemetry_sessions
                SET status = 'interrupted', ended_at_ms = COALESCE(
                    (SELECT observed_at_ms FROM main.telemetry_windows AS window
                     WHERE window.organization_id = telemetry_sessions.organization_id
                     AND window.sensor_id = telemetry_sessions.sensor_id
                     AND window.session_id = telemetry_sessions.session_id
                     ORDER BY seq DESC LIMIT 1), started_at_ms)
                WHERE organization_id = ? AND sensor_id = ? AND status = 'active'
                """,
                (organization_id, sensor_id),
            ).rowcount
            connection.execute("COMMIT")
            return updated
        finally:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
    except sqlite3.Error:
        raise WorkspaceError(_RECOVERY_FAILED) from None
