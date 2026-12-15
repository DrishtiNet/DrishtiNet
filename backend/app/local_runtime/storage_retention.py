"""
[INPUT]: Uses a leased SQLite writer and the v3 telemetry session foreign keys.
[OUTPUT]: Exports prune_expired_sessions to delete expired sessions in bounded batches.
[POS]: Prunes scoped telemetry after admission stops and spool replay completes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3

from .workspace import WorkspaceError


def prune_expired_sessions(
    connection: sqlite3.Connection,
    organization_id: str,
    sensor_id: str,
    *,
    cutoff_ms: int,
    limit: int = 100,
) -> int:
    """Return the number of expired telemetry sessions deleted and committed.

    The caller must stop sampler admission for this scope and replay all pending
    records in the scope through acknowledgement before calling. Keep admission
    stopped until pruning finishes. Use an idle writer with foreign keys enabled.
    """
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer between 1 and 100")
    if type(cutoff_ms) is not int or not 0 <= cutoff_ms <= (1 << 63) - 1:
        raise ValueError("cutoff_ms must be a nonnegative SQLite integer")

    scope = (organization_id, sensor_id)
    try:
        if connection.in_transaction:
            raise WorkspaceError("telemetry_storage_failed")
        foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()
        if foreign_keys is None or foreign_keys[0] != 1:
            raise WorkspaceError("telemetry_storage_failed")

        connection.execute("BEGIN IMMEDIATE")
        try:
            deleted = connection.execute(
                """
                DELETE FROM telemetry_sessions
                WHERE organization_id = ? AND sensor_id = ? AND session_id IN (
                    SELECT session_id FROM telemetry_sessions
                    WHERE organization_id = ? AND sensor_id = ?
                      AND status <> 'active' AND ended_at_ms IS NOT NULL
                      AND ended_at_ms < ?
                    ORDER BY ended_at_ms, session_id
                    LIMIT ?
                )
                """,
                (*scope, *scope, cutoff_ms, limit),
            ).rowcount
            if deleted:
                connection.execute(
                    """
                    INSERT INTO storage_retention_audit VALUES (?, ?, ?, ?)
                    ON CONFLICT (organization_id, sensor_id) DO UPDATE SET
                        deleted_sessions = deleted_sessions + excluded.deleted_sessions,
                        latest_cutoff_ms = excluded.latest_cutoff_ms
                    """,
                    (*scope, deleted, cutoff_ms),
                )
            connection.execute("COMMIT")
        finally:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
    except sqlite3.Error:
        raise WorkspaceError("telemetry_storage_failed") from None

    return deleted
