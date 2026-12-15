"""
[INPUT]: Uses a verified leased SQLite snapshot, its organization and sensor scope, and the storage policy reader.
[OUTPUT]: read_workspace_diagnostics returns redacted workspace metadata and two scoped telemetry summaries.
[POS]: Projects desktop diagnostics from the main database with bounded reads.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from sqlite3 import Connection

from .storage_quota import read_storage_policy


def read_workspace_diagnostics(connection: Connection, organization_id: str, sensor_id: str) -> dict:
    schema_version, = connection.execute("PRAGMA main.user_version").fetchone()
    page_size, = connection.execute("PRAGMA main.page_size").fetchone()
    page_count, = connection.execute("PRAGMA main.page_count").fetchone()
    retention_days, workspace_limit_bytes = read_storage_policy(connection)

    scope = (organization_id, sensor_id)
    last_interval = connection.execute(
        """
        SELECT observed_at_ms
        FROM main.telemetry_windows INDEXED BY ix_telemetry_windows_scope_observed_at
        WHERE organization_id = ? AND sensor_id = ?
        ORDER BY observed_at_ms DESC
        LIMIT 1
        """,
        scope,
    ).fetchone()
    latest_session = connection.execute(
        """
        SELECT status
        FROM main.telemetry_sessions INDEXED BY ix_telemetry_sessions_scope_started_at
        WHERE organization_id = ? AND sensor_id = ?
        ORDER BY started_at_ms DESC, session_id DESC
        LIMIT 1
        """,
        scope,
    ).fetchone()
    return {
        "profile": "desktop-release",
        "egress": "offline",
        "schema_version": schema_version,
        "database_bytes": page_size * page_count,
        "workspace_limit_bytes": workspace_limit_bytes,
        "retention_days": retention_days,
        "last_committed_interval_at_ms": last_interval[0] if last_interval is not None else None,
        "latest_session_status": latest_session[0] if latest_session is not None else None,
    }
