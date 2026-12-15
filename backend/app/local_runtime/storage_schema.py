"""
[INPUT]: Uses the organization, sensor, status, and end time from schema v3 telemetry sessions.
[OUTPUT]: Exports the ordered v4 statements for the workspace storage policy and terminal session index.
[POS]: Extends the desktop migration history with non-secret policy values and scoped retention lookup.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

STORAGE_SCHEMA_V4: tuple[str, ...] = (
    """
    CREATE TABLE storage_policy (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        retention_days INTEGER NOT NULL DEFAULT 30 CHECK (
            typeof(retention_days) = 'integer' AND retention_days BETWEEN 1 AND 365
        ),
        workspace_limit_bytes INTEGER NOT NULL DEFAULT 536870912 CHECK (
            typeof(workspace_limit_bytes) = 'integer' AND workspace_limit_bytes BETWEEN 1 AND 2147483648
        )
    )
    """,
    "INSERT INTO storage_policy (singleton) VALUES (1)",
    """
    CREATE TABLE storage_retention_audit (
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        sensor_id TEXT NOT NULL,
        deleted_sessions INTEGER NOT NULL CHECK (deleted_sessions > 0),
        latest_cutoff_ms INTEGER NOT NULL CHECK (latest_cutoff_ms >= 0),
        PRIMARY KEY (organization_id, sensor_id)
    )
    """,
    """
    CREATE INDEX ix_telemetry_sessions_scope_ended_at
        ON telemetry_sessions (organization_id, sensor_id, ended_at_ms)
        WHERE status <> 'active' AND ended_at_ms IS NOT NULL
    """,
)
