"""
[INPUT]: Uses the unique workspace organization from schema v2.
[OUTPUT]: Exports the ordered v3 DDL for telemetry sessions, replay receipts, and interval windows.
[POS]: Adds workspace-scoped telemetry to the desktop migration history.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

TELEMETRY_SCHEMA_V3: tuple[str, ...] = (
    """
    CREATE TABLE telemetry_sessions (
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        sensor_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        started_at_ms INTEGER NOT NULL CHECK (typeof(started_at_ms) = 'integer' AND started_at_ms >= 0),
        ended_at_ms INTEGER CHECK (
            ended_at_ms IS NULL OR (typeof(ended_at_ms) = 'integer' AND ended_at_ms >= 0)
        ),
        status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'revoked', 'unavailable', 'quit', 'interrupted')),
        committed_through_seq INTEGER NOT NULL DEFAULT 0 CHECK (
            typeof(committed_through_seq) = 'integer' AND committed_through_seq >= 0
        ),
        PRIMARY KEY (organization_id, sensor_id, session_id)
    )
    """,
    """
    CREATE TABLE telemetry_receipts (
        organization_id TEXT NOT NULL,
        sensor_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq > 0),
        record_digest TEXT NOT NULL,
        PRIMARY KEY (organization_id, sensor_id, session_id, seq),
        FOREIGN KEY (organization_id, sensor_id, session_id)
            REFERENCES telemetry_sessions(organization_id, sensor_id, session_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE telemetry_windows (
        organization_id TEXT NOT NULL,
        sensor_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq > 0),
        observed_at_ms INTEGER NOT NULL CHECK (typeof(observed_at_ms) = 'integer' AND observed_at_ms >= 0),
        rx_bytes INTEGER NOT NULL CHECK (typeof(rx_bytes) = 'integer' AND rx_bytes >= 0),
        tx_bytes INTEGER NOT NULL CHECK (typeof(tx_bytes) = 'integer' AND tx_bytes >= 0),
        rx_packets INTEGER NOT NULL CHECK (typeof(rx_packets) = 'integer' AND rx_packets >= 0),
        tx_packets INTEGER NOT NULL CHECK (typeof(tx_packets) = 'integer' AND tx_packets >= 0),
        PRIMARY KEY (organization_id, sensor_id, session_id, seq),
        FOREIGN KEY (organization_id, sensor_id, session_id)
            REFERENCES telemetry_sessions(organization_id, sensor_id, session_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX ix_telemetry_sessions_scope_started_at
        ON telemetry_sessions (organization_id, sensor_id, started_at_ms, session_id)
    """,
    """
    CREATE INDEX ix_telemetry_windows_scope_observed_at
        ON telemetry_windows (organization_id, sensor_id, observed_at_ms, session_id, seq)
    """,
)
