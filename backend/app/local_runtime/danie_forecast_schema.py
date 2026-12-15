"""
[INPUT]: Grant-linked counter evidence and approval receipts.
[OUTPUT]: Revision-16 storage for certified counter timing and prospective shadow predictions.
[POS]: Keeps forecast lineage under evidence retention and outside the laboratory D decision cursor.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

DANIE_FORECAST_SCHEMA_V16 = (
    """
    CREATE TABLE danie_counter_timing (
        evidence_id TEXT PRIMARY KEY NOT NULL
            REFERENCES danie_authorized_counter(evidence_id) ON DELETE CASCADE,
        collection_session_id TEXT NOT NULL CHECK (length(collection_session_id) = 32),
        start_proof TEXT NOT NULL CHECK (length(start_proof) = 64),
        end_proof TEXT NOT NULL CHECK (length(end_proof) = 64),
        lower_ms INTEGER NOT NULL,
        upper_ms INTEGER NOT NULL CHECK (upper_ms BETWEEN lower_ms AND lower_ms + 100),
        received_at_ms INTEGER NOT NULL,
        received_monotonic_ns INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE danie_counter_forecast (
        forecast_id TEXT PRIMARY KEY NOT NULL CHECK (length(forecast_id) = 64),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        authorization_id TEXT NOT NULL REFERENCES danie_authorization_period(authorization_id),
        collection_session_id TEXT NOT NULL CHECK (length(collection_session_id) = 32),
        prior_id TEXT NOT NULL UNIQUE REFERENCES danie_counter_timing(evidence_id) ON DELETE CASCADE,
        issued_at_ms INTEGER NOT NULL,
        commit_observed_at_ms INTEGER,
        commit_observed_monotonic_ns INTEGER,
        target_start_ms INTEGER NOT NULL CHECK (target_start_ms > issued_at_ms),
        target_end_ms INTEGER NOT NULL CHECK (target_end_ms > target_start_ms),
        expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > target_end_ms),
        forecast_json TEXT NOT NULL CHECK (length(forecast_json) BETWEEN 2 AND 8192),
        target_id TEXT UNIQUE REFERENCES danie_counter_timing(evidence_id) ON DELETE CASCADE,
        result_json TEXT CHECK (length(result_json) BETWEEN 2 AND 2048),
        CHECK ((target_id IS NULL) = (result_json IS NULL)),
        CHECK ((commit_observed_at_ms IS NULL) = (commit_observed_monotonic_ns IS NULL)),
        UNIQUE (authorization_id, collection_session_id, target_start_ms)
    )
    """,
    """
    CREATE INDEX ix_danie_counter_forecast_scope
        ON danie_counter_forecast(workspace_id, endpoint_id, target_start_ms DESC)
    """,
    """
    CREATE TABLE danie_counter_forecast_input (
        forecast_id TEXT NOT NULL REFERENCES danie_counter_forecast(forecast_id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES danie_counter_timing(evidence_id),
        PRIMARY KEY (evidence_id, forecast_id)
    )
    """,
    """
    CREATE TRIGGER danie_expire_dependent_forecasts BEFORE DELETE ON danie_counter_timing
    BEGIN
        DELETE FROM danie_counter_forecast WHERE forecast_id IN (
            SELECT forecast_id FROM danie_counter_forecast_input WHERE evidence_id = OLD.evidence_id
        );
    END
    """,
)
