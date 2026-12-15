"""
[INPUT]: The historical workspace, peer registry, and DANIE evidence tables.
[OUTPUT]: Additive revision-14 storage for independent flow grants and signed flow checkpoints.
[POS]: Links remote flow metadata to the exact grant that admitted it. Counter periods and local flow stay separate.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from .live_flow_history import MAX_LIVE_FLOW_WINDOW_BYTES

DANIE_FLOW_SCHEMA_V14 = (
    """
    CREATE TABLE danie_flow_period (
        authorization_id TEXT PRIMARY KEY NOT NULL,
        workspace_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = 32),
        runtime_generation INTEGER NOT NULL CHECK (runtime_generation > 0),
        writer_generation INTEGER NOT NULL CHECK (writer_generation > 0),
        source_session_id TEXT UNIQUE NOT NULL,
        policy_revision TEXT NOT NULL,
        host_approved_at_ms INTEGER NOT NULL CHECK (host_approved_at_ms >= 0),
        expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > host_approved_at_ms),
        endpoint_approved_at_ms INTEGER CHECK (
            endpoint_approved_at_ms IS NULL OR
            (endpoint_approved_at_ms BETWEEN host_approved_at_ms AND expires_at_ms)
        ),
        interface_index INTEGER CHECK (interface_index BETWEEN 1 AND 4294967295),
        local_addresses_json TEXT CHECK (
            local_addresses_json IS NULL OR length(local_addresses_json) BETWEEN 1 AND 3000
        ),
        retired_at_ms INTEGER CHECK (retired_at_ms IS NULL OR retired_at_ms >= host_approved_at_ms),
        last_sequence INTEGER NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
        last_end_ms INTEGER,
        CHECK (
            (endpoint_approved_at_ms IS NULL AND interface_index IS NULL AND local_addresses_json IS NULL) OR
            (endpoint_approved_at_ms IS NOT NULL AND interface_index IS NOT NULL AND local_addresses_json IS NOT NULL)
        ),
        CHECK (
            (last_sequence = 0 AND last_end_ms IS NULL) OR
            (last_sequence > 0 AND last_end_ms IS NOT NULL)
        ),
        FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoint_peers(organization_id, endpoint_id)
    )
    """,
    """
    CREATE UNIQUE INDEX ix_danie_current_flow_period ON danie_flow_period (workspace_id, endpoint_id)
    WHERE retired_at_ms IS NULL
    """,
    f"""
    CREATE TABLE danie_authorized_flow (
        evidence_id TEXT PRIMARY KEY NOT NULL REFERENCES danie_evidence(commit_evidence_id) ON DELETE CASCADE,
        authorization_id TEXT NOT NULL REFERENCES danie_flow_period(authorization_id),
        sequence INTEGER NOT NULL CHECK (sequence > 0),
        retry_digest BLOB NOT NULL CHECK (typeof(retry_digest) = 'blob' AND length(retry_digest) = 32),
        window_json TEXT NOT NULL CHECK (length(CAST(window_json AS BLOB)) BETWEEN 1 AND {MAX_LIVE_FLOW_WINDOW_BYTES}),
        UNIQUE (authorization_id, sequence)
    )
    """,
    """
    CREATE TRIGGER danie_retire_peer_flow
    AFTER UPDATE OF fingerprint, revoked_at_ms ON endpoint_peers
    WHEN OLD.fingerprint != NEW.fingerprint OR (OLD.revoked_at_ms IS NULL AND NEW.revoked_at_ms IS NOT NULL)
    BEGIN
        UPDATE danie_flow_period
        SET retired_at_ms = MAX(host_approved_at_ms, COALESCE(NEW.revoked_at_ms, (
            SELECT retired_at_ms FROM endpoint_peer_retirements
            WHERE organization_id = OLD.organization_id AND retired_fingerprint = OLD.fingerprint
        ), host_approved_at_ms))
        WHERE organization_id = OLD.organization_id AND endpoint_id = OLD.endpoint_id AND retired_at_ms IS NULL;
    END
    """,
)
