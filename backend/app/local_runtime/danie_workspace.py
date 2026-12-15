"""
[INPUT]: The disposable evidence DDL, the inbox DDL, and the quota constants.
[OUTPUT]: The frozen revision 12 and additive revision 13 workspace statements.
[POS]: Defines DANIE workspace storage and the exact counter authorization links.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from .danie_alerts.inbox import DDL as INBOX_DDL
from .danie_evidence.schema import (
    DANIE_EVIDENCE_STATEMENTS,
    DEFAULT_MAX_BYTES,
    MAX_EVIDENCE_ROWS,
    MAX_RETAINED_DECISIONS,
    PROPOSED_SCHEMA_VERSION,
    SCHEMA_ID,
)

_MONITORING_STATES = (
    "unenrolled",
    "enrollment_pending",
    "enrolled_not_authorized",
    "authorization_pending",
    "authorized",
    "starting",
    "monitoring",
    "warming",
    "paused",
    "disconnected",
    "source_unavailable",
    "permission_revoked",
    "device_revoked",
    "runtime_retired",
    "error",
)

DANIE_WORKSPACE_SCHEMA_V12: tuple[str, ...] = (
    *DANIE_EVIDENCE_STATEMENTS,
    f"""
    INSERT INTO danie_schema (singleton, schema_id, proposed_schema_version)
    VALUES (1, '{SCHEMA_ID}', {PROPOSED_SCHEMA_VERSION})
    """,
    f"""
    INSERT INTO danie_storage_quota (singleton, max_decisions, max_evidence, max_bytes)
    VALUES (1, {MAX_RETAINED_DECISIONS}, {MAX_EVIDENCE_ROWS}, {DEFAULT_MAX_BYTES})
    """,
    *INBOX_DDL,
    f"""
    CREATE TABLE danie_monitoring_session (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        runtime_generation INTEGER NOT NULL CHECK (
            typeof(runtime_generation) = 'integer' AND runtime_generation > 0
        ),
        state TEXT NOT NULL CHECK (state IN ({", ".join(repr(item) for item in _MONITORING_STATES)})),
        host_authorized INTEGER NOT NULL CHECK (host_authorized IN (0, 1)),
        endpoint_authorized INTEGER NOT NULL CHECK (endpoint_authorized IN (0, 1)),
        os_permission TEXT NOT NULL CHECK (os_permission IN ('unknown', 'granted', 'denied', 'unavailable')),
        source_state TEXT NOT NULL CHECK (source_state IN ('unknown', 'available', 'unavailable', 'counter_only')),
        identity_valid INTEGER NOT NULL CHECK (identity_valid IN (0, 1)),
        policy_revision TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0),
        PRIMARY KEY (workspace_id, endpoint_id, runtime_generation)
    )
    """,
    """
    CREATE TABLE danie_ecrnd_decision (
        decision_id TEXT PRIMARY KEY CHECK (length(decision_id) = 64),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        evidence_id TEXT NOT NULL CHECK (length(evidence_id) = 64),
        credential_revision TEXT NOT NULL,
        sequence INTEGER NOT NULL CHECK (typeof(sequence) = 'integer' AND sequence > 0),
        status TEXT NOT NULL CHECK (status IN (
            'warming', 'normal_score', 'anomaly_candidate', 'abstain', 'unavailable'
        )),
        score_milli INTEGER CHECK (score_milli IS NULL OR (typeof(score_milli) = 'integer' AND score_milli BETWEEN 0 AND 1000)),
        notification TEXT NOT NULL CHECK (notification IN ('none', 'open', 'suppressed', 'cleared')),
        incident_id TEXT,
        model_digest TEXT NOT NULL CHECK (length(model_digest) = 64),
        policy_revision TEXT NOT NULL,
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) BETWEEN 2 AND 8192),
        UNIQUE (workspace_id, endpoint_id, credential_revision, sequence)
    )
    """,
    """
    CREATE INDEX ix_danie_ecrnd_scope ON danie_ecrnd_decision (workspace_id, endpoint_id, sequence)
    """,
    """
    CREATE TABLE danie_ecrnd_cursor (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        credential_revision TEXT NOT NULL,
        scope_revision TEXT NOT NULL,
        recent_json TEXT NOT NULL CHECK (length(recent_json) BETWEEN 2 AND 256),
        incident_open INTEGER NOT NULL CHECK (incident_open IN (0, 1)),
        PRIMARY KEY (workspace_id, endpoint_id, credential_revision, scope_revision)
    )
    """,
    """
    CREATE TABLE danie_behaviour_sample (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        source_contract TEXT NOT NULL,
        credential_revision TEXT NOT NULL,
        scope_revision TEXT NOT NULL,
        evidence_id TEXT NOT NULL CHECK (length(evidence_id) = 64),
        sequence INTEGER NOT NULL CHECK (typeof(sequence) = 'integer' AND sequence > 0),
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) BETWEEN 2 AND 8192),
        PRIMARY KEY (
            workspace_id, endpoint_id, source_contract, credential_revision, scope_revision, evidence_id
        )
    )
    """,
    """
    CREATE INDEX ix_danie_behaviour_sequence
        ON danie_behaviour_sample (workspace_id, endpoint_id, sequence)
    """,
    """
    CREATE TABLE danie_training_authorization (
        workspace_id TEXT NOT NULL,
        runtime_generation INTEGER NOT NULL CHECK (
            typeof(runtime_generation) = 'integer' AND runtime_generation > 0
        ),
        enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
        updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0),
        PRIMARY KEY (workspace_id, runtime_generation)
    )
    """,
    """
    CREATE TABLE danie_adaptation_candidate (
        candidate_digest TEXT PRIMARY KEY CHECK (length(candidate_digest) = 64),
        workspace_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('candidate', 'rejected', 'promoted')),
        created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms >= 0)
    )
    """,
    """
    CREATE TABLE danie_evaluation_seal (
        seal_id TEXT PRIMARY KEY CHECK (length(seal_id) = 64),
        workspace_id TEXT NOT NULL,
        candidate_digest TEXT NOT NULL CHECK (length(candidate_digest) = 64),
        baseline_digest TEXT NOT NULL CHECK (length(baseline_digest) = 64),
        dataset_digest TEXT NOT NULL CHECK (length(dataset_digest) = 64),
        cohort_digest TEXT NOT NULL CHECK (length(cohort_digest) = 64),
        feature_contract TEXT NOT NULL,
        implementation_version TEXT NOT NULL,
        policy_revision TEXT NOT NULL,
        accepted INTEGER NOT NULL CHECK (accepted IN (0, 1)),
        report_json TEXT NOT NULL CHECK (length(report_json) BETWEEN 2 AND 8192),
        created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms >= 0)
    )
    """,
    """
    CREATE TABLE danie_model_lineage (
        workspace_id TEXT NOT NULL,
        generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
        digest TEXT NOT NULL REFERENCES danie_model_bundle (digest),
        PRIMARY KEY (workspace_id, generation)
    )
    """,
    """
    CREATE TABLE danie_model_rollback (
        rollback_id TEXT PRIMARY KEY CHECK (length(rollback_id) = 64),
        workspace_id TEXT NOT NULL,
        from_digest TEXT NOT NULL,
        to_digest TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms >= 0),
        reactivated_training INTEGER NOT NULL CHECK (reactivated_training = 0)
    )
    """,
)

DANIE_WORKSPACE_SCHEMA_V13: tuple[str, ...] = (
    """
    CREATE TABLE danie_authorization_period (
        authorization_id TEXT PRIMARY KEY NOT NULL,
        workspace_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = 32),
        runtime_generation INTEGER NOT NULL CHECK (runtime_generation > 0),
        writer_generation INTEGER NOT NULL CHECK (writer_generation > 0),
        host_approved_at_ms INTEGER NOT NULL CHECK (host_approved_at_ms >= 0),
        endpoint_approved_at_ms INTEGER NOT NULL CHECK (endpoint_approved_at_ms >= 0),
        counter_permitted INTEGER NOT NULL CHECK (counter_permitted IN (0, 1)),
        flow_permitted INTEGER NOT NULL CHECK (flow_permitted IN (0, 1)),
        storage_permitted INTEGER NOT NULL CHECK (storage_permitted IN (0, 1)),
        policy_revision TEXT NOT NULL,
        started_at_ms INTEGER NOT NULL CHECK (
            started_at_ms >= MAX(host_approved_at_ms, endpoint_approved_at_ms)
        ),
        retired_at_ms INTEGER CHECK (retired_at_ms >= started_at_ms),
        FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoint_peers (organization_id, endpoint_id)
    )
    """,
    """
    CREATE UNIQUE INDEX ix_danie_current_authorization
        ON danie_authorization_period (workspace_id, endpoint_id)
        WHERE retired_at_ms IS NULL
    """,
    """
    CREATE TABLE danie_pending_approval (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = 32),
        writer_generation INTEGER NOT NULL CHECK (writer_generation > 0),
        host_approved_at_ms INTEGER CHECK (host_approved_at_ms >= 0),
        endpoint_approved_at_ms INTEGER CHECK (endpoint_approved_at_ms >= 0),
        PRIMARY KEY (workspace_id, endpoint_id)
    )
    """,
    """
    CREATE TABLE danie_authorized_counter (
        evidence_id TEXT PRIMARY KEY NOT NULL REFERENCES danie_evidence(commit_evidence_id) ON DELETE CASCADE,
        authorization_id TEXT NOT NULL REFERENCES danie_authorization_period(authorization_id),
        sequence INTEGER NOT NULL CHECK (sequence > 0),
        source_session_id TEXT NOT NULL,
        UNIQUE (authorization_id, sequence)
    )
    """,
    """
    CREATE INDEX ix_danie_incident_scope_page ON incidents (scope_id, incident_id DESC)
    """,
    """
    CREATE TABLE danie_notification_dispatch (
        notification_id TEXT PRIMARY KEY NOT NULL REFERENCES notification_outbox(notification_id) ON DELETE CASCADE,
        token TEXT NOT NULL,
        runtime_generation INTEGER NOT NULL,
        writer_generation INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN (
            'claimed', 'reconciling', 'accepted', 'delivered', 'denied', 'unavailable', 'unknown'
        ))
    )
    """,
    """
    CREATE TRIGGER danie_retire_peer_authorization
    AFTER UPDATE OF fingerprint, revoked_at_ms ON endpoint_peers
    WHEN OLD.fingerprint != NEW.fingerprint OR (OLD.revoked_at_ms IS NULL AND NEW.revoked_at_ms IS NOT NULL)
    BEGIN
        UPDATE danie_authorization_period
        SET retired_at_ms = MAX(started_at_ms, COALESCE(NEW.revoked_at_ms, (
            SELECT retired_at_ms FROM endpoint_peer_retirements
            WHERE organization_id = OLD.organization_id AND retired_fingerprint = OLD.fingerprint
        ), started_at_ms))
        WHERE organization_id = OLD.organization_id AND endpoint_id = OLD.endpoint_id
          AND retired_at_ms IS NULL;
        DELETE FROM danie_pending_approval
        WHERE workspace_id = (SELECT workspace_id FROM workspace_meta WHERE organization_id = OLD.organization_id)
          AND endpoint_id = OLD.endpoint_id;
        UPDATE danie_monitoring_session
        SET state = CASE WHEN NEW.revoked_at_ms IS NULL THEN 'enrolled_not_authorized' ELSE 'device_revoked' END,
            host_authorized = 0, endpoint_authorized = 0, os_permission = 'unknown', source_state = 'unknown',
            identity_valid = CASE WHEN NEW.revoked_at_ms IS NULL THEN 1 ELSE 0 END
        WHERE workspace_id = (SELECT workspace_id FROM workspace_meta WHERE organization_id = OLD.organization_id)
          AND endpoint_id = OLD.endpoint_id AND state != 'runtime_retired';
    END
    """,
)
