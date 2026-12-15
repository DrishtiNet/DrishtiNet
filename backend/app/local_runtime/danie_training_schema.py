"""
[INPUT]: The current counter scope and independently approved retained counter observations.
[OUTPUT]: Revision-18 consent, immutable manifests and candidate artifact records for governed DANIE training.
[POS]: Retains scope and digest history. Evidence retention removes manifest inputs automatically.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

DANIE_TRAINING_SCHEMA_V18 = (
    """
    CREATE TABLE danie_training_consent (
        consent_id TEXT PRIMARY KEY NOT NULL CHECK (length(consent_id) = 36),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        credential_revision TEXT NOT NULL CHECK (length(credential_revision) = 64),
        authorization_id TEXT NOT NULL REFERENCES danie_authorization_period(authorization_id),
        runtime_generation INTEGER NOT NULL,
        writer_generation INTEGER NOT NULL,
        cutoff_ms INTEGER NOT NULL,
        approved_at_ms INTEGER NOT NULL CHECK (approved_at_ms >= cutoff_ms),
        expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > approved_at_ms),
        retired_at_ms INTEGER CHECK (retired_at_ms >= approved_at_ms)
    )
    """,
    """
    CREATE UNIQUE INDEX ix_danie_training_current ON danie_training_consent(workspace_id, endpoint_id)
       WHERE retired_at_ms IS NULL
    """,
    """
    CREATE TABLE danie_training_manifest (
        manifest_id TEXT PRIMARY KEY NOT NULL CHECK (length(manifest_id) = 64),
        consent_id TEXT NOT NULL UNIQUE REFERENCES danie_training_consent(consent_id) ON DELETE CASCADE,
        created_at_ms INTEGER NOT NULL,
        evidence_count INTEGER NOT NULL CHECK (evidence_count BETWEEN 1 AND 256),
        document TEXT NOT NULL CHECK (length(document) BETWEEN 2 AND 163840)
    )
    """,
    """
    CREATE TABLE danie_training_input (
        manifest_id TEXT NOT NULL REFERENCES danie_training_manifest(manifest_id) ON DELETE CASCADE,
        evidence_id TEXT NOT NULL REFERENCES danie_counter_timing(evidence_id) ON DELETE CASCADE,
        PRIMARY KEY (manifest_id, evidence_id)
    )
    """,
    """
    CREATE INDEX ix_danie_training_input_evidence ON danie_training_input(evidence_id)
    """,
    """
    CREATE TABLE danie_training_artifact (
        manifest_id TEXT PRIMARY KEY NOT NULL REFERENCES danie_training_manifest(manifest_id) ON DELETE CASCADE,
        candidate_digest TEXT NOT NULL CHECK (length(candidate_digest) = 64),
        candidate_blob BLOB NOT NULL CHECK (length(candidate_blob) BETWEEN 2 AND 2097152),
        built_at_ms INTEGER NOT NULL,
        drift_json TEXT NOT NULL CHECK (length(drift_json) BETWEEN 2 AND 2048)
    )
    """,
    """
    CREATE TRIGGER danie_invalidate_training_artifact AFTER DELETE ON danie_training_input
    BEGIN
        DELETE FROM danie_training_artifact WHERE manifest_id = OLD.manifest_id;
    END
    """,
)
