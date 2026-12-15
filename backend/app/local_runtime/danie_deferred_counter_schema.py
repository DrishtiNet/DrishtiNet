"""
[INPUT]: The existing counter interval, evidence, authorization and D decision tables.
[OUTPUT]: The frozen revision 22 counter protocol and deferred D receipt tables.
[POS]: Adds durable job state without rewriting signed intervals or evidence.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from .danie_evidence.schema import MAX_TIMESTAMP_MS

DEFERRED_COUNTER_UNAVAILABLE_REASONS = ("authority_changed", "model_changed", "reference_changed", "predecessor_missing")

DANIE_DEFERRED_COUNTER_QUEUE_SCHEMA_V22: tuple[str, ...] = (
    f"""
    CREATE TABLE danie_counter_grant_protocol (
        authorization_id TEXT PRIMARY KEY NOT NULL
            REFERENCES danie_authorization_period(authorization_id) ON DELETE CASCADE,
        version INTEGER NOT NULL CHECK (typeof(version) = 'integer' AND version IN (1, 2)),
        first_sequence INTEGER CHECK (first_sequence IS NULL OR (typeof(first_sequence) = 'integer' AND first_sequence > 0)),
        consent_expires_at_ms INTEGER CHECK (consent_expires_at_ms IS NULL OR (
            typeof(consent_expires_at_ms) = 'integer' AND consent_expires_at_ms BETWEEN 1 AND {MAX_TIMESTAMP_MS}
        )),
        CHECK ((version = 1 AND first_sequence IS NOT NULL AND consent_expires_at_ms IS NULL)
            OR (version = 2 AND consent_expires_at_ms IS NOT NULL))
    )
    """,
    f"""
    CREATE TABLE danie_deferred_counter_job (
        evidence_id TEXT PRIMARY KEY NOT NULL REFERENCES danie_authorized_counter(evidence_id) ON DELETE CASCADE,
        authorization_id TEXT NOT NULL,
        source_session_id TEXT NOT NULL,
        runtime_generation INTEGER NOT NULL CHECK (typeof(runtime_generation) = 'integer' AND runtime_generation > 0),
        writer_generation INTEGER NOT NULL CHECK (typeof(writer_generation) = 'integer' AND writer_generation > 0),
        lease_id TEXT CHECK (lease_id IS NULL OR length(lease_id) = 36),
        replay_digest BLOB NOT NULL CHECK (typeof(replay_digest) = 'blob' AND length(replay_digest) = 32),
        frame_digest BLOB NOT NULL CHECK (typeof(frame_digest) = 'blob' AND length(frame_digest) = 32),
        model_digest TEXT NOT NULL CHECK (length(model_digest) = 64),
        model_revision INTEGER NOT NULL CHECK (typeof(model_revision) = 'integer' AND model_revision >= 0),
        reference_digest TEXT NOT NULL CHECK (length(reference_digest) = 64),
        configuration_digest TEXT NOT NULL CHECK (length(configuration_digest) = 64),
        workspace_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = 32),
        sequence INTEGER NOT NULL CHECK (typeof(sequence) = 'integer' AND sequence > 0),
        queued_at_ms INTEGER NOT NULL CHECK (typeof(queued_at_ms) = 'integer' AND queued_at_ms BETWEEN 0 AND {MAX_TIMESTAMP_MS}),
        outcome TEXT NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'decided', 'unavailable')),
        finished_at_ms INTEGER CHECK (finished_at_ms IS NULL OR (
            typeof(finished_at_ms) = 'integer' AND finished_at_ms BETWEEN queued_at_ms AND {MAX_TIMESTAMP_MS}
        )),
        decision_id TEXT REFERENCES danie_ecrnd_decision(decision_id) ON DELETE CASCADE,
        unavailable_reason TEXT CHECK (unavailable_reason IN ({", ".join(repr(reason) for reason in DEFERRED_COUNTER_UNAVAILABLE_REASONS)})),
        CHECK (
            (outcome = 'pending' AND finished_at_ms IS NULL AND decision_id IS NULL AND unavailable_reason IS NULL)
            OR (outcome = 'decided' AND finished_at_ms IS NOT NULL AND decision_id IS NOT NULL AND unavailable_reason IS NULL)
            OR (outcome = 'unavailable' AND finished_at_ms IS NOT NULL AND decision_id IS NULL AND unavailable_reason IS NOT NULL)
        ),
        UNIQUE (workspace_id, endpoint_id, fingerprint, sequence),
        FOREIGN KEY (organization_id, endpoint_id, fingerprint, sequence)
            REFERENCES endpoint_counter_intervals (organization_id, endpoint_id, fingerprint, seq) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX ix_danie_deferred_counter_pending
    ON danie_deferred_counter_job (workspace_id, endpoint_id, fingerprint, sequence)
    WHERE outcome = 'pending'
    """,
)
