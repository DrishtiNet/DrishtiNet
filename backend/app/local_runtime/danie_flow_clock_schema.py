"""
[INPUT]: The exact evidence link of a grant-bound, native flow window.
[OUTPUT]: Revision-17 timing provenance and post-commit witnesses for cross-source fusion.
[POS]: Deletes timing automatically with its flow evidence. Historical windows have no timing row.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

DANIE_FLOW_CLOCK_SCHEMA_V17 = (
    """
    CREATE TABLE danie_flow_timing (
        evidence_id TEXT PRIMARY KEY NOT NULL
            REFERENCES danie_authorized_flow(evidence_id) ON DELETE CASCADE,
        collection_session_id TEXT NOT NULL CHECK (length(collection_session_id) = 32),
        lower_ms INTEGER NOT NULL,
        upper_ms INTEGER NOT NULL CHECK (upper_ms BETWEEN lower_ms AND lower_ms + 100),
        before_proof TEXT NOT NULL CHECK (length(before_proof) = 64),
        after_proof TEXT NOT NULL CHECK (length(after_proof) = 64),
        attested_at_ms INTEGER NOT NULL CHECK (attested_at_ms BETWEEN 0 AND 9007199254740991),
        attested_monotonic_ns INTEGER NOT NULL CHECK (attested_monotonic_ns >= 0),
        committed_at_ms INTEGER CHECK (committed_at_ms BETWEEN attested_at_ms AND 9007199254740991)
    )
    """,
    "ALTER TABLE danie_counter_timing ADD COLUMN decision_reference_digest TEXT",
    "ALTER TABLE danie_counter_timing ADD COLUMN decision_reference_count INTEGER",
    "ALTER TABLE danie_counter_timing ADD COLUMN decision_reference_cutoff_ms INTEGER",
    "ALTER TABLE danie_counter_timing ADD COLUMN decision_committed_at_ms INTEGER",
    "ALTER TABLE danie_counter_timing ADD COLUMN residual_committed_at_ms INTEGER",
)
