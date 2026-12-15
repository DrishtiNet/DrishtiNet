"""
[INPUT]: Workspace counter evidence and its immutable authorization link.
[OUTPUT]: Additive revision-15 storage for reference approval and post-commit visibility.
[POS]: Keeps historical reference samples intact. Evidence deletion cascades to the approval.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

DANIE_REFERENCE_SCHEMA_V15 = (
    """
    CREATE TABLE danie_reference_approval (
        evidence_id TEXT PRIMARY KEY NOT NULL
            REFERENCES danie_authorized_counter(evidence_id) ON DELETE CASCADE,
        approval_id TEXT NOT NULL CHECK (length(approval_id) = 36),
        approval_started_at_ms INTEGER NOT NULL CHECK (
            typeof(approval_started_at_ms) = 'integer'
            AND approval_started_at_ms BETWEEN 0 AND 9007199254740991
        ),
        commit_observed_at_ms INTEGER CHECK (
            commit_observed_at_ms IS NULL OR (
                typeof(commit_observed_at_ms) = 'integer'
                AND commit_observed_at_ms BETWEEN approval_started_at_ms AND 9007199254740991
            )
        ),
        commit_observed_monotonic_ns INTEGER CHECK (
            commit_observed_monotonic_ns IS NULL OR (
                typeof(commit_observed_monotonic_ns) = 'integer' AND commit_observed_monotonic_ns >= 0
            )
        ),
        CHECK ((commit_observed_at_ms IS NULL) = (commit_observed_monotonic_ns IS NULL))
    )
    """,
    """
    CREATE INDEX ix_danie_reference_approval_batch
        ON danie_reference_approval (approval_id)
    """,
)
