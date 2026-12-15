"""
[INPUT]: Uses the organization table from migration v1.
[OUTPUT]: Defines the persistent identifiers for one desktop workspace.
[POS]: Adds the local workspace record without changing legacy evidence tables.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE workspace_meta (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        installation_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        organization_id TEXT NOT NULL UNIQUE REFERENCES organizations(id)
    )
    """,
)
