"""
[INPUT]: Uses the leased SQLite connection and its principal's organization ID.
[OUTPUT]: has_workspace_topology reports whether a stored connection and both endpoints belong to the workspace.
[POS]: Supplies the stored topology presence check for forecast status selection.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3


def has_workspace_topology(connection: sqlite3.Connection, organization_id: str) -> bool:
    row = connection.execute(
        """
        SELECT 1
        FROM main.connections AS link
        JOIN main.assets AS source
            ON source.id = link.from_asset_id AND source.org_id = :organization_id
        JOIN main.assets AS destination
            ON destination.id = link.to_asset_id AND destination.org_id = :organization_id
        WHERE link.org_id = :organization_id
        LIMIT 1
        """,
        {"organization_id": organization_id},
    ).fetchone()
    return row is not None
