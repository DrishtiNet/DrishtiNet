"""
[INPUT]: A read-only SQLite connection to the leased workspace and its principal's organization ID.
[OUTPUT]: project_inventory returns up to 200 asset summaries and a truncation flag.
[POS]: Projects the workspace asset inventory for the desktop transport using a read-only query.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from sqlite3 import Connection

_MAX_ASSETS = 200
_INVENTORY_QUERY = """
    SELECT id, hostname, ip, kind, zone
    FROM main.assets
    WHERE org_id = :org_id
    ORDER BY id
    LIMIT :limit
"""


def project_inventory(connection: Connection, org_id: str) -> dict:
    rows = connection.execute(
        _INVENTORY_QUERY, {"org_id": org_id, "limit": _MAX_ASSETS + 1}
    ).fetchall()
    return {
        "assets": [
            {
                "id": row["id"],
                "name": row["hostname"] or row["ip"] or row["id"],
                "kind": row["kind"] or "server",
                "zone": row["zone"],
            }
            for row in rows[:_MAX_ASSETS]
        ],
        "truncated": len(rows) > _MAX_ASSETS,
    }
