"""
[INPUT]: Uses the leased SQLite workspace and its principal's organization ID.
[OUTPUT]: Provides bounded directed topology with connected assets first and isolated assets in the remaining space.
[POS]: Projects stored topology for the desktop without importing the legacy database.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from sqlite3 import Connection

from app.schemas.graph import topology_asset_kind

_MAX_NODES = 200
_MAX_EDGES = 1000

_WORKSPACE_ASSETS = """
    WITH scoped_links AS (
        SELECT c.from_asset_id, c.to_asset_id
        FROM connections c
        JOIN assets source ON source.id = c.from_asset_id AND source.org_id = :org_id
        JOIN assets target ON target.id = c.to_asset_id AND target.org_id = :org_id
        WHERE c.org_id = :org_id
    ), connected(asset_id) AS (
        SELECT from_asset_id FROM scoped_links
        UNION SELECT to_asset_id FROM scoped_links
    )
    SELECT a.id, a.hostname, a.ip, a.kind FROM assets a
    LEFT JOIN connected ON connected.asset_id = a.id
    WHERE a.org_id = :org_id
    ORDER BY connected.asset_id IS NULL, a.id LIMIT :limit
"""


def project_graph(connection: Connection, org_id: str) -> dict:
    params = {"org_id": org_id, "limit": _MAX_NODES + 1}
    assets = connection.execute(_WORKSPACE_ASSETS, params).fetchall()
    if not assets:
        return {"nodes": [], "edges": [], "truncated": False}

    nodes = [
        {
            "id": asset["id"],
            "label": asset["hostname"] or asset["ip"] or asset["id"],
            "kind": topology_asset_kind(asset["kind"]),
        }
        for asset in assets[:_MAX_NODES]
    ]
    node_ids = [node["id"] for node in nodes]
    placeholders = ",".join("?" for _ in node_ids)
    edges = connection.execute(
        f"""SELECT DISTINCT from_asset_id, to_asset_id FROM connections
        WHERE org_id = ? AND from_asset_id IN ({placeholders}) AND to_asset_id IN ({placeholders})
        ORDER BY from_asset_id, to_asset_id LIMIT ?""",
        [org_id, *node_ids, *node_ids, _MAX_EDGES + 1],
    ).fetchall()
    return {
        "nodes": nodes,
        "edges": [{"source": source, "target": target} for source, target in edges[:_MAX_EDGES]],
        "truncated": len(assets) > _MAX_NODES or len(edges) > _MAX_EDGES,
    }
