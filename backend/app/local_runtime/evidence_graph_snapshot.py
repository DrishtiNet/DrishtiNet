"""
[INPUT]: An injected SQLite snapshot and the principal's organization ID.
[OUTPUT]: project_evidence_graph returns bounded nodes, stored connections, and truncation flags.
[POS]: Projects stored asset and connection evidence for the local runtime.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from decimal import ROUND_HALF_UP, Decimal
from sqlite3 import Connection

_MAX_NODES = 200
_MAX_EDGES = 1000
_MAX_SAFE_CENTS = 2**53 - 1

_ASSETS = """
    SELECT id, hostname, kind, is_internet_exposed, dollar_value
    FROM main.assets
    WHERE org_id = :org_id
    ORDER BY id
    LIMIT :limit
"""

_SCOPED_CONNECTIONS = """
    FROM main.connections AS c
    JOIN main.assets AS source ON source.id = c.from_asset_id AND source.org_id = :org_id
    JOIN main.assets AS target ON target.id = c.to_asset_id AND target.org_id = :org_id
    WHERE c.org_id = :org_id
"""

_EDGES = f"""
    SELECT MIN(c.id) AS connection_id, source.id, target.id
    {_SCOPED_CONNECTIONS}
        AND source.id <= :last_node_id AND target.id <= :last_node_id
    GROUP BY source.id, target.id
    ORDER BY connection_id
    LIMIT :limit
"""

_OMITTED_EDGES = f"""
    SELECT EXISTS (
        SELECT 1
        {_SCOPED_CONNECTIONS}
            AND (source.id > :last_node_id OR target.id > :last_node_id)
    )
"""


def _asset_value_cents(value: object) -> str | None:
    if not isinstance(value, (int, float)):
        return None
    dollars = Decimal(str(value))
    if not dollars.is_finite() or dollars <= 0:
        return None
    cents = (dollars * 100).to_integral_value(rounding=ROUND_HALF_UP)
    if 0 < cents <= _MAX_SAFE_CENTS:
        return str(int(cents))
    return None


def project_evidence_graph(connection: Connection, org_id: str) -> dict:
    assets = connection.execute(
        _ASSETS, {"org_id": org_id, "limit": _MAX_NODES + 1}
    ).fetchall()
    nodes = [
        {
            "asset_id": asset_id,
            "label": (hostname or asset_id)[:255],
            "kind": (kind or "unknown")[:50],
            "recorded_exposed": bool(exposed) if exposed in (0, 1) else None,
            "asset_value_cents": _asset_value_cents(dollar_value),
        }
        for asset_id, hostname, kind, exposed, dollar_value in assets[:_MAX_NODES]
    ]
    nodes_truncated = len(assets) > _MAX_NODES
    edges = []
    edges_truncated = False
    if nodes:
        params = {"org_id": org_id, "last_node_id": nodes[-1]["asset_id"]}
        rows = connection.execute(_EDGES, {**params, "limit": _MAX_EDGES + 1}).fetchall()
        edges = [
            {
                "connection_id": connection_id,
                "source_id": source_id,
                "target_id": target_id,
                "evidence": "stored_connection",
            }
            for connection_id, source_id, target_id in rows[:_MAX_EDGES]
        ]
        edges_truncated = len(rows) > _MAX_EDGES
        if nodes_truncated and not edges_truncated:
            edges_truncated = bool(connection.execute(_OMITTED_EDGES, params).fetchone()[0])
    return {
        "nodes": nodes,
        "edges": edges,
        "nodes_truncated": nodes_truncated,
        "edges_truncated": edges_truncated,
    }
