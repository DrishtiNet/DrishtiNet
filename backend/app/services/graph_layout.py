"""
[INPUT]: Uses stored organization topology, the risk engine, and shared graph schemas.
[OUTPUT]: Provides scoped snapshots, deterministic zone layout, and browser graph responses.
[POS]: Groups assets from Internet and DMZ through application and data tiers.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Asset, AssetVulnerability, AttackPath, AttackPathStep, Connection, Vulnerability
from app.schemas.graph import (
    GraphEdge,
    GraphEdgeData,
    GraphMeta,
    GraphNode,
    GraphNodeData,
    GraphResponse,
    topology_asset_kind,
)
from app.services.risk_engine import INTERNET, EdgeData, Engine, NodeData, blast_radius, build_engine

# column index by zone kind (attack flows left → right toward crown jewels)
ZONE_COLUMN = {"dmz": 1, "internal": 2, "cloud": 2, "crown_jewel": 3}
COL_X = {0: 40, 1: 320, 2: 620, 3: 940}
COL_GAP_X = 300
ROW_GAP_Y = 120
TOP_Y = 80


def _column_for(engine: Engine, node_id: str) -> int:
    node = engine.nodes[node_id]
    if node.zone_kind in ZONE_COLUMN:
        return ZONE_COLUMN[node.zone_kind]
    # Fall back on asset type when a zone kind is missing.
    if node.internet_facing:
        return 1
    if node.asset_type == "database":
        return 3
    return 2


def compute_positions(engine: Engine) -> dict[str, dict[str, float]]:
    columns: dict[int, list[str]] = {}
    positions: dict[str, dict[str, float]] = {}

    positions[INTERNET] = {"x": float(COL_X[0]), "y": 320.0}

    for node_id in engine.nodes:
        if node_id == INTERNET:
            continue
        col = _column_for(engine, node_id)
        columns.setdefault(col, []).append(node_id)

    for col, node_ids in columns.items():
        # deterministic vertical order within a column
        node_ids.sort(key=lambda nid: (engine.nodes[nid].label or nid))
        x = float(COL_X.get(col, COL_X[0] + col * COL_GAP_X))
        n = len(node_ids)
        total_h = (n - 1) * ROW_GAP_Y
        start_y = max(TOP_Y, 320.0 - total_h / 2)
        for i, node_id in enumerate(node_ids):
            positions[node_id] = {"x": x, "y": start_y + i * ROW_GAP_Y}

    return positions


@dataclass
class GraphSnapshot:
    engine: Engine
    display_assets: list[Asset]
    display_map: dict[str, Asset]
    conns: list[Connection]
    open_counts: dict[str, int]
    crown_jewels: list[str]
    top_edges: set[tuple[str, str]]
    top_path_id: str | None
    asset_vuln_map: dict[str, str | None]


def _crit_label(asset: Asset) -> str:
    crit_num = int(asset.criticality or 2)
    if crit_num >= 4:
        return "critical"
    if crit_num == 3:
        return "high"
    if crit_num == 2:
        return "medium"
    return "low"


def _zone_kind(asset: Asset) -> str | None:
    if asset.is_crown_jewel:
        return "crown_jewel"
    zone = (asset.zone or "").lower()
    if zone in ZONE_COLUMN:
        return zone
    return None


def load_graph_snapshot(db: Session, org_id: str) -> GraphSnapshot:
    all_assets = db.scalars(select(Asset).where(Asset.org_id == org_id)).all()
    conns = db.scalars(select(Connection).where(Connection.org_id == org_id)).all()

    connected_asset_ids = {c.from_asset_id for c in conns} | {c.to_asset_id for c in conns}
    connected_assets = [a for a in all_assets if a.id in connected_asset_ids]
    display_assets = connected_assets if connected_assets else [a for a in all_assets if a.status == "online"]
    display_map = {a.id: a for a in display_assets}

    findings_rows = db.execute(
        select(AssetVulnerability.asset_id, func.count())
        .where(AssetVulnerability.org_id == org_id, AssetVulnerability.status == "open")
        .group_by(AssetVulnerability.asset_id)
    ).all()
    open_counts = {row[0]: row[1] for row in findings_rows}

    nodes = [
        NodeData(
            id=a.id,
            label=a.hostname or a.ip or a.id,
            asset_type=topology_asset_kind(a.kind),
            zone=a.zone,
            zone_kind=_zone_kind(a),
            criticality=_crit_label(a),
            business_value=float(a.dollar_value or 0.0),
            internet_facing=bool(a.is_internet_exposed),
            open_findings=open_counts.get(a.id, 0),
        )
        for a in display_assets
    ]
    seen_edges: set[tuple[str, str]] = set()
    edges: list[EdgeData] = []
    for c in conns:
        key = (c.from_asset_id, c.to_asset_id)
        if key[0] not in display_map or key[1] not in display_map or key in seen_edges:
            continue
        seen_edges.add(key)
        edges.append(
            EdgeData(
                source=c.from_asset_id,
                target=c.to_asset_id,
                relation=c.relation or "tcp",
                weight=float(c.weight or 1.0),
            )
        )

    top_path = db.scalars(
        select(AttackPath).where(AttackPath.org_id == org_id).order_by(AttackPath.path_risk.desc()).limit(1)
    ).first()
    top_edges: set[tuple[str, str]] = set()
    top_path_id = top_path.id if top_path else None
    if top_path:
        steps = db.scalars(
            select(AttackPathStep).where(AttackPathStep.path_id == top_path.id).order_by(AttackPathStep.step_index)
        ).all()
        for idx in range(len(steps) - 1):
            top_edges.add((steps[idx].asset_id, steps[idx + 1].asset_id))

    asset_vuln_map: dict[str, str | None] = {}
    vuln_rows = db.execute(
        select(AssetVulnerability.asset_id, Vulnerability.cve_id)
        .join(Vulnerability, Vulnerability.id == AssetVulnerability.vulnerability_id)
        .where(AssetVulnerability.org_id == org_id, AssetVulnerability.status == "open")
        .order_by(Vulnerability.cvss.desc())
    ).all()
    for row in vuln_rows:
        if row[0] not in asset_vuln_map:
            asset_vuln_map[row[0]] = row[1]

    return GraphSnapshot(
        engine=build_engine(nodes, edges),
        display_assets=list(display_assets),
        display_map=display_map,
        conns=list(conns),
        open_counts=open_counts,
        crown_jewels=[a.id for a in display_assets if a.is_crown_jewel],
        top_edges=top_edges,
        top_path_id=top_path_id,
        asset_vuln_map=asset_vuln_map,
    )


def graph_response(
    snapshot: GraphSnapshot,
    positions: dict[str, dict[str, float]],
    focus: str | None,
) -> GraphResponse:
    # blast_radius() omits the start node; the payload includes the focused asset.
    blast_ids: list[str] = []
    if focus and focus in snapshot.display_map:
        reached = set(blast_radius(snapshot.engine, focus))
        reached.add(focus)
        reached.discard(INTERNET)
        blast_ids = sorted(reached)
    blast_set = set(blast_ids)

    ordered = sorted(
        snapshot.display_assets,
        key=lambda a: (
            positions[a.id]["x"],
            positions[a.id]["y"],
            a.hostname or a.ip or a.id,
        ),
    )
    nodes = [
        GraphNode(
            id=a.id,
            type="asset",
            data=GraphNodeData(
                label=a.hostname or a.ip or a.id,
                asset_type=topology_asset_kind(a.kind),
                zone=a.zone,
                criticality=_crit_label(a),
                risk_score=float(a.cvss or a.risk_score or 0.0) * 10,
                business_value=float(a.dollar_value or 0.0),
                internet_facing=bool(a.is_internet_exposed),
                open_findings=snapshot.open_counts.get(a.id, 0),
                is_crown_jewel=bool(a.is_crown_jewel),
                in_blast_radius=(a.id in blast_set) if focus else None,
                ip=a.ip,
            ),
            position=positions[a.id],
        )
        for a in ordered
    ]

    edges: list[GraphEdge] = []
    edge_set: set[tuple[str, str]] = set()
    for c in snapshot.conns:
        if c.from_asset_id not in snapshot.display_map or c.to_asset_id not in snapshot.display_map:
            continue
        key = (c.from_asset_id, c.to_asset_id)
        if key in edge_set:
            continue
        edge_set.add(key)
        edges.append(
            GraphEdge(
                id=f"{c.from_asset_id}->{c.to_asset_id}",
                source=c.from_asset_id,
                target=c.to_asset_id,
                data=GraphEdgeData(
                    relation=c.relation or "tcp",
                    weight=float(c.weight or 1.0),
                    via_cve=snapshot.asset_vuln_map.get(c.to_asset_id),
                    on_top_path=key in snapshot.top_edges,
                    path_id=snapshot.top_path_id if key in snapshot.top_edges else None,
                ),
            )
        )

    entry_ids = [a.id for a in ordered if positions[a.id]["x"] == float(COL_X[1])]
    if not entry_ids and snapshot.display_assets:
        entry_ids = [snapshot.display_assets[0].id]

    return GraphResponse(
        nodes=nodes,
        edges=edges,
        meta=GraphMeta(
            entry_nodes=entry_ids,
            crown_jewels=snapshot.crown_jewels,
            focus=focus,
            blast_radius_ids=blast_ids,
        ),
    )
