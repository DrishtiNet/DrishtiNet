"""
[INPUT]: depends on Asset, AssetVulnerability, Connection, RiskZone, Vulnerability from app.models; build_engine from app.services.risk_engine
[OUTPUT]: exports load_engine, _crit_to_label
[POS]: core bridge between SQLAlchemy relational database and in-memory attack-path graph engine
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, AssetVulnerability, Connection, RiskZone, Vulnerability
from app.services.risk_engine import EdgeData, Engine, NodeData, RiskConfig, build_engine


def _crit_to_label(c) -> str:
    if isinstance(c, (int, float)):
        return "critical" if c >= 4 else "high" if c >= 3 else "medium" if c >= 2 else "low"
    s = str(c or "").lower()
    if s in ("critical", "high", "medium", "low"):
        return s
    try:
        val = int(s)
        return "critical" if val >= 4 else "high" if val >= 3 else "medium" if val >= 2 else "low"
    except ValueError:
        return "medium"


def load_engine(db: Session, org_id: str, config: RiskConfig | None = None) -> Engine:
    zones = {z.id: z for z in db.scalars(select(RiskZone).where(RiskZone.org_id == org_id)).all()}
    assets = db.scalars(select(Asset).where(Asset.org_id == org_id)).all()

    # open findings joined with their vuln, grouped by asset
    rows = db.execute(
        select(AssetVulnerability, Vulnerability)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(
            AssetVulnerability.org_id == org_id,
            AssetVulnerability.status.in_(("open", "remediating")),
        )
    ).all()

    findings_by_asset: dict[str, list[tuple[AssetVulnerability, Vulnerability]]] = {}
    for av, vuln in rows:
        findings_by_asset.setdefault(av.asset_id, []).append((av, vuln))

    nodes: list[NodeData] = []
    for a in assets:
        zone = zones.get(a.zone_id)
        finds = findings_by_asset.get(a.id, [])
        max_exploit = 0.1
        max_cvss = 1.0
        top_vuln_id: str | None = None
        best_rank = -1.0
        for _av, vuln in finds:
            expl = float(vuln.exploitability or 0.0)
            cvss = float(vuln.cvss or 0.0)
            max_exploit = max(max_exploit, expl)
            max_cvss = max(max_cvss, cvss)
            rank = 0.6 * expl + 0.4 * (cvss / 10.0)
            if rank > best_rank:
                best_rank = rank
                top_vuln_id = vuln.id
        nodes.append(
            NodeData(
                id=a.id,
                label=a.hostname or a.ip,
                asset_type=a.kind,
                zone=zone.name if zone else None,
                zone_kind=zone.kind if zone else None,
                criticality=_crit_to_label(a.criticality),
                business_value=float(a.dollar_value or 0.0),
                internet_facing=bool(a.is_internet_exposed),
                open_findings=len(finds),
                max_exploitability=max_exploit,
                max_cvss=max_cvss,
                top_finding_vuln_id=top_vuln_id,
            )
        )

    connections = db.scalars(select(Connection).where(Connection.org_id == org_id)).all()
    edges = [
        EdgeData(source=c.from_asset_id, target=c.to_asset_id, relation=c.relation or "network")
        for c in connections
    ]

    return build_engine(nodes, edges, config)
