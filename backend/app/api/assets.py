"""DrishtiNet v1.0 — asset router."""
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.core.errors import DomainError
from app.db import get_db
from app.models import Asset
from app.models.base import utcnow

router = APIRouter()


from app.schemas.graph import AssetDetail, AssetSummary, FindingOut, ServiceOut
from app.models import AssetVulnerability, Connection, Vulnerability


@router.get("/assets", response_model=list[AssetSummary])
def list_assets(q: str = "", org=Depends(get_current_org), db: Session = Depends(get_db)):
    query = select(Asset).where(Asset.org_id == org.id)
    if q:
        query = query.where(Asset.hostname.contains(q) | Asset.ip.contains(q))
    items = db.scalars(query).all()

    findings_rows = db.execute(
        select(AssetVulnerability.asset_id, func.count())
        .where(AssetVulnerability.org_id == org.id, AssetVulnerability.status == "open")
        .group_by(AssetVulnerability.asset_id)
    ).all()
    open_counts = {r[0]: r[1] for r in findings_rows}

    out: list[AssetSummary] = []
    for a in items:
        crit_num = int(getattr(a, "criticality", 2) or 2)
        crit_label = "critical" if crit_num >= 4 else "high" if crit_num == 3 else "medium" if crit_num == 2 else "low"
        out.append(
            AssetSummary(
                id=a.id,
                hostname=a.hostname,
                ip=a.ip,
                asset_type=getattr(a, "kind", "server") or "server",
                zone=a.zone,
                criticality=crit_label,
                business_value=float(a.dollar_value or 0.0),
                internet_facing=bool(getattr(a, "is_internet_exposed", False)),
                risk_score=float(a.cvss or a.risk_score or 0.0) * 10,
                blast_radius_count=a.blast_radius_count or 0,
                open_findings=open_counts.get(a.id, 0),
            )
        )
    return out


@router.get("/assets/{asset_id}", response_model=AssetDetail)
def get_asset(asset_id: str, org=Depends(get_current_org), db: Session = Depends(get_db)):
    a = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.org_id == org.id))
    if not a:
        raise DomainError("Asset not found", code="not_found", status=404)

    # Load findings for this asset (AssetVulnerability + Vulnerability join)
    finding_rows = db.execute(
        select(AssetVulnerability, Vulnerability)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(AssetVulnerability.asset_id == a.id)
    ).all()
    findings_out = [
        FindingOut(
            id=av.id,
            status=av.status or "open",
            cve_id=vuln.cve_id,
            title=vuln.title,
            severity=vuln.severity,
            cvss=float(vuln.cvss or 0.0),
            exploitability=float(getattr(vuln, "exploitability", 0.8) or 0.8),
            description=getattr(vuln, "description", None),
            asset_id=a.id,
            asset_hostname=a.hostname,
            asset_ip=a.ip,
            service_port=None,
            detected_at=av.detected_at.isoformat() if getattr(av, "detected_at", None) else None,
        )
        for av, vuln in finding_rows
    ]

    # Load services for this asset
    from app.models import Service
    try:
        services_rows = db.scalars(select(Service).where(Service.asset_id == a.id)).all()
        services_out = [
            ServiceOut(id=s.id, port=s.port, protocol=s.protocol, name=s.name, version=s.version)
            for s in services_rows
        ]
    except Exception:
        services_out = []

    # Downstream blast radius and value — scoped to this org
    conns = db.scalars(select(Connection).where(Connection.org_id == org.id)).all()
    adj: dict[str, list[str]] = {}
    for c in conns:
        adj.setdefault(c.from_asset_id, []).append(c.to_asset_id)
    visited: set[str] = set()
    queue = [a.id]
    while queue:
        curr = queue.pop(0)
        if curr not in visited:
            visited.add(curr)
            queue.extend(adj.get(curr, []))
    downstream_assets = db.scalars(select(Asset).where(Asset.id.in_(visited))).all()
    downstream_val = sum(float(x.dollar_value or 0.0) for x in downstream_assets if x.id != a.id)

    crit_num = int(getattr(a, "criticality", 2) or 2)
    crit_label = "critical" if crit_num >= 4 else "high" if crit_num == 3 else "medium" if crit_num == 2 else "low"

    return AssetDetail(
        id=a.id,
        hostname=a.hostname,
        ip=a.ip,
        asset_type=getattr(a, "kind", "server") or "server",
        zone=a.zone,
        criticality=crit_label,
        business_value=float(a.dollar_value or 0.0),
        internet_facing=bool(getattr(a, "is_internet_exposed", False)),
        risk_score=float(a.cvss or a.risk_score or 0.0) * 10,
        blast_radius_count=max(0, len(visited) - 1),
        open_findings=len(findings_out),
        os=getattr(a, "os", "Linux 5.15 / Ubuntu 22.04 LTS"),
        services=services_out,
        findings=findings_out,
        downstream_value=downstream_val,
    )
