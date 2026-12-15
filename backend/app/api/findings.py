"""DrishtiNet v1.0 — findings router."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.core.errors import DomainError
from app.db import get_db
from app.models import Asset, AssetVulnerability, Vulnerability
from app.schemas.graph import FindingOut

router = APIRouter()


@router.get("/findings", response_model=list[FindingOut])
def list_findings(q: str = "", org=Depends(get_current_org), db: Session = Depends(get_db)) -> list[FindingOut]:
    rows = db.execute(
        select(AssetVulnerability, Asset, Vulnerability)
        .join(Asset, AssetVulnerability.asset_id == Asset.id)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(AssetVulnerability.org_id == org.id)
    ).all()
    out: list[FindingOut] = []
    for av, asset, vuln in rows:
        if q:
            ql = q.lower()
            if ql not in (vuln.title or "").lower() and ql not in (asset.hostname or "").lower():
                continue
        out.append(
            FindingOut(
                id=av.id,
                status=av.status,
                cve_id=vuln.cve_id,
                title=vuln.title,
                severity=vuln.severity,
                cvss=float(vuln.cvss or 0.0),
                exploitability=float(vuln.exploitability or 0.3),
                description=vuln.description,
                asset_id=av.asset_id,
                asset_hostname=asset.hostname,
                asset_ip=asset.ip or "",
                service_port=None,
                detected_at=av.detected_at.isoformat() if av.detected_at else None,
            )
        )
    return out


@router.patch("/findings/{finding_id}")
def patch_finding(finding_id: str, body: dict, org=Depends(get_current_org), db: Session = Depends(get_db)):
    f = db.scalar(
        select(AssetVulnerability).where(
            AssetVulnerability.id == finding_id,
            AssetVulnerability.org_id == org.id,
        )
    )
    if not f:
        raise DomainError("Finding not found", code="not_found", status=404)
    if "status" in body and body["status"] in ("open", "remediating", "resolved", "accepted"):
        f.status = body["status"]
    db.commit()
    db.refresh(f)
    return {"id": f.id, "status": f.status}
