"""
[INPUT]: Workspace authorization, scan results, and the policy-gated scan service
[OUTPUT]: exports FastAPI router with /live/deep-scan, /live/deep-scan/{ip}, /live/deep-scan-range, /live/deep-scan/{asset_id}
[POS]: Separates workspace scan history from consented developer scan requests.
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from fastapi import APIRouter, Depends, Body
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.core.errors import DomainError
from app.db import get_db
from app.models import Asset

router = APIRouter()


@router.post("/live/deep-scan")
def deep_scan_body(body: dict, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Deep scan a single IP — real nmap + CVE lookup."""
    from app.services.deepscan import service as deepscan
    ip = body.get("ip", "")
    if body.get("consent") is not True:
        raise DomainError("Consent required for deep scan", code="consent_required", status=403)
    result = deepscan.deep_scan(db, org.id, ip, True)
    return result.model_dump() if hasattr(result, "model_dump") else result


@router.post("/live/deep-scan/{ip}")
def deep_scan(ip: str, consent: bool = Body(False), org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Deep scan a single IP — real nmap + CVE lookup."""
    from app.services.deepscan import service as deepscan
    if not consent:
        raise DomainError("Consent required for deep scan", code="consent_required", status=403)
    result = deepscan.deep_scan(db, org.id, ip, True)
    return result.model_dump() if hasattr(result, "model_dump") else result


@router.post("/live/deep-scan-range")
def deep_scan_range(body: dict, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Deep scan a CIDR range — scans each live IP in the subnet."""
    from app.services.deepscan import service as deepscan
    cidr = body.get("cidr", "")
    if body.get("consent") is not True:
        raise DomainError("Consent required for deep scan", code="consent_required", status=403)
    result = deepscan.deep_scan_range(db, org.id, cidr, True)
    return result.model_dump() if hasattr(result, "model_dump") else result


@router.get("/live/deep-scan/{asset_id}")
def deep_scan_last(asset_id: str, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Get the most recent deep scan result for an asset IP."""
    from app.models import DeepScan
    asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.org_id == org.id))
    if not asset:
        return None
    row = db.scalar(
        select(DeepScan).where(
            DeepScan.org_id == org.id,
            DeepScan.target_ip == asset.ip,
            DeepScan.status == "completed",
        ).order_by(DeepScan.created_at.desc())
    )
    if not row:
        return None
    return row.result_json
