"""DrishtiNet v1.0 — report router."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.db import get_db

router = APIRouter()


@router.get("/report/cves")
def report_cves(org=Depends(get_current_org), db: Session = Depends(get_db)):
    from app.services import intel
    return intel.cve_report(db, org.id)


@router.get("/report/distribution")
def report_distribution(org=Depends(get_current_org), db: Session = Depends(get_db)):
    from app.services import intel
    return intel.distribution(db, org.id)



@router.get("/report/ml")
def report_ml(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Status of ML models in the engine."""
    from app.services.intel import ml_analysis
    try:
        result = ml_analysis(db, org.id)
        return result.model_dump()
    except Exception:
        return {"models": [], "available": False, "status": "not available"}


@router.get("/report/hardening")
def report_hardening(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Top assets that need hardening, based on real risk engine output."""
    from app.services.hardening import hardening_report
    items = hardening_report(db, org.id, limit=10)
    return [h.model_dump() for h in items]


@router.post("/report/summary")
def report_summary(org=Depends(get_current_org), db: Session = Depends(get_db)):
    from app.services.read_service import ReadService
    svc = ReadService(db)
    return svc.summary(org.id)
