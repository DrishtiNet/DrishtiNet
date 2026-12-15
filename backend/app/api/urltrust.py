"""DrishtiNet v1.0 — URL Trust analyzer."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.db import get_db

router = APIRouter()


@router.post("/analyze")
def analyze_url(body: dict, org=Depends(get_current_org), db: Session = Depends(get_db)):
    url = body.get("url", "")
    from app.services.urltrust import analyzer
    return analyzer.analyze(db, org.id, url)


@router.get("/history")
def url_history(org=Depends(get_current_org), db: Session = Depends(get_db)):
    from app.services.urltrust import analyzer
    return analyzer.history(db, org.id)

