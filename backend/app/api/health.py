"""DrishtiNet v1.0 — health router."""
from fastapi import APIRouter
from sqlalchemy import text

from app import db
from app.core import errors

router = APIRouter()


@router.get("/health")
def health():
    try:
        with db.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        return errors.envelope("unavailable", "Database unavailable", status=503)
    return {"status": "ok", "service": "drishtinet", "version": "1.0.0"}
