"""Edge agent ingestion endpoint.

[INPUT]: Uses the bounded route, authenticated agent, and ingest schemas.
[OUTPUT]: Registers POST /ingest with the 202 IngestResponse contract.
[POS]: Passes authenticated agent identity and validated telemetry to ingest_payload.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import BoundedBodyRoute, rate_limit_ingest
from app.db import get_db
from app.models import Agent
from app.schemas.ingest import IngestPayload, IngestResponse
from app.services.ingest import ingest_payload

router = APIRouter(route_class=BoundedBodyRoute)


@router.post(
    "/ingest",
    response_model=IngestResponse,
    status_code=202,
)
def ingest(
    payload: IngestPayload,
    agent: Agent = Depends(rate_limit_ingest),
    db: Session = Depends(get_db),
) -> dict:
    return ingest_payload(db, agent, payload)
