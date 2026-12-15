"""DrishtiNet v1.0 — Real Connected Topology Graph Router."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.db import get_db
from app.schemas.graph import GraphResponse
from app.services.graph_layout import compute_positions, graph_response, load_graph_snapshot

router = APIRouter()


@router.get("/graph", response_model=GraphResponse)
def get_graph(
    focus: str | None = Query(default=None),
    org=Depends(get_current_org),
    db: Session = Depends(get_db),
) -> GraphResponse:
    snapshot = load_graph_snapshot(db, org.id)
    positions = compute_positions(snapshot.engine)
    return graph_response(snapshot, positions, focus)
