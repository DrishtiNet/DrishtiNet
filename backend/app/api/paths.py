"""
[INPUT]: depends on the authenticated organization, SQLAlchemy, and graph read and recompute services
[OUTPUT]: exposes ranked paths, path details, asset-scoped path summaries, blast radius, and recomputation
[POS]: legacy graph router that scopes path and asset reads to the caller's organization
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.core.errors import NotFoundError
from app.db import get_db
from app.models import Asset, Organization
from app.schemas.graph import BlastRadiusOut, PathDetail, PathSummary
from app.services.read_service import blast_radius_response, get_path_detail, list_paths

router = APIRouter()


@router.get("/paths", response_model=list[PathSummary])
def get_paths(
    k: int = Query(default=25, ge=1, le=100),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
) -> list[PathSummary]:
    """Return ranked attack paths."""
    return list_paths(db, org.id, k)


@router.get("/paths/{path_id}", response_model=PathDetail)
def get_path(
    path_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
) -> PathDetail:
    """Return attack path details with hop-by-hop steps."""
    detail = get_path_detail(db, org.id, path_id)
    if detail is None:
        raise NotFoundError("Attack path not found")
    return detail


@router.get("/assets/{asset_id}/blast-radius", response_model=BlastRadiusOut)
def get_blast_radius(
    asset_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
) -> BlastRadiusOut:
    """Return blast radius for a given asset."""
    out = blast_radius_response(db, org.id, asset_id)
    if out is None:
        raise NotFoundError("Asset not found")
    return out


@router.get("/attack-paths")
def legacy_list_paths(limit: int = 20, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Return attack paths as labeled source→target sequences with risk."""
    return list_paths(db, org.id, limit)


@router.get("/attack-paths/{asset_id}")
def paths_for(
    asset_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
) -> list[PathSummary]:
    """Return paths targeting an asset in the caller's organization."""
    owned_asset_id = db.scalar(select(Asset.id).where(Asset.org_id == org.id, Asset.id == asset_id))
    if owned_asset_id is None:
        raise NotFoundError("Asset not found")
    return list_paths(db, org.id, 20, target_asset_id=owned_asset_id)


@router.post("/attack-paths/recompute")
def recompute_paths(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Trigger recompute of attack paths using the risk engine."""
    from app.services.recompute import recompute_org
    stats = recompute_org(db, org.id)
    db.commit()
    return {"status": "ok", **stats}

