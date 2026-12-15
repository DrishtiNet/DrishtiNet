"""Organization routes.

[INPUT]: Authenticated organization and admin role from app.core.deps.
[OUTPUT]: Organization and member reads, sample refresh, network reset, and token rotation.
[POS]: Scopes each request to the caller's organization and delegates writes to accounts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_current_org, require_role
from app.db import get_db
from app.models import Organization
from app.schemas.auth import AgentTokenOut
from app.services import accounts

router = APIRouter()
_require_admin = require_role("admin")


@router.get("/org")
def get_org(org: Organization = Depends(get_current_org)):
    return {"id": org.id, "name": org.name, "slug": org.slug}


@router.get("/org/members")
def org_members(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    members = accounts.list_members(db, org.id)
    return [
        {"id": u.id, "email": u.email, "name": u.name, "role": u.role}
        for u in members
    ]


@router.post("/org/load-sample", dependencies=[Depends(_require_admin)])
def load_sample(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    accounts.load_sample_network(db, org)
    return {"id": org.id, "name": org.name, "slug": org.slug}


@router.post("/org/reset", dependencies=[Depends(_require_admin)])
def reset_org(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    """Clear the caller's org network data (assets, findings, paths, scans, etc.)."""
    accounts.reset_org_network(db, org)
    return {"message": "Reset complete"}


@router.post("/org/agent-token", response_model=AgentTokenOut, dependencies=[Depends(_require_admin)])
def rotate_agent_token(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    agent, token = accounts.rotate_agent_token(db, org)
    return AgentTokenOut(agent_key=agent.agent_key, token=token, org_slug=org.slug)
