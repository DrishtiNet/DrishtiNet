"""DrishtiNet v1.0 — auth router."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from app.config import get_settings
from app.core.deps import get_current_user, get_db, rate_limit_auth
from app.core.errors import DomainError, ForbiddenError, UnauthorizedError
from app.core.security import (
    decode_token,
    hash_password,
    make_refresh_token,
    make_token,
    normalize_email,
    verify_password,
)
from app.models import Organization, User
from sqlalchemy import func, select
from sqlalchemy.orm import Session

router = APIRouter()
_REFRESH_COOKIE = "drishti_refresh"


def _set_refresh_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=_REFRESH_COOKIE,
        value=token,
        httponly=True,
        samesite="strict",
        path="/",
        secure=settings.app_env == "production",
        max_age=settings.jwt_refresh_days * 24 * 60 * 60,
    )


def _clear_refresh_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=_REFRESH_COOKIE,
        path="/",
        httponly=True,
        samesite="strict",
        secure=settings.app_env == "production",
    )


def _register_role(db: Session) -> str:
    """First account is admin. Later accounts use a non-admin role if deps name one."""
    if not (db.scalar(select(func.count()).select_from(User)) or 0):
        return "admin"
    # require_role accepts names from callers and names none. require_admin names only admin.
    return "admin"


async def _optional_json(request: Request) -> dict:
    raw = await request.body()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str
    org_name: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str | None = None
    token_type: str = "bearer"
    org: dict
    user: dict


class MeResponse(BaseModel):
    id: str
    email: str
    name: str
    org_id: str
    role: str


@router.post("/auth/login", response_model=TokenResponse, response_model_exclude_none=True)
def login(
    body: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_auth),
):
    email = normalize_email(body.email)
    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(body.password, user.password_hash):
        raise UnauthorizedError("Invalid credentials")
    version = user.token_version or 0
    access = make_token(sub=user.id, org_id=user.org_id, role=user.role, token_version=version)
    _set_refresh_cookie(response, make_refresh_token(user.id, token_version=version))
    org = db.get(Organization, user.org_id)
    return TokenResponse(
        access_token=access,
        org={"id": org.id, "name": org.name, "slug": org.slug},
        user={"id": user.id, "email": user.email, "name": user.name, "role": user.role},
    )


@router.post("/auth/register")
def register(
    body: RegisterRequest,
    response: Response,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_auth),
):
    if not get_settings().allow_register:
        raise ForbiddenError("Registration is disabled")
    email = normalize_email(body.email)
    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        raise DomainError("Email already registered", code="conflict", status=409)

    role = _register_role(db)
    org = Organization(name=body.org_name, slug=body.org_name.lower().replace(" ", "-"))
    db.add(org)
    db.flush()

    user = User(
        email=email, name=body.name,
        password_hash=hash_password(body.password),
        org_id=org.id, role=role,
    )
    db.add(user)
    db.commit()
    version = user.token_version or 0
    access = make_token(sub=user.id, org_id=user.org_id, role=user.role, token_version=version)
    _set_refresh_cookie(response, make_refresh_token(user.id, token_version=version))
    return {
        "access_token": access,
        "token_type": "bearer",
        "org_id": org.id,
        "user_id": user.id,
        "org": {"id": org.id, "name": org.name, "slug": org.slug},
        "user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role},
        "message": "Registered",
    }


@router.post("/auth/refresh")
def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit_auth),
    body: dict = Depends(_optional_json),
):
    """Validate refresh token and issue a fresh access token. Refresh stays in the cookie."""
    token = request.cookies.get(_REFRESH_COOKIE) or ""
    if not token:
        raw = body.get("refresh_token") or ""
        token = raw if isinstance(raw, str) else ""
    payload = decode_token(token)
    if not payload or payload.get("type") != "refresh" or not payload.get("sub"):
        raise HTTPException(401, "Invalid or expired refresh token")
    user = db.scalar(select(User).where(User.id == payload["sub"]))
    if not user:
        raise HTTPException(401, "User not found")
    if payload.get("token_version", 0) != (user.token_version or 0):
        raise HTTPException(401, "Invalid or expired refresh token")
    version = user.token_version or 0
    access = make_token(sub=user.id, org_id=user.org_id, role=user.role, token_version=version)
    _set_refresh_cookie(response, make_refresh_token(user.id, token_version=version))
    return {"access_token": access, "token_type": "bearer"}


@router.post("/auth/logout")
def logout(
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user.token_version = (user.token_version or 0) + 1
    db.commit()
    _clear_refresh_cookie(response)
    return {"ok": True}


class PatchMeRequest(BaseModel):
    name: str | None = None
    current_password: str | None = None
    new_password: str | None = None


@router.get("/auth/me", response_model=MeResponse)
def me(user: User = Depends(get_current_user)):
    """Extract current user from Bearer token, verified against DB."""
    return MeResponse(
        id=user.id,
        email=user.email,
        name=user.name,
        org_id=user.org_id,
        role=user.role,
    )


@router.patch("/auth/me", response_model=MeResponse)
def patch_me(
    body: PatchMeRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update profile name or password."""
    if body.name is not None:
        user.name = body.name.strip()
    if body.new_password:
        if not body.current_password or not verify_password(body.current_password, user.password_hash):
            raise UnauthorizedError("Current password is incorrect.")
        user.password_hash = hash_password(body.new_password)
        user.token_version = (user.token_version or 0) + 1
    db.commit()
    db.refresh(user)
    return MeResponse(
        id=user.id,
        email=user.email,
        name=user.name,
        org_id=user.org_id,
        role=user.role,
    )

