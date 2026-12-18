"""DrishtiNet v1.0 — JWT + bcrypt helpers."""
from __future__ import annotations

import hashlib
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt
import jwt
from pydantic import BaseModel

from app.config import get_settings


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def hash_agent_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def normalize_email(email: str) -> str:
    return email.strip().lower()


class TokenPayload(BaseModel):
    sub: str
    type: str = "access"
    exp: float
    iat: float
    org_id: str | None = None
    role: str = "analyst"
    token_version: int = 0


def make_token(sub: str, org_id: str, role: str, token_version: int = 0, minutes: int | None = None) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    ttl_minutes = settings.jwt_access_minutes if minutes is None else minutes
    payload = TokenPayload(
        sub=sub, type="access", iat=now.timestamp(),
        exp=(now + timedelta(minutes=ttl_minutes)).timestamp(),
        org_id=org_id, role=role, token_version=token_version,
    )
    return jwt.encode(payload.model_dump(), settings.jwt_secret, algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        settings = get_settings()
        claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
        # Local sessions have no audience or external access token to verify against.
        if "aud" in claims or "at_hash" in claims:
            return None
        return claims
    except Exception:
        return None


def make_refresh_token(sub: str, days: int | None = None, token_version: int = 0) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    ttl_days = settings.jwt_refresh_days if days is None else days
    payload = {
        "sub": sub,
        "type": "refresh",
        "token_version": token_version,
        "iat": now.timestamp(),
        "exp": (now + timedelta(days=ttl_days)).timestamp(),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
