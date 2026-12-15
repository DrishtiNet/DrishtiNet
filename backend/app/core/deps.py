"""FastAPI dependencies and request intake.

[INPUT]: Uses bearer credentials, SQLAlchemy sessions, and ASGI request streams.
[OUTPUT]: Provides identity and rate-limit dependencies and BoundedBodyRoute.
[POS]: Authenticates users and agents and bounds bodies before endpoint parsing.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections import defaultdict
from dataclasses import dataclass
import time

from fastapi import Depends, Header, HTTPException, Request
from fastapi.routing import APIRoute
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartException
from starlette.types import Message

from app.core.errors import UnauthorizedError, ForbiddenError, RateLimitedError
from app.core.security import decode_token, hash_agent_token
from app.db import get_db
from app.models import Agent, Organization, User


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise UnauthorizedError("Missing bearer token")
    return authorization.split(" ", 1)[1].strip()


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    token = _bearer(authorization)
    payload = decode_token(token)
    if not payload or payload.get("type") != "access":
        raise UnauthorizedError("Invalid or expired token")
    user = db.get(User, payload.get("sub"))
    if user is None:
        raise UnauthorizedError("Unknown user")
    if payload.get("token_version", 0) != (user.token_version or 0):
        raise UnauthorizedError("Invalid or expired token")
    return user


def get_current_org(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Organization:
    org = db.get(Organization, user.org_id)
    if org is None:
        raise UnauthorizedError("Organization not found")
    return org


def require_role(*roles: str):
    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise ForbiddenError("Insufficient role")
        return user
    return checker


def get_current_agent(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Agent:
    token = _bearer(authorization)
    from sqlalchemy import select
    agent = db.scalars(
        select(Agent).where(
            Agent.token_hash == hash_agent_token(token), Agent.status == "active"
        )
    ).first()
    if agent is None:
        raise UnauthorizedError("Unknown or disabled agent")
    return agent


@dataclass
class _Bucket:
    tokens: float
    last: float


class TokenBucket:
    def __init__(self, rate_per_minute: float, burst: int):
        self.rate = rate_per_minute / 60.0
        self.burst = burst
        self.buckets: dict[str, _Bucket] = defaultdict(
            lambda: _Bucket(tokens=float(burst), last=time.monotonic())
        )

    def check(self, key: str) -> None:
        now = time.monotonic()
        b = self.buckets[key]
        b.tokens = min(self.burst, b.tokens + (now - b.last) * self.rate)
        b.last = now
        if b.tokens < 1:
            raise RateLimitedError("Too many requests — slow down")
        b.tokens -= 1


ingest_bucket = TokenBucket(rate_per_minute=60, burst=20)
ai_bucket = TokenBucket(rate_per_minute=20, burst=6)
auth_bucket = TokenBucket(rate_per_minute=60, burst=20)


MAX_BODY_BYTES = 4 * 1024 * 1024


class BoundedBodyRoute(APIRoute):
    max_body_bytes = MAX_BODY_BYTES

    def get_route_handler(self):
        handler = super().get_route_handler()
        max_body_bytes = self.max_body_bytes
        max_length_digits = str(max_body_bytes)
        oversized_detail = f"Payload too large (max {max_body_bytes} bytes)"

        async def bounded_handler(request: Request):
            lengths = request.headers.getlist("content-length")
            if lengths:
                length = lengths[0].strip(" \t")
                if len(lengths) != 1 or not length.isascii() or not length.isdecimal():
                    raise HTTPException(status_code=400, detail="Invalid Content-Length")
                digits = length.lstrip("0") or "0"
                if len(digits) > len(max_length_digits) or int(digits) > max_body_bytes:
                    raise HTTPException(status_code=413, detail=oversized_detail)

            received = 0
            body_error: HTTPException | None = None

            async def receive_body() -> Message:
                nonlocal received, body_error
                message = await request.receive()
                if message["type"] == "http.disconnect":
                    body_error = HTTPException(status_code=400, detail="Incomplete request body")
                elif message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > max_body_bytes:
                        body_error = HTTPException(status_code=413, detail=oversized_detail)
                if body_error is not None:
                    # Starlette closes partially parsed uploads on this exception.
                    raise MultiPartException(body_error.detail)
                return message

            try:
                return await handler(Request(request.scope, receive=receive_body))
            except StarletteHTTPException:
                if body_error is not None:
                    raise body_error from None
                raise

        return bounded_handler


def rate_limit_ingest(agent: Agent = Depends(get_current_agent)) -> Agent:
    ingest_bucket.check(agent.org_id)
    return agent


def rate_limit_ai(org: Organization = Depends(get_current_org)) -> Organization:
    ai_bucket.check(org.id)
    return org


def rate_limit_auth(request: Request) -> None:
    # No org yet on login/register/refresh; limit by client host like ingest limits by org.
    host = request.client.host if request.client else "unknown"
    auth_bucket.check(host)
