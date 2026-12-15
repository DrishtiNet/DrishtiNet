"""DrishtiNet v1.0 — error envelope + handlers."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


class DomainError(Exception):
    def __init__(self, message: str, code: str = "domain_error", status: int = 400, detail: object = None):
        self.message = message
        self.code = code
        self.status = status
        self.detail = detail


class UnauthorizedError(DomainError):
    def __init__(self, message: str = "Unauthorized"):
        super().__init__(message, code="unauthorized", status=401)


class ForbiddenError(DomainError):
    def __init__(self, message: str = "Forbidden"):
        super().__init__(message, code="forbidden", status=403)


class NotFoundError(DomainError):
    def __init__(self, message: str = "Not found"):
        super().__init__(message, code="not_found", status=404)


class ConflictError(DomainError):
    def __init__(self, message: str = "Conflict", code: str = "conflict", detail: object = None):
        super().__init__(message, code=code, status=409, detail=detail)


class RateLimitedError(DomainError):
    def __init__(self, message: str = "Rate limited"):
        super().__init__(message, code="rate_limited", status=429)


def envelope(code: str, message: str, status: int | None = None) -> dict | JSONResponse:
    body = {"error": {"code": code, "message": message}}
    if status is None:
        return body
    return JSONResponse(status_code=status, content=body)


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(DomainError)
    async def domain_handler(request: Request, exc: DomainError):
        return JSONResponse(
            status_code=exc.status,
            content=envelope(exc.code, exc.message),
        )

    @app.exception_handler(ValueError)
    async def value_handler(request: Request, exc: ValueError):
        return JSONResponse(
            status_code=400,
            content=envelope("validation_error", str(exc)),
        )

    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc):
        return JSONResponse(
            status_code=404,
            content=envelope("not_found", "Resource not found"),
        )
