"""Canonical JSON and digest helpers for adaptation artifacts.

[INPUT]: JSON-compatible objects and raw artifact bytes supplied by the caller.
[OUTPUT]: Stable UTF-8 bytes and a SHA-256 hex digest. Nonfinite numbers are rejected.
[POS]: Shared encoding for DANIE candidate bundles. It does not train or promote.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any


class CanonicalError(ValueError):
    """The artifact cannot be encoded. The message is a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _finite_number(value: object) -> bool:
    if type(value) is bool:
        return False
    if type(value) is int:
        return True
    if type(value) is float:
        return math.isfinite(value)
    return False


def _check(value: object) -> None:
    if value is None or type(value) is bool or type(value) is str:
        return
    if _finite_number(value):
        return
    if type(value) is list:
        for item in value:
            _check(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise CanonicalError("invalid_key")
            _check(item)
        return
    raise CanonicalError("nonfinite_or_unsupported")


def canonical_bytes(value: object) -> bytes:
    """Encode one object with sorted keys. The same object always yields the same bytes."""
    _check(value)
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError):
        raise CanonicalError("nonfinite_or_unsupported") from None
    return encoded.encode("utf-8")


def sha256_hex(raw: bytes) -> str:
    if type(raw) is not bytes:
        raise CanonicalError("invalid_bytes")
    return hashlib.sha256(raw).hexdigest()


def load_object(raw: bytes) -> dict[str, Any]:
    """Decode one canonical object and reject duplicate keys and nonfinite numbers."""
    if type(raw) is not bytes or len(raw) > 1024 * 1024:
        raise CanonicalError("invalid_bytes")

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        keys = [key for key, _ in items]
        if len(keys) != len(set(keys)):
            raise CanonicalError("duplicate_key")
        return dict(items)

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=lambda _token: math.nan)
    except CanonicalError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise CanonicalError("invalid_json") from None
    if type(value) is not dict:
        raise CanonicalError("invalid_object")
    _check(value)
    return value
