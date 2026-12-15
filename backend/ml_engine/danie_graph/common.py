"""
[INPUT]: Caller-supplied identifiers, UTC timestamps, and finite numbers.
[OUTPUT]: Shared validators and a canonical SHA-256 digest.
[POS]: Keeps the DANIE graph, novelty, residual, and fusion contracts on one deterministic basis.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timedelta
from hashlib import sha256
from math import isfinite
from typing import TypeAlias

Json: TypeAlias = None | bool | int | float | str | list["Json"] | dict[str, "Json"]

LIMITS = (
    "no_attack_probability",
    "no_certified_detection",
    "no_agi",
)
_MAX_ID_LENGTH = 128
_UTC_OFFSET = timedelta(0)


def valid_id(value: object) -> bool:
    """Return whether `value` is a bounded identifier without whitespace."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= _MAX_ID_LENGTH
        and not any(character.isspace() for character in value)
    )


def require_id(value: object, label: str) -> str:
    if not valid_id(value):
        raise ValueError(f"{label} must be a bounded non-empty string")
    assert isinstance(value, str)
    return value


def utc_datetime(value: object) -> datetime | None:
    """Return a UTC timestamp, or None when the value is missing or zoned differently."""
    if isinstance(value, datetime) and value.utcoffset() == _UTC_OFFSET:
        return value
    return None


def require_utc(value: object, label: str) -> datetime:
    stamped = utc_datetime(value)
    if stamped is None:
        raise ValueError(f"{label} must be an explicit UTC timestamp")
    return stamped


def stamp(value: datetime) -> str:
    """Format a UTC timestamp without local conversion."""
    if value.utcoffset() != _UTC_OFFSET:
        raise ValueError("Only UTC timestamps can enter a snapshot digest")
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def finite_number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Expected a finite number")
    number = float(value)
    if not isfinite(number):
        raise ValueError("Expected a finite number")
    return number


def unit_interval(value: object) -> float:
    number = finite_number(value)
    if number < 0 or number > 1:
        raise ValueError("Expected a value in [0, 1]")
    return number


def canonical_digest(payload: Mapping[str, Json]) -> str:
    """Hash a JSON object whose key order cannot change the digest."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return sha256(encoded.encode("utf-8")).hexdigest()
