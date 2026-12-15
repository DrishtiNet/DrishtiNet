"""
[INPUT]: Uses caller-verified pack metadata, rollback availability, and an explicit UTC clock.
[OUTPUT]: Defines IntelPackStatus and projects freshness and provenance for desktop reads.
[POS]: Converts active pack metadata to a JSON-safe status at the local runtime boundary.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Literal, TypedDict

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{0,8}[1-9])?Z")


class IntelPackStatus(TypedDict):
    status: Literal["missing", "fresh", "stale", "unavailable"]
    pack_id: str | None
    revision: int | None
    created_at: str | None
    expires_at: str | None
    signing_key_id: str | None
    advisory_count: int | None
    rollback_available: bool


def _utc_timestamp(value: object) -> str | None:
    if not isinstance(value, str) or not _UTC_TIMESTAMP.fullmatch(value):
        return None
    try:
        datetime.fromisoformat(value[:19])
    except ValueError:
        return None
    return value


def project_intel_pack_status(
    metadata: Mapping[str, object] | None,
    *,
    now: datetime,
    verified: bool = False,
    rollback_available: bool = False,
) -> IntelPackStatus:
    """Project public provenance after the caller verifies the active pack."""
    result: IntelPackStatus = {
        "status": "unavailable",
        "pack_id": None,
        "revision": None,
        "created_at": None,
        "expires_at": None,
        "signing_key_id": None,
        "advisory_count": None,
        "rollback_available": rollback_available is True,
    }
    if not isinstance(now, datetime) or now.utcoffset() != timedelta(0):
        return result
    if metadata is None:
        result["status"] = "missing"
        return result
    if verified is not True or not isinstance(metadata, Mapping):
        return result

    pack_id = metadata.get("pack_id")
    revision = metadata.get("revision")
    created_at = _utc_timestamp(metadata.get("created_at"))
    expires_at = _utc_timestamp(metadata.get("expires_at"))
    signing_key_id = metadata.get("signing_key_id")
    advisory_count = metadata.get("advisory_count")
    if (
        not isinstance(pack_id, str) or not _IDENTIFIER.fullmatch(pack_id)
        or type(revision) is not int or not 0 < revision < 1 << 63
        or created_at is None or expires_at is None
        or not isinstance(signing_key_id, str) or not _IDENTIFIER.fullmatch(signing_key_id)
        or type(advisory_count) is not int or not 0 <= advisory_count <= 50_000
    ):
        return result

    # Compare canonical UTC timestamps without the suffix to preserve nanosecond precision.
    now_utc = now.isoformat(timespec="microseconds")[:-6].rstrip("0").rstrip(".")
    created_utc = created_at[:-1]
    expires_utc = expires_at[:-1]
    if expires_utc <= created_utc or now_utc < created_utc:
        return result

    result.update(
        status="stale" if now_utc >= expires_utc else "fresh",
        pack_id=pack_id,
        revision=revision,
        created_at=created_at,
        expires_at=expires_at,
        signing_key_id=signing_key_id,
        advisory_count=advisory_count,
    )
    return result
