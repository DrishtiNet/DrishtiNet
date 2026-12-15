"""
[INPUT]: Uses caller-authenticated UTF-8 manifest bytes and the local identity, schema, telemetry, and pack contracts.
[OUTPUT]: Provides decode_paired_manifest, PairedManifest, and redacted PairedManifestError codes.
[POS]: Validates V1 bindings and V2 pack revision history for comparison with independently verified artifacts and scope.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Literal, NoReturn, cast
from unicodedata import category
from uuid import UUID

from ..backup_crypto import _HEADER as _BACKUP_HEADER, _MAX_PLAINTEXT_BYTES, _TAG_BYTES
from ..identity import LocalPrincipal, PrincipalError
from ..intel_pack_status import _IDENTIFIER as _PACK_IDENTIFIER
from ..migrations import CURRENT_SCHEMA_VERSION

MAX_PAIRED_MANIFEST_BYTES = 128 * 1024
_MAX_I64 = (1 << 63) - 1
_MAX_SPOOL_RECORDS = 256
_MAX_SPOOL_RECORD_BYTES = 8 * 1024
_MAX_SPOOL_BYTES = 2 * 1024**2
_MAX_SIGNED_PACK_BYTES = 16 * 1024**2
_ARCHIVE_OVERHEAD = _BACKUP_HEADER.size + _TAG_BYTES
_MAX_ARCHIVE_BYTES = _MAX_PLAINTEXT_BYTES + _ARCHIVE_OVERHEAD
_SESSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SHA256 = re.compile(r"[0-9a-f]{64}")

_SpoolState = Literal["empty", "pending"]
_PackRole = Literal["active", "prior"]
_ErrorCode = Literal[
    "paired_manifest_too_large",
    "paired_manifest_invalid_json",
    "paired_manifest_duplicate_key",
    "paired_manifest_unsupported_version",
    "paired_manifest_invalid_payload",
]


class PairedManifestError(ValueError):
    """A manifest rejection whose message and code contain no input values."""

    def __init__(self, code: _ErrorCode) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class PairedArchive:
    byte_count: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PairedSQLite:
    byte_count: int
    sha256: str
    schema_version: int


@dataclass(frozen=True, slots=True)
class PairedInstaller:
    release_id: str
    byte_count: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PairedSpoolRecord:
    session_id: str
    sequence: int
    byte_count: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PairedSpool:
    format_version: Literal[1]
    state: _SpoolState
    records: tuple[PairedSpoolRecord, ...]


@dataclass(frozen=True, slots=True)
class PairedPack:
    role: _PackRole
    pack_id: str
    revision: int
    signing_key_id: str
    byte_count: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PairedManifest:
    version: Literal[1, 2]
    set_id: str
    scope: LocalPrincipal
    archive: PairedArchive
    sqlite: PairedSQLite
    installer: PairedInstaller
    spool: PairedSpool
    packs: tuple[PairedPack, ...]
    pack_highest_revision: int | None = None


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise PairedManifestError("paired_manifest_duplicate_key")
    return fields


def _reject_constant(_: str) -> NoReturn:
    raise PairedManifestError("paired_manifest_invalid_json")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise PairedManifestError("paired_manifest_invalid_json")
    return number


def _fields(value: object, *names: str) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != set(names):
        raise PairedManifestError("paired_manifest_invalid_payload")
    return value


def _positive_integer(value: object, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise PairedManifestError("paired_manifest_invalid_payload")
    return value


def _version(value: object) -> Literal[1]:
    if type(value) is not int:
        raise PairedManifestError("paired_manifest_invalid_payload")
    if value != 1:
        raise PairedManifestError("paired_manifest_unsupported_version")
    return 1


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise PairedManifestError("paired_manifest_invalid_payload")
    return value


def _matching_text(value: object, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise PairedManifestError("paired_manifest_invalid_payload")
    return value


def _scope(value: object) -> LocalPrincipal:
    fields = _fields(value, "workspace_id", "organization_id", "installation_id")
    return LocalPrincipal(
        workspace_id=_text(fields["workspace_id"]),
        organization_id=_text(fields["organization_id"]),
        installation_id=_text(fields["installation_id"]),
    )


def _installer(value: object) -> PairedInstaller:
    fields = _fields(value, "release_id", "byte_count", "sha256")
    release_id = _text(fields["release_id"])
    if not release_id.strip() or any(category(char) in ("Cc", "Cs") for char in release_id):
        raise PairedManifestError("paired_manifest_invalid_payload")
    return PairedInstaller(
        release_id=release_id,
        byte_count=_positive_integer(fields["byte_count"], _MAX_I64),
        sha256=_matching_text(fields["sha256"], _SHA256),
    )


def _spool(value: object) -> PairedSpool:
    fields = _fields(value, "format_version", "state", "records")
    version = _version(fields["format_version"])
    state = fields["state"]
    entries = fields["records"]
    if state != "empty" and state != "pending":
        raise PairedManifestError("paired_manifest_invalid_payload")
    if not isinstance(entries, list) or len(entries) > _MAX_SPOOL_RECORDS:
        raise PairedManifestError("paired_manifest_invalid_payload")
    if bool(entries) != (state == "pending"):
        raise PairedManifestError("paired_manifest_invalid_payload")

    records = []
    previous = None
    total_bytes = 0
    for entry in entries:
        fields = _fields(entry, "session_id", "sequence", "byte_count", "sha256")
        session_id = _matching_text(fields["session_id"], _SESSION_ID)
        sequence = _positive_integer(fields["sequence"], _MAX_I64)
        byte_count = _positive_integer(fields["byte_count"], _MAX_SPOOL_RECORD_BYTES)
        # Lowercase ASCII session IDs have the same string and UTF-8 byte order.
        identity = (session_id, sequence)
        total_bytes += byte_count
        if (previous is not None and identity <= previous) or total_bytes > _MAX_SPOOL_BYTES:
            raise PairedManifestError("paired_manifest_invalid_payload")
        previous = identity
        records.append(PairedSpoolRecord(
            session_id=session_id,
            sequence=sequence,
            byte_count=byte_count,
            sha256=_matching_text(fields["sha256"], _SHA256),
        ))
    return PairedSpool(version, cast(_SpoolState, state), tuple(records))


def _packs(value: object) -> tuple[PairedPack, ...]:
    if not isinstance(value, list) or len(value) > 2:
        raise PairedManifestError("paired_manifest_invalid_payload")
    packs = []
    roles = set()
    for entry in value:
        fields = _fields(entry, "role", "pack_id", "revision", "signing_key_id", "byte_count", "sha256")
        role = fields["role"]
        if role != "active" and role != "prior":
            raise PairedManifestError("paired_manifest_invalid_payload")
        if role in roles:
            raise PairedManifestError("paired_manifest_invalid_payload")
        roles.add(role)
        packs.append(PairedPack(
            role=cast(_PackRole, role),
            pack_id=_matching_text(fields["pack_id"], _PACK_IDENTIFIER),
            revision=_positive_integer(fields["revision"], _MAX_I64),
            signing_key_id=_matching_text(fields["signing_key_id"], _PACK_IDENTIFIER),
            byte_count=_positive_integer(fields["byte_count"], _MAX_SIGNED_PACK_BYTES),
            sha256=_matching_text(fields["sha256"], _SHA256),
        ))
    return tuple(packs)


def _pack_history(value: object, packs: tuple[PairedPack, ...]) -> int | None:
    if not packs and value is None:
        return None
    highest = _positive_integer(value, _MAX_I64)
    active = next((pack for pack in packs if pack.role == "active"), None)
    prior = next((pack for pack in packs if pack.role == "prior"), None)
    if active is None or highest < active.revision:
        raise PairedManifestError("paired_manifest_invalid_payload")
    if prior is not None and (
        highest != active.revision or prior.revision >= active.revision
        or prior.pack_id != active.pack_id or prior.sha256 == active.sha256
    ):
        raise PairedManifestError("paired_manifest_invalid_payload")
    return highest


def _manifest(value: object) -> PairedManifest:
    names = ("version", "set_id", "scope", "archive", "sqlite", "installer", "spool", "packs")
    version: Literal[1, 2]
    if isinstance(value, dict) and type(value.get("version")) is int and value["version"] == 2:
        fields = _fields(value, *names, "pack_highest_revision")
        version = 2
    else:
        fields = _fields(value, *names)
        version = _version(fields["version"])
    set_id = _text(fields["set_id"])
    parsed_id = UUID(set_id)
    if str(parsed_id) != set_id or parsed_id.version != 4:
        raise PairedManifestError("paired_manifest_invalid_payload")
    archive = _fields(fields["archive"], "byte_count", "sha256")
    sqlite = _fields(fields["sqlite"], "byte_count", "sha256", "schema_version")
    archive_bytes = _positive_integer(archive["byte_count"], _MAX_ARCHIVE_BYTES)
    sqlite_bytes = _positive_integer(sqlite["byte_count"], _MAX_PLAINTEXT_BYTES)
    schema_version = _positive_integer(sqlite["schema_version"], CURRENT_SCHEMA_VERSION)
    if archive_bytes != sqlite_bytes + _ARCHIVE_OVERHEAD or schema_version < 2:
        raise PairedManifestError("paired_manifest_invalid_payload")
    packs = _packs(fields["packs"])
    return PairedManifest(
        version=version,
        set_id=set_id,
        scope=_scope(fields["scope"]),
        archive=PairedArchive(
            byte_count=archive_bytes,
            sha256=_matching_text(archive["sha256"], _SHA256),
        ),
        sqlite=PairedSQLite(
            byte_count=sqlite_bytes,
            sha256=_matching_text(sqlite["sha256"], _SHA256),
            schema_version=schema_version,
        ),
        installer=_installer(fields["installer"]),
        spool=_spool(fields["spool"]),
        packs=packs,
        pack_highest_revision=_pack_history(fields["pack_highest_revision"], packs) if version == 2 else None,
    )


def decode_paired_manifest(raw: bytes) -> PairedManifest:
    """Decode exact manifest bytes after the caller authenticates them."""
    if not isinstance(raw, bytes):
        raise PairedManifestError("paired_manifest_invalid_payload")
    if len(raw) > MAX_PAIRED_MANIFEST_BYTES:
        raise PairedManifestError("paired_manifest_too_large")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_fields,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except PairedManifestError:
        raise
    except (ValueError, RecursionError):
        code: _ErrorCode = "paired_manifest_invalid_json"
    else:
        try:
            return _manifest(value)
        except PairedManifestError:
            raise
        except (PrincipalError, ValueError):
            code = "paired_manifest_invalid_payload"

    # The JSON and identity exceptions can retain input. Raise outside their handlers.
    raise PairedManifestError(code)
