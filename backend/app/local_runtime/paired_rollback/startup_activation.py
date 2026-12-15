"""
[INPUT]: Uses the inherited backup key, completed replay binding, and private SQLite validators.
[OUTPUT]: Frames and authenticates activation tickets and opens their targets under the writer lease.
[POS]: Connects private replay completion to paired engine readiness on the same target and database.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hmac
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from time import monotonic
from typing import BinaryIO, Iterator

from ..backup_crypto import _KEY_BYTES, _MAX_PLAINTEXT_BYTES, BackupCryptoError, _read_exact
from ..identity import LocalPrincipal, PrincipalError
from ..migrations import CURRENT_SCHEMA_VERSION, MINIMUM_READABLE_DESKTOP_SCHEMA, MigrationError
from ..paths import WorkspacePathError, WorkspacePaths, _private_directory, _private_file_exists
from ..recovery_open import RecoveryOpenError, _require_clean_database
from ..snapshots import _DEADLINE_SECONDS, SnapshotError, _fingerprint
from ..storage_quota import StorageQuotaError
from ..workspace import OpenWorkspace
from .manifest import (
    PairedInstaller, _fields, _installer, _matching_text, _positive_integer, _reject_constant,
    _scope, _SHA256, _text, _unique_fields, _version,
)
from .publication import _has_exact_name, _require_named_directory
from .recovery_binding import _MAX_FILE_ID, PairedRecoveryIdentity, _read_binding, _require_writer
from .recovery_target import _TARGETS, PairedRecoveryTarget
from .snapshot import PairedSnapshotError, _hash_sqlite, _validate_sqlite

_CDHASH = re.compile(r"[0-9a-f]{40}")
_MAC_DOMAIN = b"drishtinet-paired-activation-v1\x00"
_MAX_TICKET_BYTES = 4096
_MAX_REQUEST_BYTES = 8192
_INVALID = "paired_recovery_activation_invalid"


@dataclass(frozen=True, slots=True, repr=False)
class _ActivationClaims:
    version: int
    set_id: str
    manifest_sha256: str
    scope: LocalPrincipal
    installer: PairedInstaller
    schema_version: int
    cdhash: str
    target_root: str
    target_device: int
    target_inode: int
    database_device: int
    database_inode: int
    database_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class PairedRecoveryActivation:
    claims: _ActivationClaims
    trial: bool


def _claims_mac(claims: dict[str, object], key: bytes | bytearray) -> str:
    message = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hmac.new(key, _MAC_DOMAIN + message, "sha256").hexdigest()


def _target_path(value: object, set_id: str) -> Path:
    text = _text(value)
    path = Path(text)
    if (
        path.anchor != "/" or str(path) != text or ".." in path.parts or "\x00" in text
        or path.name != set_id or path.parent.name != _TARGETS
    ):
        raise RecoveryOpenError(_INVALID)
    return path


def _device_id(value: object) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_FILE_ID:
        raise RecoveryOpenError(_INVALID)
    return value


def read_paired_recovery_activation(source: BinaryIO) -> PairedRecoveryActivation:
    """Authenticate the bounded request prefix before the caller reads the broker bootstrap."""
    key = bytearray()
    try:
        key.extend(_read_exact(source, _KEY_BYTES))
        size = _positive_integer(int.from_bytes(_read_exact(source, 4), "big"), _MAX_REQUEST_BYTES)
        request = _fields(json.loads(
            _read_exact(source, size).decode("utf-8"),
            object_pairs_hook=_unique_fields, parse_constant=_reject_constant,
        ), "ticket", "trial")
        trial = request["trial"]
        if type(trial) is not bool:
            raise RecoveryOpenError(_INVALID)
        ticket = _fields(request["ticket"], "claims", "mac")
        claims = _fields(ticket["claims"], *(field.name for field in fields(_ActivationClaims)))
        mac = _matching_text(ticket["mac"], _SHA256)
        if not hmac.compare_digest(mac, _claims_mac(claims, key)):
            raise RecoveryOpenError(_INVALID)

        version = _version(claims["version"])
        identity = PairedRecoveryIdentity(
            _text(claims["set_id"]), _matching_text(claims["manifest_sha256"], _SHA256), _scope(claims["scope"]),
        )
        schema = _positive_integer(claims["schema_version"], CURRENT_SCHEMA_VERSION)
        if schema < 2:
            raise RecoveryOpenError(_INVALID)
        return PairedRecoveryActivation(_ActivationClaims(
            version=version, set_id=identity.set_id, manifest_sha256=identity.manifest_sha256, scope=identity.principal,
            installer=_installer(claims["installer"]), schema_version=schema,
            cdhash=_matching_text(claims["cdhash"], _CDHASH),
            target_root=str(_target_path(claims["target_root"], identity.set_id)),
            target_device=_device_id(claims["target_device"]),
            target_inode=_positive_integer(claims["target_inode"], _MAX_FILE_ID),
            database_device=_device_id(claims["database_device"]),
            database_inode=_positive_integer(claims["database_inode"], _MAX_FILE_ID),
            database_sha256=_matching_text(claims["database_sha256"], _SHA256),
        ), trial=trial)
    except (BackupCryptoError, PrincipalError, ValueError, RecursionError):
        raise RecoveryOpenError(_INVALID) from None
    finally:
        key[:] = bytes(len(key))


def _target_evidence(
    paths: WorkspacePaths, identity: PairedRecoveryIdentity, schema: int, writer_lease: BinaryIO,
    *, hash_database: bool, claims: _ActivationClaims | None = None,
) -> tuple[os.stat_result, os.stat_result, str]:
    root = _target_path(str(paths.root), identity.set_id)
    deadline = monotonic() + _DEADLINE_SECONDS
    try:
        with (
            _private_directory(root.parent.parent) as source_fd,
            _private_directory(_TARGETS, parent_fd=source_fd) as recoveries_fd,
            _private_directory(identity.set_id, parent_fd=recoveries_fd) as root_fd,
            _private_directory(paths.workspace_dir.name, parent_fd=root_fd) as workspace_fd,
        ):
            target = os.fstat(root_fd)
            if not (
                _has_exact_name(source_fd, _TARGETS) and _has_exact_name(recoveries_fd, identity.set_id)
                and target.st_dev == os.fstat(workspace_fd).st_dev == os.fstat(recoveries_fd).st_dev
                == os.fstat(source_fd).st_dev
            ):
                raise RecoveryOpenError(_INVALID)
            _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
            if _read_binding(workspace_fd, target, identity) != "complete":
                raise RecoveryOpenError(_INVALID)

            name = paths.database.name
            _require_clean_database(name, workspace_fd)
            database = os.stat(name, dir_fd=workspace_fd, follow_symlinks=False)
            if claims is not None and (
                (target.st_dev, target.st_ino, database.st_dev, database.st_ino)
                != (claims.target_device, claims.target_inode, claims.database_device, claims.database_inode)
            ):
                raise RecoveryOpenError(_INVALID)
            if not 0 < database.st_size <= _MAX_PLAINTEXT_BYTES:
                raise RecoveryOpenError(_INVALID)
            if _validate_sqlite(paths.database, database.st_size, deadline) != (schema, identity.principal):
                raise RecoveryOpenError(_INVALID)

            digest = ""
            if hash_database:
                digest, size = _hash_sqlite(paths.database, deadline)
                if size != database.st_size or (claims is not None and digest != claims.database_sha256):
                    raise RecoveryOpenError(_INVALID)
            _require_clean_database(name, workspace_fd)
            if _fingerprint(paths.database.lstat()) != _fingerprint(database):
                raise RecoveryOpenError(_INVALID)
            _require_named_directory(source_fd, _TARGETS, recoveries_fd)
            _require_named_directory(recoveries_fd, identity.set_id, root_fd)
            _require_named_directory(root_fd, paths.workspace_dir.name, workspace_fd)
            return target, database, digest
    except (
        MigrationError, OSError, PairedSnapshotError, PrincipalError, RecoveryOpenError, SnapshotError,
        StorageQuotaError, ValueError, WorkspacePathError, sqlite3.Error,
    ):
        raise RecoveryOpenError(_INVALID) from None


def frame_activation_ticket(
    target: PairedRecoveryTarget, writer_lease: BinaryIO, *, key: bytes | bytearray,
    installer: PairedInstaller, schema: int, cdhash: str,
) -> bytes:
    root, database, digest = _target_evidence(target.paths, target.identity, schema, writer_lease, hash_database=True)
    claims = asdict(_ActivationClaims(
        version=1, set_id=target.identity.set_id, manifest_sha256=target.identity.manifest_sha256,
        scope=target.identity.principal, installer=installer, schema_version=schema, cdhash=cdhash,
        target_root=str(target.paths.root), target_device=root.st_dev, target_inode=root.st_ino,
        database_device=database.st_dev, database_inode=database.st_ino, database_sha256=digest,
    ))
    payload = json.dumps({"claims": claims, "mac": _claims_mac(claims, key)}, separators=(",", ":")).encode("utf-8")
    size = _positive_integer(len(payload), _MAX_TICKET_BYTES)
    return size.to_bytes(4, "big") + payload


@contextmanager
def open_paired_recovery_workspace(
    root: str | Path, activation: PairedRecoveryActivation,
) -> Iterator[tuple[WorkspacePaths, OpenWorkspace, BinaryIO]]:
    claims = activation.claims
    if (
        os.fspath(root) != claims.target_root
        or not MINIMUM_READABLE_DESKTOP_SCHEMA <= claims.schema_version <= CURRENT_SCHEMA_VERSION
    ):
        raise RecoveryOpenError(_INVALID)
    paths = WorkspacePaths.from_root(root)
    identity = PairedRecoveryIdentity(claims.set_id, claims.manifest_sha256, claims.scope)
    with paths._open_workspace() as workspace_fd:
        if not _private_file_exists(paths.writer_lock.name, workspace_fd):
            raise RecoveryOpenError(_INVALID)
    with paths.acquire_writer() as lease:
        _target_evidence(paths, identity, claims.schema_version, lease, hash_database=activation.trial, claims=claims)
        yield paths, OpenWorkspace(claims.scope, claims.schema_version), lease
