"""
[INPUT]: Uses the ordinary encrypted backup stream, its key, and a trusted private staging directory.
[OUTPUT]: Provides open_paired_snapshot, PairedSnapshot, and PairedSnapshotError.
[POS]: Binds the exact archive and SQLite bytes to a verified local principal for paired rollback.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic
from typing import BinaryIO, Iterator, cast

from ..backup_archive import BackupArchiveError, _archive_stage
from ..backup_crypto import (
    _CHUNK_BYTES,
    _MAX_PLAINTEXT_BYTES,
    BackupCryptoError,
    _read,
    decrypt_backup,
)
from ..identity import LocalPrincipal, PrincipalError, load_principal
from ..migrations import MigrationError, schema_version
from ..paths import WorkspacePathError, _private_directory
from ..recovery_open import RecoveryOpenError, _require_clean_database
from ..snapshots import _DEADLINE_SECONDS, SnapshotError, _has_companions, _time_limit
from ..storage_quota import (
    DEFAULT_WORKSPACE_LIMIT_BYTES,
    StorageQuotaError,
    read_storage_policy,
    require_free_space,
)


class PairedSnapshotError(Exception):
    """Redacted staging failure with a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class PairedSnapshot:
    archive_sha256: str
    archive_byte_count: int
    sqlite_sha256: str
    sqlite_byte_count: int
    schema_version: int
    principal: LocalPrincipal
    database: Path


class _ArchiveReader:
    def __init__(self, source: BinaryIO, deadline: float) -> None:
        self._source = source
        self._deadline = deadline
        self.digest = hashlib.sha256()
        self.byte_count = 0

    def read(self, size: int) -> bytes:
        _time_limit(self._deadline)
        chunk = _read(self._source, size)
        _time_limit(self._deadline)
        self.digest.update(chunk)
        self.byte_count += len(chunk)
        return chunk


def _hash_sqlite(database: Path, deadline: float) -> tuple[str, int]:
    digest = hashlib.sha256()
    byte_count = 0
    with database.open("rb") as plaintext:
        while chunk := plaintext.read(_CHUNK_BYTES):
            _time_limit(deadline)
            byte_count += len(chunk)
            if byte_count > _MAX_PLAINTEXT_BYTES:
                raise PairedSnapshotError("backup_too_large")
            digest.update(chunk)
    return digest.hexdigest(), byte_count


def _validate_sqlite(database: Path, byte_count: int, deadline: float) -> tuple[int, LocalPrincipal]:
    _time_limit(deadline)
    uri = f"{database.as_uri()}?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=0.1, isolation_level=None)) as connection:
        connection.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        connection.execute("PRAGMA trusted_schema = OFF")
        page_size, = connection.execute("PRAGMA main.page_size").fetchone()
        page_count, = connection.execute("PRAGMA main.page_count").fetchone()
        if page_size * page_count != byte_count:
            raise PairedSnapshotError("paired_snapshot_invalid")

        version = schema_version(connection)
        if version < 2:
            raise PairedSnapshotError("paired_snapshot_invalid")
        principal = load_principal(connection)
        limit = DEFAULT_WORKSPACE_LIMIT_BYTES
        if version >= 4:
            _, limit = read_storage_policy(connection)
        if type(limit) is not int or not 0 < limit <= _MAX_PLAINTEXT_BYTES:
            raise StorageQuotaError("workspace_storage_unavailable")
        if byte_count > limit:
            raise StorageQuotaError("workspace_storage_pressure")
        require_free_space(database.parent, page_size)

    _time_limit(deadline)
    if _has_companions(database):
        raise PairedSnapshotError("paired_snapshot_invalid")
    return version, principal


def _stage_snapshot(source: BinaryIO, stage: Path, key: bytes, deadline: float) -> PairedSnapshot:
    archive = _ArchiveReader(source, deadline)
    with NamedTemporaryFile(dir=stage, suffix=".sqlite3", delete=False) as plaintext:
        database = Path(plaintext.name)
        # The codec only calls read on its input stream.
        decrypt_backup(
            cast(BinaryIO, archive), plaintext, key,
            before_write=lambda size: require_free_space(stage, max(1, size)),
        )

    with _private_directory(stage) as directory:
        _require_clean_database(database.name, directory)
    sqlite_sha256, sqlite_byte_count = _hash_sqlite(database, deadline)
    version, principal = _validate_sqlite(database, sqlite_byte_count, deadline)
    return PairedSnapshot(
        archive_sha256=archive.digest.hexdigest(),
        archive_byte_count=archive.byte_count,
        sqlite_sha256=sqlite_sha256,
        sqlite_byte_count=sqlite_byte_count,
        schema_version=version,
        principal=principal,
        database=database,
    )


@contextmanager
def open_paired_snapshot(source: BinaryIO, staging_directory: Path, key: bytes) -> Iterator[PairedSnapshot]:
    """Yield an authenticated, validated SQLite file for the lifetime of its private stage."""
    deadline = monotonic() + _DEADLINE_SECONDS
    stage = ExitStack()
    try:
        try:
            directory = stage.enter_context(_archive_stage(staging_directory))
            snapshot = _stage_snapshot(source, directory, key, deadline)
        except (BackupArchiveError, BackupCryptoError, SnapshotError, StorageQuotaError, WorkspacePathError) as error:
            raise PairedSnapshotError(error.code) from None
        except (MigrationError, PrincipalError, RecoveryOpenError, sqlite3.Error):
            code = "snapshot_busy" if monotonic() >= deadline else "paired_snapshot_invalid"
            raise PairedSnapshotError(code) from None
        except OSError:
            raise PairedSnapshotError(BackupArchiveError.code) from None
        yield snapshot
    finally:
        try:
            stage.close()
        except BackupArchiveError as error:
            raise PairedSnapshotError(error.code) from None
