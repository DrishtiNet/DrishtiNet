"""
[INPUT]: Uses a previously activated recovery root under the caller's writer lease.
[OUTPUT]: Yields a validated private SQLite stage and fingerprints of the original pair.
[POS]: Runs SQLite rollback on the staged copy before the caller checks and publishes it.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import errno
import os
import sqlite3
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Iterator

from .identity import LocalPrincipal, PrincipalError, load_principal
from .migrations import CURRENT_SCHEMA_VERSION, MigrationError, schema_version
from .paths import WorkspacePathError, WorkspacePaths, _private_directory, _private_file_exists, _validate_private_file
from .snapshots import (
    _CHUNK_BYTES, _DEADLINE_SECONDS, _MAX_BYTES, SnapshotError, _fingerprint, _has_companions, _time_limit,
)
from .storage_quota import StorageQuotaError, require_free_space

_JOURNAL_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
_Fingerprint = tuple[int, int, int, int, int, int]


class RecoveredJournalError(Exception):
    """Redacted journal staging failure."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class RecoveredJournalStage:
    database: Path
    database_fingerprint: _Fingerprint
    journal_fingerprint: _Fingerprint


def _reject_wal(name: str, directory: int) -> None:
    if any(_private_file_exists(name + suffix, directory) for suffix in ("-wal", "-shm")):
        raise RecoveredJournalError("recovery_invalid")


def _open_source(name: str, directory: int, files: ExitStack, missing_code: str) -> tuple[int, os.stat_result]:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        raise RecoveredJournalError(missing_code) from None
    files.callback(os.close, fd)
    info = os.fstat(fd)
    _validate_private_file(info)
    return fd, info


def _copy_source(source: int, name: str, directory: int, size: int, deadline: float) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as target:
        while size > 0:
            _time_limit(deadline)
            chunk = os.read(source, min(size, _CHUNK_BYTES))
            if not chunk:
                raise RecoveredJournalError("recovery_source_changed")
            target.write(chunk)
            size -= len(chunk)


def _require_unchanged(name: str, directory: int, source: int, expected: _Fingerprint) -> None:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        raise RecoveredJournalError("recovery_source_changed") from None
    if _fingerprint(info) != expected or _fingerprint(os.fstat(source)) != expected:
        raise RecoveredJournalError("recovery_source_changed")


def _require_rollback_database(database: Path) -> None:
    with database.open("rb") as source:
        header = source.read(100)
    if len(header) != 100 or header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01":
        raise RecoveredJournalError("recovery_invalid")


def _rollback_size(journal: Path, size: int) -> int:
    with journal.open("rb") as source:
        header = source.read(28)
        if not header or header[0] == 0:
            raise RecoveredJournalError("recovery_journal_not_hot")
        if len(header) != 28 or header[:8] != _JOURNAL_MAGIC:
            raise RecoveredJournalError("recovery_invalid")
        source.seek(-len(_JOURNAL_MAGIC), os.SEEK_END)
        # SQLite can follow a super-journal trailer outside the private stage.
        if source.read(len(_JOURNAL_MAGIC)) == _JOURNAL_MAGIC:
            raise RecoveredJournalError("recovery_invalid")

    pages = int.from_bytes(header[16:20], "big")
    sector = int.from_bytes(header[20:24], "big")
    page = int.from_bytes(header[24:28], "big")
    if not 512 <= sector <= 65536 or sector & (sector - 1) or size < sector:
        raise RecoveredJournalError("recovery_invalid")
    if not 512 <= page <= 65536 or page & (page - 1):
        raise RecoveredJournalError("recovery_invalid")
    return pages * page


def _recover_stage(
    database: Path, expected_schema_version: int, expected_principal: LocalPrincipal, deadline: float,
) -> None:
    _time_limit(deadline)
    uri = database.as_uri()
    with closing(sqlite3.connect(f"{uri}?mode=ro", uri=True, timeout=0.1)) as connection:
        connection.execute("PRAGMA trusted_schema = OFF")
        try:
            connection.execute("PRAGMA main.user_version").fetchone()
        except sqlite3.Error as error:
            if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_READONLY_ROLLBACK:
                raise
        else:
            raise RecoveredJournalError("recovery_journal_not_hot")

    _time_limit(deadline)
    with closing(sqlite3.connect(f"{uri}?mode=rw", uri=True, timeout=0.1, isolation_level=None)) as connection:
        connection.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("BEGIN")
        version, = connection.execute("PRAGMA main.user_version").fetchone()
        _time_limit(deadline)
        if version != expected_schema_version:
            raise RecoveredJournalError("recovery_unsupported")
        schema_version(connection)
        principal = load_principal(connection)
        if principal != expected_principal:
            raise RecoveredJournalError("recovery_invalid")

    _time_limit(deadline)
    if _has_companions(database):
        raise RecoveredJournalError("recovery_invalid")
    _require_rollback_database(database)


@contextmanager
def stage_recovered_journal(
    paths: WorkspacePaths,
    *,
    expected_principal: LocalPrincipal,
    expected_schema_version: int = CURRENT_SCHEMA_VERSION,
) -> Iterator[RecoveredJournalStage]:
    """Stage rollback after proving prior activation and acquiring the writer lease.

    Supply the verified principal from prior activation. Keep the lease through publication.
    The staged path exists only inside this context.
    Recheck both original fingerprints and WAL and SHM absence before publication.
    """
    deadline = monotonic() + _DEADLINE_SECONDS
    name = paths.database.name
    journal_name = name + "-journal"
    stage = ExitStack()
    try:
        try:
            with paths._open_workspace() as workspace_fd, ExitStack() as files:
                _reject_wal(name, workspace_fd)
                source, db_info = _open_source(name, workspace_fd, files, "recovery_missing")
                journal, journal_info = _open_source(
                    journal_name, workspace_fd, files, "recovery_journal_not_hot",
                )
                db_fingerprint = _fingerprint(db_info)
                journal_fingerprint = _fingerprint(journal_info)
                pair_size = db_info.st_size + journal_info.st_size
                if pair_size > _MAX_BYTES:
                    raise RecoveredJournalError("snapshot_too_large")

                directory = Path(stage.enter_context(TemporaryDirectory(
                    prefix=".recovered-journal-", dir=paths.workspace_dir,
                )))
                with _private_directory(directory) as stage_fd:
                    if os.fstat(stage_fd).st_dev != db_info.st_dev or db_info.st_dev != journal_info.st_dev:
                        raise RecoveredJournalError("recovery_invalid")
                    require_free_space(directory, max(1, pair_size))
                    _copy_source(source, name, stage_fd, db_info.st_size, deadline)
                    _copy_source(journal, journal_name, stage_fd, journal_info.st_size, deadline)

                _require_unchanged(name, workspace_fd, source, db_fingerprint)
                _require_unchanged(journal_name, workspace_fd, journal, journal_fingerprint)
                _reject_wal(name, workspace_fd)
                database = directory / name
                _require_rollback_database(database)
                rollback_size = _rollback_size(directory / journal_name, journal_info.st_size)
                if rollback_size + journal_info.st_size > _MAX_BYTES:
                    raise RecoveredJournalError("snapshot_too_large")
                require_free_space(directory, max(1, rollback_size - db_info.st_size))
                _recover_stage(database, expected_schema_version, expected_principal, deadline)

                _require_unchanged(name, workspace_fd, source, db_fingerprint)
                _require_unchanged(journal_name, workspace_fd, journal, journal_fingerprint)
                _reject_wal(name, workspace_fd)
                try:
                    workspace_info = paths.workspace_dir.lstat()
                except FileNotFoundError:
                    raise RecoveredJournalError("recovery_source_changed") from None
                if not os.path.samestat(workspace_info, os.fstat(workspace_fd)):
                    raise RecoveredJournalError("recovery_source_changed")
                _time_limit(deadline)
        except (SnapshotError, StorageQuotaError) as error:
            code = "recovery_busy" if error.code == "snapshot_busy" else error.code
            raise RecoveredJournalError(code) from None
        except WorkspacePathError as error:
            code = "recovery_invalid" if error.code == "unsafe_workspace_path" else error.code
            raise RecoveredJournalError(code) from None
        except (MigrationError, PrincipalError, sqlite3.Error) as error:
            cause = error.__cause__ if isinstance(error, MigrationError) else error
            sqlite_code = getattr(cause, "sqlite_errorcode", 0) & 0xFF
            if monotonic() >= deadline or sqlite_code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise RecoveredJournalError("recovery_busy") from None
            if sqlite_code == sqlite3.SQLITE_FULL:
                raise RecoveredJournalError("workspace_storage_pressure") from None
            raise RecoveredJournalError("recovery_invalid") from None
        except OSError as error:
            code = "workspace_storage_unavailable"
            if error.errno in (errno.ENOSPC, errno.EDQUOT):
                code = "workspace_storage_pressure"
            elif error.errno == errno.ELOOP:
                code = "recovery_invalid"
            raise RecoveredJournalError(code) from None

        yield RecoveredJournalStage(database, db_fingerprint, journal_fingerprint)
    finally:
        try:
            stage.close()
        except OSError:
            raise RecoveredJournalError("workspace_storage_unavailable") from None
