"""
[INPUT]: Uses the broker-selected recovery root, private path primitives, and SQLite validators.
[OUTPUT]: Validates a recovered copy and opens it under a writer lease without initialization or migration.
[POS]: Supplies ordinary recovered engine startup and keeps bound paired targets in their separate replay workflow.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path
from typing import BinaryIO, Iterator

from .identity import PrincipalError, load_principal
from .migrations import CURRENT_SCHEMA_VERSION, MINIMUM_READABLE_DESKTOP_SCHEMA, MigrationError, schema_version
from .paths import (
    _SQLITE_COMPANIONS,
    WorkspacePathError,
    WorkspacePaths,
    _private_file_exists,
    _validate_private_file,
    fcntl,
)
from .workspace import OpenWorkspace


class RecoveryOpenError(Exception):
    """Stable, redacted failure for recovered workspace validation."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@contextmanager
def open_recovered_workspace(root: str | Path) -> Iterator[OpenWorkspace]:
    with _open_recovered_workspace_with_lease(root) as (workspace, _):
        yield workspace


@contextmanager
def _open_recovered_workspace_with_lease(root: str | Path) -> Iterator[tuple[OpenWorkspace, BinaryIO]]:
    from .paired_rollback.recovery_binding import _BINDING

    paths = WorkspacePaths.from_root(root)
    with paths.acquire_writer() as lease:
        with paths._open_workspace() as workspace_fd:
            if _private_file_exists(_BINDING, workspace_fd):
                raise RecoveryOpenError("recovery_requires_paired_replay")
        yield validate_recovery(paths.root, writer_lease_held=True), lease


@contextmanager
def _read_lease(name: str, workspace_fd: int) -> Iterator[None]:
    if not _private_file_exists(name, workspace_fd):
        yield
        return
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=workspace_fd)
    try:
        _validate_private_file(os.fstat(fd))
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RecoveryOpenError("recovery_busy") from None
        yield
    finally:
        os.close(fd)


def _require_clean_database(name: str, workspace_fd: int) -> None:
    if not _private_file_exists(name, workspace_fd):
        raise RecoveryOpenError("recovery_missing")
    if any(_private_file_exists(name + suffix, workspace_fd) for suffix in _SQLITE_COMPANIONS):
        raise RecoveryOpenError("recovery_busy")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=workspace_fd)
    try:
        _validate_private_file(os.fstat(fd))
        header = os.read(fd, 100)
    finally:
        os.close(fd)
    # Published recoveries use rollback mode. A read-only WAL connection can write a shared-memory file.
    if len(header) != 100 or header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01":
        raise RecoveryOpenError("recovery_invalid")


def validate_recovery(root: str | Path, *, writer_lease_held: bool = False) -> OpenWorkspace:
    """Validate a broker-selected recovery. Set the flag only while holding its writer lease."""
    try:
        paths = WorkspacePaths.from_root(root)
        paths.workspace_dir.lstat()
        with paths._open_workspace() as workspace_fd:
            lease = nullcontext() if writer_lease_held else _read_lease(paths.writer_lock.name, workspace_fd)
            with lease:
                _require_clean_database(paths.database.name, workspace_fd)
                uri = f"{paths.database.as_uri()}?mode=ro"
                with closing(sqlite3.connect(uri, uri=True, timeout=0.1, isolation_level=None)) as connection:
                    connection.execute("PRAGMA trusted_schema = OFF")
                    connection.execute("BEGIN")
                    version, = connection.execute("PRAGMA main.user_version").fetchone()
                    if not MINIMUM_READABLE_DESKTOP_SCHEMA <= version <= CURRENT_SCHEMA_VERSION:
                        raise RecoveryOpenError("recovery_unsupported")
                    version = schema_version(connection)
                    return OpenWorkspace(load_principal(connection), version)
    except FileNotFoundError:
        raise RecoveryOpenError("recovery_missing") from None
    except (MigrationError, sqlite3.Error) as error:
        cause = error.__cause__ if isinstance(error, MigrationError) else error
        code = getattr(cause, "sqlite_errorcode", 0)
        if code == sqlite3.SQLITE_READONLY_ROLLBACK or (code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise RecoveryOpenError("recovery_busy") from None
        raise RecoveryOpenError("recovery_invalid") from None
    except (WorkspacePathError, PrincipalError, OSError, TypeError, ValueError):
        raise RecoveryOpenError("recovery_invalid") from None
