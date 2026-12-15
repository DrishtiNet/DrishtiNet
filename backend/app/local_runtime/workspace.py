"""
[INPUT]: Uses the trusted data root, frozen SQLite migrations, workspace identity, and persisted storage policy.
[OUTPUT]: Opens one desktop workspace, provides leased database access, imports a legacy export, and stages a rollback copy.
[POS]: Supplies the desktop lifespan with the validated primary workspace and its held writer lease. Publishes only validated databases.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
import stat
from contextlib import suppress
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, Iterator
from uuid import uuid4

from .identity import (
    LocalPrincipal,
    PrincipalError,
    initialize_principal,
    load_principal,
    validate_legacy_identity,
)
from .migrations import CURRENT_SCHEMA_VERSION, MigrationError, migrate, schema_version
from .paths import WorkspacePathError, WorkspacePaths, _private_directory, _private_file_exists
from .snapshots import SnapshotError, snapshot_connection, snapshot_database
from .storage_quota import DEFAULT_WORKSPACE_LIMIT_BYTES, StorageQuotaError, apply_workspace_quota, read_storage_policy


class WorkspaceError(Exception):
    """Safe, stable workspace failure for local readiness and the operator CLI."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class OpenWorkspace:
    principal: LocalPrincipal
    schema_version: int


_WORKSPACE_STAGE = re.compile(r"\.(?:workspace|import|restore)-[a-z0-9_]{8}", re.ASCII)
_SNAPSHOT_STAGE = re.compile(r"\.sqlite-snapshot-[a-z0-9_]{8}", re.ASCII)


def _recover_workspace_staging(paths: WorkspacePaths) -> None:
    """Remove interrupted private stages while the workspace writer is idle."""
    def known_files(directory_fd: int, database: str, *, nested_snapshot: bool = False) -> bool:
        files = {database, *(database + suffix for suffix in ("-journal", "-wal", "-shm"))}
        for name in os.listdir(directory_fd):
            if name in files and _private_file_exists(name, directory_fd):
                continue
            if nested_snapshot and _SNAPSHOT_STAGE.fullmatch(name):
                with _private_directory(name, parent_fd=directory_fd) as child:
                    if known_files(child, "snapshot.sqlite3"):
                        continue
            return False
        return True

    with paths._open_workspace() as workspace_fd:
        for name in os.listdir(workspace_fd):
            if not _WORKSPACE_STAGE.fullmatch(name):
                continue
            with suppress(OSError, WorkspacePathError):
                info = os.stat(name, dir_fd=workspace_fd, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode):
                    continue
                with _private_directory(name, parent_fd=workspace_fd) as stage_fd:
                    discard = known_files(stage_fd, paths.database.name, nested_snapshot=True)
                if discard:
                    shutil.rmtree(name, dir_fd=workspace_fd)


@contextmanager
def _writer(root: str | Path) -> Iterator[tuple[WorkspacePaths, BinaryIO]]:
    paths = WorkspacePaths.from_root(root)
    paths.prepare()
    with paths.acquire_writer() as lease:
        paths.validate_database()
        _recover_workspace_staging(paths)
        yield paths, lease


def _connect(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    mode = "ro" if read_only else "rw"
    connection = sqlite3.connect(path.as_uri() + f"?mode={mode}", uri=True, timeout=5, isolation_level=None)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        if not read_only:
            connection.execute("PRAGMA synchronous = FULL")
    except BaseException:
        connection.close()
        raise
    return connection


@contextmanager
def read_workspace(database: Path) -> Iterator[sqlite3.Connection]:
    """Read from the leased workspace using one consistent snapshot per request."""
    with closing(_connect(database, read_only=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        yield connection


@contextmanager
def write_workspace(database: Path) -> Iterator[sqlite3.Connection]:
    """Open a short-lived writer under the app lifespan's existing workspace lease."""
    with closing(_connect(database)) as connection:
        _, limit = read_storage_policy(connection)
        apply_workspace_quota(connection, database, limit)
        yield connection


def _initialize(
    connection: sqlite3.Connection, *, legacy: bool, adopt_unversioned: bool = False
) -> OpenWorkspace:
    version = migrate(
        connection,
        allow_legacy=adopt_unversioned,
        finalize=lambda active: initialize_principal(active, legacy=legacy),
    )
    return OpenWorkspace(load_principal(connection), version)


def _require_empty_destination(paths: WorkspacePaths) -> None:
    if paths.database.exists():
        raise WorkspaceError("workspace_already_exists")


def _publish(pending: Path, paths: WorkspacePaths) -> None:
    paths.validate_database()
    _require_empty_destination(paths)
    with pending.open("rb") as database:
        os.fsync(database.fileno())
    # The lease serializes all app writers, including import and restore.
    pending.rename(paths.database)
    directory_fd = os.open(paths.workspace_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _create(paths: WorkspacePaths) -> OpenWorkspace:
    with TemporaryDirectory(prefix=".workspace-", dir=paths.workspace_dir) as directory:
        pending = Path(directory) / paths.database.name
        fd = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(_connect(pending)) as connection:
            apply_workspace_quota(connection, pending, DEFAULT_WORKSPACE_LIMIT_BYTES)
            workspace = _initialize(connection, legacy=False)
        _publish(pending, paths)
        return workspace


def _open_existing(paths: WorkspacePaths) -> OpenWorkspace:
    with closing(_connect(paths.database)) as connection:
        previous = schema_version(connection)
        if previous == CURRENT_SCHEMA_VERSION:
            return OpenWorkspace(load_principal(connection), previous)
        if previous == 0:
            raise WorkspaceError("workspace_schema_invalid")

        principal = load_principal(connection) if previous >= 2 else None
        if principal is None:
            validate_legacy_identity(connection)
        paths.prepare_backups()
        backup = paths.backups_dir / f"schema-v{previous}-{uuid4()}.sqlite3"
        snapshot_connection(connection, backup)
        _, limit = read_storage_policy(connection) if previous >= 4 else (None, DEFAULT_WORKSPACE_LIMIT_BYTES)
        apply_workspace_quota(connection, paths.database, limit)
        if principal is not None:
            return OpenWorkspace(principal, migrate(connection))
        return _initialize(connection, legacy=True)


@contextmanager
def open_workspace(root: str | Path) -> Iterator[OpenWorkspace]:
    """Validate or initialize one database and retain its writer lease until shutdown."""
    with _open_workspace_with_lease(root) as (workspace, _):
        yield workspace


@contextmanager
def _open_workspace_with_lease(root: str | Path) -> Iterator[tuple[OpenWorkspace, BinaryIO]]:
    with _writer(root) as (paths, lease):
        workspace = _open_existing(paths) if paths.database.exists() else _create(paths)
        yield workspace, lease


def import_legacy(source: Path, root: str | Path) -> OpenWorkspace:
    """Adopt a supported unversioned export into an empty desktop workspace."""
    with _writer(root) as (paths, _):
        _require_empty_destination(paths)
        with TemporaryDirectory(prefix=".import-", dir=paths.workspace_dir) as directory:
            pending = Path(directory) / paths.database.name
            snapshot_database(source, pending)
            with closing(_connect(pending)) as connection:
                apply_workspace_quota(connection, pending, DEFAULT_WORKSPACE_LIMIT_BYTES)
                if connection.execute("PRAGMA user_version").fetchone()[0] != 0:
                    raise WorkspaceError("workspace_schema_invalid")
                if schema_version(connection, allow_legacy=True) != 1:
                    raise WorkspaceError("workspace_schema_invalid")
                workspace = _initialize(connection, legacy=True, adopt_unversioned=True)
                # Remove inherited free pages from the published copy after credential cleanup.
                connection.execute("VACUUM")
            _publish(pending, paths)
            return workspace


def restore_backup(source: Path, new_root: str | Path) -> int:
    """Stage a verified backup in an empty recovery workspace without overwriting data."""
    with _writer(new_root) as (paths, _):
        _require_empty_destination(paths)
        with TemporaryDirectory(prefix=".restore-", dir=paths.workspace_dir) as directory:
            pending = Path(directory) / paths.database.name
            snapshot_database(source, pending)
            with closing(_connect(pending)) as connection:
                version = schema_version(connection)
                if version >= 2:
                    load_principal(connection)
                elif version == 0:
                    raise WorkspaceError("workspace_schema_invalid")
                else:
                    validate_legacy_identity(connection)
                _, limit = read_storage_policy(connection) if version >= 4 else (None, DEFAULT_WORKSPACE_LIMIT_BYTES)
                apply_workspace_quota(connection, pending, limit)
            _publish(pending, paths)
            return version


WORKSPACE_FAILURES = (
    WorkspaceError, WorkspacePathError, PrincipalError, MigrationError, SnapshotError, StorageQuotaError,
    sqlite3.Error, OSError,
)
