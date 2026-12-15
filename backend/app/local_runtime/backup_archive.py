"""
[INPUT]: Uses a leased SQLite workspace, private staging storage, and caller-owned archive streams and key.
[OUTPUT]: Exports an encrypted SQLite snapshot and restores an authenticated snapshot into a recovery workspace.
[POS]: Owns temporary plaintext between the archive codec and validated workspace publication.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import BinaryIO, Iterator

from .backup_crypto import decrypt_backup, encrypt_backup
from .paths import _canonical_root, _private_directory
from .snapshots import snapshot_connection
from .storage_quota import require_free_space
from .workspace import _connect, restore_backup


class BackupArchiveError(Exception):
    """Sanitized archive staging or stream I/O failure."""

    code = "backup_storage_unavailable"

    def __init__(self) -> None:
        super().__init__("Backup archive storage is unavailable")


@contextmanager
def _archive_stage(staging_directory: Path) -> Iterator[Path]:
    try:
        parent = _canonical_root(staging_directory)
        with _private_directory(parent), TemporaryDirectory(prefix=".backup-archive-", dir=parent) as stage:
            yield Path(stage)
    except (OSError, sqlite3.Error):
        raise BackupArchiveError() from None


def export_encrypted_backup(
    database: Path, staging_directory: Path, destination: BinaryIO, key: bytes
) -> None:
    """Write an encrypted snapshot under the caller's existing workspace lease."""
    with _archive_stage(staging_directory) as stage:
        snapshot = stage / "state.sqlite3"
        with closing(_connect(_canonical_root(database), read_only=True)) as connection:
            snapshot_connection(connection, snapshot)
        with snapshot.open("rb") as plaintext:
            encrypt_backup(plaintext, destination, key, os.fstat(plaintext.fileno()).st_size)
        destination.flush()


def recover_encrypted_backup(
    source: BinaryIO, staging_directory: Path, new_root: Path, key: bytes
) -> int:
    """Authenticate an archive before publishing a validated recovery workspace."""
    with _archive_stage(staging_directory) as stage:
        with NamedTemporaryFile(dir=stage, suffix=".sqlite3") as plaintext:
            decrypt_backup(source, plaintext, key, before_write=lambda size: require_free_space(stage, max(1, 2 * size)))
            plaintext.flush()
            return restore_backup(Path(plaintext.name), new_root)
