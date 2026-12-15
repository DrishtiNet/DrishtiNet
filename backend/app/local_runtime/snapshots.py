"""
[INPUT]: Uses a quiesced SQLite export or the local workspace's owner connection.
[OUTPUT]: Publishes a validated private SQLite snapshot at an exclusive destination.
[POS]: Copies legacy input and backs up workspace data before migration.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import sqlite3
import stat
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Iterator
from .storage_quota import require_free_space

_MAX_BYTES = 2 * 1024**3
_DEADLINE_SECONDS = 30
_CHUNK_BYTES = 1024**2
_COMPANIONS = ("-journal", "-wal", "-shm")


class SnapshotError(Exception):
    """Snapshot failure with a code suitable for the runtime status."""

    def __init__(self, code: str):
        self.code = code
        messages = {
            "snapshot_unsafe_path": "Snapshot storage path is unsafe",
            "snapshot_requires_export": "Use a clean SQLite export with no journal companions",
            "snapshot_source_changed": "SQLite source changed during the snapshot",
            "snapshot_invalid": "SQLite snapshot failed validation",
            "snapshot_too_large": "SQLite snapshot exceeds the size limit",
            "snapshot_busy": "SQLite snapshot could not complete within its deadline",
            "snapshot_destination_exists": "Snapshot destination already exists",
            "snapshot_unavailable": "SQLite snapshot storage is unavailable",
        }
        super().__init__(messages[code])


def _file_exists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _has_companions(path: Path) -> bool:
    return any(_file_exists(path.with_name(path.name + suffix)) for suffix in _COMPANIONS)


def _time_limit(deadline: float) -> None:
    if monotonic() >= deadline:
        raise SnapshotError("snapshot_busy")


def _validate_staged(path: Path, deadline: float) -> None:
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0.1)) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        integrity = connection.execute("PRAGMA integrity_check(1)").fetchone()
        violation = connection.execute("PRAGMA foreign_key_check").fetchone()
        _time_limit(deadline)
        if integrity is None or integrity[0] != "ok" or violation is not None:
            raise SnapshotError("snapshot_invalid")


@contextmanager
def _staged_snapshot(destination: Path) -> Iterator[tuple[Path, float]]:
    deadline = monotonic() + _DEADLINE_SECONDS
    parent = destination.parent
    try:
        if not destination.is_absolute() or ".." in destination.parts or parent.resolve(strict=True) != parent:
            raise SnapshotError("snapshot_unsafe_path")
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise SnapshotError("snapshot_unsafe_path")
            if _file_exists(destination) or _has_companions(destination):
                raise SnapshotError("snapshot_destination_exists")
            with TemporaryDirectory(prefix=".sqlite-snapshot-", dir=parent) as stage:
                staged = Path(stage) / "snapshot.sqlite3"
                file = os.open(staged, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    yield staged, deadline
                    _validate_staged(staged, deadline)
                    os.fsync(file)
                    try:
                        os.link(staged, destination.name, dst_dir_fd=directory, follow_symlinks=False)
                    except FileExistsError:
                        raise SnapshotError("snapshot_destination_exists") from None
                    try:
                        staged.unlink()
                        os.fsync(directory)
                    except OSError:
                        os.unlink(destination.name, dir_fd=directory)
                        raise
                finally:
                    os.close(file)
        finally:
            os.close(directory)
    except sqlite3.Error as error:
        if monotonic() >= deadline or getattr(error, "sqlite_errorcode", None) in (
            sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
        ):
            raise SnapshotError("snapshot_busy") from None
        raise SnapshotError("snapshot_invalid") from None
    except (OSError, ValueError, RuntimeError):
        raise SnapshotError("snapshot_unavailable") from None


def _fingerprint(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def snapshot_database(source: Path, destination: Path) -> None:
    """Copy a selected, quiesced rollback-mode SQLite export without opening it in SQLite."""
    source, destination = Path(source), Path(destination)
    with _staged_snapshot(destination) as (staged, deadline):
        if not source.is_absolute() or ".." in source.parts or source.resolve(strict=True) != source:
            raise SnapshotError("snapshot_unsafe_path")
        descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as original:
            info = os.fstat(original.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise SnapshotError("snapshot_unsafe_path")
            if info.st_size > _MAX_BYTES:
                raise SnapshotError("snapshot_too_large")
            require_free_space(staged.parent, info.st_size)
            header = original.read(100)
            if len(header) != 100 or header[:16] != b"SQLite format 3\x00":
                raise SnapshotError("snapshot_invalid")
            if header[18:20] != b"\x01\x01" or _has_companions(source):
                raise SnapshotError("snapshot_requires_export")
            original.seek(0)
            copied = 0
            with staged.open("wb") as output:
                while chunk := original.read(_CHUNK_BYTES):
                    _time_limit(deadline)
                    copied += len(chunk)
                    if copied > _MAX_BYTES:
                        raise SnapshotError("snapshot_too_large")
                    output.write(chunk)
            expected = _fingerprint(info)
            if (
                copied != info.st_size
                or _fingerprint(os.fstat(original.fileno())) != expected
                or _fingerprint(source.lstat()) != expected
                or _has_companions(source)
            ):
                raise SnapshotError("snapshot_source_changed")


def snapshot_connection(connection: sqlite3.Connection, destination: Path) -> None:
    """Back up the workspace owner connection, including committed WAL pages."""
    if connection.in_transaction:
        raise SnapshotError("snapshot_busy")
    with _staged_snapshot(Path(destination)) as (staged, deadline):
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        total = connection.execute("PRAGMA page_count").fetchone()[0]
        if page_size * total > _MAX_BYTES:
            raise SnapshotError("snapshot_too_large")
        require_free_space(staged.parent, page_size * total)

        def progress(_status: int, _remaining: int, pages: int) -> None:
            _time_limit(deadline)
            if page_size * pages > _MAX_BYTES:
                raise SnapshotError("snapshot_too_large")

        with closing(sqlite3.connect(staged, timeout=0.1)) as target:
            connection.backup(target, pages=256, progress=progress, sleep=0.02)
            target.execute("PRAGMA journal_mode=DELETE")
