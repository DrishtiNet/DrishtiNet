"""
[INPUT]: Uses SQLite page limits and available space on the workspace volume.
[OUTPUT]: Caps writer growth and checks free space before staging writes.
[POS]: Keeps quota enforcement at the writer and staging boundaries.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

_FREE_SPACE_RESERVE_BYTES = 64 * 1024**2
_SQLITE_MAX_PAGES = 2**32 - 2
DEFAULT_WORKSPACE_LIMIT_BYTES = 512 * 1024**2


class StorageQuotaError(Exception):
    """Stable storage failure for workspace writers and staging operations."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _available_bytes(directory: Path) -> int:
    try:
        return shutil.disk_usage(directory).free - _FREE_SPACE_RESERVE_BYTES
    except (OSError, ValueError):
        raise StorageQuotaError("workspace_storage_unavailable") from None


def _pragma_int(connection: sqlite3.Connection, statement: str) -> int:
    try:
        row = connection.execute(statement).fetchone()
    except sqlite3.Error:
        raise StorageQuotaError("workspace_storage_unavailable") from None
    if row is None or type(row[0]) is not int:
        raise StorageQuotaError("workspace_storage_unavailable")
    return row[0]


def require_free_space(directory: Path, required_bytes: int) -> None:
    """Require room for the staged write and the free-space reserve."""
    if type(required_bytes) is not int or required_bytes <= 0:
        raise StorageQuotaError("workspace_storage_unavailable")
    if _available_bytes(directory) < required_bytes:
        raise StorageQuotaError("workspace_storage_pressure")


def read_storage_policy(connection: sqlite3.Connection) -> tuple[int, int]:
    row = connection.execute(
        "SELECT retention_days, workspace_limit_bytes FROM main.storage_policy WHERE singleton = 1"
    ).fetchone()
    if row is None:
        raise StorageQuotaError("workspace_storage_unavailable")
    return row[0], row[1]


def apply_workspace_quota(
    connection: sqlite3.Connection, database: Path, limit_bytes: int
) -> None:
    """Set the main database page limit before a workspace write transaction."""
    if type(limit_bytes) is not int or limit_bytes <= 0:
        raise StorageQuotaError("workspace_storage_unavailable")
    page_size = _pragma_int(connection, "PRAGMA main.page_size")
    page_count = _pragma_int(connection, "PRAGMA main.page_count")
    if page_size <= 0 or page_count < 0:
        raise StorageQuotaError("workspace_storage_unavailable")

    quota_pages = limit_bytes // page_size
    if quota_pages < max(1, page_count):
        raise StorageQuotaError("workspace_storage_pressure")
    available_pages = _available_bytes(database.parent) // page_size
    if available_pages < 1:
        raise StorageQuotaError("workspace_storage_pressure")

    max_pages = min(quota_pages, page_count + available_pages, _SQLITE_MAX_PAGES)
    effective_pages = _pragma_int(connection, f"PRAGMA main.max_page_count = {max_pages}")
    if not max(1, page_count) <= effective_pages <= max_pages:
        raise StorageQuotaError("workspace_storage_unavailable")
