"""
[INPUT]: Uses an active WindowsWorkspaceLease, the workspace quota, and the shared SQLite initializer.
[OUTPUT]: Creates and returns the current workspace schema and its local principal on first run.
[POS]: Initializes SQLite in private NTFS staging. The Windows lease publishes and pins the database.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from contextlib import closing

from .migrations import MigrationError
from .paths import WorkspacePathError
from .storage_quota import DEFAULT_WORKSPACE_LIMIT_BYTES, apply_workspace_quota
from .windows_private_paths import WindowsWorkspaceLease
from .workspace import OpenWorkspace, WorkspaceError, _connect, _initialize


def create_primary_workspace(lease: WindowsWorkspaceLease) -> OpenWorkspace:
    """Create a first-run primary under the caller's Windows writer lease.

    Power-loss durability of the published NTFS directory entry is pending qualification.
    """
    try:
        with lease._stage_database() as pending, closing(_connect(pending)) as connection:
            if connection.execute("PRAGMA main.journal_mode = DELETE").fetchone() != ("delete",):
                raise MigrationError("Staged Windows database must use rollback journaling")
            apply_workspace_quota(connection, pending, DEFAULT_WORKSPACE_LIMIT_BYTES)
            workspace = _initialize(connection, legacy=False)
    except FileExistsError:
        raise WorkspaceError("workspace_already_exists") from None
    except (sqlite3.Error, OSError):
        raise WorkspacePathError("workspace_storage_unavailable") from None
    return workspace
