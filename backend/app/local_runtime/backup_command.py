"""
[INPUT]: Uses the private app data root and inherited streams for native maintenance commands.
[OUTPUT]: Writes encrypted archives, recovers copies, or imports a closed SQLite export.
[POS]: Shares the staging lease between desktop startup and the packaged maintenance sidecar.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import json
import os
import re
import shutil
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO
from uuid import uuid4

from .backup_archive import BackupArchiveError, export_encrypted_backup, recover_encrypted_backup
from .backup_crypto import BackupCryptoError
from .identity import PrincipalError
from .migrations import MigrationError
from .paths import WorkspacePaths, _private_directory, _storage_error
from .recovery_open import RecoveryOpenError, validate_recovery
from .snapshots import SnapshotError
from .storage_quota import DEFAULT_WORKSPACE_LIMIT_BYTES, StorageQuotaError, require_free_space
from .workspace import WORKSPACE_FAILURES, WorkspaceError, import_legacy

_STAGE_NAME = re.compile(r"\.backup-archive-[a-z0-9_]{8}", re.ASCII)
_RENAME_EXCL = 0x00000004  # Darwin sys/stdio.h


@contextmanager
def _staging_directory(root: Path, *, create: bool = True):
    name = "backup-staging"
    with _private_directory(root, create=create) as root_fd:
        if not create:
            try:
                os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                yield
                return
        with _private_directory(name, parent_fd=root_fd, create=create) as stage_fd:
            try:
                fcntl.flock(stage_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if create:
                    raise
                yield
                return
            for entry in os.listdir(stage_fd):
                if _STAGE_NAME.fullmatch(entry):
                    info = os.stat(entry, dir_fd=stage_fd, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700:
                        shutil.rmtree(entry, dir_fd=stage_fd)
            yield root / name


def recover_backup_staging(root: Path) -> None:
    """Clear abandoned backup stages when the staging lease is available."""
    root = WorkspacePaths.from_root(root).root
    try:
        try:
            root.lstat()
        except FileNotFoundError:
            return
        with _staging_directory(root, create=False):
            pass
    except OSError as error:
        raise _storage_error(error) from None


def _rename_import(source_fd: int, recovery_fd: int, recovery_id: str) -> None:
    rename = ctypes.CDLL(None, use_errno=True).renameatx_np
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(source_fd, b"workspace-copy", recovery_fd, os.fsencode(recovery_id), _RENAME_EXCL) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def run_legacy_import(root: Path, source: BinaryIO, output: BinaryIO) -> int:
    """Import one length-prefixed export into an exclusive private recovery copy."""
    try:
        header = source.read(8)
        length = int.from_bytes(header, "big")
        if len(header) != 8 or not 100 <= length <= DEFAULT_WORKSPACE_LIMIT_BYTES:
            return 11

        root = WorkspacePaths.from_root(root).root
        with (
            _staging_directory(root) as staging,
            TemporaryDirectory(prefix=".backup-archive-", dir=staging) as pending,
        ):
            stage = Path(pending)
            require_free_space(stage, 2 * length)
            export = stage / "export.sqlite3"
            fd = os.open(export, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as staged:
                remaining = length
                while remaining:
                    chunk = source.read(min(remaining, 1024**2))
                    if not chunk:
                        return 11
                    staged.write(chunk)
                    remaining -= len(chunk)
                if source.read(1):
                    return 11

            target = stage / "workspace-copy"
            try:
                import_legacy(export, target)
            except (MigrationError, PrincipalError, WorkspaceError, sqlite3.Error):
                return 11
            except SnapshotError as error:
                return 11 if error.code in ("snapshot_invalid", "snapshot_requires_export") else 1
            validate_recovery(target)

            recovery_id = str(uuid4())
            with (
                _private_directory(root) as root_fd,
                _private_directory("recoveries", parent_fd=root_fd, create=True) as recovery_fd,
                _private_directory(stage) as stage_fd,
                _private_directory(target.name, parent_fd=stage_fd) as target_fd,
            ):
                os.fsync(target_fd)
                os.fsync(root_fd)
                _rename_import(stage_fd, recovery_fd, recovery_id)
                os.fsync(recovery_fd)

        output.write(json.dumps({"recovery_id": recovery_id}).encode())
        output.flush()
        return 0
    except StorageQuotaError as error:
        return 10 if error.code == "workspace_storage_pressure" else 1
    except OSError as error:
        return 10 if error.errno == errno.ENOSPC else 1
    except (RecoveryOpenError, *WORKSPACE_FAILURES):
        return 1


def run_backup(mode: str, root: Path, source: BinaryIO, output: BinaryIO) -> int:
    key = bytearray(source.read(32))
    try:
        if len(key) != 32:
            return 11
        paths = WorkspacePaths.from_root(root)
        if mode == "--backup-export":
            paths.validate_database()
        with _staging_directory(paths.root) as staging:
            if mode == "--backup-export":
                if source.read(1):
                    return 11
                export_encrypted_backup(paths.database, staging, output, bytes(key))
            else:
                name = "recoveries"
                with _private_directory(root) as root_fd:
                    with _private_directory(name, parent_fd=root_fd, create=True) as recovery_fd:
                        os.fsync(root_fd)
                        recovery_id = str(uuid4())
                        with TemporaryDirectory(prefix=".backup-archive-", dir=staging) as pending:
                            target = Path(pending) / "workspace-copy"
                            version = recover_encrypted_backup(source, staging, target, bytes(key))
                            with _private_directory(target) as target_fd:
                                os.fsync(target_fd)
                            # The staging lease serializes publication to this generated name.
                            os.rename(target, recovery_id, dst_dir_fd=recovery_fd)
                            os.fsync(recovery_fd)
                output.write(json.dumps({"recovery_id": recovery_id, "schema_version": version}).encode())
            output.flush()
        return 0
    except BackupCryptoError as error:
        return 11 if error.code in ("backup_invalid", "backup_invalid_key", "backup_too_large") else 1
    except StorageQuotaError as error:
        return 10 if error.code == "workspace_storage_pressure" else 1
    except (BackupArchiveError, *WORKSPACE_FAILURES):
        return 1
    finally:
        key[:] = bytes(len(key))
