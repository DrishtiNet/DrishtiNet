"""
[INPUT]: Uses a supervisor-selected local data root and POSIX filesystem metadata.
[OUTPUT]: Provides private workspace paths, storage validation, and a writer lease.
[POS]: Enforces the filesystem boundary before SQLite opens a desktop workspace.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import errno
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

try:
    import fcntl
except ImportError:
    fcntl = None


_WORKSPACE = "workspace"
_DATABASE = "state.sqlite3"
_WRITER_LOCK = "writer.lock"
_BACKUPS = "backups"
_SQLITE_COMPANIONS = ("-journal", "-wal", "-shm")


class WorkspacePathError(Exception):
    """Safe error for an unavailable or invalid workspace filesystem."""

    def __init__(self, code: str):
        self.code = code
        messages = {
            "unsafe_workspace_path": "Workspace storage path is unsafe",
            "workspace_in_use": "Workspace storage already has a writer",
            "workspace_storage_unavailable": "Workspace storage is unavailable",
        }
        super().__init__(messages[code])


def _canonical_root(root: str | Path) -> Path:
    try:
        path = Path(root)
        if (
            path.is_absolute()
            and path != Path(path.anchor)
            and ".." not in path.parts
            and path.resolve(strict=False) == path
        ):
            return path
    except (OSError, RuntimeError, ValueError):
        pass
    raise WorkspacePathError("unsafe_workspace_path")


def _check_platform() -> None:
    if fcntl is None or not all(
        hasattr(os, name) for name in ("geteuid", "O_DIRECTORY", "O_NOFOLLOW")
    ):
        raise WorkspacePathError("workspace_storage_unavailable")


def _storage_error(error: OSError) -> WorkspacePathError:
    if error.errno in (errno.ELOOP, errno.ENOTDIR):
        return WorkspacePathError("unsafe_workspace_path")
    return WorkspacePathError("workspace_storage_unavailable")


@contextmanager
def _private_directory(
    path: str | Path, *, parent_fd: int | None = None, create: bool = False
) -> Iterator[int]:
    if create:
        try:
            os.mkdir(path, mode=0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        except OSError as error:
            raise _storage_error(error) from None

    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as error:
        raise _storage_error(error) from None

    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise WorkspacePathError("unsafe_workspace_path")
        yield fd
    finally:
        os.close(fd)


def _validate_private_file(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
    ):
        raise WorkspacePathError("unsafe_workspace_path")


def _private_file_exists(name: str, workspace_fd: int) -> bool:
    try:
        info = os.stat(name, dir_fd=workspace_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise _storage_error(error) from None
    _validate_private_file(info)
    return True


@dataclass(frozen=True, slots=True)
class WorkspacePaths:
    """Fixed workspace paths beneath the trusted application data directory."""

    root: Path

    @classmethod
    def from_root(cls, root: str | Path) -> WorkspacePaths:
        return cls(_canonical_root(root))

    @property
    def workspace_dir(self) -> Path:
        return self.root / _WORKSPACE

    @property
    def database(self) -> Path:
        return self.workspace_dir / _DATABASE

    @property
    def writer_lock(self) -> Path:
        return self.workspace_dir / _WRITER_LOCK

    @property
    def backups_dir(self) -> Path:
        return self.workspace_dir / _BACKUPS

    @contextmanager
    def _open_workspace(self, *, create: bool = False) -> Iterator[int]:
        _check_platform()
        root = _canonical_root(self.root)
        with _private_directory(root, create=create) as root_fd:
            with _private_directory(_WORKSPACE, parent_fd=root_fd, create=create) as workspace_fd:
                yield workspace_fd

    def prepare(self) -> None:
        """Create or validate private storage directories."""
        with self._open_workspace(create=True):
            pass

    def prepare_backups(self) -> None:
        """Create or validate the private backup directory."""
        with self._open_workspace() as workspace_fd:
            with _private_directory(_BACKUPS, parent_fd=workspace_fd, create=True):
                pass

    def validate_database(self) -> None:
        """Reject unsafe files and orphaned SQLite companion files."""
        with self._open_workspace() as workspace_fd:
            database_exists = _private_file_exists(_DATABASE, workspace_fd)
            for suffix in _SQLITE_COMPANIONS:
                if _private_file_exists(_DATABASE + suffix, workspace_fd) and not database_exists:
                    raise WorkspacePathError("unsafe_workspace_path")

    def acquire_writer(self) -> BinaryIO:
        """Acquire the workspace writer lease until the returned file closes."""
        with self._open_workspace() as workspace_fd:
            _private_file_exists(_WRITER_LOCK, workspace_fd)
            try:
                fd = os.open(
                    _WRITER_LOCK,
                    os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                    mode=0o600,
                    dir_fd=workspace_fd,
                )
            except OSError as error:
                raise _storage_error(error) from None

            try:
                try:
                    _validate_private_file(os.fstat(fd))
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return os.fdopen(fd, "r+b")
                except BlockingIOError:
                    raise WorkspacePathError("workspace_in_use") from None
                except OSError as error:
                    raise _storage_error(error) from None
            except BaseException:
                os.close(fd)
                raise
