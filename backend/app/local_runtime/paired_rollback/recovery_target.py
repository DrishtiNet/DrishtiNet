"""
[INPUT]: Uses a live verified rollback snapshot and the pinned source writer lease from the native coordinator.
[OUTPUT]: Yields the published target paths, binding identity and state, and the held target writer lease.
[POS]: Publishes one private recovery target per set outside ordinary recovery selection and resolves it on retry.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import sqlite3
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from time import monotonic
from typing import BinaryIO, Iterator

from ..identity import PrincipalError
from ..migrations import MigrationError
from ..paths import WorkspacePathError, WorkspacePaths, _private_directory, _private_file_exists
from ..recovery_open import RecoveryOpenError, _require_clean_database
from ..snapshots import _DEADLINE_SECONDS, SnapshotError, snapshot_database
from ..storage_quota import StorageQuotaError
from .preflight import PairedRollbackError, VerifiedRollbackSnapshot
from .publication import (
    _has_exact_name,
    _reclaim_stages,
    _rename_exclusive,
    _require_capture_writer,
    _require_named_directory,
    _stage_set,
)
from .recovery_binding import (
    PairedRecoveryBindingError,
    PairedRecoveryIdentity,
    PairedRecoveryState,
    check_paired_recovery_binding,
    initialize_paired_recovery_binding,
)
from .snapshot import PairedSnapshotError, _hash_sqlite, _validate_sqlite

_TARGETS = "paired-recoveries"


@dataclass(frozen=True, slots=True, repr=False)
class PairedRecoveryTarget:
    paths: WorkspacePaths
    identity: PairedRecoveryIdentity
    state: PairedRecoveryState


def _validate_target(
    paths: WorkspacePaths, target_fd: int, verified: VerifiedRollbackSnapshot, *, new: bool,
) -> None:
    deadline = monotonic() + _DEADLINE_SECONDS
    expected = verified.manifest.sqlite
    with _private_directory(paths.workspace_dir.name, parent_fd=target_fd) as workspace_fd:
        if os.fstat(workspace_fd).st_dev != os.fstat(target_fd).st_dev:
            raise PairedRollbackError("paired_recovery_target_unsafe")
        _require_clean_database(paths.database.name, workspace_fd)
        size = os.stat(paths.database.name, dir_fd=workspace_fd, follow_symlinks=False).st_size
        if new and (
            size != expected.byte_count
            or _hash_sqlite(paths.database, deadline) != (expected.sha256, expected.byte_count)
        ):
            raise PairedRollbackError("paired_recovery_target_snapshot_mismatch")
        schema, principal = _validate_sqlite(paths.database, size, deadline)
        if (schema, principal) != (expected.schema_version, verified.manifest.scope):
            raise PairedRollbackError("paired_recovery_target_scope_mismatch")


@contextmanager
def stage_paired_recovery_target(
    source: WorkspacePaths, verified: VerifiedRollbackSnapshot, *, source_writer_lease: BinaryIO,
) -> Iterator[tuple[PairedRecoveryTarget, BinaryIO]]:
    """Stage or reopen the verified set's target for the native coordinator.

    Call after native authorization with the source root that owns the set.
    Keep its writer lease and the verified snapshot context live through exit.
    The yielded writer lease belongs to the target and survives publication.
    The binding records backup-point provenance after replay changes SQLite.
    Its state tells the caller whether completion has already been recorded.
    """
    if sys.platform != "darwin":
        raise PairedRollbackError("paired_recovery_target_unsupported")

    with ExitStack() as held:
        try:
            identity = PairedRecoveryIdentity(
                verified.manifest.set_id, verified.manifest_sha256, verified.manifest.scope,
            )
            database = verified.snapshot.database
            with _private_directory(database.parent) as snapshot_fd:
                _require_clean_database(database.name, snapshot_fd)

            root = WorkspacePaths.from_root(source.root).root
            source_fd = held.enter_context(_private_directory(root))
            _require_capture_writer(source, source_fd, source_writer_lease)
            targets_fd = held.enter_context(_private_directory(_TARGETS, parent_fd=source_fd, create=True))
            volume = os.fstat(targets_fd).st_dev
            if not _has_exact_name(source_fd, _TARGETS) or volume != os.fstat(source_fd).st_dev:
                raise PairedRollbackError("paired_recovery_target_unsafe")
            os.fsync(source_fd)
            _reclaim_stages(targets_fd)

            name = identity.set_id
            paths = WorkspacePaths.from_root(root / _TARGETS / name)
            try:
                os.stat(name, dir_fd=targets_fd, follow_symlinks=False)
            except FileNotFoundError:
                with _stage_set(targets_fd) as (stage, stage_fd):
                    staged = WorkspacePaths.from_root(root / _TARGETS / stage)
                    staged.prepare()
                    writer_lease = held.enter_context(staged.acquire_writer())
                    snapshot_database(database, staged.database)
                    _validate_target(staged, stage_fd, verified, new=True)
                    state = initialize_paired_recovery_binding(staged, identity, writer_lease=writer_lease)
                    os.fsync(stage_fd)
                    _require_capture_writer(source, source_fd, source_writer_lease)
                    _require_named_directory(source_fd, _TARGETS, targets_fd)
                    _require_named_directory(targets_fd, stage, stage_fd)
                    _rename_exclusive(targets_fd, stage, name)
                    _require_named_directory(targets_fd, name, stage_fd)
            else:
                if not _has_exact_name(targets_fd, name):
                    raise PairedRollbackError("paired_recovery_target_unsafe")
                with _private_directory(name, parent_fd=targets_fd) as target_fd:
                    if os.fstat(target_fd).st_dev != volume:
                        raise PairedRollbackError("paired_recovery_target_unsafe")
                    with _private_directory(paths.workspace_dir.name, parent_fd=target_fd) as workspace_fd:
                        if not _private_file_exists(paths.writer_lock.name, workspace_fd):
                            raise PairedRollbackError("paired_recovery_target_incomplete")
                    writer_lease = held.enter_context(paths.acquire_writer())
                    state = check_paired_recovery_binding(paths, identity, writer_lease=writer_lease)
                    _validate_target(paths, target_fd, verified, new=False)
                    _require_capture_writer(source, source_fd, source_writer_lease)
                    _require_named_directory(source_fd, _TARGETS, targets_fd)
                    _require_named_directory(targets_fd, name, target_fd)
            os.fsync(targets_fd)
        except (
            PairedRecoveryBindingError, PairedSnapshotError, RecoveryOpenError, SnapshotError,
            StorageQuotaError, WorkspacePathError,
        ) as error:
            raise PairedRollbackError(error.code) from None
        except (MigrationError, PrincipalError, sqlite3.Error):
            raise PairedRollbackError("paired_recovery_target_invalid") from None
        except OSError:
            raise PairedRollbackError("paired_recovery_target_unavailable") from None

        yield PairedRecoveryTarget(paths, identity, state), writer_lease
