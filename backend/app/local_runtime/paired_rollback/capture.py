"""
[INPUT]: Uses a pinned workspace, native backup key, stopped-spool reader, approved artifact identities, and V2 prior-bundle pack roots.
[OUTPUT]: Publishes a V1 manifest by default or a V2 manifest with leased pack history on opt-in.
[POS]: Holds one writer lease through source validation, V2 pack verification, encrypted backup, spool capture, and set publication.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from tempfile import TemporaryFile

from ..backup_archive import BackupArchiveError, _archive_stage, export_encrypted_backup
from ..backup_crypto import BackupCryptoError
from ..identity import LocalPrincipal
from ..intel_pack_store import IntelPackStoreError
from ..paths import WorkspacePathError, WorkspacePaths
from ..recovery_open import RecoveryOpenError, validate_recovery
from ..snapshots import SnapshotError
from ..storage_quota import StorageQuotaError, require_free_space
from .manifest import PairedInstaller, PairedPack, _ARCHIVE_OVERHEAD
from .pack_evidence import capture_pack_snapshot
from .preflight import PairedRollbackError, StoredSpoolRecord
from .publication import publish_captured_rollback_set
from .recovery_binding import PairedRecoveryIdentity


def _capture_workspace_rollback_set(
    paths: WorkspacePaths,
    key: bytes,
    *,
    set_id: str,
    expected_scope: LocalPrincipal,
    verified_installer: PairedInstaller,
    verified_workspace_schema: int,
    verified_packs: tuple[PairedPack, ...],
    capture_stopped_spool: Callable[[], tuple[StoredSpoolRecord, ...] | None],
    pack_roots: Mapping[str, bytes] | None = None,
    manifest_version: int = 1,
) -> PairedRecoveryIdentity:
    """Capture a clean stopped workspace for the trusted native coordinator.

    The coordinator pins the launch root and scope, stops the old engine, and
    keeps sampling, admission, jobs and spool replay frozen through return.
    It supplies approved artifact identities, the prior release's declared
    workspace schema, and a reader for that scope's dedicated stopped spool.
    V2 supplies decoded prior-bundle pack roots. None selects the V1 fixture
    path. An empty mapping still requires verification of both pack roles.
    The spool reader returns None for an absent directory and an empty tuple
    for a present empty directory.
    """
    if sys.platform != "darwin":
        raise PairedRollbackError("paired_rollback_publication_unsupported")

    if type(manifest_version) is not int or manifest_version not in (1, 2):
        raise PairedRollbackError("paired_rollback_manifest_version_invalid")
    if manifest_version == 2 and pack_roots is None:
        raise PairedRollbackError("paired_rollback_pack_roots_required")

    # The maintenance staging module imports POSIX flock.
    from ..backup_command import _staging_directory

    try:
        with paths.acquire_writer() as writer_lease:
            workspace = validate_recovery(paths.root, writer_lease_held=True)
            if workspace.principal != expected_scope:
                raise PairedRollbackError("paired_rollback_scope_mismatch")
            if type(verified_workspace_schema) is not int or workspace.schema_version != verified_workspace_schema:
                raise PairedRollbackError("paired_rollback_installer_mismatch")
            pack_snapshot = None
            if pack_roots is not None:
                observed = capture_pack_snapshot(paths, writer_lease=writer_lease, trusted_keys=pack_roots)
                observed_packs = observed.packs
                if len(observed_packs) != len(verified_packs) or set(observed_packs) != set(verified_packs):
                    raise PairedRollbackError("paired_rollback_pack_mismatch")
                if manifest_version == 2:
                    pack_snapshot = observed
                    verified_packs = observed.packs

            with _staging_directory(paths.root) as staging, _archive_stage(staging) as stage:
                # Export holds the SQLite snapshot and encrypted archive at the same time.
                require_free_space(stage, 2 * paths.database.stat().st_size + _ARCHIVE_OVERHEAD)
                with TemporaryFile(dir=stage) as archive:
                    export_encrypted_backup(paths.database, stage, archive, key)
                    archive.seek(0)
                    try:
                        spool_records = capture_stopped_spool()
                    except Exception:
                        raise PairedRollbackError("paired_rollback_spool_unavailable") from None
                    return publish_captured_rollback_set(
                        paths, archive, key, writer_lease=writer_lease, set_id=set_id,
                        expected_scope=expected_scope, verified_installer=verified_installer,
                        verified_workspace_schema=verified_workspace_schema,
                        spool_records=spool_records, verified_packs=verified_packs, pack_snapshot=pack_snapshot,
                    )
    except RecoveryOpenError as error:
        reason = error.code.removeprefix("recovery_")
        raise PairedRollbackError(f"paired_rollback_capture_workspace_{reason}") from None
    except (
        WorkspacePathError, BackupArchiveError, BackupCryptoError, IntelPackStoreError, SnapshotError, StorageQuotaError,
    ) as error:
        raise PairedRollbackError(error.code) from None
    except OSError:
        raise PairedRollbackError("paired_rollback_capture_unavailable") from None
