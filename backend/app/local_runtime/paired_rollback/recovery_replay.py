"""
[INPUT]: Uses the pinned source lease, native-approved set digest and target path, and verified release and pack evidence.
[OUTPUT]: Returns the completed separate target and can invoke a completion callback under its writer lease.
[POS]: Runs inside the private paired recovery procedure before session finalization or retention.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import sqlite3
from collections.abc import Callable, Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO

from ..identity import LocalPrincipal
from ..intel_pack_store import IntelPackStoreError
from ..paths import WorkspacePathError, WorkspacePaths, _private_directory, _validate_private_file
from ..recovery_open import RecoveryOpenError, _require_clean_database
from ..snapshots import SnapshotError, _fingerprint, snapshot_database
from ..storage_quota import StorageQuotaError
from ..telemetry_contract import TelemetryBatch
from ..telemetry_ingest import TelemetryConflict, _TERMINAL_STATUS, ingest_batch, telemetry_record_digest
from ..workspace import WorkspaceError, _recover_workspace_staging, read_workspace, write_workspace
from .manifest import PairedInstaller, PairedPack
from .pack_evidence import capture_pack_snapshot
from .pack_restore import _restore_paired_packs
from .preflight import PairedRollbackError, VerifiedRollbackSnapshot, _verify_spool
from .publication import _open_published_rollback_set, _require_named_directory
from .recovery_binding import (
    PairedRecoveryBindingError,
    PairedRecoveryIdentity,
    PairedRecoveryState,
    check_paired_recovery_binding,
    complete_paired_recovery_binding,
)
from .recovery_target import _TARGETS, PairedRecoveryTarget, stage_paired_recovery_target
from .replay_admission import PairedReplayAdmissionError, validate_paired_replay_admission

_RECEIPT_CONFLICT = "paired_rollback_receipt_conflict"


def _verify_receipts(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    batches: list[TelemetryBatch],
    *,
    require_committed: bool,
) -> bool:
    scope = (principal.organization_id, principal.installation_id)
    all_committed = True
    for batch in batches:
        record = batch.records[0]
        row = connection.execute(
            """SELECT s.committed_through_seq, s.started_at_ms, s.ended_at_ms, s.status,
                      r.record_digest, w.observed_at_ms, w.rx_bytes, w.tx_bytes, w.rx_packets, w.tx_packets
               FROM main.telemetry_sessions s
               LEFT JOIN main.telemetry_receipts r
                 ON r.organization_id = s.organization_id AND r.sensor_id = s.sensor_id
                 AND r.session_id = s.session_id AND r.seq = ?
               LEFT JOIN main.telemetry_windows w
                 ON w.organization_id = s.organization_id AND w.sensor_id = s.sensor_id
                 AND w.session_id = s.session_id AND w.seq = ?
               WHERE s.organization_id = ? AND s.sensor_id = ? AND s.session_id = ?""",
            (record.seq, record.seq, *scope, batch.session_id),
        ).fetchone()
        if row is None or record.seq > row["committed_through_seq"]:
            if require_committed or (
                row is not None and (row["record_digest"] is not None or row["observed_at_ms"] is not None)
            ):
                raise PairedRollbackError(_RECEIPT_CONFLICT)
            all_committed = False
            continue

        if row["record_digest"] != telemetry_record_digest(record):
            raise PairedRollbackError(_RECEIPT_CONFLICT)
        if record.kind == "sample":
            matches = (
                row["observed_at_ms"], row["rx_bytes"], row["tx_bytes"], row["rx_packets"], row["tx_packets"],
            ) == (
                record.observed_at_ms, record.rx_bytes, record.tx_bytes, record.rx_packets, record.tx_packets,
            )
        elif record.kind == "start":
            matches = row["observed_at_ms"] is None and row["started_at_ms"] == record.observed_at_ms
        else:
            matches = (
                row["observed_at_ms"] is None
                and row["committed_through_seq"] == record.seq
                and row["status"] == _TERMINAL_STATUS[record.kind]
                and row["ended_at_ms"] == record.observed_at_ms
            )
        if not matches:
            raise PairedRollbackError(_RECEIPT_CONFLICT)
    return all_committed


def _publish_replayed_database(
    target: PairedRecoveryTarget, batches: list[TelemetryBatch], writer_lease: BinaryIO,
) -> None:
    paths = target.paths
    principal = target.identity.principal
    name = paths.database.name
    # Keep SQLite journals off the published target until replay is fully proven.
    with paths._open_workspace() as workspace_fd, TemporaryDirectory(
        prefix=".workspace-", dir=paths.workspace_dir,
    ) as stage:
        staged = Path(stage) / name
        with _private_directory(staged.parent.name, parent_fd=workspace_fd) as stage_fd:
            original = _fingerprint(os.stat(name, dir_fd=workspace_fd, follow_symlinks=False))
            snapshot_database(paths.database, staged)
            with write_workspace(staged) as connection:
                for batch in batches:
                    ack = ingest_batch(connection, principal.organization_id, principal.installation_id, batch)
                    if (ack.session_id, ack.committed_through_seq) != (batch.session_id, batch.records[0].seq):
                        raise PairedRollbackError("paired_rollback_ack_mismatch")
            _require_clean_database(name, stage_fd)
            with read_workspace(staged) as connection:
                try:
                    _verify_receipts(connection, principal, batches, require_committed=True)
                except PairedRollbackError:
                    raise PairedRollbackError("paired_recovery_completion_unproven") from None

            if check_paired_recovery_binding(paths, target.identity, writer_lease=writer_lease) != "pending":
                raise PairedRollbackError("paired_recovery_binding_mismatch")
            with _private_directory(paths.root) as root_fd:
                _require_named_directory(root_fd, paths.workspace_dir.name, workspace_fd)
            _require_named_directory(workspace_fd, staged.parent.name, stage_fd)
            _require_clean_database(name, workspace_fd)
            if _fingerprint(os.stat(name, dir_fd=workspace_fd, follow_symlinks=False)) != original:
                raise PairedRollbackError("paired_recovery_target_changed")
            fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=stage_fd)
            try:
                _validate_private_file(os.fstat(fd))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(name, name, src_dir_fd=stage_fd, dst_dir_fd=workspace_fd)
            os.fsync(workspace_fd)


def _replay_paired_recovery(
    verified: VerifiedRollbackSnapshot,
    target: PairedRecoveryTarget,
    *,
    writer_lease: BinaryIO,
    trusted_pack_keys: Mapping[str, bytes],
    retained_pack_envelopes: Mapping[str, bytes] | None = None,
) -> PairedRecoveryState:
    """Replay inside the caller's live verification and target staging contexts.

    The caller verifies the prior bundle, obtains consent, and holds exclusive target access.
    Supplied envelopes restore V2 pack history. Otherwise the target store must already match.
    """
    manifest = verified.manifest
    identity = PairedRecoveryIdentity(manifest.set_id, verified.manifest_sha256, manifest.scope)
    if target.identity != identity:
        raise PairedRollbackError("paired_recovery_binding_mismatch")

    paths = target.paths
    try:
        state = check_paired_recovery_binding(paths, identity, writer_lease=writer_lease)
        if retained_pack_envelopes is not None:
            _restore_paired_packs(
                verified, target, writer_lease=writer_lease,
                envelopes=retained_pack_envelopes, trusted_pack_keys=trusted_pack_keys,
            )
        else:
            restored = capture_pack_snapshot(paths, writer_lease=writer_lease, trusted_keys=trusted_pack_keys)
            if set(restored.packs) != set(manifest.packs) or (
                manifest.version == 2 and restored.highest_revision != manifest.pack_highest_revision
            ):
                raise PairedRollbackError("paired_rollback_pack_mismatch")

        batches = _verify_spool(manifest.spool, verified.spool_records)
        if state == "pending" and batches:
            _recover_workspace_staging(paths)
            with read_workspace(paths.database) as connection:
                all_committed = _verify_receipts(connection, manifest.scope, batches, require_committed=False)
                validate_paired_replay_admission(connection, manifest.scope, batches)
            if not all_committed:
                _publish_replayed_database(target, batches, writer_lease)

        def verify_completion(bound: PairedRecoveryIdentity) -> bool:
            if batches:
                with read_workspace(paths.database) as connection:
                    _verify_receipts(connection, bound.principal, batches, require_committed=True)
            return True

        return complete_paired_recovery_binding(
            paths, identity, writer_lease=writer_lease, verify_replay_complete=verify_completion,
        )
    except (
        IntelPackStoreError, PairedRecoveryBindingError, PairedReplayAdmissionError,
        RecoveryOpenError, SnapshotError, StorageQuotaError, WorkspaceError, WorkspacePathError,
    ) as error:
        raise PairedRollbackError(error.code) from None
    except TelemetryConflict:
        raise PairedRollbackError("paired_rollback_replay_conflict") from None
    except (sqlite3.Error, OSError):
        raise PairedRollbackError("paired_rollback_replay_unavailable") from None


def _replay_published_rollback_set(
    source: WorkspacePaths, key: bytes, *, source_writer_lease: BinaryIO, set_id: str,
    approved_manifest_sha256: str, approved_target_root: str, expected_scope: LocalPrincipal,
    verified_installer: PairedInstaller, verified_workspace_schema: int, verified_packs: tuple[PairedPack, ...],
    trusted_pack_keys: Mapping[str, bytes], retained_pack_envelopes: Mapping[str, bytes] | None = None,
    on_complete: Callable[[PairedRecoveryTarget, BinaryIO], None] | None = None,
) -> PairedRecoveryTarget:
    """Call under fresh native authorization with the exact absolute target path approved by the owner."""
    with _open_published_rollback_set(
        source, key, writer_lease=source_writer_lease, set_id=set_id, expected_scope=expected_scope,
        verified_installer=verified_installer, verified_workspace_schema=verified_workspace_schema,
        verified_packs=verified_packs,
    ) as verified:
        if verified.manifest_sha256 != approved_manifest_sha256:
            raise PairedRollbackError("paired_recovery_binding_mismatch")
        if str(source.root / _TARGETS / verified.manifest.set_id) != approved_target_root:
            raise PairedRollbackError("paired_recovery_target_mismatch")
        if retained_pack_envelopes is not None and verified.manifest.version != 2:
            raise PairedRollbackError("paired_rollback_pack_history_required")
        with stage_paired_recovery_target(
            source, verified, source_writer_lease=source_writer_lease,
        ) as (target, lease):
            state = _replay_paired_recovery(
                verified, target, writer_lease=lease, trusted_pack_keys=trusted_pack_keys,
                retained_pack_envelopes=retained_pack_envelopes,
            )
            completed = PairedRecoveryTarget(target.paths, target.identity, state)
            if on_complete is not None:
                on_complete(completed, lease)
            return completed
