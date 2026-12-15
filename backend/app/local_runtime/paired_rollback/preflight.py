"""
[INPUT]: Uses the immutable archive stream, private spool capture, backup key, and independently verified installer and pack identities.
[OUTPUT]: Seals V1 or snapshot-backed V2 manifest payloads and yields verified rollback inputs to the native coordinator.
[POS]: Binds capture and preflight to the same archive, SQLite, spool, and receipt checks before native publication or replay.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, Iterator

from ..identity import LocalPrincipal
from .manifest import (
    MAX_PAIRED_MANIFEST_BYTES,
    PairedArchive,
    PairedInstaller,
    PairedManifest,
    PairedManifestError,
    PairedPack,
    PairedSpool,
    PairedSpoolRecord,
    PairedSQLite,
    _MAX_I64,
    _MAX_SPOOL_BYTES,
    _MAX_SPOOL_RECORD_BYTES,
    _MAX_SPOOL_RECORDS,
    _SESSION_ID,
    _reject_constant,
    _unique_fields,
    decode_paired_manifest,
)
from .manifest_crypto import open_paired_manifest, seal_paired_manifest
from .replay_admission import PairedReplayAdmissionError, validate_paired_replay_admission
from .snapshot import PairedSnapshot, open_paired_snapshot
from ..telemetry_contract import TelemetryBatch
from ..telemetry_ingest import telemetry_record_digest
from ..workspace import read_workspace


if TYPE_CHECKING:
    from .pack_evidence import PackCaptureEvidence


class PairedRollbackError(ValueError):
    """A redacted rollback binding failure."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class StoredSpoolRecord:
    session_id: str
    sequence: int
    payload: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerifiedRollbackSnapshot:
    manifest: PairedManifest = field(repr=False)
    manifest_sha256: str
    snapshot: PairedSnapshot = field(repr=False)
    spool_records: tuple[StoredSpoolRecord, ...] = field(repr=False)


def _snapshot_identities(snapshot: PairedSnapshot) -> tuple[PairedArchive, PairedSQLite]:
    return (
        PairedArchive(snapshot.archive_byte_count, snapshot.archive_sha256),
        PairedSQLite(snapshot.sqlite_byte_count, snapshot.sqlite_sha256, snapshot.schema_version),
    )


def _capture_spool(records: tuple[StoredSpoolRecord, ...] | None) -> PairedSpool:
    if records is None:
        raise PairedRollbackError("paired_rollback_spool_missing")
    if not isinstance(records, tuple) or len(records) > _MAX_SPOOL_RECORDS:
        raise PairedRollbackError("paired_rollback_spool_invalid")

    previous = None
    total_bytes = 0
    for record in records:
        if (
            not isinstance(record, StoredSpoolRecord)
            or not isinstance(record.session_id, str)
            or _SESSION_ID.fullmatch(record.session_id) is None
            or type(record.sequence) is not int
            or not 1 <= record.sequence <= _MAX_I64
            or not isinstance(record.payload, bytes)
            or not 1 <= len(record.payload) <= _MAX_SPOOL_RECORD_BYTES
        ):
            raise PairedRollbackError("paired_rollback_spool_invalid")
        identity = (record.session_id, record.sequence)
        total_bytes += len(record.payload)
        if (previous is not None and identity <= previous) or total_bytes > _MAX_SPOOL_BYTES:
            raise PairedRollbackError("paired_rollback_spool_invalid")
        previous = identity

    return PairedSpool(1, "pending" if records else "empty", tuple(
        PairedSpoolRecord(record.session_id, record.sequence, len(record.payload), sha256(record.payload).hexdigest())
        for record in records
    ))


def _verify_spool(
    expected: PairedSpool, captured: tuple[StoredSpoolRecord, ...] | None,
) -> list[TelemetryBatch]:
    if captured is None:
        raise PairedRollbackError("paired_rollback_spool_missing")
    if len(captured) != len(expected.records):
        raise PairedRollbackError("paired_rollback_spool_mismatch")
    batches = []
    for entry, record in zip(expected.records, captured, strict=True):
        if (
            record.session_id != entry.session_id
            or type(record.sequence) is not int
            or record.sequence != entry.sequence
            or not isinstance(record.payload, bytes)
            or len(record.payload) != entry.byte_count
            or sha256(record.payload).hexdigest() != entry.sha256
        ):
            raise PairedRollbackError("paired_rollback_spool_mismatch")
        try:
            payload = json.loads(
                record.payload.decode("utf-8"),
                object_pairs_hook=_unique_fields,
                parse_constant=_reject_constant,
            )
            batch = TelemetryBatch.model_validate(payload)
        except (ValueError, RecursionError):
            raise PairedRollbackError("paired_rollback_spool_invalid") from None
        if (
            batch.session_id != entry.session_id
            or len(batch.records) != 1
            or batch.records[0].seq != entry.sequence
        ):
            raise PairedRollbackError("paired_rollback_spool_invalid")
        batches.append(batch)
    return batches


def _verify_replay(snapshot: PairedSnapshot, batches: list[TelemetryBatch]) -> None:
    if not batches:
        return
    scope = (snapshot.principal.organization_id, snapshot.principal.installation_id)
    try:
        with read_workspace(snapshot.database) as connection:
            for batch in batches:
                record = batch.records[0]
                row = connection.execute(
                    """SELECT r.record_digest FROM telemetry_sessions s
                       LEFT JOIN telemetry_receipts r
                         ON r.organization_id = s.organization_id AND r.sensor_id = s.sensor_id
                         AND r.session_id = s.session_id AND r.seq = ?
                       WHERE s.organization_id = ? AND s.sensor_id = ? AND s.session_id = ?
                         AND s.committed_through_seq >= ?""",
                    (record.seq, *scope, batch.session_id, record.seq),
                ).fetchone()
                if row is not None and row[0] != telemetry_record_digest(record):
                    raise PairedRollbackError("paired_rollback_receipt_conflict")
            validate_paired_replay_admission(connection, snapshot.principal, batches)
    except PairedReplayAdmissionError as error:
        raise PairedRollbackError(error.code) from None
    except sqlite3.Error:
        raise PairedRollbackError("paired_rollback_receipts_unavailable") from None


def seal_captured_rollback_manifest(
    archive: BinaryIO,
    staging_directory: Path,
    key: bytes,
    *,
    set_id: str,
    expected_scope: LocalPrincipal,
    verified_installer: PairedInstaller,
    verified_workspace_schema: int,
    spool_records: tuple[StoredSpoolRecord, ...] | None,
    verified_packs: tuple[PairedPack, ...],
    pack_snapshot: PackCaptureEvidence | None = None,
) -> bytes:
    """Seal V1 by default or V2 with evidence from the leased source pointer.

    The caller supplies the open, immutable archive at its start, verified installer
    and pack identities, and immutable records from the dedicated spool directory.
    A missing directory is represented by None. Publication belongs to the caller.
    """
    if (
        not isinstance(verified_installer, PairedInstaller)
        or not isinstance(verified_packs, tuple)
        or len(verified_packs) > 2
        or not all(isinstance(pack, PairedPack) for pack in verified_packs)
    ):
        raise PairedManifestError("paired_manifest_invalid_payload")
    if isinstance(verified_installer.release_id, str) and len(verified_installer.release_id) > MAX_PAIRED_MANIFEST_BYTES:
        raise PairedManifestError("paired_manifest_too_large")

    if pack_snapshot is not None and pack_snapshot.packs != verified_packs:
        raise PairedRollbackError("paired_rollback_pack_mismatch")
    spool = _capture_spool(spool_records)
    batches = _verify_spool(spool, spool_records)
    with open_paired_snapshot(archive, staging_directory, key) as snapshot:
        if snapshot.principal != expected_scope:
            raise PairedRollbackError("paired_rollback_scope_mismatch")
        if type(verified_workspace_schema) is not int or snapshot.schema_version != verified_workspace_schema:
            raise PairedRollbackError("paired_rollback_installer_mismatch")
        archive_identity, sqlite_identity = _snapshot_identities(snapshot)
        manifest = PairedManifest(
            version=2 if pack_snapshot is not None else 1, set_id=set_id, scope=snapshot.principal, archive=archive_identity,
            sqlite=sqlite_identity, installer=verified_installer, spool=spool, packs=verified_packs,
            pack_highest_revision=pack_snapshot.highest_revision if pack_snapshot is not None else None,
        )
        payload = asdict(manifest)
        if pack_snapshot is None:
            del payload["pack_highest_revision"]
        try:
            raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise PairedManifestError("paired_manifest_invalid_payload") from None
        decode_paired_manifest(raw)
        _verify_replay(snapshot, batches)
        return seal_paired_manifest(raw, key)


@contextmanager
def open_verified_rollback_snapshot(
    manifest_envelope: bytes,
    archive: BinaryIO,
    staging_directory: Path,
    key: bytes,
    *,
    expected_set_id: str,
    expected_scope: LocalPrincipal,
    verified_installer: PairedInstaller,
    verified_workspace_schema: int,
    spool_records: tuple[StoredSpoolRecord, ...] | None,
    verified_packs: tuple[PairedPack, ...],
) -> Iterator[VerifiedRollbackSnapshot]:
    """Verify bindings with caller-verified release and pack evidence before staging a snapshot.

    The native caller must hold its capture or import lease and supply immutable spool bytes.
    The staged database is available through context exit. Authorization and replay belong to the caller.
    """
    manifest = decode_paired_manifest(open_paired_manifest(manifest_envelope, key))
    if manifest.set_id != expected_set_id or manifest.scope != expected_scope:
        raise PairedRollbackError("paired_rollback_scope_mismatch")
    if (
        manifest.installer != verified_installer
        or manifest.sqlite.schema_version != verified_workspace_schema
    ):
        raise PairedRollbackError("paired_rollback_installer_mismatch")
    if len(verified_packs) != len(manifest.packs) or set(verified_packs) != set(manifest.packs):
        raise PairedRollbackError("paired_rollback_pack_mismatch")
    batches = _verify_spool(manifest.spool, spool_records)

    with open_paired_snapshot(archive, staging_directory, key) as snapshot:
        archive_identity, sqlite_identity = _snapshot_identities(snapshot)
        if (
            snapshot.principal != manifest.scope
            or archive_identity != manifest.archive
            or sqlite_identity != manifest.sqlite
        ):
            raise PairedRollbackError("paired_rollback_snapshot_mismatch")
        _verify_replay(snapshot, batches)
        yield VerifiedRollbackSnapshot(manifest, sha256(manifest_envelope).hexdigest(), snapshot, spool_records or ())
