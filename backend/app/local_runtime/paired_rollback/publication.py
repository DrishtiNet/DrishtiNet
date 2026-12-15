"""
[INPUT]: Uses the leased capture root, immutable archive and spool capture, backup key, and verified release evidence, and optional leased pack history for V2.
[OUTPUT]: Publishes rollback sets, reads authenticated manifest evidence for consent, and holds a fully verified snapshot open for replay.
[POS]: Owns the macOS filesystem transaction and reclaims interrupted private stages under the capture lease.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import ctypes
import errno
import os
import shutil
import stat
import sys
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, Iterator
from uuid import UUID, uuid4

from ..backup_crypto import BackupCryptoError, _CHUNK_BYTES, _read, _write_all
from ..identity import LocalPrincipal
from ..paths import (
    WorkspacePathError,
    WorkspacePaths,
    _check_platform,
    _private_directory,
    _validate_private_file,
)
from ..storage_quota import StorageQuotaError, require_free_space
from .manifest import (
    MAX_PAIRED_MANIFEST_BYTES,
    PairedInstaller,
    PairedManifest,
    PairedManifestError,
    PairedPack,
    _MAX_ARCHIVE_BYTES,
    decode_paired_manifest,
)
from .manifest_crypto import PairedManifestCryptoError, _HEADER, _TAG_BYTES, open_paired_manifest
from .preflight import (
    PairedRollbackError,
    StoredSpoolRecord,
    VerifiedRollbackSnapshot,
    open_verified_rollback_snapshot,
    seal_captured_rollback_manifest,
)
from .recovery_binding import PairedRecoveryBindingError, PairedRecoveryIdentity, _require_writer
from .snapshot import PairedSnapshotError

if TYPE_CHECKING:
    from .pack_evidence import PackCaptureEvidence

_SETS = "rollback-sets"
_ARCHIVE = "archive.dnbackup"
_MANIFEST = "manifest.sealed"
_SPOOL = "spool"
_STAGE_PREFIX = ".stage-"
_MAX_ENVELOPE_BYTES = MAX_PAIRED_MANIFEST_BYTES + _HEADER.size + _TAG_BYTES
_RENAME_EXCL = 0x00000004  # Darwin sys/stdio.h


def _is_set_id(set_id: str) -> bool:
    if not isinstance(set_id, str) or len(set_id) != 36:
        return False
    try:
        parsed = UUID(set_id)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == set_id


def _require_set_id(set_id: str) -> None:
    if not _is_set_id(set_id):
        raise PairedRollbackError("paired_rollback_publication_invalid_id")


def _require_capture_writer(paths: WorkspacePaths, root_fd: int, writer_lease: BinaryIO) -> None:
    with _private_directory(paths.workspace_dir.name, parent_fd=root_fd) as workspace_fd:
        _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)


def _has_exact_name(directory_fd: int, name: str) -> bool:
    with os.scandir(directory_fd) as entries:
        return any(entry.name == name for entry in entries)


def _require_named_directory(parent_fd: int, name: str, directory_fd: int) -> None:
    named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not os.path.samestat(named, os.fstat(directory_fd)):
        raise PairedRollbackError("paired_rollback_publication_unsafe")


def _reclaim_stages(sets_fd: int) -> None:
    removed = False
    volume = os.fstat(sets_fd).st_dev
    for name in os.listdir(sets_fd):
        if not name.startswith(_STAGE_PREFIX) or not _is_set_id(name[len(_STAGE_PREFIX):]):
            continue
        with suppress(FileNotFoundError):
            info = os.stat(name, dir_fd=sets_fd, follow_symlinks=False)
            if (
                not stat.S_ISDIR(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o700
                or info.st_uid != os.geteuid()
                or info.st_dev != volume
            ):
                continue
            with _private_directory(name, parent_fd=sets_fd) as stage_fd:
                _require_named_directory(sets_fd, name, stage_fd)
                if not os.path.samestat(info, os.fstat(stage_fd)):
                    raise PairedRollbackError("paired_rollback_publication_unsafe")
                shutil.rmtree(name, dir_fd=sets_fd)
                removed = True
    if removed:
        os.fsync(sets_fd)


@contextmanager
def _open_sets(
    paths: WorkspacePaths, writer_lease: BinaryIO, *, create: bool,
) -> Iterator[tuple[Path, int, int]]:
    if sys.platform != "darwin":
        raise PairedRollbackError("paired_rollback_publication_unsupported")
    try:
        _check_platform()
        root = WorkspacePaths.from_root(paths.root).root
        with _private_directory(root) as root_fd:
            _require_capture_writer(paths, root_fd, writer_lease)
            with _private_directory(_SETS, parent_fd=root_fd, create=create) as sets_fd:
                if not _has_exact_name(root_fd, _SETS) or os.fstat(sets_fd).st_dev != os.fstat(root_fd).st_dev:
                    raise PairedRollbackError("paired_rollback_publication_unsafe")
                if create:
                    os.fsync(root_fd)
                yield root, root_fd, sets_fd
    except PairedRecoveryBindingError:
        raise PairedRollbackError("paired_rollback_publication_lease_required") from None
    except WorkspacePathError as error:
        code = "unsafe" if error.code == "unsafe_workspace_path" else "unavailable"
        raise PairedRollbackError(f"paired_rollback_publication_{code}") from None
    except (
        BackupCryptoError, PairedManifestError, PairedManifestCryptoError, PairedSnapshotError, StorageQuotaError,
    ) as error:
        raise PairedRollbackError(error.code) from None
    except OSError:
        raise PairedRollbackError("paired_rollback_publication_unavailable") from None


@contextmanager
def _stage_set(sets_fd: int) -> Iterator[tuple[str, int]]:
    name = f"{_STAGE_PREFIX}{uuid4()}"
    os.mkdir(name, mode=0o700, dir_fd=sets_fd)
    created = os.stat(name, dir_fd=sets_fd, follow_symlinks=False)
    try:
        with _private_directory(name, parent_fd=sets_fd) as stage_fd:
            if not os.path.samestat(created, os.fstat(stage_fd)):
                raise PairedRollbackError("paired_rollback_publication_unsafe")
            yield name, stage_fd
    finally:
        with suppress(FileNotFoundError):
            if os.path.samestat(created, os.stat(name, dir_fd=sets_fd, follow_symlinks=False)):
                shutil.rmtree(name, dir_fd=sets_fd)


@contextmanager
def _new_file(directory_fd: int, name: str) -> Iterator[BinaryIO]:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as file:
        _validate_private_file(os.fstat(fd))
        yield file
        file.flush()
        os.fsync(fd)


@contextmanager
def _open_file(directory_fd: int, name: str, limit: int) -> Iterator[tuple[BinaryIO, int]]:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    try:
        info = os.fstat(fd)
        _validate_private_file(info)
        if not 1 <= info.st_size <= limit:
            raise PairedRollbackError("paired_rollback_publication_invalid_size")
        with os.fdopen(fd, "rb", closefd=False) as file:
            yield file, info.st_size
    finally:
        os.close(fd)


def _copy_archive(source: BinaryIO, destination: BinaryIO, root: Path) -> None:
    copied = 0
    while chunk := _read(source, min(_CHUNK_BYTES, _MAX_ARCHIVE_BYTES - copied + 1)):
        copied += len(chunk)
        if copied > _MAX_ARCHIVE_BYTES:
            raise PairedRollbackError("backup_too_large")
        require_free_space(root, len(chunk))
        _write_all(destination, chunk)


def _record_name(session_id: str, sequence: int) -> str:
    return f"{session_id.encode('utf-8').hex()}.{sequence}.json"


def _require_inventory(directory_fd: int, names: set[str]) -> None:
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name not in names:
                raise PairedRollbackError("paired_rollback_publication_inventory_mismatch")
            names.remove(entry.name)
    if names:
        raise PairedRollbackError("paired_rollback_publication_inventory_mismatch")


def _read_manifest(set_fd: int, key: bytes, set_id: str) -> tuple[PairedManifest, bytes]:
    if not _has_exact_name(set_fd, _MANIFEST):
        raise PairedRollbackError("paired_rollback_publication_inventory_mismatch")
    with _open_file(set_fd, _MANIFEST, _MAX_ENVELOPE_BYTES) as (file, size):
        envelope = file.read(size + 1)
        if len(envelope) != size:
            raise PairedRollbackError("paired_rollback_publication_invalid_size")
    manifest = decode_paired_manifest(open_paired_manifest(envelope, key))
    if manifest.set_id != set_id:
        raise PairedRollbackError("paired_rollback_scope_mismatch")
    return manifest, envelope


@contextmanager
def _verify_set(
    set_fd: int, staging_directory: Path, key: bytes, *, set_id: str, expected_scope: LocalPrincipal,
    verified_installer: PairedInstaller, verified_workspace_schema: int, verified_packs: tuple[PairedPack, ...],
) -> Iterator[VerifiedRollbackSnapshot]:
    _require_inventory(set_fd, {_ARCHIVE, _MANIFEST, _SPOOL})
    manifest, envelope = _read_manifest(set_fd, key, set_id)
    entries = {_record_name(entry.session_id, entry.sequence): entry for entry in manifest.spool.records}
    records = []
    with _private_directory(_SPOOL, parent_fd=set_fd) as spool_fd:
        if os.fstat(spool_fd).st_dev != os.fstat(set_fd).st_dev:
            raise PairedRollbackError("paired_rollback_publication_unsafe")
        _require_inventory(spool_fd, set(entries))
        for name, entry in entries.items():
            with _open_file(spool_fd, name, entry.byte_count) as (file, size):
                if size != entry.byte_count:
                    raise PairedRollbackError("paired_rollback_publication_invalid_size")
                records.append(StoredSpoolRecord(entry.session_id, entry.sequence, file.read(size + 1)))

    with _open_file(set_fd, _ARCHIVE, manifest.archive.byte_count) as (archive, size):
        if size != manifest.archive.byte_count:
            raise PairedRollbackError("paired_rollback_publication_invalid_size")
        with open_verified_rollback_snapshot(
            envelope, archive, staging_directory, key, expected_set_id=set_id, expected_scope=expected_scope,
            verified_installer=verified_installer, verified_workspace_schema=verified_workspace_schema,
            spool_records=tuple(records), verified_packs=verified_packs,
        ) as verified:
            yield verified


def _rename_exclusive(directory_fd: int, stage: str, set_id: str) -> None:
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameatx_np
    except AttributeError:
        raise PairedRollbackError("paired_rollback_publication_unsupported") from None
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(directory_fd, os.fsencode(stage), directory_fd, os.fsencode(set_id), _RENAME_EXCL) != 0:
        error = ctypes.get_errno()
        if error in (errno.EEXIST, errno.ENOTEMPTY):
            raise PairedRollbackError("paired_rollback_publication_exists")
        raise OSError(error, os.strerror(error))


def publish_captured_rollback_set(
    paths: WorkspacePaths, archive: BinaryIO, key: bytes, *, writer_lease: BinaryIO, set_id: str,
    expected_scope: LocalPrincipal, verified_installer: PairedInstaller, verified_workspace_schema: int,
    spool_records: tuple[StoredSpoolRecord, ...] | None, verified_packs: tuple[PairedPack, ...],
    pack_snapshot: PackCaptureEvidence | None = None,
) -> PairedRecoveryIdentity:
    """Publish capture made under this same writer lease and the caller's spool freeze.

    Serialize operations on the lease. Keep both exclusions through return.
    Supply the archive at its start and ordered bytes from the dedicated spool.
    None means the spool directory was absent.
    """
    _require_set_id(set_id)
    if spool_records is None:
        raise PairedRollbackError("paired_rollback_spool_missing")
    with _open_sets(paths, writer_lease, create=True) as (root, root_fd, sets_fd):
        _reclaim_stages(sets_fd)
        try:
            os.stat(set_id, dir_fd=sets_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise PairedRollbackError("paired_rollback_publication_exists")

        with _stage_set(sets_fd) as (stage, stage_fd):
            staging_directory = root / _SETS / stage
            with _new_file(stage_fd, _ARCHIVE) as destination:
                _copy_archive(archive, destination, root)
            _require_capture_writer(paths, root_fd, writer_lease)
            with _open_file(stage_fd, _ARCHIVE, _MAX_ARCHIVE_BYTES) as (captured, _):
                envelope = seal_captured_rollback_manifest(
                    captured, staging_directory, key, set_id=set_id, expected_scope=expected_scope,
                    verified_installer=verified_installer, verified_workspace_schema=verified_workspace_schema,
                    spool_records=spool_records, verified_packs=verified_packs, pack_snapshot=pack_snapshot,
                )
            with _new_file(stage_fd, _MANIFEST) as file:
                _write_all(file, envelope)
            os.mkdir(_SPOOL, mode=0o700, dir_fd=stage_fd)
            with _private_directory(_SPOOL, parent_fd=stage_fd) as spool_fd:
                for record in spool_records:
                    with _new_file(spool_fd, _record_name(record.session_id, record.sequence)) as file:
                        _write_all(file, record.payload)
                os.fsync(spool_fd)

            with _verify_set(
                stage_fd, staging_directory, key, set_id=set_id, expected_scope=expected_scope,
                verified_installer=verified_installer, verified_workspace_schema=verified_workspace_schema,
                verified_packs=verified_packs,
            ) as verified:
                identity = PairedRecoveryIdentity(set_id, verified.manifest_sha256, verified.manifest.scope)
            os.fsync(stage_fd)
            _require_capture_writer(paths, root_fd, writer_lease)
            _require_named_directory(root_fd, _SETS, sets_fd)
            _require_named_directory(sets_fd, stage, stage_fd)
            _rename_exclusive(sets_fd, stage, set_id)
            os.fsync(sets_fd)
            return identity


@contextmanager
def _selected_set(sets_fd: int, set_id: str) -> Iterator[int]:
    if not _has_exact_name(sets_fd, set_id):
        raise PairedRollbackError("paired_rollback_publication_missing")
    with _private_directory(set_id, parent_fd=sets_fd) as set_fd:
        if os.fstat(set_fd).st_dev != os.fstat(sets_fd).st_dev:
            raise PairedRollbackError("paired_rollback_publication_unsafe")
        yield set_fd


@dataclass(frozen=True, slots=True)
class _InspectedRollbackManifest:
    manifest: PairedManifest = field(repr=False)
    manifest_sha256: str


def _inspect_published_rollback_set(
    paths: WorkspacePaths, key: bytes, *, writer_lease: BinaryIO, set_id: str,
) -> _InspectedRollbackManifest:
    """Read authenticated consent claims under the pinned source lease. Replay requires independent release and pack trust."""
    _require_set_id(set_id)
    with _open_sets(paths, writer_lease, create=False) as (_, root_fd, sets_fd):
        with _selected_set(sets_fd, set_id) as set_fd:
            manifest, envelope = _read_manifest(set_fd, key, set_id)
            _require_capture_writer(paths, root_fd, writer_lease)
            _require_named_directory(root_fd, _SETS, sets_fd)
            _require_named_directory(sets_fd, set_id, set_fd)
            return _InspectedRollbackManifest(manifest, sha256(envelope).hexdigest())


@contextmanager
def _open_published_rollback_set(
    paths: WorkspacePaths, key: bytes, *, writer_lease: BinaryIO, set_id: str,
    expected_scope: LocalPrincipal, verified_installer: PairedInstaller, verified_workspace_schema: int,
    verified_packs: tuple[PairedPack, ...],
) -> Iterator[VerifiedRollbackSnapshot]:
    """Keep the authenticated private copies live under the caller's serialized source lease."""
    _require_set_id(set_id)
    with _open_sets(paths, writer_lease, create=False) as (root, root_fd, sets_fd):
        _reclaim_stages(sets_fd)
        with _selected_set(sets_fd, set_id) as set_fd:
            with _stage_set(sets_fd) as (stage, _):
                with _verify_set(
                    set_fd, root / _SETS / stage, key, set_id=set_id, expected_scope=expected_scope,
                    verified_installer=verified_installer, verified_workspace_schema=verified_workspace_schema,
                    verified_packs=verified_packs,
                ) as verified:
                    _require_capture_writer(paths, root_fd, writer_lease)
                    _require_named_directory(root_fd, _SETS, sets_fd)
                    _require_named_directory(sets_fd, set_id, set_fd)
                    yield verified
            os.fsync(sets_fd)


def verify_published_rollback_set(
    paths: WorkspacePaths, key: bytes, *, writer_lease: BinaryIO, set_id: str,
    expected_scope: LocalPrincipal, verified_installer: PairedInstaller, verified_workspace_schema: int,
    verified_packs: tuple[PairedPack, ...],
) -> PairedRecoveryIdentity:
    """Reverify a published set under its current writer lease, held for one operation at a time."""
    with _open_published_rollback_set(
        paths, key, writer_lease=writer_lease, set_id=set_id, expected_scope=expected_scope,
        verified_installer=verified_installer, verified_workspace_schema=verified_workspace_schema,
        verified_packs=verified_packs,
    ) as verified:
        return PairedRecoveryIdentity(set_id, verified.manifest_sha256, verified.manifest.scope)
