"""
[INPUT]: Uses private workspace paths under the caller's writer lease and a signed envelope verifier.
[OUTPUT]: Provides atomic activation, verified active reads, locked capture snapshots of both roles and revision history, one-step rollback, and private restoration of authenticated revision history.
[POS]: Publishes immutable envelopes before advancing the filesystem pointer. The pointer keeps the revision high-water mark across rollback.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass
from uuid import uuid4

from .paths import (
    WorkspacePathError,
    WorkspacePaths,
    _private_directory,
    _private_file_exists,
    _storage_error,
    _validate_private_file,
)

_DIRECTORY = "intel-packs"
_POINTER = "active.json"
_POINTER_VERSION = 1
_MAX_POINTER_BYTES = 4096
_MAX_ENVELOPE_BYTES = 16 * 1024**2
_PACK_FILE = re.compile(r"[0-9a-f]{64}\.pack")
_PENDING_FILE = re.compile(r"\.pending-[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class IntelPackStoreError(Exception):
    """Stable local storage failure code with no envelope or path details."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class IntelPackIdentity:
    """Verified lineage, positive revision, and SHA-256 of the exact signed envelope."""

    pack_id: str
    revision: int
    sha256: str


@dataclass(frozen=True, slots=True)
class StoredIntelPack:
    identity: IntelPackIdentity
    envelope: bytes
    rollback_available: bool = False


@dataclass(frozen=True, slots=True)
class IntelPackCaptureSnapshot:
    active: StoredIntelPack | None
    prior: StoredIntelPack | None
    highest_revision: int | None


@dataclass(frozen=True, slots=True)
class _Pointer:
    active: IntelPackIdentity
    prior: IntelPackIdentity | None
    highest_revision: int


def _valid_revision(revision: object) -> bool:
    return type(revision) is int and revision > 0


def _valid_identity(identity: IntelPackIdentity) -> bool:
    return (
        isinstance(identity.pack_id, str)
        and bool(identity.pack_id.strip())
        and _valid_revision(identity.revision)
        and isinstance(identity.sha256, str)
        and _SHA256.fullmatch(identity.sha256) is not None
    )


def _read_file(directory_fd: int, name: str, limit: int) -> bytes | None:
    if not _private_file_exists(name, directory_fd):
        return None
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb", buffering=0) as source:
        info = os.fstat(fd)
        _validate_private_file(info)
        if info.st_size > limit:
            raise IntelPackStoreError("intel_pack_file_too_large")
        data = source.read(info.st_size)
        if len(data) != info.st_size or os.fstat(fd).st_size != info.st_size:
            raise IntelPackStoreError("intel_pack_file_changed")
        return data


def _read_pointer(directory_fd: int) -> tuple[_Pointer | None, bytes | None]:
    data = _read_file(directory_fd, _POINTER, _MAX_POINTER_BYTES)
    if data is None:
        return None, None
    try:
        fields = json.loads(data)
        if set(fields) != {"version", "active", "prior", "highest_revision"}:
            raise ValueError
        version = fields["version"]
        if type(version) is not int or version != _POINTER_VERSION:
            raise ValueError
        active = IntelPackIdentity(**fields["active"])
        prior = IntelPackIdentity(**fields["prior"]) if fields["prior"] is not None else None
        highest = fields["highest_revision"]
        if not (_valid_identity(active) and _valid_revision(highest) and active.revision <= highest):
            raise ValueError
        if prior is not None and not (
            _valid_identity(prior)
            and prior.pack_id == active.pack_id
            and prior.sha256 != active.sha256
            and prior.revision < active.revision == highest
        ):
            raise ValueError
    except (TypeError, ValueError, RecursionError):
        raise IntelPackStoreError("intel_pack_pointer_invalid") from None
    return _Pointer(active, prior, highest), data


@contextmanager
def _staged_file(directory_fd: int, data: bytes) -> Iterator[str]:
    name = f".pending-{uuid4().hex}"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        yield name
    finally:
        with suppress(OSError):
            os.unlink(name, dir_fd=directory_fd)


def _replace(directory_fd: int, source: str, target: str) -> None:
    os.replace(source, target, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)


def _write_pointer(directory_fd: int, pointer: _Pointer, previous: bytes | None) -> None:
    try:
        data = json.dumps({"version": _POINTER_VERSION, **asdict(pointer)}, separators=(",", ":")).encode()
    except ValueError:
        raise IntelPackStoreError("intel_pack_pointer_too_large") from None
    if len(data) > _MAX_POINTER_BYTES:
        raise IntelPackStoreError("intel_pack_pointer_too_large")

    with ExitStack() as stages:
        pending = stages.enter_context(_staged_file(directory_fd, data))
        original = None
        if previous is not None:
            original = stages.enter_context(_staged_file(directory_fd, previous))
        # Sync the envelope and restoration stage before committing the pointer.
        os.fsync(directory_fd)
        _replace(directory_fd, pending, _POINTER)
        try:
            os.fsync(directory_fd)
        except OSError:
            try:
                if original is None:
                    os.unlink(_POINTER, dir_fd=directory_fd)
                else:
                    _replace(directory_fd, original, _POINTER)
                os.fsync(directory_fd)
            except OSError:
                raise IntelPackStoreError("intel_pack_commit_uncertain") from None
            raise


def _envelope_name(identity: IntelPackIdentity) -> str:
    return f"{identity.sha256}.pack"


def _publish_envelope(directory_fd: int, identity: IntelPackIdentity, envelope: bytes) -> None:
    name = _envelope_name(identity)
    existing = _read_file(directory_fd, name, _MAX_ENVELOPE_BYTES)
    if existing is None:
        with _staged_file(directory_fd, envelope) as pending:
            _replace(directory_fd, pending, name)
    elif existing != envelope:
        raise IntelPackStoreError("intel_pack_verification_failed")


def _prune_unreferenced(directory_fd: int, pointer: _Pointer) -> None:
    """Reclaim app-owned pack and staging files after the pointer is durable."""
    keep = {_envelope_name(pointer.active)}
    if pointer.prior is not None:
        keep.add(_envelope_name(pointer.prior))
    with suppress(OSError):
        os.fsync(directory_fd)
        for name in os.listdir(directory_fd):
            if name in keep or not (_PACK_FILE.fullmatch(name) or _PENDING_FILE.fullmatch(name)):
                continue
            with suppress(OSError, WorkspacePathError):
                if _private_file_exists(name, directory_fd):
                    os.unlink(name, dir_fd=directory_fd)
        os.fsync(directory_fd)


class IntelPackStore:
    """Use during the caller's workspace writer lease with a local, non-reentrant verifier."""

    def __init__(self, paths: WorkspacePaths, verify: Callable[[bytes], IntelPackIdentity]):
        self._paths = paths
        self._verify = verify

    @contextmanager
    def _directory(self, *, create: bool = False) -> Iterator[int | None]:
        try:
            with self._paths._open_workspace() as workspace_fd:
                if not create:
                    try:
                        os.stat(_DIRECTORY, dir_fd=workspace_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        yield None
                        return
                with _private_directory(_DIRECTORY, parent_fd=workspace_fd, create=create) as directory_fd:
                    # Separate requests can share the caller's workspace lease.
                    fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    if create:
                        os.fsync(workspace_fd)
                    yield directory_fd
        except WorkspacePathError as error:
            raise IntelPackStoreError(error.code) from None
        except OSError as error:
            raise IntelPackStoreError(_storage_error(error).code) from None

    def _verified_identity(self, envelope: bytes) -> IntelPackIdentity:
        if type(envelope) is not bytes or not 0 < len(envelope) <= _MAX_ENVELOPE_BYTES:
            raise IntelPackStoreError("intel_pack_envelope_size_invalid")
        try:
            verified = self._verify(envelope)
            identity = IntelPackIdentity(verified.pack_id, verified.revision, verified.sha256)
        except Exception:
            raise IntelPackStoreError("intel_pack_verification_failed") from None
        if not _valid_identity(identity) or hashlib.sha256(envelope).hexdigest() != identity.sha256:
            raise IntelPackStoreError("intel_pack_verification_failed")
        return identity

    def _read_verified(self, directory_fd: int, identity: IntelPackIdentity) -> StoredIntelPack:
        envelope = _read_file(directory_fd, _envelope_name(identity), _MAX_ENVELOPE_BYTES)
        if envelope is None:
            raise IntelPackStoreError("intel_pack_envelope_missing")
        if self._verified_identity(envelope) != identity:
            raise IntelPackStoreError("intel_pack_verification_failed")
        return StoredIntelPack(identity, envelope)

    def _verified_if_available(self, directory_fd: int, identity: IntelPackIdentity | None) -> IntelPackIdentity | None:
        if identity is not None:
            with suppress(IntelPackStoreError, WorkspacePathError, OSError):
                return self._read_verified(directory_fd, identity).identity
        return None

    def activate(self, envelope: bytes) -> IntelPackIdentity:
        """Publish a higher revision in the current lineage or accept the exact active envelope."""
        identity = self._verified_identity(envelope)
        with self._directory(create=True) as directory_fd:
            assert directory_fd is not None
            pointer, previous = _read_pointer(directory_fd)
            prior = None
            if pointer is not None:
                if identity.pack_id != pointer.active.pack_id:
                    raise IntelPackStoreError("intel_pack_lineage_mismatch")
                if identity == pointer.active:
                    if self._read_verified(directory_fd, identity).envelope != envelope:
                        raise IntelPackStoreError("intel_pack_verification_failed")
                    _prune_unreferenced(directory_fd, pointer)
                    return identity
                if identity.revision <= pointer.highest_revision:
                    raise IntelPackStoreError("intel_pack_revision_not_increasing")
                prior = self._verified_if_available(directory_fd, pointer.active)
                if prior is None:
                    prior = self._verified_if_available(directory_fd, pointer.prior)

            _publish_envelope(directory_fd, identity, envelope)
            published = _Pointer(identity, prior, identity.revision)
            _write_pointer(directory_fd, published, previous)
            _prune_unreferenced(directory_fd, published)
        return identity

    def _restore_verified_packs(
        self, active: StoredIntelPack, prior: StoredIntelPack | None, highest_revision: int,
    ) -> None:
        """Publish caller-authenticated envelopes and history into a pending paired target."""
        expected = _Pointer(active.identity, prior.identity if prior else None, highest_revision)
        packs = (active, prior) if prior is not None else (active,)
        with self._directory(create=True) as directory_fd:
            assert directory_fd is not None
            pointer, previous = _read_pointer(directory_fd)
            if pointer is not None:
                if pointer != expected:
                    raise IntelPackStoreError("intel_pack_restore_conflict")
                # A previous process could have exited between pointer rename and directory sync.
                os.fsync(directory_fd)
                return  # The caller reverifies the referenced bytes under its writer lease.
            allowed = {_envelope_name(pack.identity) for pack in packs}
            if any(_PACK_FILE.fullmatch(name) and name not in allowed for name in os.listdir(directory_fd)):
                raise IntelPackStoreError("intel_pack_restore_conflict")
            missing = []
            for pack in packs:
                existing = _read_file(directory_fd, _envelope_name(pack.identity), _MAX_ENVELOPE_BYTES)
                if existing is None:
                    missing.append(pack)
                elif existing != pack.envelope:
                    raise IntelPackStoreError("intel_pack_restore_conflict")
            for pack in missing:
                _publish_envelope(directory_fd, pack.identity, pack.envelope)
            _write_pointer(directory_fd, expected, previous)

    def read_active(self) -> StoredIntelPack | None:
        """Return the reverified active envelope, or None before the first activation."""
        with self._directory() as directory_fd:
            if directory_fd is None:
                return None
            pointer, _ = _read_pointer(directory_fd)
            if pointer is None:
                return None
            stored = self._read_verified(directory_fd, pointer.active)
            prior = self._verified_if_available(directory_fd, pointer.prior)
            return StoredIntelPack(stored.identity, stored.envelope, prior is not None)

    def read_for_capture(self) -> tuple[StoredIntelPack | None, StoredIntelPack | None]:
        snapshot = self.read_capture_snapshot()
        return snapshot.active, snapshot.prior

    def read_capture_snapshot(self) -> IntelPackCaptureSnapshot:
        """Read verified roles and revision history from one locked pointer."""
        with self._directory() as directory_fd:
            if directory_fd is None:
                return IntelPackCaptureSnapshot(None, None, None)
            pointer, _ = _read_pointer(directory_fd)
            if pointer is None:
                if any(_PACK_FILE.fullmatch(name) for name in os.listdir(directory_fd)):
                    raise IntelPackStoreError("intel_pack_pointer_invalid")
                return IntelPackCaptureSnapshot(None, None, None)
            active = self._read_verified(directory_fd, pointer.active)
            prior = None
            if pointer.prior is not None:
                prior = self._read_verified(directory_fd, pointer.prior)
            return IntelPackCaptureSnapshot(active, prior, pointer.highest_revision)

    def has_verified_prior(self) -> bool:
        """Check rollback eligibility even if the active envelope is unavailable."""
        with self._directory() as directory_fd:
            if directory_fd is None:
                return False
            pointer, _ = _read_pointer(directory_fd)
            return pointer is not None and self._verified_if_available(directory_fd, pointer.prior) is not None

    def rollback(self) -> IntelPackIdentity:
        """Activate the reverified prior envelope and consume the rollback entry."""
        with self._directory() as directory_fd:
            if directory_fd is None:
                raise IntelPackStoreError("intel_pack_no_prior")
            pointer, previous = _read_pointer(directory_fd)
            if pointer is None or pointer.prior is None:
                raise IntelPackStoreError("intel_pack_no_prior")
            identity = self._read_verified(directory_fd, pointer.prior).identity
            published = _Pointer(identity, None, pointer.highest_revision)
            _write_pointer(directory_fd, published, previous)
            _prune_unreferenced(directory_fd, published)
        return identity
