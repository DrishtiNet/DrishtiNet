"""
[INPUT]: Uses verified rollback identity, private workspace descriptors, and caller-verified replay acknowledgements.
[OUTPUT]: Initializes, checks, and completes the durable paired recovery binding.
[POS]: Binds one verified rollback set to the recovery root controlled by the target writer lease.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import os
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import BinaryIO, Callable, Iterator, Literal, cast
from uuid import UUID

from ..identity import LocalPrincipal, PrincipalError
from .manifest import _SHA256, _fields, _reject_constant, _scope, _text, _unique_fields
from ..paths import (
    WorkspacePathError,
    WorkspacePaths,
    _check_platform,
    _private_directory,
    _private_file_exists,
    _validate_private_file,
    fcntl,
)

_BINDING = "paired-recovery-binding.json"
_STAGE = ".paired-recovery-binding.stage"
_VERSION = 1
_MAX_BINDING_BYTES = 1024
_MAX_FILE_ID = (1 << 64) - 1

PairedRecoveryState = Literal["pending", "complete"]


class PairedRecoveryBindingError(ValueError):
    """A stable, redacted paired recovery persistence failure."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True, repr=False)
class PairedRecoveryIdentity:
    set_id: str
    manifest_sha256: str
    principal: LocalPrincipal

    def __post_init__(self) -> None:
        try:
            parsed = UUID(_text(self.set_id))
        except ValueError:
            raise PairedRecoveryBindingError("paired_recovery_binding_invalid") from None
        if (
            parsed.version != 4
            or str(parsed) != self.set_id
            or not isinstance(self.manifest_sha256, str)
            or _SHA256.fullmatch(self.manifest_sha256) is None
            or not isinstance(self.principal, LocalPrincipal)
        ):
            raise PairedRecoveryBindingError("paired_recovery_binding_invalid")


@contextmanager
def _open_target(paths: WorkspacePaths) -> Iterator[tuple[int, os.stat_result]]:
    try:
        _check_platform()
        root = WorkspacePaths.from_root(paths.root).root
        with _private_directory(root) as root_fd:
            with _private_directory(paths.workspace_dir.name, parent_fd=root_fd) as workspace_fd:
                yield workspace_fd, os.fstat(root_fd)
    except WorkspacePathError as error:
        code = "invalid" if error.code == "unsafe_workspace_path" else "unavailable"
        raise PairedRecoveryBindingError(f"paired_recovery_binding_{code}") from None
    except OSError:
        raise PairedRecoveryBindingError("paired_recovery_binding_unavailable") from None


def _require_writer(name: str, workspace_fd: int, writer_lease: BinaryIO) -> None:
    try:
        writer_fd = writer_lease.fileno()
        held = os.fstat(writer_fd)
        _validate_private_file(held)
        if not _private_file_exists(name, workspace_fd):
            raise ValueError
        probe_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=workspace_fd)
        try:
            current = os.fstat(probe_fd)
            _validate_private_file(current)
            if not os.path.samestat(held, current):
                raise ValueError
            # The probe must see an exclusive lock, and only its owner can reassert it.
            try:
                fcntl.flock(probe_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                fcntl.flock(writer_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                raise ValueError
        finally:
            os.close(probe_fd)
    except (AttributeError, OSError, TypeError, ValueError, WorkspacePathError):
        raise PairedRecoveryBindingError("paired_recovery_binding_lease_required") from None


def _decode(data: bytes) -> tuple[PairedRecoveryIdentity, tuple[int, int], PairedRecoveryState]:
    try:
        if len(data) > _MAX_BINDING_BYTES:
            raise ValueError
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant,
        )
        fields = _fields(value, "version", "set_id", "manifest_sha256", "principal", "target", "state")
        version = fields["version"]
        if type(version) is not int or version != _VERSION:
            raise ValueError
        identity = PairedRecoveryIdentity(
            _text(fields["set_id"]), _text(fields["manifest_sha256"]), _scope(fields["principal"]),
        )
        target = _fields(fields["target"], "device", "inode")
        device, inode = target["device"], target["inode"]
        if type(device) is not int or not 0 <= device <= _MAX_FILE_ID:
            raise ValueError
        if type(inode) is not int or not 1 <= inode <= _MAX_FILE_ID:
            raise ValueError
        state = fields["state"]
        if state not in ("pending", "complete"):
            raise ValueError
        return identity, (device, inode), cast(PairedRecoveryState, state)
    except (ValueError, PrincipalError, RecursionError):
        raise PairedRecoveryBindingError("paired_recovery_binding_invalid") from None


def _read_binding(
    workspace_fd: int, root: os.stat_result, identity: PairedRecoveryIdentity,
) -> PairedRecoveryState | None:
    if not _private_file_exists(_BINDING, workspace_fd):
        return None
    fd = os.open(_BINDING, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=workspace_fd)
    with os.fdopen(fd, "rb") as binding:
        _validate_private_file(os.fstat(binding.fileno()))
        stored, target, state = _decode(binding.read(_MAX_BINDING_BYTES + 1))
    if stored != identity or target != (root.st_dev, root.st_ino):
        raise PairedRecoveryBindingError("paired_recovery_binding_mismatch")
    return state


def _write_binding(
    workspace_fd: int, root: os.stat_result, identity: PairedRecoveryIdentity, state: PairedRecoveryState,
) -> None:
    data = json.dumps({
        "version": _VERSION,
        "set_id": identity.set_id,
        "manifest_sha256": identity.manifest_sha256,
        "principal": {
            "workspace_id": identity.principal.workspace_id,
            "organization_id": identity.principal.organization_id,
            "installation_id": identity.principal.installation_id,
        },
        "target": {"device": root.st_dev, "inode": root.st_ino},
        "state": state,
    }, separators=(",", ":")).encode("utf-8")

    # The target writer lease serializes publication and reclamation of an interrupted stage.
    if _private_file_exists(_STAGE, workspace_fd):
        os.unlink(_STAGE, dir_fd=workspace_fd)
    fd = os.open(
        _STAGE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=workspace_fd,
    )
    try:
        with os.fdopen(fd, "wb") as stage:
            _validate_private_file(os.fstat(stage.fileno()))
            stage.write(data)
            stage.flush()
            os.fsync(stage.fileno())
        os.replace(_STAGE, _BINDING, src_dir_fd=workspace_fd, dst_dir_fd=workspace_fd)
    finally:
        with suppress(OSError):
            os.unlink(_STAGE, dir_fd=workspace_fd)


def initialize_paired_recovery_binding(
    paths: WorkspacePaths, identity: PairedRecoveryIdentity, *, writer_lease: BinaryIO,
) -> PairedRecoveryState:
    """Bind a new staged target after the caller verifies its exact backup-point bytes and scope.

    Keep the target writer lease open and serialize operations on it. Resume through the
    check function. Initialization can create a binding when the file is absent.
    """
    with _open_target(paths) as (workspace_fd, root):
        _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
        state = _read_binding(workspace_fd, root, identity)
        if state is None:
            state = "pending"
            _write_binding(workspace_fd, root, identity, state)
        os.fsync(workspace_fd)
        return state


def check_paired_recovery_binding(
    paths: WorkspacePaths, identity: PairedRecoveryIdentity, *, writer_lease: BinaryIO,
) -> PairedRecoveryState:
    """Read the binding after re-verifying the source set and reopened target principal.

    Keep the target writer lease open through the check and any replay decision.
    """
    with _open_target(paths) as (workspace_fd, root):
        _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
        state = _read_binding(workspace_fd, root, identity)
        if state is None:
            raise PairedRecoveryBindingError("paired_recovery_binding_missing")
        return state


def complete_paired_recovery_binding(
    paths: WorkspacePaths,
    identity: PairedRecoveryIdentity,
    *,
    writer_lease: BinaryIO,
    verify_replay_complete: Callable[[PairedRecoveryIdentity], bool],
) -> PairedRecoveryState:
    """Persist completion under the target writer lease after the trusted verifier returns True.

    The verifier must establish a valid authenticated acknowledgement for every entry in
    the exact verified inventory on this target, or confirm the authenticated empty inventory.
    Keep the lease open and serialize operations on it through verification and publication.
    An already-complete binding can be synced again without rerunning verification.
    """
    with _open_target(paths) as (workspace_fd, root):
        _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
        state = _read_binding(workspace_fd, root, identity)
        if state is None:
            raise PairedRecoveryBindingError("paired_recovery_binding_missing")
        if state == "pending":
            try:
                proven = verify_replay_complete(identity)
            except Exception:
                raise PairedRecoveryBindingError("paired_recovery_completion_unproven") from None
            if proven is not True:
                raise PairedRecoveryBindingError("paired_recovery_completion_unproven")
            _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
            _write_binding(workspace_fd, root, identity, "complete")
        os.fsync(workspace_fd)
        return "complete"
