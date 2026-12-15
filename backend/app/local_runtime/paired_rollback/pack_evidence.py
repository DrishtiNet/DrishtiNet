"""
[INPUT]: Uses the IntelPackStore, a live writer lease for the workspace, and independently approved prior-bundle pack roots.
[OUTPUT]: Supplies the shared capture and restore verifier, verified roles, and source pointer revision history.
[POS]: Binds both roles from one locked store snapshot to the exact envelope bytes for rollback capture.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO

from ..intel_pack_contract import decode_intel_pack
from ..intel_pack_signature import verify_intel_pack_envelope
from ..intel_pack_store import IntelPackIdentity, IntelPackStore, IntelPackStoreError
from ..paths import WorkspacePaths
from .manifest import PairedPack, _PACK_IDENTIFIER, _PackRole
from .recovery_binding import PairedRecoveryBindingError, _require_writer


@dataclass(frozen=True, slots=True)
class PackCaptureEvidence:
    packs: tuple[PairedPack, ...]
    highest_revision: int | None


class _PackVerifier:
    def __init__(self, trusted_keys: Mapping[str, bytes]):
        self.roots = dict(trusted_keys)
        self.signing_key_ids: dict[IntelPackIdentity, str] = {}

    def __call__(self, envelope: bytes) -> IntelPackIdentity:
        verified = verify_intel_pack_envelope(envelope, self.roots)
        pack = decode_intel_pack(verified.payload)
        if not _PACK_IDENTIFIER.fullmatch(pack.pack_id) or not _PACK_IDENTIFIER.fullmatch(verified.key_id):
            raise ValueError("Invalid paired pack identifier.")
        identity = IntelPackIdentity(pack.pack_id, pack.revision, sha256(envelope).hexdigest())
        self.signing_key_ids[identity] = verified.key_id
        return identity


    def evidence(self, role: _PackRole, identity: IntelPackIdentity, size: int) -> PairedPack:
        return PairedPack(role, identity.pack_id, identity.revision, self.signing_key_ids[identity], size, identity.sha256)


def capture_pack_evidence(
    paths: WorkspacePaths, *, writer_lease: BinaryIO, trusted_keys: Mapping[str, bytes],
) -> tuple[PairedPack, ...]:
    return capture_pack_snapshot(paths, writer_lease=writer_lease, trusted_keys=trusted_keys).packs


def capture_pack_snapshot(
    paths: WorkspacePaths, *, writer_lease: BinaryIO, trusted_keys: Mapping[str, bytes],
) -> PackCaptureEvidence:
    """Read under the caller's writer lease using its approved prior-bundle roots.

    Any invalid or missing referenced envelope raises IntelPackStoreError.
    """
    verify = _PackVerifier(trusted_keys)
    try:
        with paths._open_workspace() as workspace_fd:
            _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
            snapshot = IntelPackStore(paths, verify).read_capture_snapshot()
            _require_writer(paths.writer_lock.name, workspace_fd, writer_lease)
    except PairedRecoveryBindingError:
        raise IntelPackStoreError("intel_pack_capture_lease_required") from None
    roles: tuple[_PackRole, _PackRole] = ("active", "prior")
    evidence = []
    for role, stored in zip(roles, (snapshot.active, snapshot.prior)):
        if stored is not None:
            evidence.append(verify.evidence(role, stored.identity, len(stored.envelope)))
    return PackCaptureEvidence(tuple(evidence), snapshot.highest_revision)
