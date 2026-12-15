"""
[INPUT]: Uses a live V2 verified snapshot, its bound and leased target, retained envelopes, and prior-bundle roots.
[OUTPUT]: Restores and reverifies the authenticated signed roles and revision history in the target.
[POS]: Runs inside the private recovery coordinator before paired replay.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import BinaryIO

from ..intel_pack_store import IntelPackStore, IntelPackStoreError, StoredIntelPack
from .pack_evidence import _PackVerifier, capture_pack_snapshot
from .preflight import PairedRollbackError, VerifiedRollbackSnapshot
from .recovery_binding import PairedRecoveryBindingError, PairedRecoveryIdentity, check_paired_recovery_binding
from .recovery_target import PairedRecoveryTarget


def _restore_paired_packs(
    verified: VerifiedRollbackSnapshot,
    target: PairedRecoveryTarget,
    *,
    writer_lease: BinaryIO,
    envelopes: Mapping[str, bytes],
    trusted_pack_keys: Mapping[str, bytes],
) -> None:
    """Use inside the live snapshot and target contexts, with exclusive target access through replay."""
    manifest = verified.manifest
    identity = PairedRecoveryIdentity(manifest.set_id, verified.manifest_sha256, manifest.scope)
    if target.identity != identity:
        raise PairedRollbackError("paired_recovery_binding_mismatch")
    if manifest.version != 2:
        raise PairedRollbackError("paired_rollback_pack_history_required")

    try:
        state = check_paired_recovery_binding(target.paths, identity, writer_lease=writer_lease)
        if len(envelopes) != len(manifest.packs) or any(pack.role not in envelopes for pack in manifest.packs):
            raise PairedRollbackError("paired_rollback_pack_mismatch")
        verify = _PackVerifier(trusted_pack_keys)
        store = IntelPackStore(target.paths, verify)
        roles = {}
        for pack in manifest.packs:
            data = envelopes[pack.role]
            if type(data) is not bytes or len(data) != pack.byte_count:
                raise PairedRollbackError("paired_rollback_pack_mismatch")
            signed = store._verified_identity(data)
            if verify.evidence(pack.role, signed, len(data)) != pack:
                raise PairedRollbackError("paired_rollback_pack_mismatch")
            roles[pack.role] = StoredIntelPack(signed, data)

        if state == "pending" and roles:
            # V2 manifest decoding checks lineage, role ordering, and the full revision range.
            assert manifest.pack_highest_revision is not None
            store._restore_verified_packs(roles["active"], roles.get("prior"), manifest.pack_highest_revision)
        restored = capture_pack_snapshot(target.paths, writer_lease=writer_lease, trusted_keys=verify.roots)
        if set(restored.packs) != set(manifest.packs) or restored.highest_revision != manifest.pack_highest_revision:
            raise PairedRollbackError("paired_rollback_pack_mismatch")
    except (IntelPackStoreError, PairedRecoveryBindingError) as error:
        raise PairedRollbackError(error.code) from None
