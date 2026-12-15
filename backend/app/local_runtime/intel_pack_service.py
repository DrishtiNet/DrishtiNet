"""
[INPUT]: Uses bundled Ed25519 keys parsed by intel_trust_roots and the leased pack store.
[OUTPUT]: Provides the verified active envelope, pack status, activation, rollback, and manual catalog lookup.
[POS]: Projects pack metadata without linking unverified product records to assets.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import re

from .intel_pack_contract import IntelPack, decode_intel_pack
from .intel_pack_match import match_advisories
from .intel_pack_signature import VerifiedIntelPack, verify_intel_pack_envelope
from .intel_pack_status import project_intel_pack_status
from .intel_pack_store import IntelPackIdentity, IntelPackStore, IntelPackStoreError
from .intel_trust_roots import MAX_TRUST_ROOT_BYTES, parse_intel_trust_roots
from .paths import WorkspacePaths
from .storage_quota import require_free_space

MAX_SIGNED_PACK_BYTES = 16 * 1024**2
PRODUCT_ID = re.compile(r"[a-z0-9][a-z0-9._+-]*:[a-z0-9][a-z0-9._+-]*")
_TRUST_FILE = Path(__file__).resolve().with_name("intel_trust_roots.json")


@lru_cache(maxsize=1)
def _trusted_keys() -> dict[str, bytes]:
    try:
        with _TRUST_FILE.open("rb") as stream:
            raw = stream.read(MAX_TRUST_ROOT_BYTES + 1)
        return parse_intel_trust_roots(raw)
    except (OSError, ValueError):
        return {}


def _verified_pack(raw: bytes) -> tuple[IntelPack, str]:
    verified = verify_intel_pack_envelope(raw, _trusted_keys())
    return decode_intel_pack(verified.payload), verified.key_id


def _identity(raw: bytes) -> IntelPackIdentity:
    pack, key_id = _verified_pack(raw)
    if _status(pack, key_id, False)["status"] == "unavailable":
        raise IntelPackStoreError("intel_pack_clock_invalid")
    return IntelPackIdentity(pack.pack_id, pack.revision, sha256(raw).hexdigest())


def _status(pack: IntelPack, key_id: str, has_prior: bool) -> dict:
    return project_intel_pack_status(
        {
            "pack_id": pack.pack_id, "revision": pack.revision,
            "created_at": pack.created_at, "expires_at": pack.expires_at,
            "signing_key_id": key_id, "advisory_count": len(pack.advisories),
        },
        now=datetime.now(timezone.utc), verified=True, rollback_available=has_prior,
    )


def _active_pack(paths: WorkspacePaths) -> tuple[dict, IntelPack | None]:
    now = datetime.now(timezone.utc)
    store = IntelPackStore(paths, _identity)
    try:
        stored = store.read_active()
        if stored is None:
            return project_intel_pack_status(None, now=now), None
        pack, key_id = _verified_pack(stored.envelope)
        return _status(pack, key_id, stored.rollback_available), pack
    except (IntelPackStoreError, ValueError):
        try:
            can_rollback = store.has_verified_prior()
        except IntelPackStoreError:
            can_rollback = False
        return project_intel_pack_status({}, now=now, rollback_available=can_rollback), None


def read_intel_status(paths: WorkspacePaths) -> dict:
    status, _ = _active_pack(paths)
    revision = status["revision"]
    return {**status, "revision": str(revision) if revision is not None else None,
            "trust_configured": bool(_trusted_keys())}


def read_verified_intel_pack(paths: WorkspacePaths) -> VerifiedIntelPack:
    """Return the active envelope payload verified against application roots."""
    keys = _trusted_keys()
    if not keys:
        raise IntelPackStoreError("intel_pack_trust_unconfigured")
    stored = IntelPackStore(paths, _identity).read_active()
    if stored is None:
        raise IntelPackStoreError("intel_pack_missing")
    try:
        return verify_intel_pack_envelope(stored.envelope, keys)
    except ValueError:
        raise IntelPackStoreError("intel_pack_verification_failed") from None


def import_intel_pack(paths: WorkspacePaths, envelope: bytes) -> None:
    if not _trusted_keys():
        raise IntelPackStoreError("intel_pack_trust_unconfigured")
    require_free_space(paths.database.parent, len(envelope) + 8192)
    IntelPackStore(paths, _identity).activate(envelope)


def rollback_intel_pack(paths: WorkspacePaths) -> None:
    require_free_space(paths.database.parent, 8192)
    IntelPackStore(paths, _identity).rollback()


def lookup_intel_product(paths: WorkspacePaths, product_id: str) -> dict:
    status, pack = _active_pack(paths)
    if pack is None or status["status"] not in ("fresh", "stale"):
        raise IntelPackStoreError("intel_pack_unavailable")
    relevant = [entry for entry in pack.advisories if any(
        product.product_id == product_id for product in entry.affected_products
    )]
    projection = match_advisories(product_id, (entry.model_dump() for entry in relevant))
    by_id = {entry.cve_id: entry for entry in relevant}
    matches = projection["matches"]
    if not matches:
        return {"status": "no_exact_match"}
    return {
        "status": "version_unknown",
        "advisories": [{"cve_id": item["cve_id"], "summary": by_id[item["cve_id"]].summary[:512]}
                       for item in matches],
        "truncated": projection["truncated"],
    }
