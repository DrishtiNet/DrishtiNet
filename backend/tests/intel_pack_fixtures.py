"""Synthetic fixtures for the offline intelligence pack tests.

[INPUT]: Uses fictional advisory records, a fixed UTC clock, and a test-only Ed25519 seed.
[OUTPUT]: Provides signed .dnintel v1 bytes, the raw fixture public key, and version evidence.
[POS]: Supplies import, freshness, matching, and rollback cases to backend tests.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import base64
import json
from datetime import datetime, timezone
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


# Keep this public, reproducible fixture seed out of release artifacts and production trust sets.
SYNTHETIC_SEED = sha256(b"DrishtiNet L16 synthetic test-only Ed25519 seed").digest()
SYNTHETIC_KEY_ID = "synthetic-l16-test-only"
_SIGNING_KEY = Ed25519PrivateKey.from_private_bytes(SYNTHETIC_SEED)
SYNTHETIC_PUBLIC_KEY = _SIGNING_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
_SIGNATURE_DOMAIN = b"DrishtiNet intel pack v1\x00"

FIXED_NOW = datetime(2099, 1, 15, tzinfo=timezone.utc)
PACK_ID = "synthetic-intel-pack"
PRODUCT_ID = "synthetic-vendor:fixture-appliance"
CVE_ID = "CVE-2099-900001"
EXPLICIT_INSTALLED_VERSION = "1.0.0"


def fixed_clock() -> datetime:
    return FIXED_NOW


def source_records(exact_version: str = EXPLICIT_INSTALLED_VERSION) -> list[dict[str, str]]:
    advisory = f"{CVE_ID} applies to {PRODUCT_ID} version {exact_version}."
    index = f"Synthetic index entry for {CVE_ID}."
    return [
        {"source_id": "synthetic-vendor-advisory", "sha256": sha256(advisory.encode("utf-8")).hexdigest()},
        {"source_id": "synthetic-advisory-index", "sha256": sha256(index.encode("utf-8")).hexdigest()},
    ]


def make_payload(
    *,
    schema_version: int = 1,
    revision: int = 1,
    created_at: str = "2099-01-01T00:00:00Z",
    expires_at: str = "2099-02-01T00:00:00Z",
    exact_version: str = EXPLICIT_INSTALLED_VERSION,
) -> dict[str, object]:
    return {
        "schema_version": schema_version,
        "pack_id": PACK_ID,
        "revision": revision,
        "created_at": created_at,
        "expires_at": expires_at,
        "sources": source_records(exact_version),
        "advisories": [
            {
                "cve_id": CVE_ID,
                "summary": "Synthetic advisory for the fixture appliance.",
                "known_exploited": None,
                "affected_products": [{"product_id": PRODUCT_ID, "exact_versions": [exact_version]}],
            }
        ],
    }


def _compact_json(value: dict[str, object]) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def sign_pack(payload: dict[str, object]) -> bytes:
    """Return the bytes to write to a .dnintel file."""
    payload_bytes = _compact_json(payload)
    signature = _SIGNING_KEY.sign(_SIGNATURE_DOMAIN + payload_bytes)
    return _compact_json({
        "envelope_version": 1,
        "key_id": SYNTHETIC_KEY_ID,
        "payload_b64": _base64(payload_bytes),
        "signature_b64": _base64(signature),
    })


def fresh_pack() -> bytes:
    return sign_pack(make_payload())


def stale_pack() -> bytes:
    return sign_pack(make_payload(expires_at="2099-01-08T00:00:00Z"))


def tampered_pack() -> bytes:
    envelope = json.loads(fresh_pack())
    envelope["payload_b64"] = _base64(_compact_json(make_payload(revision=2)))
    return _compact_json(envelope)


def unknown_schema_pack() -> bytes:
    return sign_pack(make_payload(schema_version=2))


def explicit_version_product() -> dict[str, str]:
    return {"product_id": PRODUCT_ID, "verified_installed_version": EXPLICIT_INSTALLED_VERSION}


def absent_version_product() -> dict[str, str]:
    return {"product_id": PRODUCT_ID}


def rollback_packs() -> tuple[bytes, bytes]:
    """Return signed revisions in import order, with distinct exact versions."""
    newer = make_payload(revision=2, created_at="2099-01-10T00:00:00Z", exact_version="2.0.0")
    return fresh_pack(), sign_pack(newer)
