"""
[INPUT]: Uses UTF-8 envelope bytes, application-trusted Ed25519 public keys, and cryptography.
[OUTPUT]: Provides verify_intel_pack_envelope, VerifiedIntelPack, and the redacted IntelPackSignatureError.
[POS]: Authenticates offline intelligence pack payload bytes before caller parsing.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import sha256

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_MAX_ENVELOPE_BYTES = 16 * 1024 * 1024
_MAX_PAYLOAD_BYTES = 12 * 1024 * 1024
_PUBLIC_KEY_BYTES = 32
_SIGNATURE_BYTES = 64
_SIGNATURE_DOMAIN = b"DrishtiNet intel pack v1\x00"
_ENVELOPE_FIELDS = {"envelope_version", "key_id", "payload_b64", "signature_b64"}


class IntelPackSignatureError(ValueError):
    """Report a verification failure without including envelope or key data."""

    def __init__(self) -> None:
        super().__init__("Invalid signed intelligence pack envelope.")


@dataclass(frozen=True)
class VerifiedIntelPack:
    payload: bytes = field(repr=False)
    key_id: str
    payload_sha256: str


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise IntelPackSignatureError()
        fields[key] = value
    return fields


def _decode_base64(value: object, max_bytes: int) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((max_bytes + 2) // 3):
        raise IntelPackSignatureError()
    encoded = value.encode("ascii")
    decoded = base64.b64decode(encoded, validate=True)
    if len(decoded) > max_bytes or base64.b64encode(decoded) != encoded:
        raise IntelPackSignatureError()
    return decoded


def verify_intel_pack_envelope(
    envelope_bytes: bytes, trusted_keys: Mapping[str, bytes]
) -> VerifiedIntelPack:
    """Verify a v1 envelope and return its raw payload and hexadecimal SHA-256."""
    if not isinstance(envelope_bytes, bytes) or len(envelope_bytes) > _MAX_ENVELOPE_BYTES:
        raise IntelPackSignatureError()

    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"), object_pairs_hook=_unique_fields)
        if not isinstance(envelope, dict) or envelope.keys() != _ENVELOPE_FIELDS:
            raise IntelPackSignatureError()
        version = envelope["envelope_version"]
        if type(version) is not int or version != 1:
            raise IntelPackSignatureError()

        key_id = envelope["key_id"]
        if not isinstance(key_id, str) or key_id not in trusted_keys:
            raise IntelPackSignatureError()
        public_key = trusted_keys[key_id]
        if not isinstance(public_key, bytes) or len(public_key) != _PUBLIC_KEY_BYTES:
            raise IntelPackSignatureError()

        signature = _decode_base64(envelope["signature_b64"], _SIGNATURE_BYTES)
        if len(signature) != _SIGNATURE_BYTES:
            raise IntelPackSignatureError()
        payload = _decode_base64(envelope["payload_b64"], _MAX_PAYLOAD_BYTES)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _SIGNATURE_DOMAIN + payload)
    except IntelPackSignatureError:
        raise
    except (InvalidSignature, RecursionError, UnsupportedAlgorithm, ValueError):
        # Decoder exceptions can retain envelope data. Raise after leaving the exception handler.
        pass
    else:
        return VerifiedIntelPack(payload, key_id, sha256(payload).hexdigest())
    raise IntelPackSignatureError()
