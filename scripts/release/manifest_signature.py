"""
[INPUT]: Uses bounded manifest bytes, raw Ed25519 signatures, and a release root provisioned independently of the update media.
[OUTPUT]: Provides verify_manifest_signature, verify_manifest_files, sign_manifest, and ManifestSignatureError.
[POS]: Authenticates release manifest bytes for offline verification before caller parsing.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_MAX_MANIFEST_BYTES = 64 * 1024
_PUBLIC_ROOT_BYTES = 32
_SIGNATURE_BYTES = 64
_SIGNATURE_DOMAIN = b"DrishtiNet release manifest v1\x00"


class ManifestSignatureError(ValueError):
    """Report a signature boundary failure without including input data."""

    def __init__(self) -> None:
        super().__init__("Invalid signed release manifest.")


def _signature_message(manifest_bytes: bytes) -> bytes:
    if type(manifest_bytes) is not bytes or len(manifest_bytes) > _MAX_MANIFEST_BYTES:
        raise ManifestSignatureError()
    return _SIGNATURE_DOMAIN + manifest_bytes


def verify_manifest_signature(
    manifest_bytes: bytes, signature_bytes: bytes, public_root: bytes
) -> bytes:
    """Return the exact manifest bytes authenticated by the operator's public root."""
    if type(public_root) is not bytes or len(public_root) != _PUBLIC_ROOT_BYTES:
        raise ManifestSignatureError()
    if type(signature_bytes) is not bytes or len(signature_bytes) != _SIGNATURE_BYTES:
        raise ManifestSignatureError()
    message = _signature_message(manifest_bytes)

    try:
        Ed25519PublicKey.from_public_bytes(public_root).verify(signature_bytes, message)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError):
        pass
    else:
        return manifest_bytes
    raise ManifestSignatureError()


def verify_manifest_files(
    manifest_path: str | Path, signature_path: str | Path, public_root: bytes
) -> bytes:
    """Read bounded files and authenticate the manifest against the supplied root."""
    try:
        with Path(manifest_path).open("rb") as manifest_file:
            manifest_bytes = manifest_file.read(_MAX_MANIFEST_BYTES + 1)
        with Path(signature_path).open("rb") as signature_file:
            signature_bytes = signature_file.read(_SIGNATURE_BYTES + 1)
    except (OSError, TypeError, ValueError):
        pass
    else:
        return verify_manifest_signature(manifest_bytes, signature_bytes, public_root)
    raise ManifestSignatureError()


def sign_manifest(manifest_bytes: bytes, private_key: Ed25519PrivateKey) -> bytes:
    """Return the raw detached signature using the caller's in-memory key."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ManifestSignatureError()
    return private_key.sign(_signature_message(manifest_bytes))
