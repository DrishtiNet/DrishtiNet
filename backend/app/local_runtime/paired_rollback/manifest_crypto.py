"""
[INPUT]: Uses manifest or envelope bytes and the original 32-byte backup key.
[OUTPUT]: Provides seal_paired_manifest, open_paired_manifest, and PairedManifestCryptoError.
[POS]: Authenticates the v1 paired rollback manifest before the caller parses it.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
from struct import Struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_MAGIC = b"DNPR1"
_HEADER = Struct(">5s32s12sI")
_INFO = b"DrishtiNet/paired-rollback/manifest/v1"
_KEY_BYTES = 32
_SALT_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16
_MAX_PLAINTEXT_BYTES = 128 * 1024


class PairedManifestCryptoError(Exception):
    """Manifest failure with a fixed message suitable for runtime status."""

    def __init__(self, code: str):
        self.code = code
        messages = {
            "paired_manifest_invalid_key": "Backup key must be 32 bytes",
            "paired_manifest_too_large": "Paired manifest exceeds the size limit",
            "paired_manifest_invalid": "Paired manifest data failed validation",
            "paired_manifest_io_error": "Paired manifest randomness is unavailable",
        }
        super().__init__(messages[code])


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != _KEY_BYTES:
        raise PairedManifestCryptoError("paired_manifest_invalid_key")


def _manifest_cipher(key: bytes, salt: bytes) -> AESGCM:
    manifest_key = HKDF(
        algorithm=hashes.SHA256(), length=_KEY_BYTES, salt=salt, info=_INFO
    ).derive(key)
    return AESGCM(manifest_key)


def seal_paired_manifest(plaintext: bytes, key: bytes) -> bytes:
    """Seal exact manifest bytes in a v1 envelope."""
    _validate_key(key)
    if not isinstance(plaintext, bytes):
        raise PairedManifestCryptoError("paired_manifest_invalid")
    if len(plaintext) > _MAX_PLAINTEXT_BYTES:
        raise PairedManifestCryptoError("paired_manifest_too_large")

    try:
        salt = os.urandom(_SALT_BYTES)
        nonce = os.urandom(_NONCE_BYTES)
    except OSError:
        raise PairedManifestCryptoError("paired_manifest_io_error") from None

    header = _HEADER.pack(_MAGIC, salt, nonce, len(plaintext))
    return header + _manifest_cipher(key, salt).encrypt(nonce, plaintext, header)


def open_paired_manifest(envelope: bytes, key: bytes) -> bytes:
    """Authenticate a complete v1 envelope and return its exact plaintext."""
    _validate_key(key)
    if not isinstance(envelope, bytes) or len(envelope) < _HEADER.size + _TAG_BYTES:
        raise PairedManifestCryptoError("paired_manifest_invalid")

    magic, salt, nonce, ciphertext_bytes = _HEADER.unpack_from(envelope)
    if magic != _MAGIC:
        raise PairedManifestCryptoError("paired_manifest_invalid")
    if ciphertext_bytes > _MAX_PLAINTEXT_BYTES:
        raise PairedManifestCryptoError("paired_manifest_too_large")
    if len(envelope) != _HEADER.size + ciphertext_bytes + _TAG_BYTES:
        raise PairedManifestCryptoError("paired_manifest_invalid")

    header = envelope[:_HEADER.size]
    try:
        return _manifest_cipher(key, salt).decrypt(nonce, envelope[_HEADER.size:], header)
    except InvalidTag:
        raise PairedManifestCryptoError("paired_manifest_invalid") from None
