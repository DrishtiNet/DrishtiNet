"""
[INPUT]: Uses binary streams, a 32-byte key, and a plaintext size for encryption.
[OUTPUT]: Provides encrypt_backup, decrypt_backup, and BackupCryptoError.
[POS]: Authenticates the v1 backup envelope while the caller owns staging and publication.
[PROTOCOL]: Update this header on change, then check AGENTS.md

The envelope contains DRISHT12, a 12-byte nonce, an unsigned 64-bit
big-endian plaintext size, ciphertext of that size, and a 16-byte GCM tag.
AES-256-GCM authenticates the complete 28-byte header as associated data.

Package the cryptography runtime and its native bindings with the sidecar.
Include the OpenSSL shared libraries if the packaged build links to them.

BackupCryptoError.code is one of the following.
- backup_invalid_key: the key must be 32 bytes.
- backup_too_large: the declared plaintext exceeds 2 GiB.
- backup_invalid: the size, format, length, or authentication check failed.
- backup_io_error: a stream operation or nonce generation failed.
"""
from __future__ import annotations

import os
from struct import Struct
from typing import BinaryIO, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_MAGIC = b"DRISHT12"
_HEADER = Struct(">8s12sQ")
_NONCE_BYTES = 12
_TAG_BYTES = 16
_KEY_BYTES = 32
_MAX_PLAINTEXT_BYTES = 2 * 1024**3
_CHUNK_BYTES = 1024**2


class BackupCryptoError(Exception):
    """Backup failure with a fixed message suitable for runtime status."""

    def __init__(self, code: str):
        self.code = code
        messages = {
            "backup_invalid_key": "Backup key must be 32 bytes",
            "backup_too_large": "Backup plaintext exceeds the size limit",
            "backup_invalid": "Backup data failed validation",
            "backup_io_error": "Backup input or output is unavailable",
        }
        super().__init__(messages[code])


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != _KEY_BYTES:
        raise BackupCryptoError("backup_invalid_key")


def _validate_size(size: int) -> None:
    if type(size) is not int or size < 0:
        raise BackupCryptoError("backup_invalid")
    if size > _MAX_PLAINTEXT_BYTES:
        raise BackupCryptoError("backup_too_large")


def _read(source: BinaryIO, size: int) -> bytes:
    try:
        data = source.read(size)
    except (OSError, TypeError, ValueError):
        raise BackupCryptoError("backup_io_error") from None
    if not isinstance(data, bytes) or len(data) > size:
        raise BackupCryptoError("backup_io_error")
    return data


def _read_exact(source: BinaryIO, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = _read(source, size - len(data))
        if not chunk:
            raise BackupCryptoError("backup_invalid")
        data.extend(chunk)
    return bytes(data)


def _write_all(destination: BinaryIO, data: bytes) -> None:
    pending = memoryview(data)
    while pending:
        try:
            written = destination.write(pending)
        except (OSError, TypeError, ValueError):
            raise BackupCryptoError("backup_io_error") from None
        if type(written) is not int or not 0 < written <= len(pending):
            raise BackupCryptoError("backup_io_error")
        pending = pending[written:]


def _stream_payload(
    source: BinaryIO,
    destination: BinaryIO,
    remaining: int,
    update: Callable[[bytes], bytes],
) -> None:
    while remaining:
        chunk = _read(source, min(remaining, _CHUNK_BYTES))
        if not chunk:
            raise BackupCryptoError("backup_invalid")
        _write_all(destination, update(chunk))
        remaining -= len(chunk)


def _require_eof(source: BinaryIO) -> None:
    if _read(source, 1):
        raise BackupCryptoError("backup_invalid")


def encrypt_backup(
    source: BinaryIO, destination: BinaryIO, key: bytes, plaintext_bytes: int
) -> None:
    """Write a v1 envelope from exactly plaintext_bytes followed by EOF.

    Discard the partial envelope on any failure.
    """
    _validate_key(key)
    _validate_size(plaintext_bytes)
    try:
        nonce = os.urandom(_NONCE_BYTES)
    except OSError:
        raise BackupCryptoError("backup_io_error") from None

    header = _HEADER.pack(_MAGIC, nonce, plaintext_bytes)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    _write_all(destination, header)
    _stream_payload(source, destination, plaintext_bytes, encryptor.update)
    _require_eof(source)
    _write_all(destination, encryptor.finalize())
    _write_all(destination, encryptor.tag)


def decrypt_backup(
    source: BinaryIO, destination: BinaryIO, key: bytes,
    *, before_write: Callable[[int], None] | None = None,
) -> None:
    """Decrypt into a caller-owned private staging file.

    GCM writes unauthenticated plaintext before the final tag check. Discard
    the stage on any failure. Read or publish its contents only after success.
    """
    _validate_key(key)
    header = _read_exact(source, _HEADER.size)
    magic, nonce, plaintext_bytes = _HEADER.unpack(header)
    if magic != _MAGIC:
        raise BackupCryptoError("backup_invalid")
    _validate_size(plaintext_bytes)
    if before_write is not None:
        before_write(plaintext_bytes)

    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
    decryptor.authenticate_additional_data(header)
    _stream_payload(source, destination, plaintext_bytes, decryptor.update)
    tag = _read_exact(source, _TAG_BYTES)
    _require_eof(source)
    try:
        tail = decryptor.finalize_with_tag(tag)
    except InvalidTag:
        raise BackupCryptoError("backup_invalid") from None
    _write_all(destination, tail)
