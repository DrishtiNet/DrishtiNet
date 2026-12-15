"""
[INPUT]: Uses the caller's leased principal, active peer and broker generation, plus a stored challenge and monotonic clock policy.
[OUTPUT]: Encodes the v1 transcript and returns the validated replacement identity after both signatures verify.
[POS]: Checks proof of possession before native admission proceeds to the registry transaction. The native caller owns challenge issuance and consumption.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from .endpoint_peer_registry import EndpointPeer
from .identity import LocalPrincipal, _canonical_uuid

_DOMAIN = b"DrishtiNet/endpoint-rotation-proof/v1\x00"
_MAX_U64 = (1 << 64) - 1
_P256_SPKI_BYTES = 91


class InvalidEndpointRotationProof(ValueError):
    """The dual proof or its current verification context failed validation."""


@dataclass(frozen=True, slots=True)
class EndpointRotationChallenge:
    """Server-created challenge for one admitted binding and replacement."""

    principal: LocalPrincipal
    endpoint_id: str
    current_fingerprint: bytes
    replacement_fingerprint: bytes
    broker_generation: int
    nonce: bytes = field(repr=False)
    issued_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True, slots=True)
class EndpointRotationProof:
    """Verified challenge scope and the canonical replacement SPKI it authorizes."""

    challenge: EndpointRotationChallenge
    replacement_public_key_der: bytes


def _bounded_int(value: object, minimum: int, name: str) -> int:
    if type(value) is not int or not minimum <= value <= _MAX_U64:
        raise InvalidEndpointRotationProof(f"invalid_{name}")
    return value


def _uuid_bytes(value: str) -> bytes:
    if type(value) is not str or len(value) != 36 or not _canonical_uuid(value):
        raise InvalidEndpointRotationProof("invalid_scope_uuid")
    return UUID(value).bytes


def endpoint_rotation_transcript(challenge: EndpointRotationChallenge) -> bytes:
    """Encode the 222-byte v1 message for both ECDSA P-256/SHA-256 signatures.

    After ``DrishtiNet/endpoint-rotation-proof/v1`` and one NUL, concatenate
    the installation, workspace, organization, and endpoint UUID bytes in
    network order (16 bytes each), then the current and replacement SHA-256
    SPKI digests (32 bytes each), broker generation (u64 big-endian), nonce
    (32 bytes), issuance, and expiry (u64 big-endian monotonic milliseconds).
    """
    if type(challenge) is not EndpointRotationChallenge or type(challenge.principal) is not LocalPrincipal:
        raise InvalidEndpointRotationProof("invalid_challenge")
    generation = _bounded_int(challenge.broker_generation, 1, "challenge_generation")
    issued = _bounded_int(challenge.issued_at_ms, 0, "challenge_issuance")
    expires = _bounded_int(challenge.expires_at_ms, 0, "challenge_expiry")
    if issued >= expires:
        raise InvalidEndpointRotationProof("invalid_challenge_window")
    for value in (challenge.current_fingerprint, challenge.replacement_fingerprint, challenge.nonce):
        if type(value) is not bytes or len(value) != 32:
            raise InvalidEndpointRotationProof("invalid_challenge_bytes")
    if challenge.current_fingerprint == challenge.replacement_fingerprint:
        raise InvalidEndpointRotationProof("equal_keys")
    return b"".join((
        _DOMAIN,
        _uuid_bytes(challenge.principal.installation_id),
        _uuid_bytes(challenge.principal.workspace_id),
        _uuid_bytes(challenge.principal.organization_id),
        _uuid_bytes(challenge.endpoint_id),
        challenge.current_fingerprint,
        challenge.replacement_fingerprint,
        struct.pack("!Q", generation),
        challenge.nonce,
        struct.pack("!2Q", issued, expires),
    ))


def _load_key(der: bytes) -> ec.EllipticCurvePublicKey:
    if type(der) is not bytes or len(der) != _P256_SPKI_BYTES:
        raise InvalidEndpointRotationProof("invalid_public_key")
    try:
        key = load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm):
        raise InvalidEndpointRotationProof("invalid_public_key") from None
    if (
        not isinstance(key, ec.EllipticCurvePublicKey)
        or not isinstance(key.curve, ec.SECP256R1)
        or key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) != der
    ):
        raise InvalidEndpointRotationProof("invalid_public_key")
    return key


def _verify_signature(key: ec.EllipticCurvePublicKey, signature: bytes, transcript: bytes) -> None:
    if type(signature) is not bytes or not 8 <= len(signature) <= 72:
        raise InvalidEndpointRotationProof("invalid_signature_encoding")
    try:
        r, s = decode_dss_signature(signature)
    except ValueError:
        raise InvalidEndpointRotationProof("invalid_signature_encoding") from None
    if r <= 0 or s <= 0 or encode_dss_signature(r, s) != signature:
        raise InvalidEndpointRotationProof("invalid_signature_encoding")
    try:
        key.verify(signature, transcript, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise InvalidEndpointRotationProof("signature_mismatch") from None


def verify_endpoint_rotation_proof(
    *,
    principal: LocalPrincipal,
    current_peer: EndpointPeer | None,
    broker_generation: int,
    challenge: EndpointRotationChallenge,
    replacement_public_key_der: bytes,
    current_signature_der: bytes,
    replacement_signature_der: bytes,
    now_ms: int,
    max_lifetime_ms: int,
) -> EndpointRotationProof:
    """Verify a stored challenge using caller-supplied admission and monotonic policy.

    Supply the active peer from the leased scope and use the same monotonic
    clock for issuance, expiry, and now. The native caller consumes the
    challenge and rechecks admission and expiry before committing rotation.
    """
    if type(principal) is not LocalPrincipal or type(current_peer) is not EndpointPeer:
        raise InvalidEndpointRotationProof("invalid_admission")
    if current_peer.revoked_at_ms is not None:
        raise InvalidEndpointRotationProof("invalid_admission")
    generation = _bounded_int(broker_generation, 1, "broker_generation")
    now = _bounded_int(now_ms, 0, "server_time")
    max_lifetime = _bounded_int(max_lifetime_ms, 1, "max_lifetime")
    transcript = endpoint_rotation_transcript(challenge)
    if not challenge.issued_at_ms <= now < challenge.expires_at_ms:
        raise InvalidEndpointRotationProof("inactive_challenge")
    if challenge.expires_at_ms - challenge.issued_at_ms > max_lifetime:
        raise InvalidEndpointRotationProof("challenge_lifetime_exceeded")

    if (
        principal != challenge.principal
        or type(current_peer.endpoint_id) is not str
        or current_peer.endpoint_id != challenge.endpoint_id
        or generation != challenge.broker_generation
        or type(current_peer.fingerprint) is not bytes
        or current_peer.fingerprint != challenge.current_fingerprint
    ):
        raise InvalidEndpointRotationProof("challenge_scope_mismatch")

    current_key = _load_key(current_peer.public_key_der)
    replacement_key = _load_key(replacement_public_key_der)
    current_fingerprint = hashlib.sha256(current_peer.public_key_der).digest()
    replacement_fingerprint = hashlib.sha256(replacement_public_key_der).digest()
    if current_fingerprint == replacement_fingerprint:
        raise InvalidEndpointRotationProof("equal_keys")
    if (
        current_fingerprint != challenge.current_fingerprint
        or replacement_fingerprint != challenge.replacement_fingerprint
    ):
        raise InvalidEndpointRotationProof("key_fingerprint_mismatch")

    _verify_signature(current_key, current_signature_der, transcript)
    _verify_signature(replacement_key, replacement_signature_der, transcript)
    return EndpointRotationProof(challenge, replacement_public_key_der)
