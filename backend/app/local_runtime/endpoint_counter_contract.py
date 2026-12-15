"""
[INPUT]: Takes a v1 report, the trusted workspace principal and current enrolled key, a server challenge, and the caller's clock and sequence watermark.
[OUTPUT]: Verifies a signed aggregate report and returns its interval counters with the enrolled endpoint ID.
[POS]: Validates opted-in endpoint evidence before the caller advances its sequence watermark.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import RFC_4122, UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

if TYPE_CHECKING:
    from .identity import LocalPrincipal

MAX_ENDPOINT_COUNTER_REPORT_BYTES = 1024
_MAX_I64 = (1 << 63) - 1
_MAX_TIMESTAMP_MS = (1 << 53) - 1
_P256_SPKI_BYTES = 91
_DOMAIN = b"DrishtiNet/endpoint-counter-report/v1\x00"
_COUNTER_FIELDS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")
_REPORT_FIELDS = {
    "version", "evidence", "endpoint_id", "sequence", "interval_start_ms", "interval_end_ms", "signature",
    *_COUNTER_FIELDS,
}
_DER_SIGNATURE_HEX = re.compile(r"(?:[0-9a-f]{2}){8,72}")


class InvalidEndpointCounterReport(ValueError):
    """The report or its trusted verification context failed validation."""


@dataclass(frozen=True, slots=True)
class EndpointCounterChallenge:
    """Server-issued session challenge scoped to an authorized current peer."""

    principal: LocalPrincipal
    endpoint_id: str
    key_fingerprint: bytes
    nonce: bytes
    issued_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True, slots=True)
class EndpointCounterReport:
    """Verified aggregate counts for one UTC Unix millisecond interval."""

    endpoint_id: str
    sequence: int
    interval_start_ms: int
    interval_end_ms: int
    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise InvalidEndpointCounterReport("duplicate_fields")
    return fields


def _parse_integer(token: str) -> int:
    if len(token.removeprefix("-")) > 19:
        raise InvalidEndpointCounterReport("integer_out_of_range")
    return int(token)


def _bounded_int(value: object, minimum: int, maximum: int, field: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise InvalidEndpointCounterReport(f"invalid_{field}")
    return value


def _uuid_bytes(value: str) -> bytes:
    if type(value) is str and len(value) == 36:
        try:
            parsed = UUID(value)
        except ValueError:
            pass
        else:
            if str(parsed) == value and parsed.variant == RFC_4122:
                return parsed.bytes
    raise InvalidEndpointCounterReport("invalid_scope_uuid")


def _parse_report(raw: bytes, endpoint_id: str) -> tuple[EndpointCounterReport, bytes]:
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_ENDPOINT_COUNTER_REPORT_BYTES:
        raise InvalidEndpointCounterReport("invalid_report_size")
    try:
        fields = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields, parse_int=_parse_integer)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise InvalidEndpointCounterReport("invalid_report_json") from None
    if type(fields) is not dict or fields.keys() != _REPORT_FIELDS:
        raise InvalidEndpointCounterReport("invalid_report_fields")
    if type(fields["version"]) is not int or fields["version"] != 1 or fields["evidence"] != "aggregate_counters":
        raise InvalidEndpointCounterReport("unsupported_report_evidence")
    if fields["endpoint_id"] != endpoint_id:
        raise InvalidEndpointCounterReport("endpoint_scope_mismatch")

    sequence = _bounded_int(fields["sequence"], 1, _MAX_I64, "sequence")
    start_ms = _bounded_int(fields["interval_start_ms"], 0, _MAX_TIMESTAMP_MS, "interval_start_ms")
    end_ms = _bounded_int(fields["interval_end_ms"], 0, _MAX_TIMESTAMP_MS, "interval_end_ms")
    if start_ms >= end_ms:
        raise InvalidEndpointCounterReport("invalid_interval")
    counters = [_bounded_int(fields[field], 0, _MAX_I64, field) for field in _COUNTER_FIELDS]

    signature_hex = fields["signature"]
    if type(signature_hex) is not str or not _DER_SIGNATURE_HEX.fullmatch(signature_hex):
        raise InvalidEndpointCounterReport("invalid_signature_encoding")
    return EndpointCounterReport(endpoint_id, sequence, start_ms, end_ms, *counters), bytes.fromhex(signature_hex)


def _load_p256_key(public_key_der: bytes) -> ec.EllipticCurvePublicKey:
    if type(public_key_der) is not bytes or len(public_key_der) != _P256_SPKI_BYTES:
        raise InvalidEndpointCounterReport("invalid_public_key")
    try:
        key = load_der_public_key(public_key_der)
    except (ValueError, UnsupportedAlgorithm):
        raise InvalidEndpointCounterReport("invalid_public_key") from None
    if (
        not isinstance(key, ec.EllipticCurvePublicKey)
        or not isinstance(key.curve, ec.SECP256R1)
        or key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo) != public_key_der
    ):
        raise InvalidEndpointCounterReport("invalid_public_key")
    return key


def verify_endpoint_counter_report(
    raw: bytes,
    *,
    principal: LocalPrincipal,
    endpoint_id: str,
    public_key_der: bytes,
    challenge: EndpointCounterChallenge,
    now_ms: int,
    last_sequence: int,
) -> EndpointCounterReport:
    """Verify one UTF-8 JSON v1 report using the current authorized enrollment.

    ECDSA P-256 with SHA-256 signs the ASCII domain ``DrishtiNet/endpoint-counter-report/v1``
    followed by NUL, installation/workspace/organization/endpoint UUIDs (16 bytes each in
    network order), the SHA-256 of canonical uncompressed SPKI DER, and the 32-byte server
    nonce. Nine unsigned 64-bit big-endian integers follow in order: challenge issuance,
    challenge expiry, sequence, interval start, interval end, RX packets, TX packets,
    RX bytes, TX bytes. All times are UTC Unix milliseconds. The wire signature is
    lowercase hex of the DER ECDSA signature.

    Supply the current authorization and a stored server challenge. Pass zero for the
    initial sequence watermark. Recheck and advance it atomically when accepting a report.
    """
    endpoint_bytes = _uuid_bytes(endpoint_id)
    report, signature = _parse_report(raw, endpoint_id)

    _bounded_int(now_ms, 0, _MAX_TIMESTAMP_MS, "server_time")
    _bounded_int(last_sequence, 0, _MAX_I64, "last_sequence")
    _bounded_int(challenge.issued_at_ms, 0, _MAX_TIMESTAMP_MS, "challenge_issuance")
    _bounded_int(challenge.expires_at_ms, 0, _MAX_TIMESTAMP_MS, "challenge_expiry")
    if not challenge.issued_at_ms <= now_ms < challenge.expires_at_ms:
        raise InvalidEndpointCounterReport("inactive_challenge")
    if type(challenge.nonce) is not bytes or len(challenge.nonce) != 32:
        raise InvalidEndpointCounterReport("invalid_challenge_nonce")
    if report.interval_end_ms > now_ms:
        raise InvalidEndpointCounterReport("future_interval")
    if report.sequence <= last_sequence:
        raise InvalidEndpointCounterReport("stale_sequence")

    key = _load_p256_key(public_key_der)
    fingerprint = hashlib.sha256(public_key_der).digest()
    if (
        challenge.principal != principal
        or challenge.endpoint_id != endpoint_id
        or challenge.key_fingerprint != fingerprint
    ):
        raise InvalidEndpointCounterReport("challenge_scope_mismatch")

    message = b"".join((
        _DOMAIN,
        _uuid_bytes(principal.installation_id),
        _uuid_bytes(principal.workspace_id),
        _uuid_bytes(principal.organization_id),
        endpoint_bytes,
        fingerprint,
        challenge.nonce,
        struct.pack(
            "!9Q", challenge.issued_at_ms, challenge.expires_at_ms, report.sequence,
            report.interval_start_ms, report.interval_end_ms, report.rx_packets, report.tx_packets,
            report.rx_bytes, report.tx_bytes,
        ),
    ))
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise InvalidEndpointCounterReport("signature_mismatch") from None
    return report
