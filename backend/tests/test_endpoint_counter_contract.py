"""
[INPUT]: Uses an in-memory P-256 key, synthetic workspace identities, and a controlled server clock.
[OUTPUT]: Exercises signed wire compatibility, scope, challenge expiry, sequence, and parser bounds.
[POS]: Tests the endpoint counter verifier without a store or listener.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import json
import unittest
from dataclasses import replace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.endpoint_counter_contract import (
    MAX_ENDPOINT_COUNTER_REPORT_BYTES,
    EndpointCounterChallenge,
    EndpointCounterReport,
    InvalidEndpointCounterReport,
    verify_endpoint_counter_report,
)
from app.local_runtime.identity import LocalPrincipal

_PRINCIPAL = LocalPrincipal(
    "10000000-0000-4000-8000-000000000001",
    "10000000-0000-4000-8000-000000000002",
    "10000000-0000-4000-8000-000000000003",
)
_ENDPOINT_ID = "10000000-0000-4000-8000-000000000004"
_OTHER_ID = "10000000-0000-4000-8000-000000000005"
_NOW_MS = 1_800_000_002_000
_MAX_I64 = (1 << 63) - 1


class EndpointCounterContractTests(unittest.TestCase):
    def setUp(self):
        signer = ec.derive_private_key(17, ec.SECP256R1())
        self.public_key = signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.fingerprint = hashlib.sha256(self.public_key).digest()
        self.challenge = EndpointCounterChallenge(
            principal=_PRINCIPAL,
            endpoint_id=_ENDPOINT_ID,
            key_fingerprint=self.fingerprint,
            nonce=bytes(range(32)),
            issued_at_ms=1_800_000_000_000,
            expires_at_ms=1_800_000_060_000,
        )
        scope = bytes.fromhex(
            "10000000000040008000000000000001"
            "10000000000040008000000000000002"
            "10000000000040008000000000000003"
            "10000000000040008000000000000004"
        )
        signed_integers = (1_800_000_000_000, 1_800_000_060_000, 7, 1_800_000_001_000, _NOW_MS, 3, 0, _MAX_I64, 0)
        message = (
            b"DrishtiNet/endpoint-counter-report/v1\x00" + scope + self.fingerprint + bytes(range(32))
            + b"".join(value.to_bytes(8, "big") for value in signed_integers)
        )
        self.payload = {
            "signature": signer.sign(message, ec.ECDSA(hashes.SHA256())).hex(),
            "version": 1,
            "evidence": "aggregate_counters",
            "endpoint_id": _ENDPOINT_ID,
            "sequence": 7,
            "interval_start_ms": 1_800_000_001_000,
            "interval_end_ms": _NOW_MS,
            "rx_packets": 3,
            "tx_packets": 0,
            "rx_bytes": _MAX_I64,
            "tx_bytes": 0,
        }

    def verify(self, raw=None, **overrides):
        parameters = {
            "principal": _PRINCIPAL,
            "endpoint_id": _ENDPOINT_ID,
            "public_key_der": self.public_key,
            "challenge": self.challenge,
            "now_ms": _NOW_MS,
            "last_sequence": 6,
        }
        parameters.update(overrides)
        if raw is None:
            raw = json.dumps(self.payload).encode("utf-8")
        return verify_endpoint_counter_report(raw, **parameters)

    def test_accepts_signed_report(self):
        self.assertEqual(self.verify(last_sequence=0), EndpointCounterReport(
            endpoint_id=_ENDPOINT_ID,
            sequence=7,
            interval_start_ms=1_800_000_001_000,
            interval_end_ms=_NOW_MS,
            rx_packets=3,
            tx_packets=0,
            rx_bytes=_MAX_I64,
            tx_bytes=0,
        ))

    def test_rejects_expired_and_not_yet_issued_challenges(self):
        for now_ms in (self.challenge.expires_at_ms, self.challenge.issued_at_ms - 1):
            with self.subTest(now_ms=now_ms), self.assertRaisesRegex(
                InvalidEndpointCounterReport, "inactive_challenge",
            ):
                self.verify(now_ms=now_ms)

    def test_rejects_altered_counter(self):
        self.payload["rx_packets"] += 1
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "signature_mismatch"):
            self.verify()

    def test_rejects_cross_scope_report(self):
        for field in ("installation_id", "workspace_id", "organization_id"):
            other_principal = replace(_PRINCIPAL, **{field: _OTHER_ID})
            with self.subTest(field=field):
                with self.assertRaisesRegex(InvalidEndpointCounterReport, "challenge_scope_mismatch"):
                    self.verify(principal=other_principal)
                with self.assertRaisesRegex(InvalidEndpointCounterReport, "signature_mismatch"):
                    self.verify(
                        principal=other_principal, challenge=replace(self.challenge, principal=other_principal),
                    )
        self.payload["endpoint_id"] = _OTHER_ID
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "endpoint_scope_mismatch"):
            self.verify()

    def test_rejects_replaced_challenge_or_enrolled_key(self):
        for challenge in (
            replace(self.challenge, nonce=b"x" * 32),
            replace(self.challenge, expires_at_ms=self.challenge.expires_at_ms + 1),
        ):
            with self.assertRaisesRegex(InvalidEndpointCounterReport, "signature_mismatch"):
                self.verify(challenge=challenge)
        replacement = ec.derive_private_key(18, ec.SECP256R1()).public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo,
        )
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "challenge_scope_mismatch"):
            self.verify(public_key_der=replacement)
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "signature_mismatch"):
            self.verify(
                public_key_der=replacement,
                challenge=replace(self.challenge, key_fingerprint=hashlib.sha256(replacement).digest()),
            )

    def test_rejects_replayed_sequence_and_future_interval(self):
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "stale_sequence"):
            self.verify(last_sequence=7)
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "future_interval"):
            self.verify(now_ms=_NOW_MS - 1)

    def test_rejects_malformed_or_oversized_frames(self):
        encoded = json.dumps(self.payload).encode("utf-8")
        frames = (b"", b"\xff", b"[]", b"{", b" " * (MAX_ENDPOINT_COUNTER_REPORT_BYTES + 1))
        for raw in frames:
            with self.subTest(raw=raw[:16]), self.assertRaises(InvalidEndpointCounterReport):
                self.verify(raw)
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "duplicate_fields"):
            self.verify(b'{"sequence":7,' + encoded[1:])
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "invalid_report_fields"):
            self.verify(b'{"workspace_id":"extra",' + encoded[1:])

    def test_rejects_unsupported_evidence_and_invalid_values(self):
        invalid_values = (
            ("version", True, "unsupported_report_evidence"),
            ("evidence", "packet_capture", "unsupported_report_evidence"),
            ("sequence", 0, "invalid_sequence"),
            ("interval_start_ms", _NOW_MS, "invalid_interval"),
            ("rx_packets", False, "invalid_rx_packets"),
            ("tx_packets", -1, "invalid_tx_packets"),
            ("rx_bytes", _MAX_I64 + 1, "invalid_rx_bytes"),
            ("tx_bytes", 10**20, "integer_out_of_range"),
            ("signature", "ab " * 8, "invalid_signature_encoding"),
            ("signature", "00" * 8, "signature_mismatch"),
        )
        for field, value, error in invalid_values:
            raw = json.dumps({**self.payload, field: value}).encode("utf-8")
            with self.subTest(field=field, value=value), self.assertRaisesRegex(InvalidEndpointCounterReport, error):
                self.verify(raw)
