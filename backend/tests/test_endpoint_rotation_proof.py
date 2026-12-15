"""
[INPUT]: Uses synthetic leased identities, P-256 keys, and a controlled monotonic clock.
[OUTPUT]: Exercises the exact signed transcript, dual possession, scope, expiry, and malformed input rejection.
[POS]: Tests the pure rotation verifier without a registry transaction or native transport.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import unittest
from dataclasses import replace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.endpoint_peer_registry import EndpointPeer
from app.local_runtime.endpoint_rotation_proof import (
    EndpointRotationChallenge,
    EndpointRotationProof,
    InvalidEndpointRotationProof,
    endpoint_rotation_transcript,
    verify_endpoint_rotation_proof,
)
from app.local_runtime.identity import LocalPrincipal

_PRINCIPAL = LocalPrincipal(
    "10000000-0000-4000-8000-000000000001",
    "10000000-0000-4000-8000-000000000002",
    "10000000-0000-4000-8000-000000000003",
)
_ENDPOINT_ID = "10000000-0000-4000-8000-00000000000a"
_OTHER_ID = "10000000-0000-4000-8000-00000000000b"
_GENERATION = 0x0102030405060708
_ISSUED_MS = 1024
_EXPIRES_MS = 1280


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


class EndpointRotationProofTests(unittest.TestCase):
    def setUp(self):
        current_key = ec.derive_private_key(17, ec.SECP256R1())
        replacement_key = ec.derive_private_key(18, ec.SECP256R1())
        current_der = _spki(current_key)
        self.replacement_der = _spki(replacement_key)
        current_fingerprint = hashlib.sha256(current_der).digest()
        replacement_fingerprint = hashlib.sha256(self.replacement_der).digest()
        self.peer = EndpointPeer(_ENDPOINT_ID, current_fingerprint, current_der, 100, None)
        self.challenge = EndpointRotationChallenge(
            principal=_PRINCIPAL,
            endpoint_id=_ENDPOINT_ID,
            current_fingerprint=current_fingerprint,
            replacement_fingerprint=replacement_fingerprint,
            broker_generation=_GENERATION,
            nonce=bytes(range(32)),
            issued_at_ms=_ISSUED_MS,
            expires_at_ms=_EXPIRES_MS,
        )
        scope = bytes.fromhex(
            "10000000000040008000000000000001"
            "10000000000040008000000000000002"
            "10000000000040008000000000000003"
            "1000000000004000800000000000000a"
        )
        self.transcript = (
            b"DrishtiNet/endpoint-rotation-proof/v1\x00" + scope
            + current_fingerprint + replacement_fingerprint
            + bytes.fromhex("0102030405060708") + bytes(range(32))
            + bytes.fromhex("00000000000004000000000000000500")
        )
        self.current_signature = current_key.sign(self.transcript, ec.ECDSA(hashes.SHA256()))
        self.replacement_signature = replacement_key.sign(self.transcript, ec.ECDSA(hashes.SHA256()))

    def verify(self, **overrides):
        parameters = {
            "principal": _PRINCIPAL,
            "current_peer": self.peer,
            "broker_generation": _GENERATION,
            "challenge": self.challenge,
            "replacement_public_key_der": self.replacement_der,
            "current_signature_der": self.current_signature,
            "replacement_signature_der": self.replacement_signature,
            "now_ms": _ISSUED_MS + 1,
            "max_lifetime_ms": _EXPIRES_MS - _ISSUED_MS,
        }
        return verify_endpoint_rotation_proof(**{**parameters, **overrides})

    def test_accepts_both_signatures_on_exact_transcript(self):
        self.assertEqual(len(self.transcript), 222)
        self.assertEqual(endpoint_rotation_transcript(self.challenge), self.transcript)
        self.assertEqual(self.verify(now_ms=_ISSUED_MS), EndpointRotationProof(self.challenge, self.replacement_der))

    def test_requires_both_keys_to_sign_in_their_assigned_roles(self):
        for field, other_signature in (
            ("current_signature_der", self.replacement_signature),
            ("replacement_signature_der", self.current_signature),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(InvalidEndpointRotationProof, "signature_mismatch"):
                    self.verify(**{field: other_signature})
                with self.assertRaisesRegex(InvalidEndpointRotationProof, "invalid_signature_encoding"):
                    self.verify(**{field: b""})

    def test_rejects_scope_changes_even_when_challenge_matches_admission(self):
        for field in ("installation_id", "workspace_id", "organization_id"):
            other_principal = replace(_PRINCIPAL, **{field: _OTHER_ID})
            with self.subTest(field=field):
                with self.assertRaisesRegex(InvalidEndpointRotationProof, "challenge_scope_mismatch"):
                    self.verify(principal=other_principal)
                with self.assertRaisesRegex(InvalidEndpointRotationProof, "signature_mismatch"):
                    self.verify(principal=other_principal, challenge=replace(self.challenge, principal=other_principal))

        for admitted, changed_challenge in (
            ({"current_peer": replace(self.peer, endpoint_id=_OTHER_ID)}, {"endpoint_id": _OTHER_ID}),
            ({"broker_generation": _GENERATION + 1}, {"broker_generation": _GENERATION + 1}),
        ):
            with self.subTest(admitted=tuple(admitted)):
                with self.assertRaisesRegex(InvalidEndpointRotationProof, "challenge_scope_mismatch"):
                    self.verify(**admitted)
                with self.assertRaisesRegex(InvalidEndpointRotationProof, "signature_mismatch"):
                    self.verify(**admitted, challenge=replace(self.challenge, **changed_challenge))

    def test_rejects_absent_and_revoked_admission(self):
        for peer in (None, replace(self.peer, revoked_at_ms=101)):
            with self.subTest(peer=peer), self.assertRaisesRegex(InvalidEndpointRotationProof, "invalid_admission"):
                self.verify(current_peer=peer)

    def test_rejects_expiry_and_excess_lifetime(self):
        for now_ms in (_ISSUED_MS - 1, _EXPIRES_MS):
            with self.subTest(now_ms=now_ms), self.assertRaisesRegex(InvalidEndpointRotationProof, "inactive_challenge"):
                self.verify(now_ms=now_ms)
        with self.assertRaisesRegex(InvalidEndpointRotationProof, "challenge_lifetime_exceeded"):
            self.verify(max_lifetime_ms=_EXPIRES_MS - _ISSUED_MS - 1)

    def test_rejects_tampered_challenge_metadata(self):
        for change in ({"nonce": b"x" * 32}, {"issued_at_ms": _ISSUED_MS + 1}, {"expires_at_ms": _EXPIRES_MS - 1}):
            with self.subTest(change=change), self.assertRaisesRegex(InvalidEndpointRotationProof, "signature_mismatch"):
                self.verify(challenge=replace(self.challenge, **change))

    def test_rejects_substituted_spkis_and_equal_keys(self):
        other_der = _spki(ec.derive_private_key(19, ec.SECP256R1()))
        other_fingerprint = hashlib.sha256(other_der).digest()
        with self.assertRaisesRegex(InvalidEndpointRotationProof, "key_fingerprint_mismatch"):
            self.verify(current_peer=replace(self.peer, public_key_der=other_der))
        with self.assertRaisesRegex(InvalidEndpointRotationProof, "key_fingerprint_mismatch"):
            self.verify(replacement_public_key_der=other_der)
        with self.assertRaisesRegex(InvalidEndpointRotationProof, "signature_mismatch"):
            self.verify(
                replacement_public_key_der=other_der,
                challenge=replace(self.challenge, replacement_fingerprint=other_fingerprint),
            )
        with self.assertRaisesRegex(InvalidEndpointRotationProof, "equal_keys"):
            self.verify(
                replacement_public_key_der=self.peer.public_key_der,
                challenge=replace(self.challenge, replacement_fingerprint=self.peer.fingerprint),
            )

    def test_rejects_malformed_context_and_noncanonical_spki(self):
        for change in (
            {"endpoint_id": _ENDPOINT_ID.upper()},
            {"nonce": b"x" * 33},
            {"current_fingerprint": b"x" * 31},
            {"broker_generation": 1 << 64},
            {"issued_at_ms": -1},
            {"expires_at_ms": _ISSUED_MS},
        ):
            with self.subTest(change=change), self.assertRaises(InvalidEndpointRotationProof):
                self.verify(challenge=replace(self.challenge, **change))
        with self.assertRaisesRegex(InvalidEndpointRotationProof, "invalid_server_time"):
            self.verify(now_ms=False)
        for der in (
            b"\x00" * 91,
            self.replacement_der + b"\x00",
            _spki(ec.derive_private_key(18, ec.SECP384R1())),
        ):
            with self.subTest(length=len(der)), self.assertRaisesRegex(InvalidEndpointRotationProof, "invalid_public_key"):
                self.verify(replacement_public_key_der=der)

    def test_rejects_non_der_signatures(self):
        r, s = decode_dss_signature(self.replacement_signature)
        for signature in (
            r.to_bytes(32, "big") + s.to_bytes(32, "big"),
            self.replacement_signature + b"\x00",
            b"\x30\x81" + self.replacement_signature[1:],
            b"\x30\x06\x02\x01\x00\x02\x01\x01",
            b"\x00" * 73,
        ):
            with self.subTest(signature=signature), self.assertRaisesRegex(
                InvalidEndpointRotationProof, "invalid_signature_encoding",
            ):
                self.verify(replacement_signature_der=signature)
