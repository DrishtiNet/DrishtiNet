"""In-process stand-in for two counter parties on one leased schema-16 workspace.

The two parties share this process. This is not a native two-device qualification.
The module does not open a BPF device, a LAN socket, or an OS notification.

[INPUT]: A disposable schema-16 workspace, the published v1 counter transcript, and in-memory P-256 keys.
[OUTPUT]: Exercises signed admission, exact retry, fingerprint separation, revocation, and address identity.
[POS]: Loopback coverage for the leased counter store. Native two-device, BPF, and OS notification stay untested.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.local_runtime.danie_counter_intake import (
    CounterIntakeSession,
    CounterListener,
    golden_transcript_bytes,
)
from app.local_runtime.danie_counter_intake.authorization import IntakeDenied
from app.local_runtime.danie_counter_intake.loopback import CounterLoopback
from app.local_runtime.endpoint_counter_contract import (
    InvalidEndpointCounterReport,
    verify_endpoint_counter_report,
)
from app.local_runtime.endpoint_counter_store import (
    EndpointCounterReport,
    EndpointCounterStoreError,
    commit_endpoint_counter_report,
)
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate, schema_version
from tests.test_danie_counter_intake import (
    ADDRESS,
    EXPIRES,
    GENERATION,
    ISSUED,
    NOW,
    PIN,
    SHARED_ADDRESS,
    _GOLDEN_ENDPOINT,
    _GOLDEN_EXPIRES,
    _GOLDEN_ISSUED,
    _GOLDEN_PRINCIPAL,
    _GOLDEN_SPKI,
    admission,
    approval_for,
    challenge_for,
    frame_for,
    nonce_for,
)


def _public_key(signer) -> bytes:
    return signer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
    )


class PublishedGoldenCounterTests(unittest.TestCase):
    def test_golden_transcript_still_verifies_under_the_listener(self):
        raw = golden_transcript_bytes()
        fingerprint = hashlib.sha256(_GOLDEN_SPKI).digest()
        challenge = challenge_for(
            _GOLDEN_ENDPOINT, fingerprint, bytes(range(32)),
            issued=_GOLDEN_ISSUED, expires=_GOLDEN_EXPIRES, principal=_GOLDEN_PRINCIPAL,
        )
        listener = CounterListener(CounterIntakeSession(approval_for(
            endpoint_id=_GOLDEN_ENDPOINT, public_key=_GOLDEN_SPKI, fingerprint=fingerprint,
            challenge=challenge, principal=_GOLDEN_PRINCIPAL,
            pin_expires_at_ms=_GOLDEN_EXPIRES, deadline_ms=_GOLDEN_EXPIRES,
        )))
        direct = verify_endpoint_counter_report(
            raw, principal=_GOLDEN_PRINCIPAL, endpoint_id=_GOLDEN_ENDPOINT,
            public_key_der=_GOLDEN_SPKI, challenge=challenge, now_ms=_GOLDEN_ISSUED, last_sequence=0,
        )
        admitted = listener.receive(raw, **admission(
            now_ms=_GOLDEN_ISSUED, workspace_id=_GOLDEN_PRINCIPAL.workspace_id, key_fingerprint=fingerprint,
        ))
        self.assertEqual(admitted, direct)
        self.assertEqual(
            (admitted.rx_packets, admitted.tx_packets, admitted.rx_bytes, admitted.tx_bytes),
            (0, 17, 2048, 65537),
        )


class CounterLoopbackTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="drishtinet-danie-counter-loopback-")
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "workspace.sqlite3"
        holder = {}

        def finalize(connection):
            holder["principal"] = initialize_principal(connection)

        with self._open() as connection:
            self.assertEqual(migrate(connection, finalize=finalize), 22)
            self.assertEqual(schema_version(connection), 22)
        self.principal = holder["principal"]
        self.connection = sqlite3.connect(self.database, isolation_level=None)
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA trusted_schema = OFF")
        self.addCleanup(self.connection.close)
        self.loopback = CounterLoopback(self.connection, self.principal)
        self.signer_a = ec.derive_private_key(31, ec.SECP256R1())
        self.signer_b = ec.derive_private_key(32, ec.SECP256R1())

    def _open(self):
        connection = sqlite3.connect(self.database, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return closing(connection)

    def _party(self, signer, source_address):
        peer = self.loopback.enroll(_public_key(signer), enrolled_at_ms=ISSUED)
        nonce = nonce_for(1, peer.endpoint_id)
        challenge = challenge_for(peer.endpoint_id, peer.fingerprint, nonce, principal=self.principal)
        endpoint = self.loopback.bind(
            peer, challenge, source_address=source_address, pin=PIN, generation=GENERATION,
            pin_expires_at_ms=EXPIRES, deadline_ms=EXPIRES,
        )
        return endpoint, nonce

    def _frame(self, signer, endpoint, sequence, counts, nonce):
        raw, returned = frame_for(
            endpoint_id=endpoint.endpoint_id, signer=signer, fingerprint=endpoint.fingerprint,
            sequence=sequence, counts=counts, nonce=nonce, principal=self.principal,
        )
        self.assertEqual(returned, nonce)
        return raw

    def _rows(self, endpoint_id):
        return self.connection.execute(
            """SELECT seq, fingerprint, rx_packets, tx_packets, rx_bytes, tx_bytes
               FROM endpoint_counter_intervals
               WHERE organization_id = ? AND endpoint_id = ?
               ORDER BY seq""",
            (self.principal.organization_id, endpoint_id),
        ).fetchall()

    def test_active_key_accepts_one_counter_and_retries_the_same_sequence(self):
        endpoint, nonce = self._party(self.signer_a, ADDRESS)
        raw = self._frame(self.signer_a, endpoint, 1, (4, 5, 100, 200), nonce)
        verified = verify_endpoint_counter_report(
            raw, principal=self.principal, endpoint_id=endpoint.endpoint_id,
            public_key_der=endpoint.peer.public_key_der, challenge=endpoint.challenge,
            now_ms=NOW, last_sequence=0,
        )
        receipt = self.loopback.submit(endpoint, raw, now_ms=NOW, source_address=ADDRESS)
        self.assertEqual(receipt.endpoint_id, endpoint.endpoint_id)
        self.assertEqual(receipt.fingerprint, endpoint.fingerprint)
        self.assertEqual(receipt.committed_through_seq, verified.sequence)
        self.assertEqual(verified.sequence, 1)
        retry = self.loopback.submit(endpoint, raw, now_ms=NOW + 1, source_address=ADDRESS)
        self.assertEqual(retry, receipt)
        self.assertEqual(retry.committed_through_seq, 1)
        self.assertEqual(self._rows(endpoint.endpoint_id), [(1, endpoint.fingerprint, "4", "5", "100", "200")])
        self.assertEqual(self.connection.execute(
            """SELECT committed_through_seq FROM endpoint_counter_checkpoint
               WHERE organization_id = ? AND endpoint_id = ?""",
            (self.principal.organization_id, endpoint.endpoint_id),
        ).fetchone(), (1,))

    def test_second_endpoint_cannot_reuse_the_signature_or_fingerprint(self):
        endpoint_a, nonce_a = self._party(self.signer_a, ADDRESS)
        raw_a = self._frame(self.signer_a, endpoint_a, 1, (4, 5, 100, 200), nonce_a)
        self.loopback.submit(endpoint_a, raw_a, now_ms=NOW, source_address=ADDRESS)
        again = self.loopback.enroll(_public_key(self.signer_a), enrolled_at_ms=ISSUED)
        self.assertEqual(again.endpoint_id, endpoint_a.endpoint_id)
        self.assertEqual(again.fingerprint, endpoint_a.fingerprint)
        rebound = self.loopback.bind(
            again, endpoint_a.challenge, source_address=ADDRESS, pin=PIN, generation=GENERATION,
            pin_expires_at_ms=EXPIRES, deadline_ms=EXPIRES,
        )
        self.assertIs(rebound, endpoint_a)

        endpoint_b, nonce_b = self._party(self.signer_b, ADDRESS)
        self.assertNotEqual(endpoint_b.endpoint_id, endpoint_a.endpoint_id)
        self.assertNotEqual(endpoint_b.fingerprint, endpoint_a.fingerprint)
        with self.assertRaisesRegex(IntakeDenied, "^endpoint_scope_mismatch$"):
            self.loopback.submit(endpoint_b, raw_a, now_ms=NOW, source_address=ADDRESS)
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "^endpoint_scope_mismatch$"):
            verify_endpoint_counter_report(
                raw_a, principal=self.principal, endpoint_id=endpoint_b.endpoint_id,
                public_key_der=endpoint_b.peer.public_key_der, challenge=endpoint_b.challenge,
                now_ms=NOW, last_sequence=0,
            )

        forged = json.loads(raw_a)
        forged["endpoint_id"] = endpoint_b.endpoint_id
        forged_raw = json.dumps(forged, separators=(",", ":")).encode()
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "^signature_mismatch$"):
            verify_endpoint_counter_report(
                forged_raw, principal=self.principal, endpoint_id=endpoint_b.endpoint_id,
                public_key_der=endpoint_b.peer.public_key_der, challenge=endpoint_b.challenge,
                now_ms=NOW, last_sequence=0,
            )
        with self.assertRaisesRegex(IntakeDenied, "^signature_mismatch$"):
            self.loopback.submit(endpoint_b, forged_raw, now_ms=NOW, source_address=ADDRESS)
        with self.assertRaisesRegex(IntakeDenied, "^wrong_key_fingerprint$"):
            endpoint_b.listener.receive(self._frame(
                self.signer_b, endpoint_b, 1, (8, 9, 300, 400), nonce_b,
            ), **admission(
                workspace_id=self.principal.workspace_id, key_fingerprint=endpoint_a.fingerprint,
                source_address=ADDRESS,
            ))

        raw_b = self._frame(self.signer_b, endpoint_b, 1, (8, 9, 300, 400), nonce_b)
        verified_b = verify_endpoint_counter_report(
            raw_b, principal=self.principal, endpoint_id=endpoint_b.endpoint_id,
            public_key_der=endpoint_b.peer.public_key_der, challenge=endpoint_b.challenge,
            now_ms=NOW, last_sequence=0,
        )
        swapped = EndpointCounterReport(
            verified_b.endpoint_id, endpoint_a.fingerprint, verified_b.sequence,
            verified_b.interval_start_ms, verified_b.interval_end_ms,
            verified_b.rx_packets, verified_b.tx_packets, verified_b.rx_bytes, verified_b.tx_bytes,
        )
        with self.assertRaises(EndpointCounterStoreError) as caught:
            commit_endpoint_counter_report(
                self.connection, self.principal, swapped,
                digest=hashlib.sha256(raw_b).digest(), now_ms=NOW,
            )
        self.assertEqual(caught.exception.code, "inactive_endpoint_counter_credential")
        stored_b = self.loopback.submit(endpoint_b, raw_b, now_ms=NOW, source_address=ADDRESS)
        self.assertEqual(stored_b.endpoint_id, endpoint_b.endpoint_id)
        self.assertEqual(stored_b.fingerprint, endpoint_b.fingerprint)
        self.assertEqual(self._rows(endpoint_a.endpoint_id), [(1, endpoint_a.fingerprint, "4", "5", "100", "200")])
        self.assertEqual(self._rows(endpoint_b.endpoint_id), [(1, endpoint_b.fingerprint, "8", "9", "300", "400")])

    def test_revoked_endpoint_rejects_the_next_sequence(self):
        endpoint, nonce = self._party(self.signer_a, ADDRESS)
        raw = self._frame(self.signer_a, endpoint, 1, (4, 5, 100, 200), nonce)
        receipt = self.loopback.submit(endpoint, raw, now_ms=NOW, source_address=ADDRESS)
        self.assertEqual(receipt.committed_through_seq, 1)
        self.loopback.revoke(endpoint, revoked_at_ms=NOW)
        raw_next = self._frame(self.signer_a, endpoint, 2, (6, 7, 110, 210), nonce)
        tampered = json.loads(raw_next)
        tampered["rx_packets"] += 1
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "^signature_mismatch$"):
            self.loopback.submit(
                endpoint, json.dumps(tampered, separators=(",", ":")).encode(),
                now_ms=NOW, source_address=ADDRESS,
            )
        with self.assertRaises(EndpointCounterStoreError) as caught:
            self.loopback.submit(endpoint, raw_next, now_ms=NOW, source_address=ADDRESS)
        self.assertEqual(caught.exception.code, "inactive_endpoint_counter_credential")
        self.assertEqual(self._rows(endpoint.endpoint_id), [(1, endpoint.fingerprint, "4", "5", "100", "200")])

    def test_source_address_does_not_replace_the_endpoint_uuid(self):
        endpoint_a, nonce_a = self._party(self.signer_a, ADDRESS)
        raw_first = self._frame(self.signer_a, endpoint_a, 1, (4, 5, 100, 200), nonce_a)
        raw_moved = self._frame(self.signer_a, endpoint_a, 2, (6, 7, 110, 210), nonce_a)
        first = self.loopback.submit(endpoint_a, raw_first, now_ms=NOW, source_address=ADDRESS)
        with self.assertRaisesRegex(IntakeDenied, "^unapproved_address$"):
            endpoint_a.listener.receive(raw_moved, **admission(
                workspace_id=self.principal.workspace_id, key_fingerprint=endpoint_a.fingerprint,
                source_address=SHARED_ADDRESS,
            ))
        moved = self.loopback.submit(endpoint_a, raw_moved, now_ms=NOW, source_address=SHARED_ADDRESS)
        self.assertEqual(moved.endpoint_id, first.endpoint_id)
        self.assertEqual(moved.fingerprint, first.fingerprint)
        self.assertEqual(moved.committed_through_seq, 2)
        verified_move = verify_endpoint_counter_report(
            raw_moved, principal=self.principal, endpoint_id=endpoint_a.endpoint_id,
            public_key_der=endpoint_a.peer.public_key_der, challenge=endpoint_a.challenge,
            now_ms=NOW, last_sequence=0,
        )
        self.assertEqual(verified_move.endpoint_id, first.endpoint_id)
        self.assertEqual(verified_move.sequence, 2)

        endpoint_b, nonce_b = self._party(self.signer_b, ADDRESS)
        raw_b = self._frame(self.signer_b, endpoint_b, 1, (8, 9, 300, 400), nonce_b)
        other = self.loopback.submit(endpoint_b, raw_b, now_ms=NOW, source_address=ADDRESS)
        self.assertNotEqual(other.endpoint_id, first.endpoint_id)
        self.assertNotEqual(other.fingerprint, first.fingerprint)
        self.assertEqual(other.committed_through_seq, 1)
        self.assertEqual(
            self.loopback.endpoints_at(ADDRESS),
            tuple(sorted((first.endpoint_id, other.endpoint_id))),
        )
        self.assertEqual(self.loopback.endpoints_at(SHARED_ADDRESS), (first.endpoint_id,))
        with self.assertRaisesRegex(IntakeDenied, "^endpoint_scope_mismatch$"):
            self.loopback.submit(endpoint_b, raw_first, now_ms=NOW, source_address=ADDRESS)
        self.assertEqual(self._rows(first.endpoint_id), [
            (1, first.fingerprint, "4", "5", "100", "200"),
            (2, first.fingerprint, "6", "7", "110", "210"),
        ])
        self.assertEqual(self._rows(other.endpoint_id), [(1, other.fingerprint, "8", "9", "300", "400")])


if __name__ == "__main__":
    unittest.main()
