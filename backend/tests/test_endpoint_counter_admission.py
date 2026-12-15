"""
[INPUT]: Uses disposable SQLite workspaces, synthetic P-256 credentials, signed reports, and a controlled UTC clock.
[OUTPUT]: Exercises committed receipts, exact retries, redacted denials, and credential changes before commit.
[POS]: Tests the verifier and store together through endpoint counter admission.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime import endpoint_counter_admission, schema_v2
from app.local_runtime.endpoint_counter_admission import EndpointCounterAdmissionError, admit_endpoint_counter_report
from app.local_runtime.endpoint_counter_contract import EndpointCounterChallenge, verify_endpoint_counter_report
from app.local_runtime.endpoint_counter_store import ENDPOINT_COUNTER_SCHEMA, EndpointCounterReceipt
from app.local_runtime.endpoint_peer_registry import (
    ENDPOINT_PEER_ROTATION_SCHEMA_V11,
    ENDPOINT_PEER_SCHEMA_V9,
    commit_endpoint_peer,
    revoke_endpoint_peer,
    rotate_endpoint_peer,
)
from app.local_runtime.identity import LocalPrincipal
from app.local_runtime.storage_schema import STORAGE_SCHEMA_V4

_ISSUED_MS = 1_800_000_000_000
_NOW_MS = _ISSUED_MS + 10_000


class EndpointCounterAdmissionTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-counter-admission-"))
        self.database = Path(directory) / "workspace.sqlite3"
        self.principal = LocalPrincipal(*(str(uuid4()) for _ in range(3)))
        self.signer = ec.generate_private_key(ec.SECP256R1())
        public_key_der = self.signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        with self._open() as connection:
            connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
            connection.execute("INSERT INTO organizations VALUES (?)", (self.principal.organization_id,))
            for statement in (
                *schema_v2.STATEMENTS, *STORAGE_SCHEMA_V4[:2], *ENDPOINT_PEER_SCHEMA_V9,
                *ENDPOINT_PEER_ROTATION_SCHEMA_V11, *ENDPOINT_COUNTER_SCHEMA,
            ):
                connection.execute(statement)
            connection.execute(
                "INSERT INTO workspace_meta VALUES (1, ?, ?, ?)",
                (self.principal.installation_id, self.principal.workspace_id, self.principal.organization_id),
            )
            self.peer = commit_endpoint_peer(
                connection, self.principal, public_key_der, hashlib.sha256(public_key_der).digest(),
                enrolled_at_ms=_ISSUED_MS,
            )
        self.challenge = EndpointCounterChallenge(
            principal=self.principal,
            endpoint_id=self.peer.endpoint_id,
            key_fingerprint=self.peer.fingerprint,
            nonce=bytes(range(32)),
            issued_at_ms=_ISSUED_MS,
            expires_at_ms=_ISSUED_MS + 60_000,
        )
        self.raw = self._signed_report()

    def _open(self):
        connection = sqlite3.connect(self.database, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        return closing(connection)

    def _signed_report(self):
        challenge = self.challenge
        scope = b"".join(UUID(value).bytes for value in (
            self.principal.installation_id, self.principal.workspace_id, self.principal.organization_id,
            challenge.endpoint_id,
        ))
        start_ms, end_ms = _ISSUED_MS + 1000, _ISSUED_MS + 2000
        message = (
            b"DrishtiNet/endpoint-counter-report/v1\x00" + scope + challenge.key_fingerprint + challenge.nonce
            + pack("!9Q", challenge.issued_at_ms, challenge.expires_at_ms, 1, start_ms, end_ms, 3, 0, 128, 0)
        )
        return json.dumps({
            "version": 1,
            "evidence": "aggregate_counters",
            "endpoint_id": challenge.endpoint_id,
            "sequence": 1,
            "interval_start_ms": start_ms,
            "interval_end_ms": end_ms,
            "rx_packets": 3,
            "tx_packets": 0,
            "rx_bytes": 128,
            "tx_bytes": 0,
            "signature": self.signer.sign(message, ec.ECDSA(hashes.SHA256())).hex(),
        }).encode("utf-8")

    def _admit(self, connection, raw=None, **overrides):
        parameters = {"principal": self.principal, "challenge": self.challenge, "now_ms": _NOW_MS}
        parameters.update(overrides)
        return admit_endpoint_counter_report(connection, raw=self.raw if raw is None else raw, **parameters)

    def _rejected(self):
        return self.assertRaisesRegex(EndpointCounterAdmissionError, "^endpoint_counter_rejected$")

    def test_first_commit_returns_receipt_and_persists_counters(self):
        with self._open() as connection:
            self.assertEqual(self._admit(connection), EndpointCounterReceipt(
                self.peer.endpoint_id, self.peer.fingerprint, 1,
            ))
            self.assertEqual(connection.execute(
                "SELECT seq, start_ms, end_ms, rx_packets, tx_packets, rx_bytes, tx_bytes FROM endpoint_counter_intervals",
            ).fetchall(), [(1, _ISSUED_MS + 1000, _ISSUED_MS + 2000, "3", "0", "128", "0")])

    def test_lost_ack_can_retry_exact_bytes_after_reopen(self):
        with self._open() as connection:
            self._admit(connection)
        with self._open() as connection:
            receipt = self._admit(connection, now_ms=_NOW_MS + 1)
            self.assertEqual(receipt, EndpointCounterReceipt(self.peer.endpoint_id, self.peer.fingerprint, 1))
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_counter_intervals").fetchone(), (1,))

    def test_retry_rejects_changed_bytes_and_a_different_challenge(self):
        with self._open() as connection:
            receipt = self._admit(connection)
            with self._rejected():
                self._admit(connection, self.raw + b" ")
            with self._rejected():
                self._admit(connection, challenge=replace(self.challenge, nonce=b"x" * 32))
            self.assertEqual(self._admit(connection), receipt)

    def test_rejects_stale_challenge_and_leased_principal_scopes(self):
        stale = replace(self.principal, workspace_id=str(uuid4()))
        with self._open() as connection:
            with self._rejected():
                self._admit(connection, challenge=replace(self.challenge, principal=stale))
            with self._rejected():
                self._admit(connection, principal=stale)
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_counter_checkpoint").fetchone(), (0,))

    def test_rejects_first_commit_and_retry_at_expiry(self):
        with self._open() as connection:
            with self._rejected():
                self._admit(connection, now_ms=self.challenge.expires_at_ms)
            self._admit(connection, now_ms=self.challenge.expires_at_ms - 1)
            with self._rejected():
                self._admit(connection, now_ms=self.challenge.expires_at_ms)

    def test_revocation_between_verification_and_first_commit_denies_write(self):
        def verify_then_revoke(*args, **kwargs):
            report = verify_endpoint_counter_report(*args, **kwargs)
            with self._open() as writer:
                revoke_endpoint_peer(writer, self.principal, self.peer.endpoint_id, revoked_at_ms=_NOW_MS)
            return report

        with self._open() as connection:
            with patch.object(endpoint_counter_admission, "verify_endpoint_counter_report", verify_then_revoke):
                with self._rejected():
                    self._admit(connection)
            with self._rejected():
                self._admit(connection)
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_counter_checkpoint").fetchone(), (0,))

    def test_rotation_between_verification_and_retry_denies_receipt(self):
        replacement = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo,
        )

        def verify_then_rotate(*args, **kwargs):
            report = verify_endpoint_counter_report(*args, **kwargs)
            with self._open() as writer:
                rotate_endpoint_peer(
                    writer, self.principal, self.peer.endpoint_id, self.peer.fingerprint,
                    replacement, hashlib.sha256(replacement).digest(), rotated_at_ms=_NOW_MS,
                )
            return report

        with self._open() as connection:
            self._admit(connection)
            with patch.object(endpoint_counter_admission, "verify_endpoint_counter_report", verify_then_rotate):
                with self._rejected():
                    self._admit(connection)
            with self._rejected():
                self._admit(connection)
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_counter_intervals").fetchone(), (1,))
