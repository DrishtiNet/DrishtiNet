"""
[INPUT]: Uses disposable SQLite workspaces, synthetic endpoint keys, and verified report fixtures.
[OUTPUT]: Covers scoped admission, exact retries, credential replacement, retention, and failed commits.
[POS]: Exercises counter persistence at the leased writer boundary.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import sqlite3
import unittest
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime import endpoint_counter_store, schema_v2
from app.local_runtime.endpoint_counter_store import (
    ENDPOINT_COUNTER_SCHEMA,
    EndpointCounterReceipt,
    EndpointCounterReport,
    EndpointCounterStoreError,
    commit_endpoint_counter_report,
)
from app.local_runtime.endpoint_peer_registry import (
    ENDPOINT_PEER_ROTATION_SCHEMA_V11, ENDPOINT_PEER_SCHEMA_V9, commit_endpoint_peer, revoke_endpoint_peer,
)
from app.local_runtime.identity import LocalPrincipal
from app.local_runtime.storage_schema import STORAGE_SCHEMA_V4

_ORIGIN_MS = 1_800_000_000_000
_DAY_MS = 86_400_000
_DIGEST = b"\x01" * 32
_OTHER_DIGEST = b"\x02" * 32
_MAX_COUNTER = (1 << 64) - 1


def _binding(index):
    key = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32, "big")).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, hashlib.sha256(der).digest()


def _deny_commit(action, operation, *_):
    if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class EndpointCounterStoreTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-endpoint-counters-"))
        self.database = Path(directory) / "workspace.sqlite3"
        self.principal = LocalPrincipal(*(str(uuid4()) for _ in range(3)))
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
            self.peer = self._enroll(connection, 0)

    @contextmanager
    def _open(self):
        with closing(sqlite3.connect(self.database, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection

    def _enroll(self, connection, index):
        return commit_endpoint_peer(connection, self.principal, *_binding(index), enrolled_at_ms=_ORIGIN_MS)

    def _report(self, seq=1, *, peer=None, origin_ms=_ORIGIN_MS):
        peer = self.peer if peer is None else peer
        start_ms = origin_ms + (seq - 1) * 1000
        return EndpointCounterReport(peer.endpoint_id, peer.fingerprint, seq, start_ms, start_ms + 1000, 0, 3, 0, _MAX_COUNTER)

    def _commit(self, connection, report, *, digest=_DIGEST, now_ms=_ORIGIN_MS + 10_000):
        return commit_endpoint_counter_report(connection, self.principal, report, digest=digest, now_ms=now_ms)

    def test_exact_retry_after_reopen_returns_original_receipt(self):
        report = self._report()
        with self._open() as connection:
            receipt = self._commit(connection, report)
            self.assertEqual(receipt, EndpointCounterReceipt(self.peer.endpoint_id, self.peer.fingerprint, 1))

        with self._open() as connection:
            self.assertEqual(self._commit(connection, report, now_ms=_ORIGIN_MS), receipt)
            self.assertEqual(self._commit(connection, self._report(2)).committed_through_seq, 2)
            self.assertEqual(self._commit(connection, report), receipt)
            self.assertEqual(connection.execute(
                "SELECT seq, rx_packets, tx_packets, rx_bytes, tx_bytes FROM endpoint_counter_intervals ORDER BY seq",
            ).fetchall(), [(1, "0", "3", "0", str(_MAX_COUNTER)), (2, "0", "3", "0", str(_MAX_COUNTER))])

    def test_rejects_stale_scope_unpaired_identity_gaps_and_altered_replay(self):
        first, second = self._report(), self._report(2)
        with self._open() as connection:
            with self.assertRaisesRegex(EndpointCounterStoreError, "invalid_scope"):
                commit_endpoint_counter_report(
                    connection, replace(self.principal, workspace_id=str(uuid4())), first,
                    digest=_DIGEST, now_ms=_ORIGIN_MS + 10_000,
                )
            other = self._enroll(connection, 1)
            with self.assertRaisesRegex(EndpointCounterStoreError, "inactive_endpoint_counter_credential"):
                self._commit(connection, replace(first, fingerprint=other.fingerprint))
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_sequence_gap"):
                self._commit(connection, second)
            self._commit(connection, first)
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_conflict"):
                self._commit(connection, first, digest=_OTHER_DIGEST)
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_conflict"):
                self._commit(connection, replace(second, start_ms=first.end_ms - 1))
            self._commit(connection, second)
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_conflict"):
                self._commit(connection, replace(first, tx_packets=4))
            self.assertEqual(self._commit(connection, self._report(peer=other)).committed_through_seq, 1)

    def test_revocation_denies_new_reports_and_exact_retries(self):
        first = self._report()
        with self._open() as connection:
            self._commit(connection, first)
            revoke_endpoint_peer(connection, self.principal, self.peer.endpoint_id, revoked_at_ms=first.end_ms)

        with self._open() as connection:
            for report in (first, self._report(2)):
                with self.assertRaisesRegex(EndpointCounterStoreError, "inactive_endpoint_counter_credential"):
                    self._commit(connection, report)

    def test_replacement_credential_has_its_own_sequence(self):
        first = self._report()
        der, fingerprint = _binding(1)
        with self._open() as connection:
            old_receipt = self._commit(connection, first)
            # Model a verified registry replacement of the credential under the same endpoint UUID.
            connection.execute(
                "UPDATE endpoint_peers SET fingerprint = ?, public_key_der = ? WHERE endpoint_id = ?",
                (fingerprint, der, first.endpoint_id),
            )
            with self.assertRaisesRegex(EndpointCounterStoreError, "inactive_endpoint_counter_credential"):
                self._commit(connection, first)
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_sequence_gap"):
                self._commit(connection, replace(self._report(2), fingerprint=fingerprint))
            receipt = self._commit(connection, replace(first, fingerprint=fingerprint))
            self.assertEqual(receipt, EndpointCounterReceipt(first.endpoint_id, fingerprint, 1))
            self.assertNotEqual(receipt, old_receipt)
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_counter_checkpoint").fetchone(), (2,))

    def test_retention_keeps_checkpoint_after_count_and_age_pruning(self):
        first, second, latest = (self._report(seq) for seq in (1, 2, 3))
        with self._open() as connection, patch.object(endpoint_counter_store, "MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS", 2):
            connection.execute("UPDATE storage_policy SET retention_days = 1")
            other = self._enroll(connection, 1)
            self._commit(connection, first)
            self._commit(connection, second)
            receipt = self._commit(connection, latest)
            self.assertEqual(connection.execute("SELECT seq FROM endpoint_counter_intervals ORDER BY save_order").fetchall(), [
                (2,), (3,),
            ])
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_retry_expired"):
                self._commit(connection, first)
            self.assertEqual(self._commit(connection, second).committed_through_seq, 2)

            origin = _ORIGIN_MS + _DAY_MS + 10_000
            now = origin + 10_000
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_interval_expired"):
                self._commit(connection, self._report(peer=other), now_ms=now)
            self._commit(connection, self._report(peer=other, origin_ms=origin), now_ms=now)
            self.assertEqual(
                connection.execute("SELECT endpoint_id, seq FROM endpoint_counter_intervals").fetchall(),
                [(other.endpoint_id, 1)],
            )

        with self._open() as connection:
            self.assertEqual(self._commit(connection, latest, now_ms=now), receipt)
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_conflict"):
                self._commit(connection, latest, digest=_OTHER_DIGEST, now_ms=now)
            with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_sequence_gap"):
                self._commit(connection, self._report(5, origin_ms=origin), now_ms=now)
            self.assertEqual(self._commit(connection, self._report(4, origin_ms=origin), now_ms=now).committed_through_seq, 4)

    def test_failed_commit_rolls_back_window_checkpoint_and_pruning(self):
        first, second = self._report(), self._report(2)
        with self._open() as connection:
            first_receipt = self._commit(connection, first)
            connection.set_authorizer(_deny_commit)
            with patch.object(endpoint_counter_store, "MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS", 1):
                with self.assertRaisesRegex(EndpointCounterStoreError, "endpoint_counter_storage_failed"):
                    self._commit(connection, second)
            self.assertFalse(connection.in_transaction)

        with self._open() as connection:
            self.assertEqual(connection.execute("SELECT seq FROM endpoint_counter_intervals").fetchall(), [(1,)])
            self.assertEqual(self._commit(connection, first), first_receipt)
            self.assertEqual(self._commit(connection, second, digest=_OTHER_DIGEST).committed_through_seq, 2)
