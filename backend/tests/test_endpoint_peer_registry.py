"""
[INPUT]: Uses synthetic public keys and disposable SQLite workspace files.
[OUTPUT]: Exercises key validation, rotation retries, retirement, scope, revocation, capacity, rollback, and backup compatibility.
[POS]: Tests v9 bindings and v11 retirements independently of migration registration and native routing.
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
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime import schema_v2
from app.local_runtime.endpoint_peer_registry import (
    ENDPOINT_PEER_ROTATION_SCHEMA_V11,
    ENDPOINT_PEER_SCHEMA_V9,
    MAX_ENDPOINT_PEERS,
    MAX_ENDPOINT_PUBLIC_KEY_BYTES,
    EndpointPeerStoreError,
    EndpointPeerSummary,
    commit_endpoint_peer,
    list_endpoint_peers,
    resolve_endpoint_peer,
    revoke_endpoint_peer,
    rotate_endpoint_peer,
)
from app.local_runtime.identity import LocalPrincipal


def _binding(index=0):
    key = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32, "big")).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, hashlib.sha256(der).digest()


def _deny_commit(action, operation, *_):
    if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _deny_peer_update(action, table, *_):
    if action == sqlite3.SQLITE_UPDATE and table == "endpoint_peers":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _create_v9_workspace(connection, principal):
    connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
    connection.execute("INSERT INTO organizations (id) VALUES (?)", (principal.organization_id,))
    for statement in (*schema_v2.STATEMENTS, *ENDPOINT_PEER_SCHEMA_V9):
        connection.execute(statement)
    connection.execute(
        "INSERT INTO workspace_meta (singleton, installation_id, workspace_id, organization_id) VALUES (1, ?, ?, ?)",
        (principal.installation_id, principal.workspace_id, principal.organization_id),
    )


def _add_rotation_schema(connection):
    for statement in ENDPOINT_PEER_ROTATION_SCHEMA_V11:
        connection.execute(statement)


class EndpointPeerRegistryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-endpoint-peers-"))
        self.database = Path(directory) / "workspace.sqlite3"
        self.principal = LocalPrincipal(str(uuid4()), str(uuid4()), str(uuid4()))
        with self.connect() as connection:
            _create_v9_workspace(connection, self.principal)
            _add_rotation_schema(connection)

    @contextmanager
    def connect(self, database=None):
        with closing(sqlite3.connect(database or self.database, isolation_level=None)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection

    def test_exact_retry_keeps_first_id_and_time_across_reopen(self):
        der, fingerprint = _binding()
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=100)
            self.assertEqual(str(UUID(original.endpoint_id)), original.endpoint_id)
            self.assertEqual(original.enrolled_at_ms, 100)
            self.assertFalse(connection.in_transaction)

        with self.connect() as reopened:
            self.assertEqual(resolve_endpoint_peer(reopened, self.principal, fingerprint), original)
            retry = commit_endpoint_peer(reopened, self.principal, der, fingerprint, enrolled_at_ms=200)
            self.assertEqual(retry, original)
            self.assertEqual(reopened.execute("SELECT count(*) FROM endpoint_peers").fetchone()[0], 1)

    def test_all_operations_reject_foreign_scope(self):
        der, fingerprint = _binding()
        replacement = _binding(1)
        with self.connect() as connection:
            peer = commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=100)
            for field in ("installation_id", "workspace_id", "organization_id"):
                with self.subTest(field=field):
                    foreign = replace(self.principal, **{field: str(uuid4())})
                    with self.assertRaisesRegex(EndpointPeerStoreError, "invalid_scope"):
                        commit_endpoint_peer(connection, foreign, der, fingerprint, enrolled_at_ms=200)
                    with self.assertRaisesRegex(EndpointPeerStoreError, "invalid_scope"):
                        resolve_endpoint_peer(connection, foreign, fingerprint)
                    with self.assertRaisesRegex(EndpointPeerStoreError, "invalid_scope"):
                        list_endpoint_peers(connection, foreign)
                    with self.assertRaisesRegex(EndpointPeerStoreError, "invalid_scope"):
                        revoke_endpoint_peer(connection, foreign, peer.endpoint_id, revoked_at_ms=200)
                    with self.assertRaisesRegex(EndpointPeerStoreError, "invalid_scope"):
                        rotate_endpoint_peer(connection, foreign, peer.endpoint_id, fingerprint, *replacement, rotated_at_ms=200)
                    self.assertFalse(connection.in_transaction)
            self.assertEqual(resolve_endpoint_peer(connection, self.principal, fingerprint), peer)

    def test_list_includes_active_and_revoked_peers_in_enrollment_order(self):
        with self.connect() as connection:
            self.assertEqual(list_endpoint_peers(connection, self.principal), [])
            oldest = commit_endpoint_peer(connection, self.principal, *_binding(0), enrolled_at_ms=100)
            active = commit_endpoint_peer(connection, self.principal, *_binding(1), enrolled_at_ms=200)
            revoked = commit_endpoint_peer(connection, self.principal, *_binding(2), enrolled_at_ms=200)
            revoke_endpoint_peer(connection, self.principal, revoked.endpoint_id, revoked_at_ms=300)

        tied = sorted([
            EndpointPeerSummary(active.endpoint_id, active.fingerprint, 200, None),
            EndpointPeerSummary(revoked.endpoint_id, revoked.fingerprint, 200, 300),
        ], key=lambda peer: peer.endpoint_id)
        with self.connect() as reopened:
            self.assertEqual(list_endpoint_peers(reopened, self.principal), [
                *tied,
                EndpointPeerSummary(oldest.endpoint_id, oldest.fingerprint, 100, None),
            ])
            self.assertFalse(reopened.in_transaction)

    def test_mismatched_fingerprint_or_invalid_der_cannot_enroll(self):
        der, fingerprint = _binding()
        _, wrong_fingerprint = _binding(1)
        with self.connect() as connection:
            with self.assertRaisesRegex(EndpointPeerStoreError, "fingerprint_mismatch"):
                commit_endpoint_peer(connection, self.principal, der, wrong_fingerprint, enrolled_at_ms=100)
            for invalid_der in (b"", b"x", der + b"\x00", b"x" * (MAX_ENDPOINT_PUBLIC_KEY_BYTES + 1)):
                with self.subTest(length=len(invalid_der)), self.assertRaisesRegex(
                    EndpointPeerStoreError, "invalid_public_key",
                ):
                    commit_endpoint_peer(
                        connection, self.principal, invalid_der, hashlib.sha256(invalid_der).digest(), enrolled_at_ms=100,
                    )
            self.assertIsNone(resolve_endpoint_peer(connection, self.principal, fingerprint))
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_peers").fetchone()[0], 0)

    def test_conflicting_stored_key_cannot_be_resolved_or_overwritten(self):
        der, fingerprint = _binding()
        other_der, _ = _binding(1)
        with self.connect() as connection:
            peer = commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=100)
            connection.execute("UPDATE endpoint_peers SET public_key_der = ?", (other_der,))
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_binding_conflict"):
                resolve_endpoint_peer(connection, self.principal, fingerprint)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_binding_conflict"):
                commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=200)
            self.assertEqual(tuple(connection.execute(
                "SELECT endpoint_id, public_key_der, enrolled_at_ms FROM endpoint_peers",
            ).fetchone()), (peer.endpoint_id, other_der, 100))

    def test_invalid_stored_der_is_rejected_even_with_matching_digest(self):
        with self.connect() as connection:
            commit_endpoint_peer(connection, self.principal, *_binding(), enrolled_at_ms=100)
            invalid = b"not SubjectPublicKeyInfo"
            fingerprint = hashlib.sha256(invalid).digest()
            connection.execute("UPDATE endpoint_peers SET public_key_der = ?, fingerprint = ?", (invalid, fingerprint))
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_binding_conflict"):
                resolve_endpoint_peer(connection, self.principal, fingerprint)

    def test_revocation_survives_reopen_and_blocks_enrollment(self):
        der, fingerprint = _binding()
        with self.connect() as connection:
            peer = commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=100)
            self.assertIsNone(revoke_endpoint_peer(connection, self.principal, str(uuid4()), revoked_at_ms=200))
            self.assertEqual(revoke_endpoint_peer(connection, self.principal, peer.endpoint_id, revoked_at_ms=200), 200)

        with self.connect() as reopened:
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, fingerprint))
            self.assertEqual(revoke_endpoint_peer(reopened, self.principal, peer.endpoint_id, revoked_at_ms=300), 200)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_revoked"):
                commit_endpoint_peer(reopened, self.principal, der, fingerprint, enrolled_at_ms=300)

    def test_registry_capacity_includes_revocations_and_still_allows_retry(self):
        with self.connect() as connection:
            der, fingerprint = _binding()
            active = commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=100)
            for index in range(1, MAX_ENDPOINT_PEERS):
                peer = commit_endpoint_peer(connection, self.principal, *_binding(index), enrolled_at_ms=100)
            revoke_endpoint_peer(connection, self.principal, peer.endpoint_id, revoked_at_ms=200)

            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_registry_full"):
                commit_endpoint_peer(connection, self.principal, *_binding(MAX_ENDPOINT_PEERS), enrolled_at_ms=200)
            self.assertEqual(
                commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=200), active,
            )
            self.assertIsNone(resolve_endpoint_peer(connection, self.principal, peer.fingerprint))
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_peers").fetchone()[0], MAX_ENDPOINT_PEERS)

            extra_der, extra_fingerprint = _binding(MAX_ENDPOINT_PEERS)
            connection.execute(
                """INSERT INTO endpoint_peers
                   (organization_id, endpoint_id, fingerprint, public_key_der, enrolled_at_ms)
                   VALUES (?, ?, ?, ?, 0)""",
                (self.principal.organization_id, str(uuid4()), extra_fingerprint, extra_der),
            )
            summaries = list_endpoint_peers(connection, self.principal)
            self.assertEqual(len(summaries), MAX_ENDPOINT_PEERS)
            self.assertEqual({summary.enrolled_at_ms for summary in summaries}, {100})

    def test_failed_commit_rolls_back_enrollment_and_revocation(self):
        der, fingerprint = _binding()
        other_der, other_fingerprint = _binding(1)
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, der, fingerprint, enrolled_at_ms=100)

        with self.connect() as connection:
            connection.set_authorizer(_deny_commit)
            with self.assertRaises(sqlite3.DatabaseError) as enrollment_error:
                commit_endpoint_peer(connection, self.principal, other_der, other_fingerprint, enrolled_at_ms=200)
            self.assertEqual(enrollment_error.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)
            self.assertFalse(connection.in_transaction)
            with self.assertRaises(sqlite3.DatabaseError) as revocation_error:
                revoke_endpoint_peer(connection, self.principal, original.endpoint_id, revoked_at_ms=200)
            self.assertEqual(revocation_error.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)
            self.assertFalse(connection.in_transaction)

        with self.connect() as reopened:
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, other_fingerprint))
            self.assertEqual(resolve_endpoint_peer(reopened, self.principal, fingerprint), original)

    def test_rotation_and_exact_retry_keep_the_endpoint_and_first_retirement(self):
        original_key = _binding()
        replacement = _binding(1)
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=100)
            rotated = rotate_endpoint_peer(
                connection, self.principal, original.endpoint_id, original.fingerprint, *replacement, rotated_at_ms=200,
            )
            self.assertEqual(rotated, replace(original, public_key_der=replacement[0], fingerprint=replacement[1]))
            self.assertFalse(connection.in_transaction)

        with self.connect() as reopened:
            retry = rotate_endpoint_peer(
                reopened, self.principal, original.endpoint_id, original.fingerprint, *replacement, rotated_at_ms=300,
            )
            self.assertEqual(retry, rotated)
            self.assertEqual([tuple(row) for row in reopened.execute(
                """SELECT organization_id, endpoint_id, retired_fingerprint, replacement_fingerprint, retired_at_ms
                   FROM endpoint_peer_retirements""",
            )], [(self.principal.organization_id, original.endpoint_id, original.fingerprint, replacement[1], 200)])
            self.assertEqual(resolve_endpoint_peer(reopened, self.principal, replacement[1]), rotated)
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, original.fingerprint))
            self.assertEqual(list_endpoint_peers(reopened, self.principal), [
                EndpointPeerSummary(original.endpoint_id, replacement[1], 100, None),
            ])
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_retired"):
                commit_endpoint_peer(reopened, self.principal, *original_key, enrolled_at_ms=300)

    def test_rotation_rejects_competing_and_stale_requests_and_reused_keys(self):
        original_key, replacement, next_key, other_key = (_binding(index) for index in range(4))
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=100)
            other = commit_endpoint_peer(connection, self.principal, *other_key, enrolled_at_ms=100)

            def rotate(old_fingerprint, new_key):
                return rotate_endpoint_peer(
                    connection, self.principal, original.endpoint_id, old_fingerprint, *new_key, rotated_at_ms=200,
                )

            self.assertIsNone(rotate_endpoint_peer(
                connection, self.principal, str(uuid4()), original.fingerprint, *replacement, rotated_at_ms=200,
            ))
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_rotation_conflict"):
                rotate(original.fingerprint, original_key)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_binding_conflict"):
                rotate(original.fingerprint, other_key)

            rotate(original.fingerprint, replacement)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_rotation_conflict"):
                rotate(other.fingerprint, replacement)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_rotation_conflict"):
                rotate(original.fingerprint, next_key)

            current = rotate(replacement[1], next_key)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_retired"):
                rotate(original.fingerprint, replacement)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_retired"):
                rotate(next_key[1], original_key)
            self.assertEqual(resolve_endpoint_peer(connection, self.principal, next_key[1]), current)
            self.assertEqual(resolve_endpoint_peer(connection, self.principal, other.fingerprint), other)

    def test_retirement_blocks_resolution_even_if_the_fingerprint_is_present(self):
        original_key = _binding()
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=100)
            rotate_endpoint_peer(
                connection, self.principal, original.endpoint_id, original.fingerprint, *_binding(1), rotated_at_ms=200,
            )
            connection.execute(
                "UPDATE endpoint_peers SET public_key_der = ?, fingerprint = ? WHERE endpoint_id = ?",
                (*original_key, original.endpoint_id),
            )
            self.assertIsNone(resolve_endpoint_peer(connection, self.principal, original.fingerprint))
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_retired"):
                commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=300)

    def test_invalid_rotation_inputs_leave_the_original_binding(self):
        replacement_der, replacement_fingerprint = _binding(1)
        invalid_der = b"not SubjectPublicKeyInfo"
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *_binding(), enrolled_at_ms=100)
            for error, der, fingerprint, time in (
                ("fingerprint_mismatch", replacement_der, original.fingerprint, 200),
                ("invalid_public_key", invalid_der, hashlib.sha256(invalid_der).digest(), 200),
                ("invalid_rotation_time", replacement_der, replacement_fingerprint, True),
            ):
                with self.subTest(error=error), self.assertRaisesRegex(EndpointPeerStoreError, error):
                    rotate_endpoint_peer(
                        connection, self.principal, original.endpoint_id, original.fingerprint,
                        der, fingerprint, rotated_at_ms=time,
                    )
            self.assertEqual(resolve_endpoint_peer(connection, self.principal, original.fingerprint), original)
            self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_peer_retirements").fetchone()[0], 0)

    def test_revocation_blocks_the_replacement_and_rotation_retries(self):
        original_key = _binding()
        replacement = _binding(1)
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=100)
            rotate_endpoint_peer(
                connection, self.principal, original.endpoint_id, original.fingerprint, *replacement, rotated_at_ms=200,
            )
            revoke_endpoint_peer(connection, self.principal, original.endpoint_id, revoked_at_ms=300)

        with self.connect() as reopened:
            self.assertEqual(revoke_endpoint_peer(reopened, self.principal, original.endpoint_id, revoked_at_ms=400), 300)
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, replacement[1]))
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, original.fingerprint))
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_revoked"):
                commit_endpoint_peer(reopened, self.principal, *replacement, enrolled_at_ms=400)
            for old_fingerprint, new_key in ((original.fingerprint, replacement), (replacement[1], _binding(2))):
                with self.assertRaisesRegex(EndpointPeerStoreError, "peer_revoked"):
                    rotate_endpoint_peer(
                        reopened, self.principal, original.endpoint_id, old_fingerprint, *new_key, rotated_at_ms=400,
                    )

    def test_failed_rotation_rolls_back_the_replacement_and_retirement(self):
        replacement = _binding(1)
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *_binding(), enrolled_at_ms=100)

        for authorizer in (_deny_peer_update, _deny_commit):
            with self.subTest(authorizer=authorizer.__name__), self.connect() as connection:
                connection.set_authorizer(authorizer)
                with self.assertRaises(sqlite3.DatabaseError) as failure:
                    rotate_endpoint_peer(
                        connection, self.principal, original.endpoint_id, original.fingerprint,
                        *replacement, rotated_at_ms=200,
                    )
                self.assertEqual(failure.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)
                self.assertFalse(connection.in_transaction)

            with self.connect() as reopened:
                self.assertEqual(resolve_endpoint_peer(reopened, self.principal, original.fingerprint), original)
                self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, replacement[1]))
                self.assertEqual(reopened.execute("SELECT count(*) FROM endpoint_peer_retirements").fetchone()[0], 0)

    def test_full_rotation_history_keeps_retirements_and_allows_exact_retry(self):
        original_key, replacement, next_key = (_binding(index) for index in range(3))
        with self.connect() as connection, patch(
            "app.local_runtime.endpoint_peer_registry.MAX_ENDPOINT_PEER_RETIREMENTS", 1,
        ):
            original = commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=100)
            rotated = rotate_endpoint_peer(
                connection, self.principal, original.endpoint_id, original.fingerprint, *replacement, rotated_at_ms=200,
            )
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_rotation_history_full"):
                rotate_endpoint_peer(
                    connection, self.principal, original.endpoint_id, replacement[1], *next_key, rotated_at_ms=300,
                )
            self.assertEqual(rotate_endpoint_peer(
                connection, self.principal, original.endpoint_id, original.fingerprint, *replacement, rotated_at_ms=300,
            ), rotated)
            self.assertEqual(resolve_endpoint_peer(connection, self.principal, replacement[1]), rotated)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_retired"):
                commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=300)
            new_peer = commit_endpoint_peer(connection, self.principal, *next_key, enrolled_at_ms=300)
            self.assertNotEqual(new_peer.endpoint_id, original.endpoint_id)

    def test_retirement_applies_only_in_the_workspace_that_rotated_the_key(self):
        original_key = _binding()
        with self.connect() as connection:
            original = commit_endpoint_peer(connection, self.principal, *original_key, enrolled_at_ms=100)
            rotate_endpoint_peer(
                connection, self.principal, original.endpoint_id, original.fingerprint, *_binding(1), rotated_at_ms=200,
            )

        separate_principal = replace(self.principal, workspace_id=str(uuid4()))
        with self.connect(self.database.with_name("another.sqlite3")) as separate:
            _create_v9_workspace(separate, separate_principal)
            _add_rotation_schema(separate)
            local = commit_endpoint_peer(separate, separate_principal, *original_key, enrolled_at_ms=300)
            self.assertEqual(resolve_endpoint_peer(separate, separate_principal, original.fingerprint), local)

    def test_additive_schema_preserves_older_peers_and_backups_keep_retirements(self):
        original_key, revoked_key, replacement = (_binding(index) for index in range(3))
        active_id, revoked_id = str(uuid4()), str(uuid4())
        before_rotation = self.database.with_name("before-rotation.sqlite3")
        recovered = self.database.with_name("recovered.sqlite3")
        with self.connect(before_rotation) as connection:
            _create_v9_workspace(connection, self.principal)
            connection.executemany(
                """INSERT INTO endpoint_peers
                   (organization_id, endpoint_id, public_key_der, fingerprint, enrolled_at_ms, revoked_at_ms)
                   VALUES (?, ?, ?, ?, 100, ?)""",
                [
                    (self.principal.organization_id, active_id, *original_key, None),
                    (self.principal.organization_id, revoked_id, *revoked_key, 150),
                ],
            )
            _add_rotation_schema(connection)
            self.assertEqual(list_endpoint_peers(connection, self.principal), sorted([
                EndpointPeerSummary(active_id, original_key[1], 100, None),
                EndpointPeerSummary(revoked_id, revoked_key[1], 100, 150),
            ], key=lambda peer: peer.endpoint_id))
            rotated = rotate_endpoint_peer(
                connection, self.principal, active_id, original_key[1], *replacement, rotated_at_ms=200,
            )
            with self.connect(recovered) as target:
                connection.backup(target)

        with self.connect(recovered) as reopened:
            self.assertEqual(resolve_endpoint_peer(reopened, self.principal, replacement[1]), rotated)
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, revoked_key[1]))
            self.assertIsNone(resolve_endpoint_peer(reopened, self.principal, original_key[1]))
            self.assertEqual(rotate_endpoint_peer(
                reopened, self.principal, active_id, original_key[1], *replacement, rotated_at_ms=300,
            ), rotated)
            with self.assertRaisesRegex(EndpointPeerStoreError, "peer_retired"):
                commit_endpoint_peer(reopened, self.principal, *original_key, enrolled_at_ms=300)
