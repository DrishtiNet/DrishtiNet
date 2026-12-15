"""Workspace DANIE runtime: additive migrations, committed counters, ECRND, incidents and model receipts.

[INPUT]: A disposable migrated workspace and synthetic endpoint counters.
[OUTPUT]: Exercises the counter vertical slice and read-only peer grants across revocation and runtime replacement. Checks evaluation seals, atomic model receipts and rollback ancestry after restart.
[POS]: Runtime integration. It is not native BPF, Keychain, or OS-notification qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3
import subprocess
import sys
import unittest
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time_ns
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_evidence.decisions import revoke_policy
from app.local_runtime.danie_peer_status import read_peer_monitoring
from app.local_runtime.danie_runtime.coordinator import POLICY, DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock
from app.local_runtime.danie_runtime.model_activation import LaboratoryCohort, ModelActivation, served_bundle
from app.local_runtime.danie_runtime.review import incident_evidence, native_review
from app.local_runtime.endpoint_counter_store import (
    EndpointCounterReport,
    EndpointCounterStoreError,
    commit_endpoint_counter_report,
)
from app.local_runtime.endpoint_counter_contract import InvalidEndpointCounterReport
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, revoke_endpoint_peer, rotate_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import CURRENT_SCHEMA_VERSION, MigrationError, migrate, schema_version
from app.main import _create_desktop_app
from tests.test_danie_counter_intake import frame_for

ORIGIN = 1_800_000_000_000
DIGEST = b"\x44" * 32


def _binding(index: int):
    key = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32, "big")).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, hashlib.sha256(der).digest()


class WorkspaceMigrationTests(unittest.TestCase):
    def test_v12_intervals_are_preserved_without_synthesizing_provenance(self):
        from app.local_runtime import migrations

        with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(migrations._HISTORY_DDL)
            for version, statements in enumerate(migrations._REVISIONS[:12], start=1):
                for statement in statements:
                    connection.execute(statement)
                migrations._record_revision(connection, version)
            connection.execute("BEGIN")
            principal = initialize_principal(connection)
            connection.execute("COMMIT")
            peer = commit_endpoint_peer(connection, principal, *_binding(11), enrolled_at_ms=ORIGIN)
            report = EndpointCounterReport(peer.endpoint_id, peer.fingerprint, 1, ORIGIN, ORIGIN + 1000, 1, 2, 3, 4)
            commit_endpoint_counter_report(connection, principal, report, digest=DIGEST, now_ms=ORIGIN + 1000)
            connection.execute("PRAGMA user_version = 12")
            before = list(connection.iterdump())

            def deny_link_table(action, arg1, *_rest):
                return (
                    sqlite3.SQLITE_DENY
                    if action == sqlite3.SQLITE_CREATE_TABLE and arg1 == "danie_authorized_counter"
                    else sqlite3.SQLITE_OK
                )

            connection.set_authorizer(deny_link_table)
            with self.assertRaises(MigrationError):
                migrate(connection)
            connection.set_authorizer(None)
            self.assertEqual(list(connection.iterdump()), before)
            self.assertEqual(schema_version(connection), 12)
            self.assertEqual(migrate(connection), CURRENT_SCHEMA_VERSION)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM endpoint_counter_intervals").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_authorized_counter").fetchone()[0], 0)
            runtime = DanieRuntime(principal, 1)
            runtime.attach(connection)
            grant = dict(os_permission="granted", source_state="counter_only", now_ms=ORIGIN)
            for action in ("authorize_host", "authorize_endpoint"):
                status = runtime.authorize(connection, peer.endpoint_id, action, **grant)
            with self.assertRaisesRegex(DanieRuntimeError, "counter_authorization_mismatch"):
                runtime.ingest_counter(
                    connection, report, digest=DIGEST, now_ms=ORIGIN + 1000,
                    authorization_id=status["authorization_id"], source_session_id=runtime.session_id,
                )
            view = read_peer_monitoring(connection, runtime, peer.endpoint_id, version=2)
            self.assertEqual(view["interval_state"], "unlinked")
            self.assertIsNone(view["first_interval"])

    def test_upgrade_from_v11_preserves_rows_and_rejects_a_newer_revision(self):
        from app.local_runtime import migrations

        with TemporaryDirectory(prefix="drishtinet-danie-schema-") as directory:
            database = Path(directory) / "workspace.sqlite3"
            with closing(sqlite3.connect(database, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute(
                    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)"
                )
                for version, statements in enumerate(migrations._REVISIONS[:11], start=1):
                    for statement in statements:
                        connection.execute(statement)
                    connection.execute(
                        "INSERT INTO schema_migrations (version, checksum) VALUES (?, ?)",
                        (version, migrations._CHECKSUMS[version - 1]),
                    )
                connection.execute("PRAGMA user_version = 11")
                connection.execute(
                    "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("11111111-1111-4111-8111-111111111111", "Kept", "kept", "2026-01-01", "2026-01-01"),
                )
                self.assertEqual(schema_version(connection), 11)
                self.assertEqual(migrate(connection), CURRENT_SCHEMA_VERSION)
                self.assertEqual(migrate(connection), CURRENT_SCHEMA_VERSION)
                self.assertEqual(
                    connection.execute("SELECT id, name FROM organizations").fetchall(),
                    [("11111111-1111-4111-8111-111111111111", "Kept")],
                )
                self.assertEqual(
                    connection.execute("SELECT schema_id, proposed_schema_version FROM danie_schema").fetchone(),
                    ("danie-evidence-v1", 12),
                )
                self.assertIn(
                    "incidents",
                    {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")},
                )
                before = list(connection.iterdump())
                with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as readonly:
                    self.assertEqual(schema_version(readonly), CURRENT_SCHEMA_VERSION)
                self.assertEqual(list(connection.iterdump()), before)
                connection.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION + 1}")
                with self.assertRaises(MigrationError):
                    schema_version(connection)

    def test_interrupted_v12_upgrade_leaves_v11(self):
        from app.local_runtime import migrations

        with TemporaryDirectory(prefix="drishtinet-danie-interrupt-") as directory:
            database = Path(directory) / "workspace.sqlite3"
            with closing(sqlite3.connect(database, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute(
                    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)"
                )
                for version, statements in enumerate(migrations._REVISIONS[:11], start=1):
                    for statement in statements:
                        connection.execute(statement)
                    connection.execute(
                        "INSERT INTO schema_migrations (version, checksum) VALUES (?, ?)",
                        (version, migrations._CHECKSUMS[version - 1]),
                    )
                connection.execute("PRAGMA user_version = 11")
                connection.execute(
                    "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("22222222-2222-4222-8222-222222222222", "Kept", "kept", "2026-01-01", "2026-01-01"),
                )

                def deny_danie(action, arg1, *_rest):
                    if action == sqlite3.SQLITE_CREATE_TABLE and arg1 and str(arg1).startswith("danie"):
                        return sqlite3.SQLITE_DENY
                    return sqlite3.SQLITE_OK

                connection.set_authorizer(deny_danie)
                with self.assertRaises(MigrationError):
                    migrate(connection)
                connection.set_authorizer(None)
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (11,))
                self.assertEqual(connection.execute("SELECT name FROM organizations").fetchall(), [("Kept",)])
                self.assertEqual(migrate(connection), CURRENT_SCHEMA_VERSION)


class CounterVerticalSliceTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="drishtinet-danie-runtime-")
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "workspace.sqlite3"
        holder = {}

        def finalize(connection):
            holder["principal"] = initialize_principal(connection)

        with self._open() as connection:
            migrate(connection, finalize=finalize)
        self.principal = holder["principal"]
        with self._open() as connection:
            self.peer = commit_endpoint_peer(
                connection, self.principal, *_binding(7), enrolled_at_ms=ORIGIN,
            )
        self.runtime = DanieRuntime(self.principal, 1)

    def _open(self):
        connection = sqlite3.connect(self.database, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return closing(connection)

    def _report(self, seq: int, *, spike: bool = False) -> EndpointCounterReport:
        start = ORIGIN + (seq - 1) * 1000
        rx_packets, tx_packets, rx_bytes, tx_bytes = (10, 50_000, 1000, 5_000_000) if spike else (10, 10, 1000, 1000)
        return EndpointCounterReport(
            self.peer.endpoint_id, self.peer.fingerprint, seq, start, start + 1000,
            rx_packets, tx_packets, rx_bytes, tx_bytes,
        )

    def _ingest(self, connection, report, *, digest, now_ms):
        return self.runtime.ingest_counter(
            connection, report, digest=digest, now_ms=now_ms,
            authorization_id=self.runtime.status(connection, report.endpoint_id)["authorization_id"],
            source_session_id=self.runtime.session_id,
        )

    def test_authorized_counters_open_one_laboratory_incident_and_survive_restart(self):
        with self._open() as connection:
            self.runtime.attach(connection)
            self.runtime.authorize(
                connection, self.peer.endpoint_id, "authorize_host",
                os_permission="granted", source_state="counter_only", now_ms=ORIGIN,
            )
            status = self.runtime.authorize(
                connection, self.peer.endpoint_id, "authorize_endpoint",
                os_permission="granted", source_state="counter_only", now_ms=ORIGIN,
            )
            self.assertEqual(status["state"], "warming")
            self.assertTrue(status["collecting"])
            self.assertFalse(status["confirmed_attack"])
            for seq in range(1, 121):
                decision = self._ingest(
                    connection, self._report(seq), digest=DIGEST, now_ms=ORIGIN + seq * 1000,
                )
                self.assertEqual(decision["status"], "warming")
                self.assertIsNone(decision["score"])
            admitted = self.runtime.approve_reference(connection, self.peer.endpoint_id, 120)
            self.assertEqual(admitted, 120)
            self.assertEqual(self.runtime.status(connection, self.peer.endpoint_id)["state"], "monitoring")
            later = DanieRuntime(self.principal, 2)
            self.assertEqual(later.status(connection, self.peer.endpoint_id)["state"], "enrolled_not_authorized")
            self.assertFalse(later.status(connection, self.peer.endpoint_id)["collecting"])
            opened = None
            for offset, seq in enumerate((121, 122, 123), start=1):
                opened = self._ingest(
                    connection, self._report(seq, spike=True), digest=DIGEST, now_ms=ORIGIN + seq * 1000,
                )
                self.assertGreater(opened["score"], 0.5)
            self.assertEqual(opened["notification"], "open")
            self.assertEqual(opened["calibration_claim"], "lab_only")
            self.assertFalse(opened["confirmed_attack"])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
            self.assertEqual(
                connection.execute("SELECT state FROM notification_outbox").fetchone()[0],
                "pending",
            )
            self.assertEqual(self.runtime.deliver_pending(connection, ORIGIN + 130_000), ["unavailable"])
            self.assertNotEqual(
                connection.execute("SELECT state FROM notification_outbox").fetchone()[0],
                "delivered",
            )
            page = self.runtime.list_incidents(connection, limit=10, before=None)
            self.assertEqual(len(page["incidents"]), 1)
            self.assertFalse(page["incidents"][0]["confirmed_attack"])
            linked = incident_evidence(connection, self.principal.workspace_id, opened["incident_id"], opened["evidence_id"])
            self.assertEqual(linked["observation"]["source_kind"], "endpoint_counter_v1")
            self.assertNotIn("rx_bytes", linked["observation"])
            with self.assertRaisesRegex(DanieRuntimeError, "missing_evidence_reference"):
                incident_evidence(connection, str(uuid4()), opened["incident_id"], opened["evidence_id"])
            with self.assertRaisesRegex(DanieRuntimeError, "missing_evidence_reference"):
                incident_evidence(connection, self.principal.workspace_id, opened["incident_id"], "f" * 64)
            feedback_id = str(uuid4())
            args = (opened["incident_id"], "acknowledge", feedback_id, ORIGIN + 130_000)
            feedback = native_review(connection, self.runtime, "commit", *args)
            self.assertEqual(feedback, native_review(connection, self.runtime, "receipt", *args))
            self.assertEqual(feedback, native_review(connection, self.runtime, "commit", *args))
            self.assertFalse(feedback["applied_to_model"])
            actor, = connection.execute("SELECT actor FROM incident_feedback").fetchone()
            self.assertEqual(actor, f"local-operator:{self.principal.installation_id}")
            with self.assertRaisesRegex(DanieRuntimeError, "review_receipt_conflict"):
                native_review(connection, self.runtime, "receipt", args[0], "dismiss", *args[2:])

        with self._open() as connection:
            restarted = DanieRuntime(self.principal, 1)
            restarted.attach(connection)
            with self.assertRaises(DanieRuntimeError) as retired:
                restarted.ingest_counter(
                    connection, self._report(123, spike=True), digest=DIGEST, now_ms=ORIGIN + 123_000,
                    authorization_id=status["authorization_id"], source_session_id=self.runtime.session_id,
                )
            self.assertEqual(retired.exception.code, "monitoring_not_authorized")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
            with self.assertRaises(DanieEvidenceError) as stale:
                self._ingest(
                    connection, self._report(124, spike=True), digest=DIGEST, now_ms=ORIGIN + 124_000,
                )
            self.assertEqual(stale.exception.code, "lease_rejected")
            restarted.authorize(
                connection, self.peer.endpoint_id, "revoke",
                os_permission="granted", source_state="counter_only", now_ms=ORIGIN + 124_000,
            )
            with self.assertRaises(DanieRuntimeError) as revoked:
                restarted.ingest_counter(
                    connection, self._report(124, spike=True), digest=DIGEST, now_ms=ORIGIN + 124_000,
                    authorization_id=status["authorization_id"], source_session_id=self.runtime.session_id,
                )
            self.assertEqual(revoked.exception.code, "monitoring_not_authorized")
            with self.assertRaises(EndpointCounterStoreError) as stored:
                commit_endpoint_counter_report(
                    connection, self.principal, self._report(124, spike=True),
                    digest=DIGEST, now_ms=ORIGIN + 124_000,
                )
            self.assertEqual(stored.exception.code, "inactive_endpoint_counter_credential")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)

    def test_interrupted_incident_write_can_be_retried(self):
        with self._open() as connection:
            self.runtime.attach(connection)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(
                    connection, self.peer.endpoint_id, action,
                    os_permission="granted", source_state="counter_only", now_ms=ORIGIN,
                )
            for seq in range(1, 121):
                self._ingest(connection, self._report(seq), digest=DIGEST, now_ms=ORIGIN + seq * 1000)
            self.runtime.approve_reference(connection, self.peer.endpoint_id, 120)
            for seq in (121, 122):
                self._ingest(
                    connection, self._report(seq, spike=True), digest=DIGEST, now_ms=ORIGIN + seq * 1000,
                )
            report = self._report(123, spike=True)
            before = list(connection.iterdump())
            memory = self.runtime.memory.state_token()
            for boundary in ("_persist_decision", "_open_incident", "_attach_incident"):
                persist = getattr(self.runtime, boundary)

                def interrupt(*args):
                    persist(*args)
                    raise RuntimeError("injected interruption")

                with self.subTest(boundary=boundary), patch.object(self.runtime, boundary, side_effect=interrupt):
                    with self.assertRaisesRegex(RuntimeError, "injected interruption"):
                        self._ingest(connection, report, digest=DIGEST, now_ms=report.end_ms)
                    self.assertEqual(list(connection.iterdump()), before)
                    self.assertEqual(self.runtime.memory.state_token(), memory)
            for boundary in ("map_counter_interval", "persist_records"):
                full = sqlite3.OperationalError("simulated SQLite disk full")
                full.sqlite_errorcode = sqlite3.SQLITE_FULL
                with self.subTest(boundary=boundary), patch(
                    f"app.local_runtime.danie_runtime.coordinator.{boundary}", side_effect=full,
                ):
                    with self.assertRaises(DanieEvidenceError) as error:
                        self._ingest(connection, report, digest=DIGEST, now_ms=report.end_ms)
                    self.assertEqual(error.exception.code, "storage_full")
                    self.assertEqual(list(connection.iterdump()), before)

            def retry():
                with self._open() as writer:
                    return self._ingest(writer, report, digest=DIGEST, now_ms=report.end_ms)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: retry(), range(2)))
            self.assertEqual({item["duplicated"] for item in results}, {False, True})
            self.assertIsNotNone(results[0]["incident_id"])
            self.assertEqual(results[0]["incident_id"], results[1]["incident_id"])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM notification_outbox").fetchone()[0], 1)

    def test_signed_counters_bind_to_period_and_current_credential(self):
        with self._open() as connection:
            self.runtime.attach(connection)
            signer = ec.derive_private_key(42, ec.SECP256R1())
            der = signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            peer = commit_endpoint_peer(connection, self.principal, der, hashlib.sha256(der).digest(), enrolled_at_ms=ORIGIN)
            grant = dict(os_permission="granted", source_state="counter_only", now_ms=ORIGIN)
            self.runtime.authorize(connection, peer.endpoint_id, "authorize_host", **grant)
            with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
                self.runtime.issue_counter_challenge(connection, peer.endpoint_id, ORIGIN)
            self.runtime.authorize(connection, peer.endpoint_id, "authorize_endpoint", **grant)
            first = self.runtime.issue_counter_challenge(connection, peer.endpoint_id, ORIGIN)
            report, _ = frame_for(
                signer=signer, principal=self.principal, endpoint_id=peer.endpoint_id,
                fingerprint=peer.fingerprint, nonce=first.challenge.nonce,
                issued=first.challenge.issued_at_ms, expires=first.challenge.expires_at_ms,
                sequence=1, start_ms=ORIGIN, end_ms=ORIGIN + 1000,
            )
            result = self.runtime.ingest_signed_counter(connection, report, first, now_ms=ORIGIN + 1000)
            retry = self.runtime.ingest_signed_counter(connection, report, first, now_ms=ORIGIN + 2000)
            self.assertEqual(retry, {**result, "duplicated": True})
            v2 = read_peer_monitoring(connection, self.runtime, peer.endpoint_id, version=2)
            self.assertEqual(v2["authorization_id"], first.authorization_id)
            self.assertEqual(v2["interval_state"], "linked")
            self.assertEqual(v2["first_interval"], {
                "sequence": 1, "start_ms": ORIGIN, "end_ms": ORIGIN + 1000,
                "available_at_ms": ORIGIN + 1000, "evidence_id": result["evidence_id"],
            })

            grant["now_ms"] += 1000
            self.runtime.authorize(connection, peer.endpoint_id, "pause", **grant)
            self.runtime.authorize(connection, peer.endpoint_id, "resume", **grant)
            second = self.runtime.issue_counter_challenge(connection, peer.endpoint_id, ORIGIN + 1000)
            self.assertNotEqual(first.authorization_id, second.authorization_id)
            self.assertIsNone(read_peer_monitoring(connection, self.runtime, peer.endpoint_id, version=2)["first_interval"])
            with self.assertRaisesRegex(DanieRuntimeError, "counter_authorization_mismatch"):
                self.runtime.ingest_signed_counter(connection, report, first, now_ms=ORIGIN + 2000)
            with self.assertRaisesRegex(InvalidEndpointCounterReport, "signature_mismatch"):
                self.runtime.ingest_signed_counter(connection, report, second, now_ms=ORIGIN + 2000)

            replacement = ec.derive_private_key(43, ec.SECP256R1())
            new_der = replacement.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            rotate_endpoint_peer(
                connection, self.principal, peer.endpoint_id, peer.fingerprint, new_der,
                hashlib.sha256(new_der).digest(), rotated_at_ms=ORIGIN + 2000,
            )
            with self.assertRaisesRegex(DanieRuntimeError, "inactive_endpoint_counter_credential"):
                self.runtime.ingest_signed_counter(connection, report, second, now_ms=ORIGIN + 3000)
            self.assertEqual(connection.execute(
                "SELECT started_at_ms, retired_at_ms FROM danie_authorization_period ORDER BY started_at_ms",
            ).fetchall(), [(ORIGIN, ORIGIN + 1000), (ORIGIN + 1000, ORIGIN + 2000)])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_authorized_counter").fetchone()[0], 1)

    def test_storage_permission_revocation_prevents_queued_ingest(self):
        with self._open() as connection:
            self.runtime.attach(connection)
            grant = dict(os_permission="granted", source_state="counter_only", now_ms=ORIGIN)
            for action in ("authorize_host", "authorize_endpoint"):
                status = self.runtime.authorize(connection, self.peer.endpoint_id, action, **grant)
            before = self.runtime.memory.state_token()
            revoke_policy(connection, self.runtime.lease, endpoint_id=self.peer.endpoint_id, revision=POLICY)
            with self.assertRaisesRegex(DanieRuntimeError, "monitoring_not_authorized"):
                self.runtime.ingest_counter(
                    connection, self._report(1), digest=DIGEST, now_ms=ORIGIN + 1000,
                    authorization_id=status["authorization_id"], source_session_id=self.runtime.session_id,
                )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM endpoint_counter_intervals").fetchone()[0], 0)
            self.assertEqual(self.runtime.memory.state_token(), before)

    def test_process_exit_during_decision_rolls_back_the_observation(self):
        crash = """
import os
import sqlite3
import sys

from app.local_runtime.danie_runtime.coordinator import DanieRuntime
from app.local_runtime.endpoint_counter_store import EndpointCounterReport
from app.local_runtime.identity import load_principal

database, endpoint_id, fingerprint, tick = sys.argv[1:]
origin = int(tick)
connection = sqlite3.connect(database, isolation_level=None)
connection.execute("PRAGMA foreign_keys = ON")
connection.execute("PRAGMA cache_size = 1")
runtime = DanieRuntime(load_principal(connection), 1)
runtime.attach(connection)
for action in ("authorize_host", "authorize_endpoint"):
    status = runtime.authorize(
        connection, endpoint_id, action, os_permission="granted", source_state="counter_only", now_ms=origin,
    )
persist = runtime._persist_decision

def exit_after_decision(*args):
    persist(*args)
    os._exit(75)

runtime._persist_decision = exit_after_decision
report = EndpointCounterReport(endpoint_id, bytes.fromhex(fingerprint), 1, origin, origin + 1000, 10, 10, 1000, 1000)
runtime.ingest_counter(
    connection, report, digest=b"D" * 32, now_ms=origin + 1000,
    authorization_id=status["authorization_id"], source_session_id=runtime.session_id,
)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", crash, str(self.database), self.peer.endpoint_id,
             self.peer.fingerprint.hex(), str(ORIGIN)],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, 75, result.stderr)
        with self._open() as connection:
            for table in ("endpoint_counter_checkpoint", "danie_evidence", "danie_authorized_counter",
                          "danie_ecrnd_decision", "danie_ecrnd_cursor"):
                self.assertEqual(connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
            self.runtime = DanieRuntime(self.principal, 2)
            self.runtime.attach(connection)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(
                    connection, self.peer.endpoint_id, action,
                    os_permission="granted", source_state="counter_only", now_ms=ORIGIN,
                )
            result = self._ingest(connection, self._report(1), digest=DIGEST, now_ms=ORIGIN + 1000)
            self.assertFalse(result["duplicated"])

    def test_recovered_route_does_not_authorize_monitoring(self):
        session = BrokerSession(generation=1, token="a5" * 32)
        app = _create_desktop_app(session, recovered_workspace=True)
        headers = [
            ("Authorization", f"Bearer {session.token}"),
            ("X-Drishti-Generation", "1"),
            ("Host", "127.0.0.1"),
        ]
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=None)),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
        ):
            response = client.post(
                "/desktop/v1/danie/monitoring",
                headers=headers,
                json={
                    "endpoint_id": str(uuid4()),
                    "action": "authorize_host",
                    "os_permission": "granted",
                    "source_state": "counter_only",
                },
            )
            read = client.post("/desktop/v1/danie/monitoring", headers=headers, json={"endpoint_id": self.peer.endpoint_id})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "danie_reauthorization_required")
        self.assertEqual(read.status_code, 403)
        self.assertEqual(read.json()["error"]["code"], "danie_reauthorization_required")

    def test_peer_read_keeps_commits_scoped_and_never_assigns_an_interval_to_a_new_grant(self):
        with self._open() as connection:
            self.runtime.attach(connection)
            peer_id = self.peer.endpoint_id
            other = commit_endpoint_peer(connection, self.principal, *_binding(8), enrolled_at_ms=ORIGIN)

            def view(endpoint=peer_id):
                return read_peer_monitoring(connection, self.runtime, endpoint)

            before = list(connection.iterdump())
            empty = view()
            self.assertEqual(empty, {
                "endpoint_id": peer_id, "runtime_generation": 1, "grant_recorded": False,
                "state": "enrolled_not_authorized", "host_authorized": False, "endpoint_authorized": False,
                "os_permission": "unknown", "source_state": "unknown", "interval_state": "empty", "first_interval": None,
            })
            self.assertEqual(list(connection.iterdump()), before)
            grant = dict(os_permission="granted", source_state="counter_only", now_ms=ORIGIN)
            self.runtime.authorize(connection, peer_id, "authorize_host", **grant)
            self.assertEqual(view()["state"], "authorization_pending")
            self.assertFalse(view()["endpoint_authorized"])
            self.runtime.authorize(connection, peer_id, "authorize_endpoint", **grant)
            self.assertEqual(view()["interval_state"], "empty")
            self._ingest(connection, self._report(1), digest=DIGEST, now_ms=ORIGIN + 1000)
            before = list(connection.iterdump())
            observed = view()
            self.assertTrue(observed["grant_recorded"] and observed["host_authorized"] and observed["endpoint_authorized"])
            self.assertEqual((observed["state"], observed["source_state"]), ("warming", "counter_only"))
            self.assertEqual((observed["interval_state"], observed["first_interval"]), ("unlinked", None))
            self.assertEqual(view(other.endpoint_id), {**empty, "endpoint_id": other.endpoint_id})
            self.assertEqual(list(connection.iterdump()), before)

            # A repeated wall clock must not turn a previous grant's interval into current evidence.
            self.runtime.authorize(connection, peer_id, "pause", **grant)
            self.runtime.authorize(connection, peer_id, "resume", **grant)
            self.assertEqual(view(), observed)
            connection.execute("DELETE FROM endpoint_counter_intervals")
            self.assertEqual(view()["interval_state"], "unlinked")
            replacement = DanieRuntime(self.principal, 2)
            replacement.attach(connection)
            with self.assertRaises(DanieEvidenceError):
                view()
            next_view = read_peer_monitoring(connection, replacement, peer_id)
            self.assertEqual(next_view, {**empty, "runtime_generation": 2, "interval_state": "unlinked"})
            for action in ("authorize_host", "authorize_endpoint"):
                replacement.authorize(connection, peer_id, action, **grant)
            self.assertIsNone(read_peer_monitoring(connection, replacement, peer_id)["first_interval"])
            revoke_endpoint_peer(connection, self.principal, peer_id, revoked_at_ms=ORIGIN + 2000)
            revoked = read_peer_monitoring(connection, replacement, peer_id)
            self.assertEqual(revoked, {
                **empty, "runtime_generation": 2, "grant_recorded": True,
                "state": "device_revoked", "interval_state": "unlinked",
            })

    def test_monitoring_read_route_rejects_scope_replacement_and_propagates_read_failure(self):
        session = BrokerSession(generation=1, token="c2" * 32)
        app = _create_desktop_app(session)
        route = "/desktop/v1/danie/monitoring"
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "1"}
        root = Path(self.directory.name).resolve() / "primary"
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000), headers=headers) as client,
        ):
            runtime = app.state.danie_runtime
            with closing(sqlite3.connect(app.state.workspace_database, isolation_level=None)) as writer:
                peer = commit_endpoint_peer(writer, runtime.principal, *_binding(9), enrolled_at_ms=ORIGIN)
                before = list(writer.iterdump())
                selector = {"endpoint_id": peer.endpoint_id}
                with (
                    patch.object(runtime, "authorize", side_effect=AssertionError("read entered authorization")),
                    patch("app.local_runtime.danie_runtime.routes.write_workspace", side_effect=AssertionError("opened writer")),
                ):
                    reply = client.post(route, json=selector)
                    self.assertEqual(reply.status_code, 200, reply.text)
                    self.assertEqual(reply.json()["interval_state"], "empty")
                    v2 = client.post(route, json={**selector, "version": 2})
                    self.assertEqual(v2.status_code, 200, v2.text)
                    self.assertIsNone(v2.json()["authorization_id"])
                    self.assertEqual(client.post(route, json={**selector, "action": "resume"}).status_code, 400)
                self.assertEqual(list(writer.iterdump()), before)
                legacy = {**selector, "action": "authorize_host", "os_permission": "granted", "source_state": "counter_only"}
                self.assertEqual(client.post(route, json=legacy).status_code, 403)
                self.assertEqual(list(writer.iterdump()), before)
                approval = {**selector, "operation": "approve_host", "fingerprint": peer.fingerprint.hex()}
                stale = client.post(route, json={**approval, "fingerprint": "0" * 64})
                self.assertEqual(stale.status_code, 409, stale.text)
                host = client.post(route, json=approval)
                self.assertEqual(host.status_code, 200, host.text)
                self.assertEqual(host.json()["state"], "authorization_pending")
                self.assertTrue(host.json()["host_authorized"])
                self.assertFalse(host.json()["endpoint_authorized"])
                self.assertEqual(host.json()["os_permission"], "unknown")
                self.assertEqual(client.post(route, json=approval).json(), host.json())
            self.assertEqual(client.post(route, json={"endpoint_id": str(uuid4())}).status_code, 404)
            self.assertEqual(client.post(route, json=selector, headers={"X-Drishti-Generation": "2"}).status_code, 409)
            with patch.object(app.state, "paired_recovery_activation", object()):
                self.assertEqual(client.post(route, json=selector).status_code, 403)
            with patch.object(app.state, "workspace_writer_lease", None):
                self.assertEqual(client.post(route, json=selector).status_code, 503)
            with patch("app.local_runtime.danie_runtime.routes.read_peer_monitoring", side_effect=sqlite3.OperationalError):
                failed = client.post(route, json=selector)
                self.assertEqual(failed.status_code, 503)
                self.assertEqual(failed.json()["error"]["code"], "workspace_unavailable")

            def replace_after_read(connection, active, endpoint):
                result = read_peer_monitoring(connection, active, endpoint)
                app.state.danie_runtime = DanieRuntime(active.principal, 2)
                return result

            with patch("app.local_runtime.danie_runtime.routes.read_peer_monitoring", side_effect=replace_after_read):
                self.assertEqual(client.post(route, json=selector).status_code, 503)
            app.state.danie_runtime = runtime

    def test_private_broker_returns_a_receipt_only_for_an_authorized_signed_commit(self):
        session = BrokerSession(generation=1, token="c3" * 32)
        app = _create_desktop_app(session)
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "1"}
        root = Path(self.directory.name).resolve() / "counter-broker"
        endpoint_path = "/desktop/v1/danie/counters"
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
        ):
            runtime = app.state.danie_runtime
            signer = ec.derive_private_key(77, ec.SECP256R1())
            der = signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            fingerprint = hashlib.sha256(der).digest()
            start = time_ns() // 1_000_000 - 1000
            with closing(sqlite3.connect(app.state.workspace_database, isolation_level=None)) as writer:
                peer = commit_endpoint_peer(writer, runtime.principal, der, fingerprint, enrolled_at_ms=start)
                selector = {"operation": "challenge", "endpoint_id": peer.endpoint_id}
                self.assertEqual(client.post(endpoint_path, json=selector).status_code, 401)
                self.assertEqual(client.post(endpoint_path, json=selector, headers=headers).status_code, 409)
                approval = dict(os_permission="granted", source_state="counter_only", now_ms=start)
                for action in ("authorize_host", "authorize_endpoint"):
                    runtime.authorize(writer, peer.endpoint_id, action, **approval)
                challenge = client.post(endpoint_path, json=selector, headers=headers)
                self.assertEqual(challenge.status_code, 200, challenge.text)
                context = challenge.json()
                raw, _ = frame_for(
                    signer=signer, endpoint_id=peer.endpoint_id, principal=runtime.principal,
                    fingerprint=fingerprint, nonce=bytes.fromhex(context["nonce"]),
                    issued=context["issued_at_ms"], expires=context["expires_at_ms"],
                    sequence=1, start_ms=start, end_ms=start + 100,
                )
                payload = {
                    "operation": "submit", "session_id": context["session_id"],
                    "frame": b64encode(raw).decode("ascii"),
                }
                response = client.post(endpoint_path, json=payload, headers=headers)
                self.assertEqual(response.status_code, 200, response.text)
                receipt = response.json()
                self.assertEqual(writer.execute(
                    "SELECT authorization_id FROM danie_authorized_counter WHERE evidence_id = ?",
                    (receipt["evidence_id"],),
                ).fetchone(), (context["authorization_id"],))
                retry = client.post(endpoint_path, json=payload, headers=headers)
                self.assertEqual(retry.json(), {**receipt, "duplicated": True})
                self.assertEqual(client.post(
                    endpoint_path, json={**payload, "session_id": str(uuid4())}, headers=headers,
                ).status_code, 400)
                runtime.authorize(writer, peer.endpoint_id, "pause", **approval)
                self.assertEqual(client.post(endpoint_path, json=payload, headers=headers).status_code, 409)

    def test_evaluated_artifacts_drive_real_decisions_across_activation_rollback_and_reopen(self):
        from ml_engine.adaptive_network.bundle import export_bundle, load_bundle
        from ml_engine.adaptive_network.memory import ReferenceMemory

        with self._open() as connection:
            self.runtime.attach(connection)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(
                    connection, self.peer.endpoint_id, action, os_permission="granted",
                    source_state="counter_only", now_ms=ORIGIN,
                )
            for seq in range(1, 121):
                report = self._report(seq)
                self._ingest(connection, report, digest=DIGEST, now_ms=report.end_ms)
            approval_clock = BrokerClock(ORIGIN + 120_100, 120_100_000_000)
            approval_commit = BrokerClock(ORIGIN + 120_101, 120_101_000_000)
            with patch.object(BrokerClock, "read", side_effect=(approval_clock, approval_commit)):
                self.assertEqual(self.runtime.approve_reference(connection, self.peer.endpoint_id, 120), 120)
            first = export_bundle(self.runtime.memory)
            observations = load_bundle(first).observations
            shifted = ReferenceMemory()
            for row in observations:
                self.assertEqual(shifted.admit(replace(row, tx_bytes=1200), approved=True).status, "admitted")
            second = export_bundle(shifted)
            def lab_cohort(start):
                rows = []
                for index in range(40):
                    at = start + index * 2000
                    event = index >= 35
                    row = replace(
                        observations[-1], evidence_id=hashlib.sha256(str(at).encode()).hexdigest(),
                        sequence=500 + index, interval_start_ms=at, interval_end_ms=at + 1000,
                        available_at_ms=at + 1000,
                        rx_bytes=5_000_000 if event else 1000, tx_bytes=20_000_000 if event else 1000,
                        rx_packets=5000 if event else 10, tx_packets=5000 if event else 10,
                    )
                    rows.append((row, "event" if event else "benign"))
                return LaboratoryCohort(tuple(rows[:30]), tuple(rows[30:]))

            def attach(generation, cohort, now_ms):
                self.runtime = DanieRuntime(self.principal, generation, laboratory_cohort=cohort)
                self.runtime.attach(connection)
                for action in ("authorize_host", "authorize_endpoint"):
                    self.runtime.authorize(
                        connection, self.peer.endpoint_id, action, os_permission="granted",
                        source_state="counter_only", now_ms=now_ms,
                    )
                return self.runtime.model_activation

            def score(seq, at, digest):
                report = replace(self._report(seq), start_ms=at, end_ms=at + 1000)
                decision = self._ingest(connection, report, digest=DIGEST, now_ms=report.end_ms)
                self.assertEqual(connection.execute(
                    "SELECT model_digest FROM danie_ecrnd_decision WHERE decision_id = ?", (decision["decision_id"],),
                ).fetchone()[0], digest)
                return decision["score"]

            first_start = ORIGIN + 400_000
            with self.assertRaisesRegex(DanieRuntimeError, "independent_model_evaluation_unavailable"):
                self.runtime.model_activation.stage(connection, self.runtime, first, first_start)
            cohort_start = first_start - 100_000
            control = attach(2, lab_cohort(cohort_start), first_start)
            late = ReferenceMemory()
            for row in observations[:-1]:
                self.assertEqual(late.admit(row, approved=True).status, "admitted")
            delayed_reference = replace(observations[-1], available_at_ms=cohort_start + 1001)
            self.assertEqual(late.admit(delayed_reference, approved=True).status, "admitted")
            with self.assertRaisesRegex(DanieRuntimeError, "invalid_evaluation_cohort"):
                control.stage(connection, self.runtime, export_bundle(late), first_start)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evaluation_seal").fetchone()[0], 0)
            first_digest = control.stage(connection, self.runtime, first, first_start)
            original = control.prepare(connection, self.runtime, "activate", first_digest, first_start)
            reviewed_seal = connection.execute(
                "SELECT seal_id FROM danie_evaluation_seal WHERE accepted = 1",
            ).fetchone()[0]
            replacement = ModelActivation(lab_cohort(first_start))
            first_start += 90_000
            self.assertEqual(replacement.stage(connection, self.runtime, first, first_start), first_digest)
            connection.execute("DELETE FROM danie_evaluation_seal WHERE seal_id = ?", (reviewed_seal,))
            with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
                control.commit(connection, self.runtime, original["approval_id"], first_start)

            args = (connection, self.runtime, "activate", first_digest, first_start)
            stale = control.prepare(*args)
            offer = control.prepare(*args)
            with self.assertRaisesRegex(DanieRuntimeError, "missing_model_receipt"):
                control.receipt(connection, self.runtime, offer["approval_id"], first_start)
            with self.assertRaisesRegex(DanieRuntimeError, "invalid_model_approval"):
                control.commit(connection, self.runtime, "native_operator", first_start)
            receipt = control.commit(connection, self.runtime, offer["approval_id"], first_start)
            self.assertEqual(control.receipt(connection, self.runtime, offer["approval_id"], first_start), receipt)
            with self.assertRaisesRegex(DanieRuntimeError, "stale_model_approval"):
                control.commit(connection, self.runtime, stale["approval_id"], first_start)
            self.assertEqual(score(121, first_start + 2_000, first_digest), 0.0)

            next_start = ORIGIN + 700_000
            control = attach(3, lab_cohort(next_start - 100_000), next_start)
            second_digest = control.stage(connection, self.runtime, second, next_start)
            approved = control.prepare(connection, self.runtime, "activate", second_digest, next_start)
            connection.execute("""CREATE TEMP TRIGGER refuse_model BEFORE UPDATE ON danie_active_model
                               BEGIN SELECT RAISE(ABORT, 'injected pointer failure'); END""")
            with self.assertRaises(DanieEvidenceError):
                control.commit(connection, self.runtime, approved["approval_id"], next_start)
            self.assertEqual(served_bundle(connection, self.principal.workspace_id)[0], first_digest)
            connection.execute("DROP TRIGGER refuse_model")
            connection.execute("""CREATE TEMP TRIGGER refuse_model_receipt BEFORE INSERT ON danie_model_change_receipt
                               BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END""")
            with self.assertRaises(DanieEvidenceError):
                control.commit(connection, self.runtime, approved["approval_id"], next_start)
            self.assertEqual(served_bundle(connection, self.principal.workspace_id)[0], first_digest)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_model_lineage").fetchone()[0], 1)
            with self.assertRaisesRegex(DanieRuntimeError, "missing_model_receipt"):
                control.receipt(connection, self.runtime, approved["approval_id"], next_start)
            connection.execute("DROP TRIGGER refuse_model_receipt")
            second_receipt = control.commit(connection, self.runtime, approved["approval_id"], next_start)
            self.assertGreater(score(122, next_start + 2_000, second_digest), 0.0)
            rollback = control.prepare(connection, self.runtime, "rollback", None, next_start + 4_000)
            restored = control.commit(connection, self.runtime, rollback["approval_id"], next_start + 4_000)
            self.assertEqual(restored["active_digest"], first_digest)
            self.assertFalse(restored["reactivated_training"])
            self.assertEqual(
                control.commit(connection, self.runtime, approved["approval_id"], next_start + 500_000),
                second_receipt,
            )
            self.assertEqual(served_bundle(connection, self.principal.workspace_id)[0], first_digest)
            with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
                control.prepare(connection, self.runtime, "activate", second_digest, next_start + 4_000)
            self.assertEqual(score(123, next_start + 5_000, first_digest), 0.0)

            attach(4, None, next_start + 10_000)
            active, bundle, _ = served_bundle(connection, self.principal.workspace_id)
            self.assertEqual((active, bundle.raw), (first_digest, first))
            after_expiry = next_start + 500_000
            with self._open() as restarted_reader:
                for old_receipt in (receipt, second_receipt, restored):
                    recovered_receipt = self.runtime.model_activation.receipt(
                        restarted_reader, self.runtime, old_receipt["approval_id"], after_expiry,
                    )
                    self.assertEqual(recovered_receipt, dict(old_receipt, runtime_generation=4))
                self.assertEqual(
                    restarted_reader.execute("SELECT COUNT(*) FROM danie_model_change_receipt").fetchone()[0], 3,
                )
            with self.assertRaisesRegex(DanieRuntimeError, "independent_model_evaluation_unavailable"):
                self.runtime.model_activation.prepare(connection, self.runtime, "activate", second_digest, after_expiry)
            self.assertEqual(
                self.runtime.model_activation.commit(connection, self.runtime, offer["approval_id"], after_expiry),
                dict(receipt, runtime_generation=4),
            )
            self.assertEqual(score(124, next_start + 11_000, first_digest), 0.0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_training_authorization").fetchone()[0], 0)

            artifact = connection.execute(
                "SELECT canonical_json FROM danie_model_bundle WHERE digest = ?", (first_digest,),
            ).fetchone()[0]
            connection.execute("UPDATE danie_model_bundle SET canonical_json = '{}' WHERE digest = ?", (first_digest,))
            with self.assertRaisesRegex(DanieRuntimeError, "invalid_model_artifact"):
                served_bundle(connection, self.principal.workspace_id)
            connection.execute("UPDATE danie_model_bundle SET canonical_json = ? WHERE digest = ?", (artifact, first_digest))

            fallback = self.runtime.model_activation.prepare(connection, self.runtime, "rollback", None, after_expiry)
            recovered = self.runtime.model_activation.commit(connection, self.runtime, fallback["approval_id"], after_expiry)
            built_in, bundle, _ = served_bundle(connection, self.principal.workspace_id)
            self.assertIsNone(bundle)
            self.assertEqual(recovered["active_digest"], built_in)
            self.assertEqual(recovered["previous_digest"], first_digest)
            self.assertFalse(recovered["reactivated_training"])

            previous_rollback_ids = (
                hashlib.sha256(result["approval_id"].encode("ascii")).hexdigest() for result in (restored, recovered)
            )
            connection.executemany(
                """UPDATE danie_model_rollback SET rollback_id = ?
                   WHERE from_digest = ? AND to_digest = ?""",
                zip(previous_rollback_ids, (second_digest, first_digest), (first_digest, built_in), strict=True),
            )
            branch = ReferenceMemory()
            for row in observations:
                evidence_id = hashlib.sha256(f"branch:{row.evidence_id}".encode()).hexdigest()
                self.assertEqual(branch.admit(replace(row, evidence_id=evidence_id), approved=True).status, "admitted")
            branch_bundle = export_bundle(branch)
            same_time = after_expiry
            for raw, cohort_start in ((branch_bundle, ORIGIN + 900_000), (second, ORIGIN + 1_000_000)):
                control = ModelActivation(lab_cohort(cohort_start))
                digest = control.stage(connection, self.runtime, raw, same_time)
                approved = control.prepare(connection, self.runtime, "activate", digest, same_time)
                self.assertEqual(control.commit(connection, self.runtime, approved["approval_id"], same_time)["active_digest"], digest)

            control = attach(5, None, same_time)
            branch_digest = load_bundle(branch_bundle).digest
            for predecessor in (branch_digest, built_in):
                offered = control.prepare(connection, self.runtime, "rollback", None, same_time)
                self.assertEqual(offered["target_digest"], predecessor)
                self.assertEqual(control.commit(connection, self.runtime, offered["approval_id"], same_time)["active_digest"], predecessor)
