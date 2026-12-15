"""Endpoint monitor reads for one runtime generation.

[INPUT]: A disposable migrated workspace, enrolled peers, and one committed counter interval.
[OUTPUT]: Proves the public snapshot stays scoped to the endpoint and omits stored secrets.
[POS]: Runtime read projection. It does not open a BPF device or authorize collection.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.reads import read_endpoint_monitor
from app.local_runtime.endpoint_counter_store import EndpointCounterReport, commit_endpoint_counter_report
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate

ORIGIN = 1_800_000_000_000
DIGEST = b"\x44" * 32
_MAX_GENERATION = (1 << 63) - 1


def _binding(index: int):
    key = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32, "big")).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, hashlib.sha256(der).digest()


def _snapshot(endpoint_id: str, **overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "state": "unenrolled",
        "source_state": "unknown",
        "host_authorized": False,
        "endpoint_authorized": False,
        "os_permission": "unknown",
        "identity_valid": False,
        "runtime_generation": 1,
        "endpoint_id": endpoint_id,
        "first_sequence": None,
        "first_end_ms": None,
        "calibration_claim": "lab_only",
        "confirmed_attack": False,
    }
    body.update(overrides)
    return body


class EndpointMonitorReadTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="drishtinet-danie-reads-")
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

    def test_scopes_the_grant_and_earliest_interval_to_the_endpoint(self):
        missing = str(uuid4())
        with self._open() as connection:
            before = list(connection.iterdump())
            absent = read_endpoint_monitor(connection, self.principal, missing, 1)
            enrolled = read_endpoint_monitor(connection, self.principal, self.peer.endpoint_id, 1)
            self.assertEqual(absent, _snapshot(missing))
            self.assertEqual(enrolled, _snapshot(
                self.peer.endpoint_id, state="enrolled_not_authorized", identity_valid=True,
            ))
            self.assertIsNone(connection.execute(
                "SELECT 1 FROM danie_monitoring_session WHERE endpoint_id = ?",
                (self.peer.endpoint_id,),
            ).fetchone())
            self.assertEqual(list(connection.iterdump()), before)

            self.runtime.attach(connection)
            grant = dict(os_permission="granted", source_state="counter_only", now_ms=ORIGIN)
            self.runtime.authorize(connection, self.peer.endpoint_id, "authorize_host", **grant)
            self.runtime.authorize(connection, self.peer.endpoint_id, "authorize_endpoint", **grant)
            end_ms = ORIGIN + 1000
            commit_endpoint_counter_report(
                connection,
                self.principal,
                EndpointCounterReport(
                    self.peer.endpoint_id, self.peer.fingerprint, 1, ORIGIN, end_ms, 10, 11, 12, 13,
                ),
                digest=DIGEST,
                now_ms=end_ms,
            )
            stored = list(connection.iterdump())
            observed = read_endpoint_monitor(connection, self.principal, self.peer.endpoint_id, 1)
            self.assertEqual(list(connection.iterdump()), stored)
            self.assertEqual(observed, _snapshot(
                self.peer.endpoint_id,
                state="warming",
                source_state="counter_only",
                host_authorized=True,
                endpoint_authorized=True,
                os_permission="granted",
                identity_valid=True,
            ))
            self.assertNotIn(self.peer.fingerprint, observed.values())
            self.assertNotIn(self.peer.public_key_der, observed.values())
            self.assertNotIn(11, observed.values())
            self.assertNotIn(12, observed.values())
            self.assertNotIn(13, observed.values())

            other = commit_endpoint_peer(connection, self.principal, *_binding(8), enrolled_at_ms=ORIGIN)
            separate = read_endpoint_monitor(connection, self.principal, other.endpoint_id, 1)
            self.assertEqual(separate, _snapshot(
                other.endpoint_id, state="enrolled_not_authorized", identity_valid=True,
            ))
            self.assertIsNone(separate["first_sequence"])
            self.assertIsNone(separate["first_end_ms"])
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM endpoint_counter_intervals WHERE endpoint_id = ?",
                (other.endpoint_id,),
            ).fetchone()[0], 0)

    def test_rejects_a_non_uuid_endpoint_and_a_generation_outside_the_sqlite_range(self):
        with self._open() as connection:
            with self.assertRaises(DanieRuntimeError) as invalid_endpoint:
                read_endpoint_monitor(connection, self.principal, "not-a-uuid", 1)
            self.assertEqual(invalid_endpoint.exception.code, "invalid_endpoint")
            with self.assertRaises(DanieRuntimeError) as uppercase:
                read_endpoint_monitor(connection, self.principal, self.peer.endpoint_id.upper(), 1)
            self.assertEqual(uppercase.exception.code, "invalid_endpoint")
            for generation in (0, -1, _MAX_GENERATION + 1, True, 1.0):
                with self.assertRaises(DanieRuntimeError) as invalid_generation:
                    read_endpoint_monitor(connection, self.principal, self.peer.endpoint_id, generation)
                self.assertEqual(invalid_generation.exception.code, "invalid_generation")
            edge = read_endpoint_monitor(connection, self.principal, str(uuid4()), _MAX_GENERATION)
            self.assertEqual(edge["state"], "unenrolled")
            self.assertEqual(edge["runtime_generation"], _MAX_GENERATION)
            self.assertIsNone(edge["first_sequence"])
            self.assertIsNone(edge["first_end_ms"])
