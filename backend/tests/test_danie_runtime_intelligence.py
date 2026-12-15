"""Graph status and scoped retention on a schema-12 workspace.

[INPUT]: A disposable migrated workspace and synthetic endpoint evidence.
[OUTPUT]: Proves cutoff exclusion, distinct graph states, shadow profiles, and atomic derived-row expiry with historical repair.
[POS]: Runtime intelligence. It does not open a BPF device or a second database.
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
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_evidence.decisions import approve_policy, enroll_endpoint
from app.local_runtime.danie_evidence.mapping import CounterIntervalFixture, FlowWindowFixture, project_counter_intervals, project_flow_windows
from app.local_runtime.danie_evidence.retention import apply_retention
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_runtime.coordinator import PROFILE, DanieRuntime
from app.local_runtime.danie_runtime.intelligence import graph_status, prediction_status, retain_endpoint
from app.local_runtime.endpoint_counter_store import EndpointCounterReport
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from ml_engine.danie_graph.causal import MAX_GRAPH_EDGES, MAX_GRAPH_NODES

ORIGIN = 1_800_000_000_000
DAY_MS = 86_400_000
DIGEST = b"\x44" * 32
LOCAL_ADDRESS = "192.0.2.10"
REMOTE_ADDRESS = "198.51.100.20"


def _binding(index: int):
    key = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32, "big")).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, hashlib.sha256(der).digest()


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="drishtinet-danie-intelligence-")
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

    def _authorize(self, connection, now_ms=ORIGIN):
        self.runtime.attach(connection)
        self.runtime.authorize(
            connection, self.peer.endpoint_id, "authorize_host",
            os_permission="granted", source_state="counter_only", now_ms=now_ms,
        )
        self.runtime.authorize(
            connection, self.peer.endpoint_id, "authorize_endpoint",
            os_permission="granted", source_state="counter_only", now_ms=now_ms,
        )

    def _ingest(self, connection, seq: int, start: int, end: int):
        report = EndpointCounterReport(
            self.peer.endpoint_id, self.peer.fingerprint, seq, start, end, 10, 10, 1000, 1000,
        )
        return self.runtime.ingest_counter(
            connection, report, digest=DIGEST, now_ms=end,
            authorization_id=self.runtime.status(connection, self.peer.endpoint_id)["authorization_id"],
            source_session_id=self.runtime.session_id,
        )

    def _enroll(self, connection, revision="policy-1"):
        self.runtime.attach(connection)
        enroll_endpoint(connection, self.runtime.lease, self.peer.endpoint_id)
        approve_policy(
            connection, self.runtime.lease, endpoint_id=self.peer.endpoint_id, revision=revision,
            storage_permitted=True, export_permitted=True, delete_permitted=True, retention_days=30,
        )

    def _evidence_id(self, connection, end_ms: int) -> str:
        row = connection.execute(
            "SELECT commit_evidence_id FROM danie_evidence WHERE endpoint_id = ? AND interval_end_ms = ?",
            (self.peer.endpoint_id, end_ms),
        ).fetchone()
        self.assertIsNotNone(row)
        return row[0]

    def test_empty_evidence_returns_no_fabricated_edge(self):
        with self._open() as connection:
            status = graph_status(connection, self.principal.workspace_id, self.peer.endpoint_id, ORIGIN)
        self.assertIn(status["state"], {"empty", "unavailable"})
        self.assertEqual(status["state"], "empty")
        self.assertEqual(status["reason"], "no_evidence")
        self.assertEqual(status["edges"], [])
        self.assertEqual(status["nodes"], [])
        self.assertEqual(status["edge_count"], 0)
        self.assertEqual(status["node_count"], 0)
        self.assertFalse(status["complete"])
        self.assertEqual(status["exploitability"], "not_claimed")
        self.assertEqual(status["node_cap"], MAX_GRAPH_NODES)
        self.assertEqual(status["edge_cap"], MAX_GRAPH_EDGES)
        self.assertEqual(status["node_cap"], 256)
        self.assertEqual(status["edge_cap"], 512)
        self.assertEqual(status["visible_evidence_ids"], [])
        self.assertNotEqual(status["causal_state"], "available")

    def test_future_observation_is_excluded_from_the_cutoff(self):
        with self._open() as connection:
            self._authorize(connection)
            self._ingest(connection, 1, ORIGIN, ORIGIN + 1000)
            self._ingest(connection, 2, ORIGIN + 1000, ORIGIN + 2000)
            past_id = self._evidence_id(connection, ORIGIN + 1000)
            future_id = self._evidence_id(connection, ORIGIN + 2000)
            status = graph_status(
                connection, self.principal.workspace_id, self.peer.endpoint_id, ORIGIN + 1000,
            )
        self.assertIn(past_id, status["visible_evidence_ids"])
        self.assertNotIn(future_id, status["visible_evidence_ids"])
        self.assertIn(future_id, status["excluded_evidence_ids"])
        self.assertEqual(status["future_count"], 1)
        self.assertEqual(status["edges"], [])
        self.assertEqual(status["edge_count"], 0)
        self.assertTrue(all(edge.get("observation_id") != future_id for edge in status["edges"]))
        self.assertNotEqual(status["state"], "available")
        self.assertEqual(status["exploitability"], "not_claimed")

    def test_unknown_time_is_not_an_empty_or_partial_graph(self):
        with self._open() as connection:
            self._enroll(connection)
            project_counter_intervals(connection, self.runtime.lease, [CounterIntervalFixture(
                self.principal.workspace_id, self.peer.endpoint_id, b"\x22" * 32, 1,
                ORIGIN, ORIGIN + 1000, "10", "10", "1000", "1000", b"\x33" * 32, "policy-1", None,
            )])
            unknown_id = self._evidence_id(connection, ORIGIN + 1000)
            status = graph_status(
                connection, self.principal.workspace_id, self.peer.endpoint_id, ORIGIN + 1000,
            )
        self.assertEqual(status["state"], "unknown")
        self.assertEqual(status["reason"], "unknown_time")
        self.assertIn(unknown_id, status["excluded_evidence_ids"])
        self.assertNotIn(unknown_id, status["visible_evidence_ids"])
        self.assertEqual(status["edges"], [])
        self.assertEqual(status["unknown_count"], 1)
        self.assertEqual(status["partial_count"], 0)
        self.assertEqual(status["stale_count"], 0)
        self.assertNotEqual(status["state"], "empty")
        self.assertNotEqual(status["state"], "partial")
        self.assertNotEqual(status["state"], "stale")

    def test_legacy_local_flow_is_excluded_from_endpoint_graph(self):
        with self._open() as connection:
            self._enroll(connection)
            window = _partial_window(ORIGIN)
            project_flow_windows(connection, self.runtime.lease, [FlowWindowFixture(
                self.principal.workspace_id, self.peer.endpoint_id, "policy-1", window, window["end_ms"], None,
            )])
            status = graph_status(
                connection, self.principal.workspace_id, self.peer.endpoint_id, window["end_ms"],
            )
        encoded = json.dumps(status)
        self.assertEqual(status["state"], "empty")
        self.assertEqual(status["reason"], "no_evidence")
        self.assertEqual(status["edges"], [])
        self.assertEqual(status["partial_count"], 0)
        self.assertEqual(status["unknown_count"], 0)
        self.assertEqual(status["stale_count"], 0)
        self.assertNotIn(LOCAL_ADDRESS, encoded)
        self.assertNotIn(REMOTE_ADDRESS, encoded)
        self.assertNotEqual(status["state"], "unknown")

    def test_retired_credential_is_stale_and_stays_retired(self):
        retired = b"\x11" * 32
        with self._open() as connection:
            self._enroll(connection, revision="policy-stale")
            connection.execute(
                """INSERT INTO endpoint_peer_retirements (
                       organization_id, endpoint_id, retired_fingerprint, replacement_fingerprint, retired_at_ms
                   ) VALUES (?, ?, ?, ?, ?)""",
                (self.principal.organization_id, self.peer.endpoint_id, retired, self.peer.fingerprint, ORIGIN),
            )
            project_counter_intervals(connection, self.runtime.lease, [CounterIntervalFixture(
                self.principal.workspace_id, self.peer.endpoint_id, retired, 1,
                ORIGIN, ORIGIN + 1000, "10", "10", "1000", "1000", b"\x34" * 32, "policy-stale", ORIGIN + 1000,
            )])
            peers = connection.execute(
                "SELECT fingerprint, revoked_at_ms FROM endpoint_peers"
            ).fetchall()
            retirements = connection.execute(
                "SELECT retired_fingerprint, replacement_fingerprint FROM endpoint_peer_retirements"
            ).fetchall()
            status = graph_status(
                connection, self.principal.workspace_id, self.peer.endpoint_id, ORIGIN + 1000,
            )
            self.assertEqual(connection.execute(
                "SELECT fingerprint, revoked_at_ms FROM endpoint_peers"
            ).fetchall(), peers)
            self.assertEqual(connection.execute(
                "SELECT retired_fingerprint, replacement_fingerprint FROM endpoint_peer_retirements"
            ).fetchall(), retirements)
        self.assertEqual(status["state"], "stale")
        self.assertEqual(status["reason"], "stale_credential")
        self.assertEqual(status["edges"], [])
        self.assertEqual(status["stale_count"], 1)
        self.assertEqual(status["unknown_count"], 0)
        self.assertEqual(status["partial_count"], 0)
        self.assertIsNone(peers[0][1])
        self.assertNotEqual(status["state"], "unknown")
        self.assertNotEqual(status["state"], "empty")
        self.assertNotEqual(status["state"], "partial")

    def test_retired_runtime_evidence_stays_stale_without_an_edge(self):
        with self._open() as connection:
            self._authorize(connection)
            self._ingest(connection, 1, ORIGIN, ORIGIN + 1000)
            self.runtime.retire(connection)
            revoked = connection.execute("SELECT revoked_at_ms FROM endpoint_peers").fetchone()
            status = graph_status(
                connection, self.principal.workspace_id, self.peer.endpoint_id, ORIGIN + 1000,
            )
            self.assertEqual(connection.execute("SELECT revoked_at_ms FROM endpoint_peers").fetchone(), revoked)
        self.assertEqual(status["state"], "stale")
        self.assertEqual(status["reason"], "runtime_retired")
        self.assertEqual(status["edges"], [])
        self.assertNotEqual(status["state"], "empty")
        self.assertNotEqual(status["state"], "unknown")
        self.assertNotEqual(status["state"], "partial")

    def test_retention_removes_derived_rows_and_leaves_replay_and_rollback(self):
        old_end = ORIGIN + 1000
        recent_end = ORIGIN + 31 * DAY_MS
        retired = b"\x12" * 32
        with self._open() as connection:
            self._authorize(connection, now_ms=ORIGIN)
            self._ingest(connection, 1, ORIGIN, old_end)
            self._ingest(connection, 2, old_end, recent_end)
            admitted = self.runtime.approve_reference(connection, self.peer.endpoint_id, 2)
            self.assertEqual(admitted, 2)
            old_id = self._evidence_id(connection, old_end)
            recent_id = self._evidence_id(connection, recent_end)
            self.assertEqual(_derived(connection, old_id), (1, 1))
            self.assertEqual(_derived(connection, recent_id), (1, 1))
            connection.execute(
                """INSERT INTO danie_model_rollback (
                       rollback_id, workspace_id, from_digest, to_digest, created_at_ms, reactivated_training
                   ) VALUES (?, ?, ?, ?, ?, 0)""",
                ("ab" * 32, self.principal.workspace_id, "cd" * 32, "ef" * 32, ORIGIN),
            )
            connection.execute(
                """INSERT INTO endpoint_peer_retirements (
                       organization_id, endpoint_id, retired_fingerprint, replacement_fingerprint, retired_at_ms
                   ) VALUES (?, ?, ?, ?, ?)""",
                (
                    self.principal.organization_id, self.peer.endpoint_id, retired,
                    self.peer.fingerprint, ORIGIN,
                ),
            )
            replay = connection.execute(
                """SELECT workspace_id, endpoint_id, source_kind, source_session_id, credential_revision,
                          committed_through_sequence
                   FROM danie_security_replay ORDER BY source_kind, credential_revision"""
            ).fetchall()
            rollback = connection.execute("SELECT * FROM danie_model_rollback").fetchall()
            peers = connection.execute(
                "SELECT endpoint_id, fingerprint, revoked_at_ms FROM endpoint_peers"
            ).fetchall()
            retirements = connection.execute("SELECT * FROM endpoint_peer_retirements").fetchall()
            incidents = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            result = retain_endpoint(self.runtime, connection, self.peer.endpoint_id, recent_end)
            self.assertIn(old_id, result["removed"])
            self.assertNotIn(recent_id, result["removed"])
            self.assertEqual(_derived(connection, old_id), (0, 0))
            self.assertEqual(_derived(connection, recent_id), (1, 1))
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM danie_evidence WHERE commit_evidence_id = ?", (old_id,),
            ).fetchone()[0], 0)
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM danie_evidence WHERE commit_evidence_id = ?", (recent_id,),
            ).fetchone()[0], 1)
            self.assertEqual(connection.execute(
                "SELECT reason FROM danie_tombstone WHERE evidence_id = ?", (old_id,),
            ).fetchone(), ("expired",))
            self.assertEqual(connection.execute(
                """SELECT workspace_id, endpoint_id, source_kind, source_session_id, credential_revision,
                          committed_through_sequence
                   FROM danie_security_replay ORDER BY source_kind, credential_revision"""
            ).fetchall(), replay)
            self.assertEqual(connection.execute("SELECT * FROM danie_model_rollback").fetchall(), rollback)
            self.assertEqual(connection.execute(
                "SELECT endpoint_id, fingerprint, revoked_at_ms FROM endpoint_peers"
            ).fetchall(), peers)
            self.assertEqual(connection.execute("SELECT * FROM endpoint_peer_retirements").fetchall(), retirements)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], incidents)
            self.assertIsNone(peers[0][2])

    def test_retention_rolls_back_tombstones_when_a_derived_delete_fails(self):
        old_end = ORIGIN + 1000
        now_ms = ORIGIN + 31 * DAY_MS
        endpoint_id = self.peer.endpoint_id
        with self._open() as connection:
            self._authorize(connection)
            self._ingest(connection, 1, ORIGIN, old_end)
            self.assertEqual(self.runtime.approve_reference(connection, endpoint_id, 1), 1)
            evidence_id = self._evidence_id(connection, old_end)
            self.assertEqual(_derived(connection, evidence_id), (1, 1))
            before = tuple(connection.iterdump())

            def authorizer(action, table, _arg, _database, _source):
                if action == sqlite3.SQLITE_DELETE and table == "danie_ecrnd_decision":
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            connection.set_authorizer(authorizer)
            try:
                with self.assertRaisesRegex(DanieEvidenceError, "^storage_failed$"):
                    retain_endpoint(self.runtime, connection, endpoint_id, now_ms)
            finally:
                connection.set_authorizer(None)

            self.assertFalse(connection.in_transaction)
            self.assertTrue(tuple(connection.iterdump()) == before, "failed retention changed the workspace")
            retry = retain_endpoint(self.runtime, connection, endpoint_id, now_ms)
            self.assertEqual(retry["removed"], [evidence_id])
            self.assertEqual((retry["behaviour_removed"], retry["decisions_removed"]), (1, 1))
            self.assertEqual(_derived(connection, evidence_id), (0, 0))

    def test_retention_repairs_rows_left_by_older_tombstones(self):
        old_end = ORIGIN + 1000
        now_ms = ORIGIN + 31 * DAY_MS
        endpoint_id = self.peer.endpoint_id
        with self._open() as connection:
            self._authorize(connection)
            self._ingest(connection, 1, ORIGIN, old_end)
            self.assertEqual(self.runtime.approve_reference(connection, endpoint_id, 1), 1)
            evidence_id = self._evidence_id(connection, old_end)
            historical = apply_retention(connection, self.runtime.lease, endpoint_id=endpoint_id, now_ms=now_ms)
            self.assertEqual(historical["removed"], [evidence_id])
            self.assertEqual(_derived(connection, evidence_id), (1, 1))

            result = retain_endpoint(self.runtime, connection, endpoint_id, now_ms)
            self.assertEqual(result["removed"], [])
            self.assertEqual((result["behaviour_removed"], result["decisions_removed"]), (1, 1))
            self.assertEqual(_derived(connection, evidence_id), (0, 0))
            self.assertEqual(connection.execute(
                "SELECT reason FROM danie_tombstone WHERE evidence_id = ?", (evidence_id,),
            ).fetchone(), ("expired",))

    def test_prediction_status_is_temporal_d_and_shadow_for_p_and_g(self):
        status = prediction_status()
        self.assertEqual(status["active_profile"], "D")
        self.assertEqual(status["graph_mode"], "temporal_only")
        self.assertEqual(status["served_profile"], "temporal-only")
        self.assertEqual(status["served_role"], "d_only_laboratory")
        self.assertEqual(status["runtime_profile"], PROFILE)
        self.assertIn("lab", status["runtime_profile"])
        self.assertEqual(status["profiles"]["P"]["role"], "shadow")
        self.assertEqual(status["profiles"]["G"]["role"], "shadow")
        self.assertFalse(status["profiles"]["P"]["served"])
        self.assertFalse(status["profiles"]["G"]["served"])
        self.assertFalse(status["gnn_active"])
        self.assertFalse(status["checkpoint_loaded"])
        self.assertFalse(status["graph_features"])
        self.assertFalse(status["predictive_residual"])
        self.assertEqual(status["profiles"]["temporal"]["role"], "temporal_only")
        self.assertFalse(status["profiles"]["temporal"]["gnn_active"])
        for name, profile in status["fusion_profiles"].items():
            if name == "D":
                self.assertEqual(profile["role"], "d_only_laboratory")
                self.assertTrue(profile["served"])
            else:
                self.assertEqual(profile["role"], "shadow")
                self.assertFalse(profile["served"])
                self.assertTrue(profile["shadow"])


def _derived(connection, evidence_id: str) -> tuple[int, int]:
    behaviour = connection.execute(
        "SELECT COUNT(*) FROM danie_behaviour_sample WHERE evidence_id = ?", (evidence_id,),
    ).fetchone()[0]
    decisions = connection.execute(
        "SELECT COUNT(*) FROM danie_ecrnd_decision WHERE evidence_id = ?", (evidence_id,),
    ).fetchone()[0]
    return behaviour, decisions


def _partial_window(start: int) -> dict:
    return {
        "version": 1,
        "source": "macos_pcap_bpf",
        "session_id": str(uuid4()),
        "generation": 1,
        "interface_index": 1,
        "seq": 1,
        "start_ms": start,
        "end_ms": start + 5000,
        "coverage": "partial",
        "gaps": {
            "source_unconfirmed": False,
            "source_drops": True,
            "truncated": False,
            "capacity_loss": False,
            "counter_overflow": False,
        },
        "flows": [{
            "source_address": LOCAL_ADDRESS,
            "source_port": 12345,
            "destination_address": REMOTE_ADDRESS,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "outbound",
            "packets": "4",
            "captured_bytes": "200",
            "first_timestamp_ms": start,
            "last_timestamp_ms": start + 10,
        }],
    }
