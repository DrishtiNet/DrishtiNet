"""Committed live-flow windows projected into schema-12 DANIE evidence.

[INPUT]: A disposable migrated workspace, one enrolled peer, and validated flow windows.
[OUTPUT]: Proves flow evidence stays separate from counter scores and counter-only monitoring.
[POS]: Runtime flow admission. It does not open a BPF device.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_flows.source import bpf_qualification
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.flows import project_committed_flow_window
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, revoke_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.live_flow_history import approve_live_flow_session, commit_live_flow_window
from app.local_runtime.migrations import migrate

ORIGIN = 1_800_000_000_000
NOW = ORIGIN + 60_000
_LOCAL = "192.0.2.1"
_REMOTE = "198.51.100.1"
_GAPS = {
    "source_unconfirmed": False,
    "source_drops": True,
    "truncated": True,
    "capacity_loss": False,
    "counter_overflow": False,
}


def _binding(index: int):
    key = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32, "big")).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return der, hashlib.sha256(der).digest()


def _window(approval, seq=1, **changes):
    start = ORIGIN + (seq - 1) * 5_000
    return {
        "version": 1,
        "source": "macos_pcap_bpf",
        "session_id": approval.session_id,
        "generation": approval.generation,
        "interface_index": approval.interface_index,
        "seq": seq,
        "start_ms": start,
        "end_ms": start + 5_000,
        "coverage": "complete",
        "gaps": None,
        "flows": [{
            "source_address": _LOCAL,
            "source_port": 12_345,
            "destination_address": _REMOTE,
            "destination_port": 443,
            "protocol": "TCP",
            "direction": "outbound",
            "packets": "9007199254740993",
            "captured_bytes": "18446744073709551615",
            "first_timestamp_ms": start,
            "last_timestamp_ms": start + 4_999,
        }],
        **changes,
    }


class FlowWindowProjectionTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory(prefix="drishtinet-danie-flows-")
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

    def _open(self, database=None):
        connection = sqlite3.connect(database or self.database, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return closing(connection)

    def _start(self, connection, source_state):
        self.runtime.attach(connection)
        self.runtime.authorize(
            connection, self.peer.endpoint_id, "authorize_host",
            os_permission="granted", source_state=source_state, now_ms=ORIGIN,
        )
        return self.runtime.authorize(
            connection, self.peer.endpoint_id, "authorize_endpoint",
            os_permission="granted", source_state=source_state, now_ms=ORIGIN,
        )

    def _approve(self, connection):
        return approve_live_flow_session(
            connection, self.principal, generation=1, interface_index=7,
            approved_local_addresses=[_LOCAL],
        )

    def _commit(self, connection, approval, window):
        return commit_live_flow_window(connection, self.principal, approval, window, now_ms=NOW)

    def _project(self, connection, window, *, endpoint_id=None, now_ms=NOW):
        return project_committed_flow_window(
            self.runtime, connection, window,
            endpoint_id=self.peer.endpoint_id if endpoint_id is None else endpoint_id,
            now_ms=now_ms,
        )

    def test_same_local_window_cannot_be_assigned_to_either_authorized_endpoint(self):
        with self._open() as connection:
            self._start(connection, "available")
            other = commit_endpoint_peer(connection, self.principal, *_binding(8), enrolled_at_ms=ORIGIN)
            for action in ("authorize_host", "authorize_endpoint"):
                self.runtime.authorize(
                    connection, other.endpoint_id, action,
                    os_permission="granted", source_state="available", now_ms=ORIGIN,
                )
            approval = self._approve(connection)
            window = _window(approval)
            self._commit(connection, approval, window)
            for peer in (self.peer, other):
                with self.subTest(endpoint=peer.endpoint_id):
                    projected = self._project(connection, window, endpoint_id=peer.endpoint_id)
                    self.assertIsNone(projected.evidence_id)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)

    def test_exact_retries_leave_local_windows_and_coverage_intact(self):
        with self._open() as connection:
            self._start(connection, "available")
            approval = self._approve(connection)
            windows = (
                _window(approval),
                _window(approval, seq=2, coverage="partial", gaps=dict(_GAPS)),
                _window(approval, seq=3, coverage="unavailable", flows=[]),
            )
            memory = self.runtime.memory.state_token()
            for window in windows:
                self._commit(connection, approval, window)
                for tick in (NOW, NOW + 5000):
                    result = self._project(connection, window, now_ms=tick)
                    self.assertEqual(result.status, "flow_source_unavailable")
                    self.assertEqual(result.bpf_qualification, bpf_qualification())
                    self.assertIsNone(result.score)
                    self.assertIsNone(result.evidence_id)
                    self.assertFalse(result.decision_recorded)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM live_flow_windows").fetchone()[0], 3)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_behaviour_sample").fetchone()[0], 0)
            self.assertEqual(self.runtime.memory.state_token(), memory)
            with self.assertRaises(DanieRuntimeError) as conflict:
                self._project(connection, {**windows[0], "flows": []})
            self.assertEqual(conflict.exception.code, "live_flow_conflict")

    def test_replacement_generation_cannot_use_an_old_local_session_selector(self):
        with self._open() as connection:
            self._start(connection, "available")
            approval = self._approve(connection)
            window = _window(approval)
            self._commit(connection, approval, window)
            self.runtime = DanieRuntime(self.principal, 2)
            self._start(connection, "available")
            with self.assertRaises(DanieRuntimeError) as stale:
                self._project(connection, window)
            self.assertEqual(stale.exception.code, "stale_flow_generation")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)

    def test_counter_only_monitoring_refuses_the_flow(self):
        with self._open() as connection:
            status = self._start(connection, "counter_only")
            self.assertEqual(status["state"], "warming")
            self.assertEqual(status["source_state"], "counter_only")
            approval = self._approve(connection)
            window = _window(approval)
            self._commit(connection, approval, window)
            refused = self._project(connection, window)
            self.assertEqual(refused.status, "flow_source_unavailable")
            self.assertIsNone(refused.score)
            self.assertIsNone(refused.source_kind)
            self.assertIsNone(refused.evidence_id)
            self.assertFalse(refused.decision_recorded)
            self.assertEqual(refused.bpf_qualification, "BLOCKED")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM live_flow_windows").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_behaviour_sample").fetchone()[0], 0)
            self.assertEqual(
                connection.execute("SELECT source_state FROM danie_monitoring_session").fetchone()[0],
                "counter_only",
            )

    def test_foreign_workspace_and_revoked_peer_are_rejected(self):
        with self._open() as connection:
            self._start(connection, "available")
            approval = self._approve(connection)
            window = _window(approval)
            self._commit(connection, approval, window)
            foreign_directory = TemporaryDirectory(prefix="drishtinet-danie-foreign-")
            self.addCleanup(foreign_directory.cleanup)
            foreign_database = Path(foreign_directory.name) / "workspace.sqlite3"
            holder = {}

            def finalize(foreign):
                holder["principal"] = initialize_principal(foreign)

            with self._open(foreign_database) as foreign:
                migrate(foreign, finalize=finalize)
                with self.assertRaises(DanieRuntimeError) as foreign_error:
                    project_committed_flow_window(
                        self.runtime, foreign, window, endpoint_id=self.peer.endpoint_id, now_ms=NOW,
                    )
                self.assertEqual(foreign_error.exception.code, "foreign_workspace")
                self.assertEqual(foreign.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
            self.assertIsNotNone(revoke_endpoint_peer(
                connection, self.principal, self.peer.endpoint_id, revoked_at_ms=NOW,
            ))
            with self.assertRaises(DanieRuntimeError) as revoked:
                self._project(connection, window)
            self.assertEqual(revoked.exception.code, "device_revoked")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone()[0], 0)

    def test_idle_generation_is_not_authorized(self):
        with self._open() as connection:
            self.runtime.attach(connection)
            approval = self._approve(connection)
            window = _window(approval)
            self._commit(connection, approval, window)
            with self.assertRaises(DanieRuntimeError) as error:
                self._project(connection, window)
            self.assertEqual(error.exception.code, "monitoring_not_authorized")
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
