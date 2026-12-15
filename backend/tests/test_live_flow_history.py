"""
[INPUT]: Uses schema v10, native approval fixtures, and disposable workspace SQLite files.
[OUTPUT]: Covers scoped delivery, coverage, retention, and commit failure.
[POS]: Exercises live-flow storage independently of broker and capture integration.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import sqlite3
import unittest
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from app.local_runtime import schema_v2
from app.local_runtime.identity import LocalPrincipal
from app.local_runtime.live_flow_history import (
    LIVE_FLOW_HISTORY_SCHEMA_V10,
    LiveFlowStoreError,
    approve_live_flow_session,
    commit_live_flow_window,
    read_live_flow_history,
    retire_live_flow_session,
)
from app.local_runtime.storage_schema import STORAGE_SCHEMA_V4

_STORE = "app.local_runtime.live_flow_history"
_ORIGIN_MS = 1_800_000_000_000
_DAY_MS = 86_400_000
_LOCAL = "192.0.2.1"
_SECOND_LOCAL = "192.0.2.2"


def _window(approval, seq=1, **changes):
    start = _ORIGIN_MS + (seq - 1) * 5_000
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
            "destination_address": "198.51.100.1",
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


class LiveFlowHistoryTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.database = Path(root) / "disposable.sqlite3"
        self.principal = LocalPrincipal(*(str(uuid4()) for _ in range(3)))
        with self._open() as connection:
            connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
            # The first two v4 statements create and seed storage_policy.
            for statement in (*schema_v2.STATEMENTS, *STORAGE_SCHEMA_V4[:2], *LIVE_FLOW_HISTORY_SCHEMA_V10):
                connection.execute(statement)
            connection.execute("INSERT INTO organizations VALUES (?)", (self.principal.organization_id,))
            connection.execute(
                "INSERT INTO workspace_meta VALUES (1, ?, ?, ?)",
                (self.principal.installation_id, self.principal.workspace_id, self.principal.organization_id),
            )
            self.approval = self._approve(connection)

    @contextmanager
    def _open(self):
        with closing(sqlite3.connect(self.database, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection

    def _approve(self, connection, *, generation=3, addresses=None):
        return approve_live_flow_session(
            connection, self.principal, generation=generation, interface_index=7,
            approved_local_addresses=[_LOCAL, _SECOND_LOCAL] if addresses is None else addresses,
        )

    def _commit(self, connection, payload, *, approval=None, now_ms=_ORIGIN_MS + 60_000):
        return commit_live_flow_window(connection, self.principal, approval or self.approval, payload, now_ms=now_ms)

    def _history(self, connection, *, now_ms=_ORIGIN_MS + 60_000, **filters):
        return read_live_flow_history(connection, self.principal, now_ms=now_ms, **filters)

    def test_identical_retries_have_stable_receipts_and_conflicts_fail_closed(self):
        with self._open() as connection:
            first = _window(self.approval)
            self.assertEqual(self._commit(connection, first), {
                "session_id": self.approval.session_id, "committed_through_seq": 1,
            })
            with self.assertRaisesRegex(LiveFlowStoreError, "^live_flow_conflict$"):
                self._commit(connection, _window(self.approval, seq=3))
            self._commit(connection, _window(self.approval, seq=2))
            self.assertEqual(self._commit(connection, first)["committed_through_seq"], 1)
            changed = {**first, "flows": [{**first["flows"][0], "packets": "1"}]}
            with self.assertRaisesRegex(LiveFlowStoreError, "^live_flow_conflict$"):
                self._commit(connection, changed)
            self.assertEqual(self._history(connection)["windows"], [_window(self.approval, seq=2), first])

    def test_lost_ack_after_reopen_keeps_exact_counters_and_checkpoint(self):
        submitted = _window(self.approval)
        with self._open() as connection:
            self._commit(connection, submitted)
        with self._open() as reopened:
            receipt = self._commit(reopened, submitted)
            self.assertEqual(receipt, {"session_id": self.approval.session_id, "committed_through_seq": 1})
            self.assertEqual(self._history(reopened), {"windows": [submitted], "next_cursor": None})

    def test_retirement_and_replacement_fence_late_results(self):
        first = _window(self.approval)
        with self._open() as connection:
            self._commit(connection, first)
            self.assertTrue(retire_live_flow_session(connection, self.principal, self.approval))
        with self._open() as reopened:
            with self.assertRaisesRegex(LiveFlowStoreError, "^stale_live_flow_scope$"):
                self._commit(reopened, first)
            second = self._approve(reopened, generation=4)
            third = self._approve(reopened, generation=4)
            with self.assertRaisesRegex(LiveFlowStoreError, "^stale_live_flow_scope$"):
                self._commit(reopened, _window(second), approval=second)
            self.assertFalse(retire_live_flow_session(reopened, self.principal, second))
            self._commit(reopened, _window(third), approval=third)
            self.assertEqual(self._history(reopened, session_id=self.approval.session_id)["windows"], [first])

    def test_retention_caps_windows_and_sessions_without_reopening_sequences(self):
        with (
            patch(f"{_STORE}.MAX_RETAINED_LIVE_FLOW_WINDOWS", 2),
            patch(f"{_STORE}.MAX_RETAINED_LIVE_FLOW_SESSIONS", 1),
            self._open() as connection,
        ):
            for seq in (1, 2, 3):
                self._commit(connection, _window(self.approval, seq=seq))
            page = self._history(connection, limit=1)
            self.assertEqual(page["windows"], [_window(self.approval, seq=3)])
            self.assertIsNotNone(page["next_cursor"])
            self.assertEqual(self._history(connection, before=page["next_cursor"]), {
                "windows": [_window(self.approval, seq=2)], "next_cursor": None,
            })
            with self.assertRaisesRegex(LiveFlowStoreError, "^live_flow_retry_expired$"):
                self._commit(connection, _window(self.approval))
            newer = self._approve(connection)
            self._commit(connection, _window(newer), approval=newer)
            self.assertEqual(self._history(connection)["windows"], [_window(newer)])
            with self.assertRaisesRegex(LiveFlowStoreError, "^stale_live_flow_scope$"):
                self._commit(connection, _window(self.approval))

    def test_workspace_retention_policy_hides_expired_history_and_preserves_latest_receipt(self):
        first = _window(self.approval)
        later = _ORIGIN_MS + _DAY_MS + 30_000
        next_window = _window(
            self.approval, seq=2, start_ms=later - 5_000, end_ms=later, flows=[],
        )
        with self._open() as connection:
            connection.execute("UPDATE storage_policy SET retention_days = 1")
            receipt = self._commit(connection, first)
            old_order, = connection.execute("SELECT save_order FROM live_flow_windows").fetchone()
            self.assertEqual(self._history(connection, now_ms=later)["windows"], [])
            self.assertEqual(self._commit(connection, first, now_ms=later), receipt)
            self._commit(connection, next_window, now_ms=later)
            new_order, = connection.execute("SELECT save_order FROM live_flow_windows").fetchone()
            self.assertGreater(new_order, old_order)
            self.assertEqual(self._history(connection, now_ms=later)["windows"], [next_window])
            with self.assertRaisesRegex(LiveFlowStoreError, "^live_flow_retry_expired$"):
                self._commit(connection, first, now_ms=later)

    def test_missing_coverage_is_distinct_from_observed_zero_flows(self):
        missing = _window(self.approval, coverage="unavailable", flows=[])
        zero = _window(self.approval, seq=2, flows=[])
        partial = _window(self.approval, seq=3, gaps={
            "source_unconfirmed": False, "source_drops": True, "truncated": False,
            "capacity_loss": False, "counter_overflow": False,
        }, coverage="partial")
        with self._open() as connection:
            for window in (missing, zero, partial):
                self._commit(connection, window)
            self.assertEqual(self._history(connection)["windows"], [partial, zero, missing])

    def test_scope_and_payload_validation_rejects_foreign_or_unapproved_data(self):
        valid = _window(self.approval)
        flow = valid["flows"][0]
        with self._open() as connection:
            foreign = replace(self.principal, workspace_id=str(uuid4()))
            with self.assertRaisesRegex(LiveFlowStoreError, "^invalid_scope$"):
                commit_live_flow_window(connection, foreign, self.approval, valid, now_ms=valid["end_ms"])
            with self.assertRaisesRegex(LiveFlowStoreError, "^invalid_scope$"):
                read_live_flow_history(connection, foreign, now_ms=valid["end_ms"])
            for addresses in ([], ["127.0.0.1"], [_LOCAL] * 65):
                with self.assertRaises(LiveFlowStoreError):
                    self._approve(connection, addresses=addresses)
            for changes in (
                {"version": 2}, {"source": "pcap"}, {"session_id": "invalid"}, {"seq": True}, {"seq": 0},
                {"generation": self.approval.generation + 1}, {"interface_index": 12}, {"start_ms": "1800000000000"},
                {"end_ms": valid["end_ms"] + 1}, {"coverage": "unavailable"}, {"raw_packet": b"discard"},
                {"flows": [flow] * 257}, {"flows": [flow, flow]},
            ):
                with self.assertRaises(LiveFlowStoreError):
                    self._commit(connection, {**valid, **changes})
            for changes in (
                {"source_address": "203.0.113.1"}, {"destination_address": _SECOND_LOCAL},
                {"direction": "inbound"}, {"protocol": "ICMP"}, {"source_port": 65536},
                {"last_timestamp_ms": valid["end_ms"]}, {"packets": "0"}, {"captured_bytes": "18446744073709551616"},
                {"payload": "discard"},
            ):
                with self.assertRaises(LiveFlowStoreError):
                    self._commit(connection, {**valid, "flows": [{**flow, **changes}]})
            self.assertEqual(self._history(connection)["windows"], [])
            self._commit(connection, valid)

    def test_failed_commit_returns_no_receipt_and_rolls_back_window_and_checkpoint(self):
        def deny_commit(action, operation, *_):
            if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        submitted = _window(self.approval)
        with self._open() as connection:
            connection.set_authorizer(deny_commit)
            with self.assertRaisesRegex(LiveFlowStoreError, "^live_flow_storage_failed$"):
                self._commit(connection, submitted)
        with self._open() as reopened:
            self.assertEqual(self._history(reopened)["windows"], [])
            self.assertEqual(reopened.execute("SELECT committed_through_seq FROM live_flow_checkpoint").fetchone(), (0,))
            self.assertEqual(self._commit(reopened, submitted)["committed_through_seq"], 1)
