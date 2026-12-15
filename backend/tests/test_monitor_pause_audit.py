"""
[INPUT]: Uses the pause audit API, synthetic native receipts, and a disposable SQLite workspace.
[OUTPUT]: Exercises scoped admission, exact retries, interruption, terminal expiry and commit failure.
[POS]: Qualifies the audit store independently of native monitor execution.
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
from app.local_runtime.monitor_pause_audit import (
    MONITOR_PAUSE_AUDIT_DDL,
    MonitorPauseAuditError,
    MonitorPauseScope,
    MonitorPauseWorkerExitReceipt,
    finish_monitor_pause,
    interrupt_requested_monitor_pauses,
    read_monitor_pause,
    request_monitor_pause,
)


class _CommitConnection(sqlite3.Connection):
    lose_commit_ack = False

    def execute(self, sql, parameters=(), /):
        cursor = super().execute(sql, parameters)
        if sql == "COMMIT" and self.lose_commit_ack:
            raise sqlite3.OperationalError("fixture lost commit acknowledgement")
        return cursor


def _deny_commit(action, operation, *_):
    if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class MonitorPauseAuditTests(unittest.TestCase):
    def setUp(self):
        self.database = Path(self.enterContext(TemporaryDirectory())) / "workspace.sqlite3"
        self.principal = LocalPrincipal(*(str(uuid4()) for _ in range(3)))
        self.scope = MonitorPauseScope(self.principal, 1 << 63, 9, str(uuid4()))
        self.operation_id = str(uuid4())
        self.receipt = MonitorPauseWorkerExitReceipt(self.scope, self.operation_id, 10, str(uuid4()))
        with self._open() as connection:
            connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
            for statement in (*schema_v2.STATEMENTS, *MONITOR_PAUSE_AUDIT_DDL):
                connection.execute(statement)
            connection.execute("INSERT INTO organizations VALUES (?)", (self.principal.organization_id,))
            connection.execute(
                "INSERT INTO workspace_meta VALUES (1, ?, ?, ?)",
                (self.principal.installation_id, self.principal.workspace_id, self.principal.organization_id),
            )

    @contextmanager
    def _open(self):
        with closing(sqlite3.connect(self.database, isolation_level=None, factory=_CommitConnection)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection

    def _request(self, connection):
        return request_monitor_pause(connection, self.scope, self.operation_id, current_scope=self.scope)

    def _read(self, connection):
        return read_monitor_pause(connection, self.scope, self.operation_id)

    def _complete(self, connection, receipt):
        return finish_monitor_pause(connection, self.scope, self.operation_id, state="completed", receipt=receipt)

    def test_admission_rejects_stale_native_scope_and_foreign_workspace(self):
        foreign = replace(self.scope, principal=replace(self.principal, workspace_id=str(uuid4())))
        with self._open() as connection:
            for current in (
                None,
                foreign,
                replace(self.scope, generation=self.scope.generation + 1),
                replace(self.scope, monitor_epoch=self.scope.monitor_epoch + 1),
                replace(self.scope, journal_session_id=str(uuid4())),
            ):
                with self.subTest(current=current), self.assertRaisesRegex(
                    MonitorPauseAuditError, "^stale_monitor_pause_scope$"
                ):
                    request_monitor_pause(connection, self.scope, self.operation_id, current_scope=current)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^stale_monitor_pause_scope$"):
                request_monitor_pause(connection, foreign, self.operation_id, current_scope=foreign)
            self.assertIsNone(self._read(connection))

    def test_duplicate_request_preserves_original_record_and_fences_new_attempts(self):
        with self._open() as connection:
            self.assertTrue(self._request(connection))
            requested = self._read(connection)
            self.assertEqual(requested.state, "requested")
        with self._open() as connection:
            self.assertFalse(self._request(connection))
            self.assertEqual(self._read(connection), requested)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_audit_pending$"):
                request_monitor_pause(connection, self.scope, str(uuid4()), current_scope=self.scope)
            replacement = replace(self.scope, monitor_epoch=self.scope.monitor_epoch + 1)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^stale_monitor_pause_scope$"):
                request_monitor_pause(connection, replacement, self.operation_id, current_scope=replacement)
            self.assertEqual(self._read(connection), requested)

    def test_completion_requires_exact_worker_exit_and_preserves_its_retry(self):
        with self._open() as connection:
            self._request(connection)
            for receipt in (None, replace(self.receipt, paused_epoch=self.scope.monitor_epoch)):
                with self.assertRaisesRegex(MonitorPauseAuditError, "^invalid_monitor_pause_receipt$"):
                    self._complete(connection, receipt)
            for receipt in (
                replace(self.receipt, operation_id=str(uuid4())),
                replace(self.receipt, scope=replace(self.scope, journal_session_id=str(uuid4()))),
            ):
                with self.assertRaisesRegex(MonitorPauseAuditError, "^stale_monitor_pause_scope$"):
                    self._complete(connection, receipt)
            self.assertEqual(self._read(connection).state, "requested")
            completed = self._complete(connection, self.receipt)
            self.assertEqual(completed.state, "completed")
            self.assertEqual(completed.receipt_id, self.receipt.receipt_id)
        with self._open() as connection:
            self.assertEqual(self._complete(connection, self.receipt), completed)
            self.assertFalse(self._request(connection))
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_outcome_conflict$"):
                self._complete(connection, replace(self.receipt, receipt_id=str(uuid4())))
            self.assertEqual(self._read(connection), completed)

    def test_interruption_after_reopen_does_not_admit_or_complete_original_attempt(self):
        with self._open() as connection:
            self._request(connection)
        with self._open() as connection:
            self.assertEqual(interrupt_requested_monitor_pauses(connection, self.principal), 1)
            interrupted = self._read(connection)
            self.assertEqual((interrupted.state, interrupted.reason, interrupted.receipt_id), (
                "uncertain", "interrupted", None,
            ))
            self.assertEqual(interrupt_requested_monitor_pauses(connection, self.principal), 0)
            self.assertFalse(self._request(connection))
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_outcome_conflict$"):
                self._complete(connection, self.receipt)
            self.assertEqual(self._read(connection), interrupted)

    def test_invalid_transitions_and_unbounded_fields_are_rejected(self):
        with self._open() as connection:
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_not_requested$"):
                self._complete(connection, self.receipt)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^invalid_monitor_pause_scope$"):
                request_monitor_pause(connection, self.scope, "x" * 4096, current_scope=self.scope)
            self._request(connection)
            for state, reason in (
                ("requested", None),
                ("failed", "fixture details at /private/path"),
                ("uncertain", "handler_failed"),
            ):
                with self.assertRaisesRegex(MonitorPauseAuditError, "^invalid_monitor_pause_outcome$"):
                    finish_monitor_pause(connection, self.scope, self.operation_id, state=state, reason=reason)
            failed = finish_monitor_pause(
                connection, self.scope, self.operation_id, state="failed", reason="verification_failed",
            )
            self.assertEqual(self._read(connection), failed)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_outcome_conflict$"):
                finish_monitor_pause(
                    connection, self.scope, self.operation_id, state="uncertain", reason="interrupted",
                )

    def test_terminal_retention_is_scoped_bounded_and_atomic(self):
        now_ms = 31 * 24 * 60 * 60 * 1000
        cutoff_ms = 24 * 60 * 60 * 1000
        old = [str(uuid4()) for _ in range(65)]
        current, foreign_id, foreign_installation = (str(uuid4()) for _ in range(3))
        with self._open() as connection:
            def insert(operation, finished, installation):
                connection.execute(
                    """INSERT INTO monitor_pause_audit VALUES (
                       ?, ?, ?, ?, ?, ?, ?, 1, 'failed', ?, 'verification_failed', NULL)""",
                    (self.principal.workspace_id, operation, self.principal.organization_id, installation,
                     str(self.scope.generation), str(self.scope.monitor_epoch), self.scope.journal_session_id, finished),
                )

            def operations():
                return {row[0] for row in connection.execute("SELECT operation_id FROM monitor_pause_audit")}

            for index, operation in enumerate(old):
                insert(operation, cutoff_ms - 64 + index, self.principal.installation_id)
            insert(current, cutoff_ms + 1, self.principal.installation_id)
            insert(foreign_id, 1, foreign_installation)
            with patch("app.local_runtime.monitor_pause_audit.time_ns", return_value=now_ms * 1_000_000):
                connection.set_authorizer(_deny_commit)
                try:
                    with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_audit_unavailable$"):
                        self._request(connection)
                finally:
                    connection.set_authorizer(None)
                self.assertEqual(operations(), {*old, current, foreign_id})
                self.assertTrue(self._request(connection))
                self.assertEqual(operations(), {old[-1], current, foreign_id, self.operation_id})
                self.assertEqual(interrupt_requested_monitor_pauses(connection, self.principal), 1)
                self.assertEqual(operations(), {current, foreign_id, self.operation_id})
            interrupted = self._read(connection)
            self.assertEqual((interrupted.state, interrupted.finished_at_ms), ("uncertain", now_ms))

    def test_failed_commit_rolls_back_admission_and_terminal_outcome(self):
        with self._open() as connection:
            connection.set_authorizer(_deny_commit)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_audit_unavailable$"):
                self._request(connection)
        with self._open() as connection:
            self.assertIsNone(self._read(connection))
            self.operation_id = str(uuid4())
            self.receipt = replace(self.receipt, operation_id=self.operation_id)
            self.assertTrue(self._request(connection))
            requested = self._read(connection)
            connection.set_authorizer(_deny_commit)
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_audit_unavailable$"):
                self._complete(connection, self.receipt)
        with self._open() as connection:
            self.assertEqual(self._read(connection), requested)

    def test_lost_commit_acknowledgement_is_reconciled_by_readback(self):
        with self._open() as connection:
            connection.lose_commit_ack = True
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_audit_unavailable$"):
                self._request(connection)
        with self._open() as connection:
            self.assertEqual(self._read(connection).state, "requested")
            self.assertFalse(self._request(connection))
            self.assertEqual(interrupt_requested_monitor_pauses(connection, self.principal), 1)
            self.assertEqual(self._read(connection).state, "uncertain")
            self.assertFalse(self._request(connection))

            self.operation_id = str(uuid4())
            self.receipt = replace(self.receipt, operation_id=self.operation_id)
            self.assertTrue(self._request(connection))
            connection.lose_commit_ack = True
            with self.assertRaisesRegex(MonitorPauseAuditError, "^monitor_pause_audit_unavailable$"):
                self._complete(connection, self.receipt)
        with self._open() as connection:
            completed = self._read(connection)
            self.assertEqual((completed.state, completed.receipt_id), ("completed", self.receipt.receipt_id))
            self.assertEqual(self._complete(connection, self.receipt), completed)
