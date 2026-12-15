"""
[INPUT]: The desktop broker middleware and a leased disposable workspace.
[OUTPUT]: Checks exact pause audit scopes, receipt-only lookup, durable retry, and bounded admission errors.
[POS]: Exercises the private audit route independently of native monitor sampling.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import sys
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch, sentinel
from uuid import uuid4

from fastapi.testclient import TestClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.monitor_pause_audit import (
    MonitorPauseAuditError, MonitorPauseScope, read_monitor_pause, request_monitor_pause,
)
from app.local_runtime.monitor_pause_routes import router
from app.local_runtime.paths import fcntl
from app.main import _create_desktop_app
from test_l05_desktop import LOCAL_URL, _desktop_client

_ROUTE = "/desktop/v1/monitor/pause-audit"
_MODULE = "app.local_runtime.monitor_pause_routes"


@unittest.skipIf(fcntl is None, "Requires a POSIX workspace lease")
class MonitorPauseRouteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-pause-route-"))
        self.root = Path(directory).resolve()
        self.session = BrokerSession(generation=7, token="a" * 64)
        self.scope = {
            "operation_id": str(uuid4()), "generation": self.session.generation,
            "monitor_epoch": 1 << 63, "journal_session_id": str(uuid4()),
        }

    @contextmanager
    def client(self, name="primary"):
        app = _create_desktop_app(self.session)
        if sys.platform != "darwin":
            app.include_router(router)
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=self.root / name)),
            _desktop_client(app, self.session) as client,
        ):
            self.assertIsNotNone(app.state.workspace)
            yield client, app

    def call(self, client, operation, **changes):
        return client.post(_ROUTE, json={**self.scope, "operation": operation, **changes})

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(set(response.json()), {"error"})
        self.assertEqual(set(response.json()["error"]), {"code", "message"})
        self.assertEqual(response.json()["error"]["code"], code)

    def test_broker_auth_and_primary_lease_are_required(self):
        with self.client() as (client, app):
            frame = {**self.scope, "operation": "admit"}
            missing = client.build_request("POST", _ROUTE, json=frame)
            del missing.headers["authorization"]
            self.assert_error(client.send(missing), 401, "unauthorized")
            self.assert_error(client.post(_ROUTE, json=frame, headers={"X-Drishti-Generation": "1"}), 409, "stale_generation")
            self.assert_error(client.post(_ROUTE, json=frame, headers={"Origin": LOCAL_URL}), 403, "forbidden")
            remote = TestClient(app, base_url=LOCAL_URL, client=("192.0.2.1", 50000))
            try:
                self.assert_error(remote.post(_ROUTE, json=frame, headers=client.headers), 403, "forbidden")
            finally:
                remote.close()
            with patch.object(app.state, "workspace_writer_lease", None):
                self.assert_error(self.call(client, "admit"), 503, "workspace_unavailable")
            with patch.object(app.state, "monitor_pause_audit_ready", False):
                self.assert_error(self.call(client, "read"), 503, "workspace_unavailable")
            self.assertIsNone(self.call(client, "read").json()["record"])

    def test_admission_and_verified_completion_replay_exactly(self):
        with self.client() as (client, _):
            self.assertEqual(self.call(client, "admit").json(), {**self.scope, "inserted": True})
            self.assertEqual(self.call(client, "admit").json(), {**self.scope, "inserted": False})
            self.assert_error(self.call(client, "admit", operation_id=str(uuid4())), 409, "monitor_pause_audit_pending")
            epoch = self.scope["monitor_epoch"]
            self.assert_error(self.call(client, "read", monitor_epoch=epoch - 1), 409, "stale_monitor_pause_scope")
            self.assert_error(self.call(client, "read", generation=1), 409, "stale_monitor_pause_scope")
            self.assert_error(self.call(client, "read", journal_session_id=str(uuid4())), 409, "stale_monitor_pause_scope")

            exit_scope = {"state": "completed", "paused_epoch": epoch + 1, "receipt_id": str(uuid4())}
            invalid_exit = self.call(client, "finish", **{**exit_scope, "paused_epoch": epoch + 2})
            self.assert_error(invalid_exit, 400, "invalid_monitor_pause_receipt")
            with patch(f"{_MODULE}.write_workspace", side_effect=AssertionError("receipt opened a writer")):
                requested = self.call(client, "read").json()
                self.assertEqual(requested["record"]["state"], "requested")
                self.assertIsNone(requested["record"]["receipt_id"])
                self.assertIsNone(self.call(client, "read", operation_id=str(uuid4())).json()["record"])

            finished = self.call(client, "finish", **exit_scope)
            self.assertEqual(finished.status_code, 200, finished.text)
            receipt = finished.json()
            self.assertEqual({key: receipt[key] for key in self.scope}, self.scope)
            self.assertEqual(receipt["record"], {
                "state": "completed", "receipt_id": exit_scope["receipt_id"], "reason": None,
                "requested_at_ms": requested["record"]["requested_at_ms"],
                "finished_at_ms": receipt["record"]["finished_at_ms"],
            })
            self.assertGreaterEqual(receipt["record"]["finished_at_ms"], receipt["record"]["requested_at_ms"])
            self.assertEqual(finished.headers["cache-control"], "no-store")
            self.assertEqual(self.call(client, "finish", **exit_scope).json(), receipt)
            self.assert_error(self.call(client, "finish", state="uncertain", reason="interrupted"), 409, "monitor_pause_outcome_conflict")
            with patch(f"{_MODULE}.write_workspace", side_effect=AssertionError("receipt opened a writer")):
                self.assertEqual(self.call(client, "read").json(), receipt)

    def test_malformed_frames_cannot_open_an_audit_transaction(self):
        with self.client() as (client, _), patch(f"{_MODULE}.write_workspace", side_effect=AssertionError("invalid frame opened a writer")):
            rejected = (
                {"operation": "resume"}, {"workspace_id": "foreign-identifier"}, {"generation": True},
                {"generation": str(self.session.generation)}, {"monitor_epoch": 1 << 64}, {"monitor_epoch": 0},
                {"journal_session_id": "foreign-identifier"}, {"operation": "finish", "state": "completed"},
                {"operation": "finish", "state": "failed", "reason": ["cancelled"]},
                {"operation": "finish", "state": "completed", "paused_epoch": 19, "receipt_id": str(uuid4()), "reason": None},
            )
            for changes in rejected:
                with self.subTest(changes=changes):
                    response = client.post(_ROUTE, json={**self.scope, "operation": "admit", **changes})
                    self.assert_error(response, 400, "invalid_monitor_pause_request")
                    self.assertNotIn("foreign-identifier", response.text)
            duplicate = json.dumps({**self.scope, "operation": "read"})[:-1] + ',"operation":"admit"}'
            self.assert_error(client.post(_ROUTE, content=duplicate, headers={"Content-Type": "application/json"}), 400, "invalid_monitor_pause_request")
            self.assert_error(client.post(_ROUTE, content=b" " * 513, headers={"Content-Type": "application/json"}), 413, "invalid_frame_size")

    def test_read_stays_scoped_and_recovery_cannot_admit_or_read(self):
        with self.client() as (client, app):
            self.assertTrue(self.call(client, "admit").json()["inserted"])
            workspace = app.state.workspace
            foreign = replace(workspace, principal=replace(workspace.principal, workspace_id=str(uuid4())))
            with patch.object(app.state, "workspace", foreign):
                self.assert_error(self.call(client, "read"), 409, "stale_monitor_pause_scope")
            for field, recovery in (("recovered_workspace", True), ("paired_recovery_activation", sentinel.activation)):
                with patch.object(app.state, field, recovery):
                    self.assert_error(self.call(client, "read"), 403, "monitor_pause_reauthorization_required")
                    self.assert_error(self.call(client, "admit"), 403, "monitor_pause_reauthorization_required")
        with self.client("replacement") as (client, _):
            self.assertIsNone(self.call(client, "read").json()["record"])
            self.assert_error(self.call(client, "finish", state="failed", reason="cancelled"), 404, "monitor_pause_not_requested")

    def test_lost_admission_response_only_recovers_the_requested_record(self):
        def lose_response(*args, **kwargs):
            self.assertTrue(request_monitor_pause(*args, **kwargs))
            raise MonitorPauseAuditError("monitor_pause_audit_unavailable")

        with self.client() as (client, _):
            with patch(f"{_MODULE}.audit.request_monitor_pause", side_effect=lose_response):
                self.assert_error(self.call(client, "admit"), 503, "monitor_pause_audit_unavailable")
            self.assertEqual(self.call(client, "admit").json(), {**self.scope, "inserted": False})
            self.assertEqual(self.call(client, "read").json()["record"]["state"], "requested")
            terminal = self.call(client, "finish", state="uncertain", reason="interrupted").json()
            self.assertEqual(terminal["record"]["state"], "uncertain")
            self.assertIsNone(terminal["record"]["receipt_id"])
            self.assertEqual(self.call(client, "read").json(), terminal)

    def test_primary_restart_reconciles_an_unfinished_admission_before_accepting_a_new_one(self):
        with self.client() as (client, _):
            self.assertTrue(self.call(client, "admit").json()["inserted"])

        old = self.scope.copy()
        self.session = BrokerSession(generation=8, token="b" * 64)
        self.scope = {**old, "operation_id": str(uuid4()), "generation": self.session.generation}
        with self.client() as (client, app):
            old_scope = MonitorPauseScope(
                app.state.workspace.principal, old["generation"], old["monitor_epoch"], old["journal_session_id"],
            )
            with app.state.workspace_reader() as connection:
                record = read_monitor_pause(connection, old_scope, old["operation_id"])
            self.assertEqual((record.state, record.reason, record.receipt_id), ("uncertain", "interrupted", None))
            self.assert_error(self.call(client, "admit", **old), 409, "stale_monitor_pause_scope")
            self.assertTrue(self.call(client, "admit").json()["inserted"])
