"""
[INPUT]: Uses a disposable schema-v4 snapshot and an injected Windows workspace lease.
[OUTPUT]: Verifies the Windows primary routes, root binding, and teardown of the lease.
[POS]: Tests the ASGI integration independently of the Win32 filesystem and process adapters.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.paths import WorkspacePaths
from app.local_runtime.workspace import open_workspace
from test_l05_desktop import _desktop_client


class WindowsPrimaryLifespanTest(unittest.TestCase):
    def setUp(self):
        outer = self.enterContext(tempfile.TemporaryDirectory(prefix="drishtinet-win-lifespan-"))
        self.paths = WorkspacePaths.from_root(Path(outer).resolve() / "workspace-data")
        with open_workspace(self.paths.root):
            pass
        self.original = self.paths.database.read_bytes()
        self.lease = SimpleNamespace(
            database=self.paths.database,
            validate_database=Mock(return_value=True),
            require_clean_primary=Mock(),
        )
        self.bootstrap = Mock()
        self.holding_lease = False

    @contextmanager
    def acquire(self):
        self.holding_lease = True
        try:
            yield self.lease
        finally:
            self.holding_lease = False

    @contextmanager
    def client(self, *, recovered=False, data_root=None):
        from app.main import _create_desktop_app

        session = BrokerSession(generation=1, token="b" * 64)
        with patch("app.main.sys", SimpleNamespace(platform="win32")):
            app = _create_desktop_app(session, recovered_workspace=recovered)
        settings = SimpleNamespace(desktop_data_root=data_root or self.paths.root)
        with (
            patch("app.main.get_settings", return_value=settings),
            patch("app.local_runtime.windows_private_paths.acquire_primary_workspace", self.acquire),
            patch("app.local_runtime.windows_workspace_bootstrap.create_primary_workspace", self.bootstrap),
            _desktop_client(app, session) as client,
        ):
            yield client

    def test_admits_primary_reads_under_lease(self):
        with self.client() as client:
            self.assertTrue(self.holding_lease)
            self.lease.require_clean_primary.assert_called_once_with()
            self.assertTrue(client.get("/health").json()["ready"])
            for route in ("inventory", "graph", "report", "diagnostics"):
                self.assertEqual(client.get(f"/desktop/v1/{route}").status_code, 200)
            for route in ("forecast/preview", "intel/status", "telemetry/coverage"):
                self.assertEqual(client.get(f"/desktop/v1/{route}").status_code, 404)
        self.assertFalse(self.holding_lease)
        self.bootstrap.assert_not_called()
        self.assertEqual(self.paths.database.read_bytes(), self.original)

    def test_first_run_bootstraps_only_under_the_primary_lease(self):
        self.lease.validate_database.return_value = False
        self.bootstrap.side_effect = lambda _: self.assertTrue(self.holding_lease)
        with self.client() as client:
            self.assertTrue(client.get("/health").json()["ready"])
            self.bootstrap.assert_called_once_with(self.lease)
            self.lease.require_clean_primary.assert_called_once_with()

    def test_wrong_root_and_recovered_mode_are_unavailable(self):
        with self.client(data_root=self.paths.root.parent / "incorrect") as client:
            self.assertEqual(client.get("/health").status_code, 503)
            self.assertEqual(client.get("/health").json()["error"]["code"], "unsafe_workspace_path")
        with self.client(recovered=True) as client:
            self.assertFalse(self.holding_lease)
            self.assertEqual(client.get("/desktop/v1/inventory").status_code, 503)
        self.lease.require_clean_primary.assert_not_called()
        self.bootstrap.assert_not_called()
