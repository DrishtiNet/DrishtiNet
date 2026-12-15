"""
[INPUT]: Uses the backup stream and authenticated desktop app with disposable SQLite roots.
[OUTPUT]: Verifies backup-point startup, writer exclusivity, and isolated hot-journal staging.
[POS]: Exercises the Python recovery lifecycle independently of native command routing.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import subprocess
import sys
import sqlite3
import tempfile
import unittest
from contextlib import closing, contextmanager
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from test_l12_backup import _KEY
from test_l05_desktop import _desktop_client
from test_l05_workspace import _drop_schema_v11_tables

_BACKUP_NAME = "Backup-point organization"
_PRIMARY_NAME = "Later primary organization"


class RecoveryWorkspaceStartupTest(unittest.TestCase):
    def setUp(self):
        from app.local_runtime import paths, workspace
        from app.local_runtime.backup_command import run_backup

        self.paths = paths
        self.workspace = workspace
        temporary = tempfile.TemporaryDirectory(prefix="drishtinet-recovery-startup-")
        self.addCleanup(temporary.cleanup)
        self.primary = paths.WorkspacePaths.from_root(Path(temporary.name).resolve() / "primary")

        archive = BytesIO()
        with workspace.open_workspace(self.primary.root) as opened:
            self.opened = opened
            self.set_primary_name(_BACKUP_NAME)
            self.assertEqual(run_backup("--backup-export", self.primary.root, BytesIO(_KEY), archive), 0)
            self.set_primary_name(_PRIMARY_NAME)
        self.primary_bytes = self.primary.database.read_bytes()

        output = BytesIO()
        source = BytesIO(_KEY + archive.getvalue())
        self.assertEqual(run_backup("--backup-recover", self.primary.root, source, output), 0)
        recovery = json.loads(output.getvalue())
        recovery_id = UUID(recovery["recovery_id"])
        self.assertEqual(recovery_id.version, 4)
        self.assertEqual(recovery["recovery_id"], str(recovery_id))
        self.assertEqual(recovery["schema_version"], opened.schema_version)
        self.recovered = paths.WorkspacePaths.from_root(self.primary.root / "recoveries" / str(recovery_id))
        self.assertTrue(self.recovered.database.is_file())

    def set_primary_name(self, name):
        with self.workspace.write_workspace(self.primary.database) as connection:
            connection.execute("UPDATE organizations SET name = ? WHERE id = ?", (
                name, self.opened.principal.organization_id,
            ))

    def organization_name(self, paths):
        with self.workspace.read_workspace(paths.database) as connection:
            row = connection.execute("SELECT name FROM organizations WHERE id = ?", (
                self.opened.principal.organization_id,
            )).fetchone()
            self.assertIsNotNone(row)
            return row[0]

    def assert_primary_preserved(self):
        with self.workspace.open_workspace(self.primary.root) as primary:
            self.assertEqual(primary, self.opened)
            self.assertEqual(self.organization_name(self.primary), _PRIMARY_NAME)
        self.assertEqual(self.primary.database.read_bytes(), self.primary_bytes)

    @contextmanager
    def start_recovery(self):
        from app.local_runtime.broker_session import BrokerSession
        from app.main import _create_desktop_app

        session = BrokerSession(generation=1, token="a" * 64)
        app = _create_desktop_app(session, recovered_workspace=True)
        settings = SimpleNamespace(desktop_data_root=self.recovered.root)
        with patch("app.main.get_settings", return_value=settings):
            with _desktop_client(app, session) as client:
                yield client, app

    def test_recovered_startup_reads_backup_point_and_excludes_second_writer(self):
        with self.start_recovery() as (client, app):
            self.assertTrue(client.get("/health").json()["ready"])
            self.assertEqual(app.state.workspace, self.opened)
            self.assertEqual(self.organization_name(self.recovered), _BACKUP_NAME)
            with self.assertRaises(self.paths.WorkspacePathError) as rejected:
                with self.workspace.open_workspace(self.recovered.root):
                    self.fail("A second recovery writer opened")
            self.assertEqual(rejected.exception.code, "workspace_in_use")
            self.assert_primary_preserved()
        with self.start_recovery() as (client, app):
            self.assertTrue(client.get("/health").json()["ready"])
            self.assertEqual(app.state.workspace, self.opened)
            self.assertEqual(self.organization_name(self.recovered), _BACKUP_NAME)

    def test_rejected_startup_preserves_recovery_and_primary(self):
        recovery_bytes = self.recovered.database.read_bytes()
        self.recovered.root.chmod(0o755)
        try:
            with self.start_recovery() as (client, app):
                response = client.get("/health")
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.json()["error"]["code"], "unsafe_workspace_path")
                self.assertIsNone(app.state.workspace)
        finally:
            self.recovered.root.chmod(0o700)

        self.assertEqual(self.recovered.database.read_bytes(), recovery_bytes)
        self.assert_primary_preserved()
        with self.workspace.open_workspace(self.recovered.root) as recovered:
            self.assertEqual(recovered, self.opened)
            self.assertEqual(self.organization_name(self.recovered), _BACKUP_NAME)

    def test_recovery_startup_does_not_migrate_or_create_a_database(self):
        with closing(sqlite3.connect(self.recovered.database)) as connection:
            connection.execute("PRAGMA user_version = 3")
        incompatible_bytes = self.recovered.database.read_bytes()
        with self.start_recovery() as (client, app):
            response = client.get("/health")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["error"]["code"], "recovery_unsupported")
            self.assertIsNone(app.state.workspace)
        self.assertEqual(self.recovered.database.read_bytes(), incompatible_bytes)

        self.recovered.database.unlink()
        with self.start_recovery() as (client, app):
            response = client.get("/health")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["error"]["code"], "recovery_missing")
            self.assertIsNone(app.state.workspace)
        self.assertFalse(self.recovered.database.exists())
        self.assert_primary_preserved()

    def test_v7_recovery_leaves_device_observations_unavailable(self):
        with closing(sqlite3.connect(self.recovered.database)) as connection, connection:
            _drop_schema_v11_tables(connection)
            connection.execute("DROP TABLE live_flow_windows")
            connection.execute("DROP TABLE live_flow_checkpoint")
            connection.execute("DROP TABLE endpoint_peers")
            connection.execute("DROP TABLE device_observations")
            connection.execute("DELETE FROM schema_migrations WHERE version > 7")
            connection.execute("PRAGMA user_version = 7")
        before = self.recovered.database.read_bytes()
        with self.start_recovery() as (client, _):
            self.assertEqual(client.get("/health").json()["schema_version"], 7)
            for operation in ("save", "history"):
                response = client.post(f"/desktop/v1/device-observations/{operation}", json={})
                self.assertEqual(response.status_code, 501)
                self.assertEqual(response.json()["error"]["code"], "observation_history_unsupported")
        self.assertEqual(self.recovered.database.read_bytes(), before)
        self.assert_primary_preserved()

    def test_stages_hot_journal_and_preserves_original_pair(self):
        from app.local_runtime.recovered_journal_stage import stage_recovered_journal

        journal = self.recovered.database.with_name(self.recovered.database.name + "-journal")
        committed = self.recovered.database.read_bytes()
        with self.recovered.acquire_writer():
            subprocess.run([
                sys.executable, "-I", "-B", "-c", """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute('PRAGMA cache_size=4')
db.execute('PRAGMA cache_spill=ON')
db.execute('PRAGMA synchronous=FULL')
db.execute('BEGIN IMMEDIATE')
db.execute('UPDATE organizations SET name = ?', ('U' * 131072,))
os._exit(0)
""", str(self.recovered.database),
            ], timeout=8, check=True)
            original = self.recovered.database.read_bytes(), journal.read_bytes()
            self.assertNotEqual(original[0], committed)
            with stage_recovered_journal(self.recovered, expected_principal=self.opened.principal) as result:
                staged = result.database
                with self.workspace.read_workspace(staged) as connection:
                    self.assertEqual(connection.execute("SELECT name FROM organizations").fetchone()[0], _BACKUP_NAME)
            self.assertFalse(staged.exists())
            self.assertEqual((self.recovered.database.read_bytes(), journal.read_bytes()), original)
        self.assert_primary_preserved()


if __name__ == "__main__":
    unittest.main()
