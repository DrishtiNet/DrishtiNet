"""
[INPUT]: Uses a disposable paired rollback set, private replay framing, and the authenticated desktop lifespan.
[OUTPUT]: Verifies trial and active startup, ticket authentication, target binding, and writer exclusion.
[POS]: Exercises the replay-to-startup boundary while preserving the source database and rollback artifacts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import hmac
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.local_runtime.backup_crypto import encrypt_backup
from app.local_runtime.broker_session import read_bootstrap
from app.local_runtime.paired_rollback import StoredSpoolRecord
from app.local_runtime.paired_rollback.command import run_replay
from app.local_runtime.paired_rollback.manifest import PairedInstaller
from app.local_runtime.paired_rollback.pack_evidence import capture_pack_snapshot
from app.local_runtime.paired_rollback.publication import publish_captured_rollback_set
from app.local_runtime.paired_rollback.recovery_binding import _BINDING
from app.local_runtime.paired_rollback.startup_activation import read_paired_recovery_activation
from app.local_runtime.paths import WorkspacePathError, WorkspacePaths
from app.local_runtime.recovery_open import RecoveryOpenError
from app.local_runtime.workspace import open_workspace, read_workspace, write_workspace
from test_l05_desktop import _desktop_client

_KEY = bytes(range(32))
_SET_ID = "00000000-0000-4000-8000-000000000571"
_SESSION_ID = "00000000-0000-4000-8000-000000000572"
_INSTALLER = PairedInstaller("paired-activation-fixture", 1024, "1" * 64)
_CDHASH = "2" * 40
_BOOTSTRAP = json.dumps({"type": "drishtinet-bootstrap-v1", "generation": 1, "token": "a" * 64}).encode() + b"\n"


def _frame(payload):
    return len(payload).to_bytes(4, "big") + payload


@unittest.skipUnless(sys.platform == "darwin", "requires macOS paired replay")
class PairedRecoveryActivationTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="paired-activation-"))).resolve()
        self.source = WorkspacePaths.from_root(root / "source")
        self.target = WorkspacePaths.from_root(self.source.root / "paired-recoveries" / _SET_ID)
        with open_workspace(self.source.root) as workspace:
            self.workspace = workspace
        record = StoredSpoolRecord(_SESSION_ID, 1, json.dumps({
            "version": 1, "session_id": _SESSION_ID,
            "records": [{"seq": 1, "kind": "start", "observed_at_ms": 500}],
        }).encode())
        with self.source.acquire_writer() as lease:
            database = self.source.database.read_bytes()
            archive = BytesIO()
            encrypt_backup(BytesIO(database), archive, _KEY, len(database))
            archive.seek(0)
            evidence = capture_pack_snapshot(self.source, writer_lease=lease, trusted_keys={})
            identity = publish_captured_rollback_set(
                self.source, archive, _KEY, writer_lease=lease, set_id=_SET_ID,
                expected_scope=workspace.principal, verified_installer=_INSTALLER,
                verified_workspace_schema=workspace.schema_version, spool_records=(record,),
                verified_packs=evidence.packs, pack_snapshot=evidence,
            )
            self._rename_organization(self.source, "Upgraded source")
        self.set_root = self.source.root / "rollback-sets" / _SET_ID
        self.source_bytes = self.source.database.read_bytes()
        self.set_bytes = self._set_bytes()
        self.addCleanup(self._assert_source_preserved)
        self.header = {
            "set_id": _SET_ID, "manifest_sha256": identity.manifest_sha256, "target_root": str(self.target.root),
            "scope": asdict(workspace.principal), "installer": asdict(_INSTALLER),
            "schema_version": workspace.schema_version, "packs": [], "pack_roots": {},
        }
        reply = self._replay(version=2, cdhash=_CDHASH)
        self.assertLessEqual(len(reply) - 4, 4096)
        self.assertEqual(int.from_bytes(reply[:4], "big"), len(reply) - 4)
        self.ticket = json.loads(reply[4:])

    def _set_bytes(self):
        return {path.relative_to(self.set_root): path.read_bytes() for path in self.set_root.rglob("*") if path.is_file()}

    def _assert_source_preserved(self):
        self.assertEqual(self.source.database.read_bytes(), self.source_bytes)
        self.assertEqual(self._set_bytes(), self.set_bytes)

    def _rename_organization(self, paths, name):
        with write_workspace(paths.database) as connection:
            connection.execute("UPDATE organizations SET name = ? WHERE id = ?", (
                name, self.workspace.principal.organization_id,
            ))

    def _replay(self, **extra):
        request = BytesIO(_KEY + _frame(json.dumps(self.header | extra).encode()))
        output = BytesIO()
        self.assertEqual(run_replay(self.source, request, output), 0)
        return output.getvalue()

    @contextmanager
    def _start(self, *, trial, root=None):
        from app.main import _create_desktop_app

        request = _frame(json.dumps({"ticket": self.ticket, "trial": trial}).encode())
        pipe = BytesIO(_KEY + request + _BOOTSTRAP)
        activation = read_paired_recovery_activation(pipe)
        session = read_bootstrap(pipe)
        app = _create_desktop_app(session, paired_recovery_activation=activation)
        settings = SimpleNamespace(desktop_data_root=root or self.target.root)
        with patch("app.main.get_settings", return_value=settings), _desktop_client(app, session) as client:
            yield client, app

    def _assert_target_rejected(self, *, trial=False, root=None):
        with self._start(trial=trial, root=root) as (client, app):
            response = client.get("/health")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["error"], {"code": "paired_recovery_activation_invalid"})
            self.assertIsNone(app.state.workspace)

    def test_replay_ticket_trial_and_active_reopen_after_in_place_write(self):
        target, database = self.target.root.stat(), self.target.database.stat()
        claims = self.ticket["claims"]
        self.assertEqual(set(self.ticket), {"claims", "mac"})
        self.assertEqual(claims, {
            "version": 1, "set_id": self.header["set_id"], "manifest_sha256": self.header["manifest_sha256"],
            "scope": self.header["scope"], "installer": self.header["installer"],
            "schema_version": self.header["schema_version"], "cdhash": _CDHASH,
            "target_root": str(self.target.root), "target_device": target.st_dev, "target_inode": target.st_ino,
            "database_device": database.st_dev, "database_inode": database.st_ino,
            "database_sha256": sha256(self.target.database.read_bytes()).hexdigest(),
        })
        canonical = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.assertEqual(self.ticket["mac"], hmac.new(_KEY, b"drishtinet-paired-activation-v1\x00" + canonical, "sha256").hexdigest())
        self.assertEqual(self._replay(version=1), b"OK\n")

        with self._start(trial=True) as (client, app):
            self.assertTrue(client.get("/health").json()["ready"])
            self.assertEqual(app.state.workspace, self.workspace)
            with read_workspace(app.state.workspace_database) as connection:
                rows = connection.execute("SELECT session_id, seq FROM telemetry_receipts").fetchall()
                self.assertEqual([tuple(row) for row in rows], [(_SESSION_ID, 1)])
            with self.assertRaises(WorkspacePathError) as error:
                self.target.acquire_writer()
            self.assertEqual(error.exception.code, "workspace_in_use")

        with self._start(trial=False) as (client, _):
            self.assertTrue(client.get("/health").json()["ready"])
            self._rename_organization(self.target, "Active recovery edit")
        self.assertEqual(self.target.database.stat().st_ino, database.st_ino)
        self.assertNotEqual(sha256(self.target.database.read_bytes()).hexdigest(), claims["database_sha256"])
        with self._start(trial=False) as (client, _):
            self.assertTrue(client.get("/health").json()["ready"])

    def test_rejects_wrong_key_altered_claims_duplicate_fields_and_non_boolean_trial(self):
        valid = json.dumps({"ticket": self.ticket, "trial": True}).encode()
        altered = self.ticket | {"claims": self.ticket["claims"] | {"cdhash": "3" * 40}}
        for key, payload in (
            (b"z" * 32, valid),
            (_KEY, json.dumps({"ticket": altered, "trial": True}).encode()),
            (_KEY, valid.replace(b'"version": 1', b'"version": 1, "version": 1')),
            (_KEY, valid.replace(b'"trial": true', b'"trial": 1')),
        ):
            with self.assertRaisesRegex(RecoveryOpenError, "^paired_recovery_activation_invalid$"):
                read_paired_recovery_activation(BytesIO(key + _frame(payload) + _BOOTSTRAP))

    def test_rejects_pending_binding_and_different_configured_root(self):
        self._assert_target_rejected(root=self.source.root)
        binding = self.target.workspace_dir / _BINDING
        value = json.loads(binding.read_bytes())
        binding.write_text(json.dumps(value | {"state": "pending"}), encoding="utf-8")
        self._assert_target_rejected(trial=True)

    def test_rejects_replaced_database_and_root_at_the_approved_path(self):
        database = self.target.database
        original_database = database.with_suffix(".original")
        database.rename(original_database)
        shutil.copy2(original_database, database)
        self._assert_target_rejected()
        original_database.replace(database)

        original_root = self.target.root.with_suffix(".original")
        self.target.root.rename(original_root)
        shutil.copytree(original_root, self.target.root)
        binding = self.target.workspace_dir / _BINDING
        value = json.loads(binding.read_bytes())
        root = self.target.root.stat()
        binding.write_text(json.dumps(value | {"target": {"device": root.st_dev, "inode": root.st_ino}}), encoding="utf-8")
        self._assert_target_rejected()

    def test_rejects_modified_trial_database_with_unchanged_identity(self):
        inode = self.target.database.stat().st_ino
        with self.target.acquire_writer():
            self._rename_organization(self.target, "Changed before trial")
        self.assertEqual(self.target.database.stat().st_ino, inode)
        self._assert_target_rejected(trial=True)
