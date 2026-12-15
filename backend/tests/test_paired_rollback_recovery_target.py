"""
[INPUT]: Uses a published rollback set and an advanced source workspace in disposable private storage.
[OUTPUT]: Verifies exact target publication, source preservation, leased retry, conflict rejection, and interruption recovery.
[POS]: Exercises the native staging operation without starting a recovery engine or replaying records.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import errno
import json
import sys
import tempfile
import unittest
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from app.local_runtime.backup_crypto import encrypt_backup
from app.local_runtime.paired_rollback import PairedRollbackError, StoredSpoolRecord, open_verified_rollback_snapshot
from app.local_runtime.paired_rollback.manifest import PairedInstaller
from app.local_runtime.paired_rollback.publication import _rename_exclusive, publish_captured_rollback_set
from app.local_runtime.paired_rollback.recovery_binding import check_paired_recovery_binding
from app.local_runtime.paired_rollback.recovery_target import stage_paired_recovery_target
from app.local_runtime.paths import WorkspacePathError, WorkspacePaths
from app.local_runtime.recovery_open import RecoveryOpenError, open_recovered_workspace
from app.local_runtime.snapshots import snapshot_database
from app.local_runtime.telemetry_contract import TelemetryBatch
from app.local_runtime.telemetry_ingest import ingest_batch
from app.local_runtime.workspace import open_workspace, write_workspace

_KEY = bytes(range(32))
_SET_ID = "00000000-0000-4000-8000-000000000551"
_PENDING_SESSION = "00000000-0000-4000-8000-000000000552"
_UPGRADED_SESSION = "00000000-0000-4000-8000-000000000553"
_PROGRESS_SESSION = "00000000-0000-4000-8000-000000000554"
_INSTALLER = PairedInstaller("fixture-release", 1024, "1" * 64)
_BINDING = "paired-recovery-binding.json"


def _start_record(session_id):
    return json.dumps({
        "version": 1,
        "session_id": session_id,
        "records": [{"seq": 1, "kind": "start", "observed_at_ms": 500}],
    }).encode()


@unittest.skipUnless(sys.platform == "darwin", "requires macOS exclusive rename")
class PairedRecoveryTargetTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-target-test-"))
        root = Path(temporary).resolve()
        self.source = WorkspacePaths.from_root(root / "source")
        with open_workspace(self.source.root) as workspace:
            self.principal = workspace.principal
            self.schema = workspace.schema_version
        self.source_lease = self.enterContext(self.source.acquire_writer())
        self.snapshot = self.source.database.read_bytes()
        archive = BytesIO()
        encrypt_backup(BytesIO(self.snapshot), archive, _KEY, len(self.snapshot))
        archive.seek(0)
        payload = _start_record(_PENDING_SESSION)
        self.records = (StoredSpoolRecord(_PENDING_SESSION, 1, payload),)
        self.evidence = {
            "expected_scope": self.principal,
            "verified_installer": _INSTALLER,
            "verified_workspace_schema": self.schema,
            "spool_records": self.records,
            "verified_packs": (),
        }
        self.identity = publish_captured_rollback_set(
            self.source, archive, _KEY, writer_lease=self.source_lease, set_id=_SET_ID, **self.evidence,
        )
        self.set_root = self.source.root / "rollback-sets" / _SET_ID
        self.set_bytes = self._read_set()
        spool = self.source.root / "telemetry-spool"
        spool.mkdir(mode=0o700)
        self.source_spool = spool / "pending.json"
        self.source_spool.write_bytes(payload)
        self._commit_start(self.source.database, _UPGRADED_SESSION)
        self.source_bytes = self.source.database.read_bytes()
        self.staging = root / "staging"
        self.staging.mkdir(mode=0o700)
        self.targets = self.source.root / "paired-recoveries"
        self.target_paths = WorkspacePaths.from_root(self.targets / _SET_ID)

    def _commit_start(self, database, session_id):
        with write_workspace(database) as connection:
            ingest_batch(
                connection, self.principal.organization_id, self.principal.installation_id,
                TelemetryBatch.model_validate_json(_start_record(session_id)),
            )

    def _read_set(self):
        return {path.relative_to(self.set_root): path.read_bytes() for path in self.set_root.rglob("*") if path.is_file()}

    @contextmanager
    def _stage(self):
        envelope = (self.set_root / "manifest.sealed").read_bytes()
        with (self.set_root / "archive.dnbackup").open("rb") as archive:
            with open_verified_rollback_snapshot(
                envelope, archive, self.staging, _KEY, expected_set_id=_SET_ID, **self.evidence,
            ) as verified:
                with stage_paired_recovery_target(self.source, verified, source_writer_lease=self.source_lease) as target:
                    yield target

    def test_publishes_backup_point_and_pending_binding_without_touching_source(self):
        self.assertNotEqual(self.source_bytes, self.snapshot)
        with self._stage() as (target, lease):
            self.assertEqual(target.paths, self.target_paths)
            self.assertEqual(target.identity, self.identity)
            self.assertEqual(target.state, "pending")
            self.assertEqual(check_paired_recovery_binding(target.paths, target.identity, writer_lease=lease), "pending")
            self.assertEqual(target.paths.database.read_bytes(), self.snapshot)
            self.assertNotEqual(target.paths.root.stat().st_ino, self.source.root.stat().st_ino)
            self.assertNotEqual(target.paths.root.stat().st_ino, self.set_root.stat().st_ino)
            with self.assertRaises(WorkspacePathError) as busy:
                target.paths.acquire_writer()
            self.assertEqual(busy.exception.code, "workspace_in_use")
        self.assertTrue(lease.closed)
        self.assertFalse((self.source.root / "recoveries").exists())
        self.assertEqual(self.source.database.read_bytes(), self.source_bytes)
        self.assertEqual(self.source_spool.read_bytes(), self.records[0].payload)
        self.assertEqual(self._read_set(), self.set_bytes)

    def test_bound_target_cannot_use_ordinary_recovered_startup(self):
        with self._stage() as (target, _):
            root = target.paths.root
        with self.assertRaisesRegex(RecoveryOpenError, "^recovery_requires_paired_replay$"):
            with open_recovered_workspace(root):
                self.fail("ordinary startup opened a bound paired target")
        with self._stage() as (target, _):
            self.assertEqual(target.state, "pending")

    def test_retry_reuses_inode_and_preserves_progress(self):
        with self._stage() as (target, _):
            original_inode = target.paths.root.stat().st_ino
            self._commit_start(target.paths.database, _PROGRESS_SESSION)
            advanced = target.paths.database.read_bytes()
        self.assertNotEqual(advanced, self.snapshot)
        with self._stage() as (retry, _):
            self.assertEqual(retry, target)
            self.assertEqual(retry.paths.root.stat().st_ino, original_inode)
            self.assertEqual(retry.paths.database.read_bytes(), advanced)
        self.assertEqual(list(self.targets.iterdir()), [self.target_paths.root])

    def test_conflicting_or_missing_binding_preserves_existing_target(self):
        with self._stage():
            pass
        binding = self.target_paths.workspace_dir / _BINDING
        original_inode = self.target_paths.root.stat().st_ino
        fields = json.loads(binding.read_bytes())
        fields["manifest_sha256"] = "2" * 64
        conflict = json.dumps(fields).encode()
        binding.write_bytes(conflict)
        with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_binding_mismatch$"), self._stage():
            self.fail("conflicting target resolved")
        self.assertEqual(binding.read_bytes(), conflict)
        binding.unlink()
        with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_binding_missing$"), self._stage():
            self.fail("partial target resolved")
        self.assertFalse(binding.exists())
        self.assertEqual(self.target_paths.root.stat().st_ino, original_inode)
        self.assertEqual(self.target_paths.database.read_bytes(), self.snapshot)

    def test_rejects_a_different_backup_point_with_the_same_principal(self):
        def copy_upgraded_source(_, destination):
            snapshot_database(self.source.database, destination)

        with patch(
            "app.local_runtime.paired_rollback.recovery_target.snapshot_database", side_effect=copy_upgraded_source,
        ):
            with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_target_snapshot_mismatch$"), self._stage():
                self.fail("different backup point published")
        self.assertEqual(list(self.targets.iterdir()), [])

    def test_interruption_before_rename_leaves_no_published_target(self):
        self.targets.mkdir(mode=0o700)
        abandoned = self.targets / f".stage-{_SET_ID}"
        abandoned.mkdir(mode=0o700)
        (abandoned / "partial").touch()
        with patch(
            "app.local_runtime.paired_rollback.recovery_target._rename_exclusive",
            side_effect=OSError(errno.EIO, "fixture interruption"),
        ):
            with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_target_unavailable$"), self._stage():
                self.fail("unpublished target resolved")
        self.assertEqual(list(self.targets.iterdir()), [])
        with self._stage() as (target, _):
            self.assertEqual(target.paths, self.target_paths)

    def test_interruption_after_rename_resolves_the_surviving_target(self):
        def rename_then_interrupt(*arguments):
            _rename_exclusive(*arguments)
            raise OSError(errno.EIO, "fixture interruption")

        with patch(
            "app.local_runtime.paired_rollback.recovery_target._rename_exclusive", side_effect=rename_then_interrupt,
        ):
            with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_target_unavailable$"), self._stage():
                self.fail("interrupted publication returned")
        original_inode = self.target_paths.root.stat().st_ino
        with self._stage() as (target, lease):
            self.assertEqual(target.paths.root.stat().st_ino, original_inode)
            self.assertEqual(check_paired_recovery_binding(target.paths, target.identity, writer_lease=lease), "pending")
        self.assertEqual(list(self.targets.iterdir()), [self.target_paths.root])
