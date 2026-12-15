"""
[INPUT]: Uses disposable signed packs, authenticated paired captures, and leased macOS recovery targets.
[OUTPUT]: Exercises restore verification, historical revision preservation, replay, and interrupted publication.
[POS]: Covers the private transition between recovery target publication and replay.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from app.local_runtime import intel_pack_store
from app.local_runtime.backup_crypto import encrypt_backup
from app.local_runtime.intel_pack_store import IntelPackStore
from app.local_runtime.paired_rollback import PairedRollbackError, open_verified_rollback_snapshot
from app.local_runtime.paired_rollback.pack_evidence import capture_pack_snapshot
from app.local_runtime.paired_rollback.pack_restore import _restore_paired_packs
from app.local_runtime.paired_rollback.publication import publish_captured_rollback_set
from app.local_runtime.paired_rollback.recovery_replay import _replay_paired_recovery
from app.local_runtime.paired_rollback.recovery_target import stage_paired_recovery_target
from app.local_runtime.paths import WorkspacePaths
from app.local_runtime.workspace import open_workspace
from intel_pack_fixtures import SYNTHETIC_KEY_ID, rollback_packs
from test_paired_rollback_pack_evidence import _identity, _ROOTS
from test_paired_rollback_recovery_replay import _INSTALLER, _KEY, _SET_ID, _START


@unittest.skipUnless(sys.platform == "darwin", "requires macOS exclusive rename")
class PairedPackRestoreTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = WorkspacePaths.from_root(root / "source")
        with open_workspace(self.source.root) as workspace:
            self.scope = workspace.principal
            self.schema = workspace.schema_version
        self.lease = self.enterContext(self.source.acquire_writer())
        self.stage = root / "staging"
        self.stage.mkdir(mode=0o700)
        self.prior, self.active = rollback_packs()
        self.pair = {"prior": self.prior, "active": self.active}

    @contextmanager
    def target(self, *, empty=False, rolled_back=False, version=2):
        source_store = IntelPackStore(self.source, _identity)
        if not empty:
            source_store.activate(self.prior)
            source_store.activate(self.active)
            if rolled_back:
                source_store.rollback()
        snapshot = capture_pack_snapshot(self.source, writer_lease=self.lease, trusted_keys=_ROOTS)
        self.source_evidence = snapshot
        evidence = dict(expected_scope=self.scope, verified_installer=_INSTALLER, verified_workspace_schema=self.schema,
                        spool_records=(_START,), verified_packs=snapshot.packs)
        data = self.source.database.read_bytes()
        archive = BytesIO()
        encrypt_backup(BytesIO(data), archive, _KEY, len(data))
        archive.seek(0)
        publish_captured_rollback_set(
            self.source, archive, _KEY, writer_lease=self.lease, set_id=_SET_ID, **evidence,
            pack_snapshot=snapshot if version == 2 else None,
        )
        published = self.source.root / "rollback-sets" / _SET_ID
        with (published / "archive.dnbackup").open("rb") as archive:
            with open_verified_rollback_snapshot(
                (published / "manifest.sealed").read_bytes(), archive, self.stage, _KEY,
                expected_set_id=_SET_ID, **evidence,
            ) as verified:
                with stage_paired_recovery_target(self.source, verified, source_writer_lease=self.lease) as (target, lease):
                    yield (verified, target, lease)
        self.assertEqual(capture_pack_snapshot(self.source, writer_lease=self.lease, trusted_keys=_ROOTS), snapshot)
        self.assertEqual(self.source.database.read_bytes(), data)

    def restore(self, staged, envelopes, keys=_ROOTS):
        verified, target, lease = staged
        _restore_paired_packs(verified, target, writer_lease=lease, envelopes=envelopes, trusted_pack_keys=keys)

    def test_empty_checks_absence(self):
        with self.target(empty=True) as staged:
            self.restore(staged, {}, {})
            paths = staged[1].paths
            self.assertFalse((paths.workspace_dir / "intel-packs").exists())
            IntelPackStore(paths, _identity).activate(self.active)
            with self.assertRaisesRegex(PairedRollbackError, "pack_mismatch"):
                self.restore(staged, {})

    def test_pair_replays_and_completed_target_cannot_be_repaired(self):
        with self.target() as staged:
            verified, target, lease = staged
            database = target.paths.database.read_bytes()
            with self.assertRaisesRegex(PairedRollbackError, "pack_mismatch"):
                _replay_paired_recovery(verified, target, writer_lease=lease, trusted_pack_keys=_ROOTS,
                                        retained_pack_envelopes={})
            self.assertEqual(database, target.paths.database.read_bytes())
            self.assertEqual(
                _replay_paired_recovery(verified, target, writer_lease=lease, trusted_pack_keys=_ROOTS,
                                        retained_pack_envelopes=self.pair), "complete",
            )
            with patch.object(intel_pack_store, "_write_pointer", side_effect=AssertionError):
                self.restore(staged, self.pair)
                pointer = target.paths.workspace_dir / "intel-packs" / "active.json"
                pointer.unlink()
                with self.assertRaises(PairedRollbackError):
                    self.restore(staged, self.pair)
                self.assertFalse(pointer.exists())

    def test_active_only_preserves_consumed_revision(self):
        with self.target(rolled_back=True) as staged:
            self.restore(staged, {"active": self.prior})
            restored = capture_pack_snapshot(staged[1].paths, writer_lease=staged[2], trusted_keys=_ROOTS)
            self.assertEqual(restored, self.source_evidence)
            self.assertGreater(restored.highest_revision, restored.packs[0].revision)
            with self.assertRaisesRegex(intel_pack_store.IntelPackStoreError, "revision_not_increasing"):
                IntelPackStore(staged[1].paths, _identity).activate(self.active)

    def test_invalid_inputs_do_not_create_store(self):
        with self.target() as staged:
            for envelopes, keys in (
                ({"active": self.prior, "prior": self.active}, _ROOTS),
                (dict(self.pair, prior=self.prior + b" "), _ROOTS),
                (dict(self.pair, extra=self.active), _ROOTS),
                ({"active": self.active}, _ROOTS),
                (self.pair, {SYNTHETIC_KEY_ID: bytes(32)}),
            ):
                with self.assertRaises(PairedRollbackError):
                    self.restore(staged, envelopes, keys)
                self.assertFalse((staged[1].paths.workspace_dir / "intel-packs").exists())

    def test_conflicting_target_stays_intact(self):
        with self.target() as staged:
            store = IntelPackStore(staged[1].paths, _identity)
            store.activate(self.prior)
            before = store.read_capture_snapshot()
            with self.assertRaisesRegex(PairedRollbackError, "restore_conflict"):
                self.restore(staged, self.pair)
            self.assertEqual(store.read_capture_snapshot(), before)

    def test_fault_before_pointer_reuses_exact_envelopes_on_retry(self):
        with self.target() as staged:
            directory = staged[1].paths.workspace_dir / "intel-packs"
            with patch.object(intel_pack_store, "_write_pointer", side_effect=OSError):
                with self.assertRaises(PairedRollbackError):
                    self.restore(staged, self.pair)
            self.assertFalse((directory / "active.json").exists())
            files = [directory / (sha256(data).hexdigest() + ".pack") for data in self.pair.values()]
            inodes = [p.stat().st_ino for p in files]
            unrelated = directory / "unrelated"
            unrelated.write_bytes(b"preserve")
            self.restore(staged, self.pair)
            with patch.object(intel_pack_store, "_write_pointer", side_effect=AssertionError):
                self.restore(staged, self.pair)
            self.assertEqual([p.stat().st_ino for p in files], inodes)
            self.assertEqual(unrelated.read_bytes(), b"preserve")

    def test_rejects_v1(self):
        with self.target(version=1) as staged:
            with self.assertRaisesRegex(PairedRollbackError, "history_required"):
                self.restore(staged, self.pair)

    def test_matching_pointer_requires_durable_directory_before_replay(self):
        with self.target() as staged:
            verified, target, lease = staged
            self.restore(staged, self.pair)
            directory = (target.paths.workspace_dir / "intel-packs").stat()
            database = target.paths.database.read_bytes()
            sync = os.fsync

            def fail_directory_sync(fd):
                if os.path.samestat(os.fstat(fd), directory):
                    raise OSError("injected pack directory sync failure")
                sync(fd)

            with patch.object(os, "fsync", side_effect=fail_directory_sync), self.assertRaises(PairedRollbackError):
                _replay_paired_recovery(verified, target, writer_lease=lease, trusted_pack_keys=_ROOTS,
                                        retained_pack_envelopes=self.pair)
            self.assertEqual(target.paths.database.read_bytes(), database)
            self.assertEqual(
                _replay_paired_recovery(verified, target, writer_lease=lease, trusted_pack_keys=_ROOTS,
                                        retained_pack_envelopes=self.pair), "complete",
            )

    def test_requires_target_lease(self):
        with self.target() as (verified, target, lease):
            with self.assertRaisesRegex(PairedRollbackError, "lease_required"):
                self.restore((verified, target, self.lease), self.pair)
            self.assertFalse((target.paths.workspace_dir / "intel-packs").exists())
