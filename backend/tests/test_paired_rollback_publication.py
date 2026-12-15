"""
[INPUT]: Uses disposable SQLite, encrypted archive, spool, and prior release fixtures under a real workspace writer lease.
[OUTPUT]: Verifies the published layout, read-only manifest inspection, recovery checks, interrupted-stage cleanup, and failures around macOS rename.
[POS]: Exercises rollback set publication without invoking native capture, selection, or replay.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import errno
import hashlib
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from app.local_runtime.backup_crypto import encrypt_backup
from app.local_runtime.paired_rollback import PairedRollbackError, StoredSpoolRecord, publication
from app.local_runtime.paired_rollback.manifest import PairedInstaller, PairedPack
from app.local_runtime.paired_rollback.manifest_crypto import open_paired_manifest, seal_paired_manifest
from app.local_runtime.paths import WorkspacePathError, WorkspacePaths
from app.local_runtime.telemetry_contract import TelemetryBatch
from app.local_runtime.telemetry_ingest import ingest_batch
from app.local_runtime.workspace import open_workspace, write_workspace

_KEY = bytes(range(32))
_SET_ID = "00000000-0000-4000-8000-0000000000ab"
_SESSION_ID = "00000000-0000-4000-8000-0000000000cd"
_RECORD_NAME = f"{_SESSION_ID.encode().hex()}.1.json"
_INSTALLER = PairedInstaller("fixture-release", 1024, "1" * 64)
_PACK = PairedPack("active", "fixture-pack", 1, "fixture-key", 100, "a" * 64)


@unittest.skipUnless(sys.platform == "darwin", "requires macOS exclusive rename")
class PairedRollbackPublicationTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-publication-test-"))
        self.root = Path(temporary).resolve()
        self.paths = WorkspacePaths.from_root(self.root / "primary")
        self.sets = self.paths.root / "rollback-sets"
        self.destination = self.sets / _SET_ID
        self.record = StoredSpoolRecord(_SESSION_ID, 1, json.dumps({
            "version": 1,
            "session_id": _SESSION_ID,
            "records": [{"seq": 1, "kind": "start", "observed_at_ms": 500}],
        }).encode())
        self.pending = StoredSpoolRecord(_SESSION_ID, 2, json.dumps({
            "version": 1,
            "session_id": _SESSION_ID,
            "records": [{"seq": 2, "kind": "quit", "observed_at_ms": 501}],
        }).encode())
        with open_workspace(self.paths.root) as opened:
            self.principal = opened.principal
            self.schema = opened.schema_version
            with write_workspace(self.paths.database) as connection:
                ingest_batch(
                    connection, self.principal.organization_id, self.principal.installation_id,
                    TelemetryBatch.model_validate_json(self.record.payload),
                )
        self.lease = self.enterContext(self.paths.acquire_writer())
        self.source_spool = self.paths.root / "telemetry-spool"
        self.source_spool.mkdir(mode=0o700)
        self.spool_contents = {
            _RECORD_NAME: self.record.payload,
            f"{_SESSION_ID.encode().hex()}.2.json": self.pending.payload,
        }
        for name, payload in self.spool_contents.items():
            (self.source_spool / name).write_bytes(payload)

        self.sqlite = self.paths.database.read_bytes()
        archive = BytesIO()
        encrypt_backup(BytesIO(self.sqlite), archive, _KEY, len(self.sqlite))
        self.archive = archive.getvalue()
        self.evidence = {
            "writer_lease": self.lease, "set_id": _SET_ID, "expected_scope": self.principal,
            "verified_installer": _INSTALLER, "verified_workspace_schema": self.schema, "verified_packs": (_PACK,),
        }

    def publish(self, **overrides):
        options = self.evidence | {"spool_records": (self.record, self.pending)} | overrides
        archive = options.pop("archive", BytesIO(self.archive))
        return publication.publish_captured_rollback_set(self.paths, archive, _KEY, **options)

    def verify(self, **overrides):
        return publication.verify_published_rollback_set(self.paths, _KEY, **(self.evidence | overrides))

    def inspect(self, key=_KEY, set_id=_SET_ID):
        return publication._inspect_published_rollback_set(self.paths, key, writer_lease=self.lease, set_id=set_id)

    def assert_source_unchanged(self):
        self.assertEqual(self.paths.database.read_bytes(), self.sqlite)
        self.assertEqual({path.name: path.read_bytes() for path in self.source_spool.iterdir()}, self.spool_contents)

    def assert_rejected(self, code, operation, **overrides):
        with self.assertRaises(PairedRollbackError) as error:
            operation(**overrides)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(str(error.exception), code)

    def test_publishes_and_reverifies_exact_layout(self):
        receipt = self.publish()
        self.assertEqual(list(self.sets.iterdir()), [self.destination])
        self.assertEqual({path.name for path in self.destination.iterdir()}, {"archive.dnbackup", "manifest.sealed", "spool"})
        self.assertEqual((self.destination / "archive.dnbackup").read_bytes(), self.archive)
        spool = self.destination / "spool"
        self.assertEqual({path.name: path.read_bytes() for path in spool.iterdir()}, self.spool_contents)
        manifest = (self.destination / "manifest.sealed").read_bytes()
        self.assertEqual(receipt.set_id, _SET_ID)
        self.assertEqual(receipt.principal, self.principal)
        self.assertEqual(receipt.manifest_sha256, hashlib.sha256(manifest).hexdigest())
        self.assertEqual(self.verify(), receipt)
        self.assert_source_unchanged()

    def test_inspection_reads_authenticated_claims_without_staging_or_recovery(self):
        self.publish()
        sealed = (self.destination / "manifest.sealed").read_bytes()
        stage = self.sets / f".stage-{_SESSION_ID}"
        stage.mkdir(mode=0o700)
        (stage / "unfinished").write_bytes(b"partial")
        # A preview can describe the manifest before replay verifies the archive.
        archive = self.destination / "archive.dnbackup"
        archive.write_bytes(b"damaged")
        with patch.object(publication, "_stage_set", side_effect=AssertionError("unexpected stage")):
            evidence = self.inspect()
            self.assert_rejected("paired_manifest_invalid", self.inspect, key=b"x" * 32)
        self.assertEqual(evidence.manifest_sha256, hashlib.sha256(sealed).hexdigest())
        manifest = evidence.manifest
        self.assertEqual((manifest.set_id, manifest.version, manifest.scope), (_SET_ID, 1, self.principal))
        self.assertEqual((manifest.installer, manifest.sqlite.schema_version, manifest.packs),
                         (_INSTALLER, self.schema, (_PACK,)))
        self.assertEqual((self.destination / "manifest.sealed").read_bytes(), sealed)
        self.assertEqual(archive.read_bytes(), b"damaged")
        self.assertEqual({p.name: p.read_bytes() for p in (self.destination / "spool").iterdir()}, self.spool_contents)
        self.assertEqual(set(self.sets.iterdir()), {self.destination, stage})
        self.assertEqual((stage / "unfinished").read_bytes(), b"partial")
        self.assertFalse((self.paths.root / "paired-recoveries").exists())
        self.assert_source_unchanged()
        with self.assertRaises(PairedRollbackError):
            self.verify()

    def test_inspection_rejects_an_authenticated_manifest_under_another_uuid(self):
        self.publish()
        other = self.sets / _SESSION_ID
        self.destination.rename(other)
        self.assert_rejected("paired_rollback_scope_mismatch", self.inspect, set_id=_SESSION_ID)
        self.assertEqual(list(self.sets.iterdir()), [other])
        self.assertFalse((self.paths.root / "paired-recoveries").exists())

    def test_inspection_rejects_unsafe_manifest_and_set_paths(self):
        self.publish()
        manifest = self.destination / "manifest.sealed"
        manifest.chmod(0o644)
        self.assert_rejected("paired_rollback_publication_unsafe", self.inspect)
        manifest.chmod(0o600)
        outside_manifest = self.root / "outside.sealed"
        manifest.rename(outside_manifest)
        manifest.symlink_to(outside_manifest)
        with self.assertRaises(PairedRollbackError):
            self.inspect()
        self.assertEqual(manifest.readlink(), outside_manifest)
        outside_manifest.replace(manifest)
        outside_set = self.root / "outside-set"
        self.destination.rename(outside_set)
        self.destination.symlink_to(outside_set, target_is_directory=True)
        with self.assertRaises(PairedRollbackError):
            self.inspect()
        self.assertEqual(self.destination.readlink(), outside_set)
        self.assertFalse((self.paths.root / "paired-recoveries").exists())
        self.assert_source_unchanged()

    def test_empty_spool_requires_present_capture_and_published_directory(self):
        for path in self.source_spool.iterdir():
            path.unlink()
        self.spool_contents.clear()
        self.assert_rejected("paired_rollback_spool_missing", self.publish, spool_records=None)
        self.assertFalse(self.sets.exists())
        self.assertEqual(self.publish(spool_records=()), self.verify())
        spool = self.destination / "spool"
        self.assertEqual(list(spool.iterdir()), [])
        self.assert_source_unchanged()
        spool.rmdir()
        self.assert_rejected("paired_rollback_publication_inventory_mismatch", self.verify)

    def test_rejects_noncanonical_id_and_wrong_or_unlocked_lease(self):
        for set_id in (_SET_ID.upper(), "00000000-0000-1000-8000-0000000000ab", "../escape"):
            self.assert_rejected("paired_rollback_publication_invalid_id", self.publish, set_id=set_id)
        other = WorkspacePaths.from_root(self.root / "other")
        other.prepare()
        code = "paired_rollback_publication_lease_required"
        with other.acquire_writer() as wrong_lease:
            self.assert_rejected(code, self.publish, writer_lease=wrong_lease)
        with self.paths.writer_lock.open("r+b") as unlocked:
            self.assert_rejected(code, self.publish, writer_lease=unlocked)
            self.lease.close()
            self.assert_rejected(code, self.publish, writer_lease=unlocked)
        self.assertFalse(self.sets.exists())

    def test_duplicate_preserves_verified_set(self):
        receipt = self.publish()
        self.assert_rejected("paired_rollback_publication_exists", self.publish, spool_records=())
        self.assertEqual(self.verify(), receipt)
        self.assertEqual(list(self.sets.iterdir()), [self.destination])

    def test_reverification_reclaims_only_owned_unpublished_stage_directories(self):
        receipt = self.publish()
        abandoned = self.sets / f".stage-{_SET_ID}"
        abandoned.mkdir(mode=0o700)
        (abandoned / "archive.dnbackup").write_bytes(self.archive)
        unsafe = self.sets / f".stage-{_SESSION_ID}"
        unsafe.symlink_to(self.source_spool, target_is_directory=True)
        unknown = self.sets / ".stage-unknown"
        unknown.mkdir(mode=0o700)

        with self.paths.writer_lock.open("r+b") as unlocked:
            self.assert_rejected("paired_rollback_publication_lease_required", self.verify, writer_lease=unlocked)
        self.assertTrue(abandoned.is_dir())
        self.assertEqual(self.verify(), receipt)
        self.assertFalse(abandoned.exists())
        self.assertEqual(unsafe.readlink(), self.source_spool)
        self.assertTrue(unknown.is_dir())
        self.assert_source_unchanged()

    def test_reverification_rejects_set_directory_replaced_during_verification(self):
        self.publish()
        displaced = self.sets / "displaced"
        verify_set = publication._verify_set

        def verify_and_displace(*args, **kwargs):
            receipt = verify_set(*args, **kwargs)
            self.destination.rename(displaced)
            self.destination.mkdir(mode=0o700)
            return receipt

        with patch.object(publication, "_verify_set", side_effect=verify_and_displace):
            self.assert_rejected("paired_rollback_publication_unsafe", self.verify)
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assertEqual((displaced / "archive.dnbackup").read_bytes(), self.archive)
        self.assert_source_unchanged()

    def test_unsafe_set_or_parent_paths_are_preserved(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        self.sets.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(PairedRollbackError):
            self.publish()
        self.assertEqual(self.sets.readlink(), outside)
        self.assertEqual(list(outside.iterdir()), [])

        self.sets.unlink()
        self.sets.mkdir(mode=0o700)
        self.destination.symlink_to(outside, target_is_directory=True)
        self.assert_rejected("paired_rollback_publication_exists", self.publish)
        with self.assertRaises(PairedRollbackError):
            self.verify()
        self.assertEqual(self.destination.readlink(), outside)
        self.assertEqual(list(outside.iterdir()), [])

    def test_atomic_rename_refuses_a_destination_created_after_the_initial_check(self):
        rename = publication._rename_exclusive

        def conflict(directory_fd, stage, set_id):
            os.mkdir(set_id, mode=0o700, dir_fd=directory_fd)
            rename(directory_fd, stage, set_id)

        with patch.object(publication, "_rename_exclusive", side_effect=conflict):
            self.assert_rejected("paired_rollback_publication_exists", self.publish)
        self.assertEqual(list(self.sets.iterdir()), [self.destination])
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assert_rejected("paired_rollback_publication_inventory_mismatch", self.verify)

    def test_reverification_rejects_tampering_and_independent_evidence_mismatch(self):
        receipt = self.publish()
        self.assert_rejected("paired_rollback_installer_mismatch", self.verify,
                             verified_installer=replace(_INSTALLER, sha256="2" * 64))
        self.assert_rejected("paired_rollback_installer_mismatch", self.verify,
                             verified_workspace_schema=self.schema - 1)
        self.assert_rejected("paired_rollback_pack_mismatch", self.verify, verified_packs=())
        spool = self.destination / "spool"
        record = spool / _RECORD_NAME
        for path, code in (
            (self.destination / "archive.dnbackup", "backup_invalid"),
            (self.destination / "manifest.sealed", "paired_manifest_invalid"),
            (record, "paired_rollback_spool_mismatch"),
        ):
            with self.subTest(component=path.name):
                raw = path.read_bytes()
                path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
                self.assert_rejected(code, self.verify)
                path.write_bytes(raw)

        extra = spool / "extra.json"
        extra.write_bytes(self.record.payload)
        self.assert_rejected("paired_rollback_publication_inventory_mismatch", self.verify)
        extra.unlink()
        record.unlink()
        self.assert_rejected("paired_rollback_publication_inventory_mismatch", self.verify)
        record.symlink_to(self.source_spool / _RECORD_NAME)
        self.assert_rejected("paired_rollback_publication_unavailable", self.verify)
        record.unlink()
        record.write_bytes(self.record.payload)
        record.chmod(0o600)
        self.assertEqual(self.verify(), receipt)
        self.assert_source_unchanged()

    def test_reverification_checks_committed_receipts_after_byte_checks(self):
        self.publish()
        file = self.destination / "manifest.sealed"
        manifest = json.loads(open_paired_manifest(file.read_bytes(), _KEY))
        changed = self.record.payload.replace(b"500", b"499")
        (self.destination / "spool" / _RECORD_NAME).write_bytes(changed)
        manifest["spool"]["records"][0]["sha256"] = hashlib.sha256(changed).hexdigest()
        file.write_bytes(seal_paired_manifest(json.dumps(manifest).encode(), _KEY))
        self.assert_rejected("paired_rollback_receipt_conflict", self.verify)
        self.assert_source_unchanged()

    def test_archive_copy_stops_at_the_size_limit(self):
        with patch.object(publication, "_MAX_ARCHIVE_BYTES", len(self.archive) - 1):
            self.assert_rejected("backup_too_large", self.publish)
        self.assertEqual(list(self.sets.iterdir()), [])
        self.assert_source_unchanged()

    def test_failure_before_rename_leaves_no_final_set(self):
        def fail_before_rename(directory_fd, stage, set_id):
            self.assertFalse(self.destination.exists())
            self.assertEqual({entry.name for entry in (self.sets / stage).iterdir()},
                             {"archive.dnbackup", "manifest.sealed", "spool"})
            with self.assertRaises(WorkspacePathError):
                self.paths.acquire_writer()
            raise OSError(errno.EIO, str(self.root))

        with patch.object(publication, "_rename_exclusive", side_effect=fail_before_rename):
            self.assert_rejected("paired_rollback_publication_unavailable", self.publish)
        self.assertEqual(list(self.sets.iterdir()), [])
        self.assert_rejected("paired_rollback_publication_missing", self.verify)
        self.assert_source_unchanged()

    def test_result_lost_after_rename_can_be_reverified_with_a_new_lease(self):
        fsync = os.fsync

        def fail_parent_sync(fd):
            if self.destination.is_dir() and os.path.samestat(os.fstat(fd), self.sets.stat()):
                raise OSError(errno.EIO, str(self.root))
            fsync(fd)

        with patch.object(publication.os, "fsync", side_effect=fail_parent_sync):
            self.assert_rejected("paired_rollback_publication_unavailable", self.publish)
        self.lease.close()
        self.assertEqual(list(self.sets.iterdir()), [self.destination])
        with self.paths.acquire_writer() as lease:
            receipt = self.verify(writer_lease=lease)
        manifest = (self.destination / "manifest.sealed").read_bytes()
        self.assertEqual(receipt.manifest_sha256, hashlib.sha256(manifest).hexdigest())
        self.assert_source_unchanged()
