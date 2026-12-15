"""
[INPUT]: Uses a disposable SQLite workspace, stopped spool files, and L16 signed pack fixtures.
[OUTPUT]: Exercises V1 compatibility, V2 pointer history and bounds, leased source rejection, and staging cleanup.
[POS]: Connects the real encrypted backup and macOS publisher through a fixture stopped-spool reader.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sys
import tempfile
import unittest
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from app.local_runtime import intel_pack_service
from app.local_runtime.intel_pack_store import IntelPackStore
from app.local_runtime.paired_rollback import PairedRollbackError, StoredSpoolRecord, capture, publication
from app.local_runtime.paired_rollback.manifest import PairedInstaller, PairedManifestError, PairedPack, decode_paired_manifest
from app.local_runtime.paired_rollback.manifest_crypto import open_paired_manifest
from app.local_runtime.paired_rollback.snapshot import open_paired_snapshot
from app.local_runtime.paths import WorkspacePathError, WorkspacePaths
from app.local_runtime.telemetry_contract import TelemetryBatch
from app.local_runtime.telemetry_ingest import ingest_batch
from app.local_runtime.workspace import open_workspace, read_workspace, write_workspace
from intel_pack_fixtures import FIXED_NOW, PACK_ID, SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY, rollback_packs

_KEY = bytes(range(32))
_SET_ID = "00000000-0000-4000-8000-0000000000ab"
_SESSION_ID = "00000000-0000-4000-8000-0000000000cd"
_INSTALLER = PairedInstaller("fixture-release", 1024, "1" * 64)
_PACKS = (PairedPack("active", "fixture-pack", 1, "fixture-key", 100, "a" * 64),)
_PACK_ROOTS = {SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY}


def _record(sequence: int, kind: str) -> StoredSpoolRecord:
    return StoredSpoolRecord(_SESSION_ID, sequence, json.dumps({
        "version": 1,
        "session_id": _SESSION_ID,
        "records": [{"seq": sequence, "kind": kind, "observed_at_ms": 500 + sequence}],
    }).encode())


def _spool_contents(directory: Path) -> dict[str, bytes]:
    return {file.name: file.read_bytes() for file in directory.iterdir()}


@unittest.skipUnless(sys.platform == "darwin", "requires macOS exclusive rename")
class PairedRollbackCaptureTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-capture-test-"))
        self.paths = WorkspacePaths.from_root(Path(temporary).resolve() / "primary")
        self.staging = self.paths.root / "backup-staging"
        self.sets = self.paths.root / "rollback-sets"
        self.destination = self.sets / _SET_ID
        self.committed = _record(1, "start")
        self.pending = _record(2, "quit")
        with open_workspace(self.paths.root) as opened:
            self.workspace = opened
            with write_workspace(self.paths.database) as connection:
                ingest_batch(
                    connection, opened.principal.organization_id, opened.principal.installation_id,
                    TelemetryBatch.model_validate_json(self.committed.payload),
                )
        self.source_database = self.paths.database.read_bytes()
        self.spool = self.paths.root / f"telemetry-spool-{self.workspace.principal.installation_id}"
        self.spool.mkdir(mode=0o700)
        self.pack_directory = self.paths.workspace_dir / "intel-packs"

    def activate_pack_pair(self, *, rollback=False):
        prior, active = rollback_packs()
        with (
            self.paths.acquire_writer(),
            patch.object(intel_pack_service, "_trusted_keys", return_value=_PACK_ROOTS),
            patch.object(intel_pack_service, "datetime") as clock,
        ):
            clock.now.return_value = FIXED_NOW
            store = IntelPackStore(self.paths, intel_pack_service._identity)
            store.activate(prior)
            store.activate(active)
            if rollback:
                store.rollback()
        if rollback:
            return (PairedPack("active", PACK_ID, 1, SYNTHETIC_KEY_ID, len(prior), sha256(prior).hexdigest()),)
        return (
            PairedPack("active", PACK_ID, 2, SYNTHETIC_KEY_ID, len(active), sha256(active).hexdigest()),
            PairedPack("prior", PACK_ID, 1, SYNTHETIC_KEY_ID, len(prior), sha256(prior).hexdigest()),
        )

    def read_stopped_spool(self):
        with self.assertRaises(WorkspacePathError) as error, self.paths.acquire_writer():
            self.fail("Capture did not hold the workspace writer lease")
        self.assertEqual(error.exception.code, "workspace_in_use")
        try:
            files = sorted(self.spool.iterdir())
        except FileNotFoundError:
            return None
        return tuple(
            StoredSpoolRecord(_SESSION_ID, int(file.name.split(".")[1]), file.read_bytes())
            for file in files
        )

    def capture(self, **overrides):
        arguments = dict(
            set_id=_SET_ID, expected_scope=self.workspace.principal, verified_installer=_INSTALLER,
            verified_workspace_schema=self.workspace.schema_version,
            verified_packs=_PACKS, capture_stopped_spool=self.read_stopped_spool,
        )
        return capture._capture_workspace_rollback_set(self.paths, _KEY, **(arguments | overrides))

    def manifest_payload(self):
        envelope = (self.destination / "manifest.sealed").read_bytes()
        return json.loads(open_paired_manifest(envelope, _KEY))

    def verify(self, packs=_PACKS):
        with self.paths.acquire_writer() as writer_lease:
            return publication.verify_published_rollback_set(
                self.paths, _KEY, writer_lease=writer_lease, set_id=_SET_ID,
                expected_scope=self.workspace.principal, verified_installer=_INSTALLER,
                verified_workspace_schema=self.workspace.schema_version, verified_packs=packs,
            )

    def assert_rejected(self, code, **overrides):
        with self.assertRaises(PairedRollbackError) as error:
            self.capture(**overrides)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(str(error.exception), code)

    def assert_failed_capture_cleaned(self):
        self.assertEqual(list(self.staging.iterdir()), [])
        if self.sets.exists():
            self.assertEqual(list(self.sets.iterdir()), [])
        with self.paths.acquire_writer():
            self.assertEqual(self.paths.database.read_bytes(), self.source_database)

    def test_captures_committed_sqlite_and_pending_spool_under_writer_lease(self):
        expected_spool = {}
        for record in (self.committed, self.pending):
            name = f"{record.session_id.encode().hex()}.{record.sequence}.json"
            source = self.spool / name
            source.write_bytes(record.payload)
            source.chmod(0o600)
            expected_spool[name] = record.payload

        identity = self.capture()
        self.assertEqual(identity, self.verify())
        self.assertEqual(identity.principal, self.workspace.principal)
        self.assertEqual(_spool_contents(self.destination / "spool"), expected_spool)
        self.assertEqual(_spool_contents(self.spool), expected_spool)
        with (self.destination / "archive.dnbackup").open("rb") as archive:
            with open_paired_snapshot(archive, self.staging, _KEY) as snapshot:
                with read_workspace(snapshot.database) as connection:
                    receipts = connection.execute("SELECT seq FROM telemetry_receipts ORDER BY seq").fetchall()
                self.assertEqual([row[0] for row in receipts], [self.committed.sequence])
        self.assertEqual(self.paths.database.read_bytes(), self.source_database)
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_captures_present_empty_spool(self):
        self.assertEqual(self.capture(), self.verify())
        self.assertEqual(_spool_contents(self.destination / "spool"), {})
        self.assertEqual(_spool_contents(self.spool), {})

    def test_captures_exact_signed_pack_roles_under_writer_lease(self):
        packs = self.activate_pack_pair()
        original = _spool_contents(self.pack_directory)
        identity = self.capture(verified_packs=packs[::-1], pack_roots=_PACK_ROOTS)
        self.assertEqual(identity, self.verify(packs))
        payload = self.manifest_payload()
        self.assertEqual(payload["version"], 1)
        self.assertNotIn("pack_highest_revision", payload)
        self.assertIsNone(decode_paired_manifest(json.dumps(payload).encode()).pack_highest_revision)
        self.assertEqual(_spool_contents(self.pack_directory), original)
        self.assertEqual(self.paths.database.read_bytes(), self.source_database)

    def test_v2_captures_pointer_history_after_rollback(self):
        packs = self.activate_pack_pair(rollback=True)
        identity = self.capture(verified_packs=packs, pack_roots=_PACK_ROOTS, manifest_version=2)
        self.assertEqual(identity, self.verify(packs))
        payload = self.manifest_payload()
        self.assertEqual(payload["version"], 2)
        self.assertEqual(payload["packs"], [asdict(packs[0])])
        self.assertEqual(payload["pack_highest_revision"], 2)

    def test_v2_bounds_and_role_consistency(self):
        active, prior = self.activate_pack_pair()
        self.capture(verified_packs=(active, prior), pack_roots=_PACK_ROOTS, manifest_version=2)
        payload = self.manifest_payload()
        self.assertEqual(payload["pack_highest_revision"], active.revision)
        active_only = [asdict(active)]
        for roles, highest in (
            (active_only, None), (active_only, 0), (active_only, 1), (active_only, 1 << 63),
            (active_only, True), (active_only, 2.0), (active_only, "2"),
            ([], 2), ([asdict(prior)], 2), (payload["packs"], 3),
        ):
            with self.subTest(roles=roles, highest=highest), self.assertRaises(PairedManifestError):
                decode_paired_manifest(json.dumps(payload | {"packs": roles, "pack_highest_revision": highest}).encode())
        upper = (1 << 63) - 1
        raw = json.dumps(payload | {"packs": active_only, "pack_highest_revision": upper}).encode()
        self.assertEqual(decode_paired_manifest(raw).pack_highest_revision, upper)
        with self.assertRaises(PairedManifestError):
            decode_paired_manifest(json.dumps(payload | {"version": 1}).encode())
        del payload["pack_highest_revision"]
        with self.assertRaises(PairedManifestError):
            decode_paired_manifest(json.dumps(payload).encode())

    def test_v2_absence_requires_a_leased_store_read(self):
        self.assert_rejected("paired_rollback_pack_roots_required", verified_packs=(), manifest_version=2)
        identity = self.capture(verified_packs=(), pack_roots={}, manifest_version=2)
        self.assertEqual(identity, self.verify(()))
        payload = self.manifest_payload()
        self.assertEqual(payload["version"], 2)
        self.assertEqual(payload["packs"], [])
        self.assertIsNone(payload["pack_highest_revision"])
        self.assertFalse(self.pack_directory.exists())

    def test_verifies_pack_absence_under_writer_lease(self):
        with patch.object(capture, "capture_pack_snapshot", wraps=capture.capture_pack_snapshot) as evidence:
            identity = self.capture(verified_packs=(), pack_roots={})
        evidence.assert_called_once()
        self.assertEqual(identity, self.verify(()))
        self.assertFalse(self.pack_directory.exists())

    def test_rejects_stale_omitted_or_untrusted_pack_roles_before_export(self):
        active, prior = self.activate_pack_pair()
        original_packs = _spool_contents(self.pack_directory)
        source_record = self.spool / f"{_SESSION_ID.encode().hex()}.{self.pending.sequence}.json"
        source_record.write_bytes(self.pending.payload)
        for packs, roots, code in (
            ((active, replace(prior, sha256="0" * 64)), _PACK_ROOTS, "paired_rollback_pack_mismatch"),
            ((active,), _PACK_ROOTS, "paired_rollback_pack_mismatch"),
            ((active, prior), {SYNTHETIC_KEY_ID: bytes(32)}, "intel_pack_verification_failed"),
        ):
            with self.subTest(packs=packs, code=code):
                with (
                    patch.object(capture, "export_encrypted_backup") as export,
                    patch.object(self, "read_stopped_spool") as spool,
                ):
                    self.assert_rejected(code, verified_packs=packs, pack_roots=roots)
                export.assert_not_called()
                spool.assert_not_called()
                self.assertFalse(self.staging.exists())
                self.assertFalse(self.sets.exists())
                self.assertEqual(self.paths.database.read_bytes(), self.source_database)
                self.assertEqual(_spool_contents(self.pack_directory), original_packs)
                self.assertEqual(_spool_contents(self.spool), {source_record.name: self.pending.payload})

    def test_writer_contention_blocks_source_validation(self):
        with self.paths.acquire_writer(), patch.object(capture, "validate_recovery") as validate:
            self.assert_rejected("workspace_in_use")
        validate.assert_not_called()
        self.assertFalse(self.staging.exists())
        self.assertFalse(self.sets.exists())

    def test_missing_spool_blocks_publication(self):
        self.spool.rmdir()
        self.assert_rejected("paired_rollback_spool_missing")
        self.assertFalse(self.spool.exists())
        self.assert_failed_capture_cleaned()

    def test_scope_mismatch_stops_before_export(self):
        foreign = replace(self.workspace.principal, installation_id=_SET_ID)
        self.assert_rejected("paired_rollback_scope_mismatch", expected_scope=foreign)
        self.assertFalse(self.staging.exists())
        with self.paths.acquire_writer():
            self.assertEqual(self.paths.database.read_bytes(), self.source_database)

    def test_missing_database_is_never_created(self):
        self.paths.database.unlink()
        self.assert_rejected("paired_rollback_capture_workspace_missing")
        self.assertFalse(self.paths.database.exists())
        self.assertFalse(self.staging.exists())

    def test_incompatible_prior_schema_stops_before_export_or_spool_read(self):
        with patch.object(capture, "export_encrypted_backup") as export:
            self.assert_rejected(
                "paired_rollback_installer_mismatch",
                verified_workspace_schema=self.workspace.schema_version - 1,
            )
        export.assert_not_called()
        self.assertFalse(self.staging.exists())
        self.assertFalse(self.sets.exists())

    def test_spool_reader_failure_is_redacted_and_cleans_archive_stage(self):
        def failed_reader():
            raise RuntimeError("private fixture spool failure")

        self.assert_rejected("paired_rollback_spool_unavailable", capture_stopped_spool=failed_reader)
        self.assert_failed_capture_cleaned()

    def test_publication_failure_cleans_both_stages(self):
        with patch.object(publication, "_rename_exclusive", side_effect=OSError("private fixture path")):
            self.assert_rejected("paired_rollback_publication_unavailable")
        self.assert_failed_capture_cleaned()
        self.assertEqual(_spool_contents(self.spool), {})

    def test_existing_set_is_reverified_separately(self):
        identity = self.capture()
        self.assert_rejected("paired_rollback_publication_exists")
        self.assertEqual(self.verify(), identity)
        self.assertEqual(list(self.staging.iterdir()), [])
