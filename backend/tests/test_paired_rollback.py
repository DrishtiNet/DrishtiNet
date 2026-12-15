"""
[INPUT]: Uses synthetic archive, manifest, prior release metadata, and a disposable SQLite workspace.
[OUTPUT]: Verifies capture and preflight binding, spool rejection, and private staging cleanup.
[POS]: Exercises both sides of the authenticated rollback manifest before native publication or replay.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import tempfile
import unittest
from dataclasses import asdict, replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from app.local_runtime.backup_crypto import encrypt_backup
from app.local_runtime.paired_rollback import (
    PairedRollbackError,
    StoredSpoolRecord,
    open_verified_rollback_snapshot,
    seal_captured_rollback_manifest,
)
from app.local_runtime.paired_rollback.manifest import PairedInstaller, PairedManifestError, PairedPack, decode_paired_manifest
from app.local_runtime.paired_rollback.manifest_crypto import PairedManifestCryptoError, open_paired_manifest, seal_paired_manifest
from app.local_runtime.paired_rollback.snapshot import PairedSnapshotError
from app.local_runtime.paths import WorkspacePaths
from app.local_runtime.telemetry_contract import TelemetryBatch
from app.local_runtime.telemetry_ingest import ingest_batch
from app.local_runtime.workspace import open_workspace, write_workspace

_KEY = bytes(range(32))
_SET_ID = "00000000-0000-4000-8000-000000000001"
_SESSION_ID = "00000000-0000-4000-8000-000000000002"
_INSTALLER = PairedInstaller("fixture-release", 1024, "1" * 64)


def _metadata(payload: bytes) -> dict[str, object]:
    return {"byte_count": len(payload), "sha256": sha256(payload).hexdigest()}


def _archive(sqlite: bytes) -> bytes:
    destination = BytesIO()
    encrypt_backup(BytesIO(sqlite), destination, _KEY, len(sqlite))
    return destination.getvalue()


class PairedRollbackTest(unittest.TestCase):
    def setUp(self):
        outer = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-rollback-test-"))
        root = Path(outer).resolve()
        self.staging = root / "staging"
        self.staging.mkdir(mode=0o700)
        self.primary = WorkspacePaths.from_root(root / "primary")
        with open_workspace(self.primary.root) as workspace:
            self.workspace = workspace
        self.snapshot_bytes = self.primary.database.read_bytes()
        self.archive = _archive(self.snapshot_bytes)
        self.record = StoredSpoolRecord(_SESSION_ID, 1, (
            f'{{"version":1,"session_id":"{_SESSION_ID}",'
            '"records":[{"seq":1,"kind":"start","observed_at_ms":500}]}'
        ).encode())
        self.manifest = {
            "version": 1,
            "set_id": _SET_ID,
            "scope": asdict(workspace.principal),
            "archive": _metadata(self.archive),
            "sqlite": {**_metadata(self.snapshot_bytes), "schema_version": workspace.schema_version},
            "installer": asdict(_INSTALLER),
            "spool": {"format_version": 1, "state": "pending", "records": [self.manifest_record(self.record)]},
            "packs": [],
        }

    @staticmethod
    def manifest_record(record):
        return {"session_id": record.session_id, "sequence": record.sequence, **_metadata(record.payload)}

    def seal(self):
        return seal_paired_manifest(json.dumps(self.manifest).encode(), _KEY)

    def capture(self, *, archive=None, **overrides):
        arguments = dict(
            set_id=_SET_ID,
            expected_scope=self.workspace.principal,
            verified_installer=_INSTALLER,
            verified_workspace_schema=self.workspace.schema_version,
            spool_records=(self.record,),
            verified_packs=(),
        )
        return seal_captured_rollback_manifest(
            archive if archive is not None else BytesIO(self.archive),
            self.staging,
            _KEY,
            **(arguments | overrides),
        )

    def verify(self, *, envelope=None, archive=None, **overrides):
        arguments = dict(
            expected_set_id=_SET_ID,
            expected_scope=self.workspace.principal,
            verified_installer=_INSTALLER,
            verified_workspace_schema=self.workspace.schema_version,
            spool_records=(self.record,),
            verified_packs=(),
        )
        return open_verified_rollback_snapshot(
            envelope if envelope is not None else self.seal(),
            archive if archive is not None else BytesIO(self.archive),
            self.staging,
            _KEY,
            **(arguments | overrides),
        )

    def assert_binding_rejected(self, code, **overrides):
        with self.assertRaises(PairedRollbackError) as error, self.verify(**overrides):
            self.fail("A mismatched rollback set was admitted")
        self.assertEqual(error.exception.code, code)
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_capture_round_trips_pending_and_empty_spools(self):
        pack = PairedPack("active", "fixture-pack", 1, "fixture-key", 100, "a" * 64)
        for state, records, packs in (("pending", (self.record,), (pack,)), ("empty", (), ())):
            with self.subTest(state=state):
                archive = BytesIO(self.archive)
                envelope = self.capture(archive=archive, spool_records=records, verified_packs=packs)
                self.assertEqual(archive.getvalue(), self.archive)
                self.assertEqual(list(self.staging.iterdir()), [])
                expected = self.manifest | {
                    "spool": {
                        "format_version": 1,
                        "state": state,
                        "records": [self.manifest_record(record) for record in records],
                    },
                    "packs": [asdict(pack) for pack in packs],
                }
                self.assertEqual(json.loads(open_paired_manifest(envelope, _KEY)), expected)
                with self.verify(envelope=envelope, spool_records=records, verified_packs=packs) as result:
                    self.assertEqual(result.snapshot.database.read_bytes(), self.snapshot_bytes)
                    self.assertEqual(result.spool_records, records)
                self.assertEqual(list(self.staging.iterdir()), [])
                self.assertEqual(self.primary.database.read_bytes(), self.snapshot_bytes)

    def test_capture_rejects_missing_spool_before_reading_archive(self):
        archive = BytesIO(self.archive)
        with self.assertRaises(PairedRollbackError) as error:
            self.capture(archive=archive, spool_records=None)
        self.assertEqual(error.exception.code, "paired_rollback_spool_missing")
        self.assertEqual(archive.tell(), 0)
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_capture_rejects_malformed_or_unordered_spool_records(self):
        earlier = StoredSpoolRecord(_SET_ID, 1, self.record.payload.replace(_SESSION_ID.encode(), _SET_ID.encode()))
        oversized = replace(self.record, payload=self.record.payload.ljust(8 * 1024 + 1, b" "))
        for name, records in (
            ("invalid JSON", (replace(self.record, payload=b"{"),)),
            ("invalid sequence type", (replace(self.record, sequence=True),)),
            ("payload identity mismatch", (replace(self.record, sequence=2),)),
            ("oversized record", (oversized,)),
            ("duplicate identity", (self.record, self.record)),
            ("out of order", (self.record, earlier)),
        ):
            with self.subTest(case=name):
                archive = BytesIO(self.archive)
                with self.assertRaises(PairedRollbackError) as error:
                    self.capture(archive=archive, spool_records=records)
                self.assertEqual(error.exception.code, "paired_rollback_spool_invalid")
                self.assertEqual(archive.tell(), 0)
                self.assertEqual(list(self.staging.iterdir()), [])

    def test_capture_rejects_scope_and_schema_mismatches_and_removes_stage(self):
        foreign = replace(self.workspace.principal, installation_id=_SET_ID)
        for code, overrides in (
            ("paired_rollback_scope_mismatch", {"expected_scope": foreign}),
            ("paired_rollback_installer_mismatch", {"verified_workspace_schema": self.workspace.schema_version - 1}),
        ):
            with self.subTest(code=code):
                with self.assertRaises(PairedRollbackError) as error:
                    self.capture(**overrides)
                self.assertEqual(error.exception.code, code)
                self.assertEqual(list(self.staging.iterdir()), [])
                self.assertEqual(self.primary.database.read_bytes(), self.snapshot_bytes)

    def test_accepts_exact_bytes_and_cleans_private_stage(self):
        envelope = self.seal()
        with self.verify(envelope=envelope) as result:
            database = result.snapshot.database
            self.assertEqual(database.read_bytes(), self.snapshot_bytes)
            self.assertEqual(result.manifest_sha256, sha256(envelope).hexdigest())
            self.assertEqual(result.spool_records, (self.record,))
        self.assertFalse(database.exists())
        self.assertEqual(list(self.staging.iterdir()), [])
        self.assertEqual(self.primary.database.read_bytes(), self.snapshot_bytes)

    def test_rejects_an_authentic_archive_at_another_backup_point(self):
        with open_workspace(self.primary.root), write_workspace(self.primary.database) as connection:
            connection.execute("UPDATE organizations SET name = 'Later primary'")
        later_bytes = self.primary.database.read_bytes()
        self.assertNotEqual(later_bytes, self.snapshot_bytes)
        self.assert_binding_rejected("paired_rollback_snapshot_mismatch", archive=BytesIO(_archive(later_bytes)))
        self.assertEqual(self.primary.database.read_bytes(), later_bytes)

    def test_rejects_missing_spool_and_prior_release_mismatch_before_reading_archive(self):
        self.manifest["spool"] = {"format_version": 1, "state": "empty", "records": []}
        unread = BytesIO(self.archive)
        self.assert_binding_rejected("paired_rollback_spool_missing", archive=unread, spool_records=None)
        self.assert_binding_rejected(
            "paired_rollback_installer_mismatch", archive=unread,
            verified_installer=PairedInstaller("other-release", _INSTALLER.byte_count, _INSTALLER.sha256),
        )
        self.assert_binding_rejected(
            "paired_rollback_installer_mismatch", archive=unread,
            verified_workspace_schema=self.workspace.schema_version - 1,
        )
        self.assertEqual(unread.tell(), 0)
        with self.verify(spool_records=()) as result:
            self.assertEqual(result.spool_records, ())

    def test_rejects_substituted_or_ambiguous_spool_bytes(self):
        different = StoredSpoolRecord(_SESSION_ID, 1, self.record.payload.replace(b"500", b"501"))
        self.assert_binding_rejected("paired_rollback_spool_mismatch", spool_records=(different,))
        duplicate_key = StoredSpoolRecord(_SESSION_ID, 1, self.record.payload.replace(b'"seq":1', b'"seq":2,"seq":1'))
        self.manifest["spool"]["records"] = [self.manifest_record(duplicate_key)]
        self.assert_binding_rejected("paired_rollback_spool_invalid", spool_records=(duplicate_key,))

    def test_binds_rollback_set_and_independently_verified_pack_identity(self):
        pack = PairedPack("active", "fixture-pack", 1, "fixture-key", 100, "a" * 64)
        self.manifest["packs"] = [asdict(pack)]
        unread = BytesIO(self.archive)
        self.assert_binding_rejected("paired_rollback_scope_mismatch", archive=unread, expected_set_id=_SESSION_ID)
        self.assert_binding_rejected("paired_rollback_pack_mismatch", archive=unread)
        different = PairedPack(pack.role, pack.pack_id, pack.revision, pack.signing_key_id, pack.byte_count, "b" * 64)
        self.assert_binding_rejected("paired_rollback_pack_mismatch", archive=unread, verified_packs=(different,))
        self.assertEqual(unread.tell(), 0)
        with self.verify(verified_packs=(pack,)) as result:
            self.assertEqual(result.manifest.packs, (pack,))

    def test_checks_existing_receipts_before_replay(self):
        principal = self.workspace.principal
        with open_workspace(self.primary.root), write_workspace(self.primary.database) as connection:
            ingest_batch(
                connection, principal.organization_id, principal.installation_id,
                TelemetryBatch.model_validate_json(self.record.payload),
            )
        committed = self.primary.database.read_bytes()
        self.archive = _archive(committed)
        self.manifest["archive"] = _metadata(self.archive)
        self.manifest["sqlite"].update(_metadata(committed))
        with self.verify() as result:
            self.assertEqual(result.snapshot.database.read_bytes(), committed)
        envelope = self.capture()
        with self.verify(envelope=envelope) as result:
            self.assertEqual(result.spool_records, (self.record,))

        different = StoredSpoolRecord(_SESSION_ID, 1, self.record.payload.replace(b"500", b"501"))
        self.manifest["spool"]["records"] = [self.manifest_record(different)]
        self.assert_binding_rejected("paired_rollback_receipt_conflict", spool_records=(different,))
        with self.assertRaises(PairedRollbackError) as error:
            self.capture(spool_records=(different,))
        self.assertEqual(error.exception.code, "paired_rollback_receipt_conflict")
        self.assertEqual(list(self.staging.iterdir()), [])
        self.assertEqual(self.primary.database.read_bytes(), committed)

    def test_checks_queued_session_transitions_before_replay(self):
        def queued(sequence, kind, observed_at_ms):
            record = {"seq": sequence, "kind": kind, "observed_at_ms": observed_at_ms}
            if kind == "sample":
                record.update(rx_bytes=10, tx_bytes=10, rx_packets=1, tx_packets=1)
            batch = {"version": 1, "session_id": _SESSION_ID, "records": [record]}
            return StoredSpoolRecord(_SESSION_ID, sequence, json.dumps(batch).encode())

        with self.verify() as result:
            self.assertEqual(result.spool_records, (self.record,))
        good = (self.record, queued(2, "sample", 501), queued(3, "quit", 502))
        self.manifest["spool"]["records"] = [self.manifest_record(r) for r in good]
        with self.verify(spool_records=good) as result:
            self.assertEqual(result.snapshot.database.read_bytes(), self.snapshot_bytes)
        for rejected in (
            (queued(1, "sample", 500),),
            (self.record, queued(3, "sample", 501)),
            (self.record, queued(2, "sample", 499)),
            (self.record, queued(2, "quit", 501), queued(3, "sample", 502)),
        ):
            self.manifest["spool"]["records"] = [self.manifest_record(r) for r in rejected]
            self.assert_binding_rejected("paired_rollback_replay_conflict", spool_records=rejected)

    def test_rejects_modified_envelopes_before_staging_and_cleans_rejected_archive(self):
        envelope = self.seal()
        for broken in (envelope + b"x", envelope[:-1], envelope[:-1] + bytes([envelope[-1] ^ 1])):
            with self.assertRaises(PairedManifestCryptoError) as error, self.verify(envelope=broken):
                self.fail("A modified manifest was admitted")
            self.assertEqual(error.exception.code, "paired_manifest_invalid")
            self.assertEqual(list(self.staging.iterdir()), [])

        broken_archive = self.archive[:-1] + bytes([self.archive[-1] ^ 1])
        with self.assertRaises(PairedSnapshotError) as error, self.verify(archive=BytesIO(broken_archive)):
            self.fail("A modified archive was admitted")
        self.assertEqual(error.exception.code, "backup_invalid")
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_manifest_preserves_raw_bytes_and_rejects_inconsistent_sizes_and_schema(self):
        raw = json.dumps(self.manifest, indent=2).encode() + b"\n"
        self.assertEqual(open_paired_manifest(seal_paired_manifest(raw, _KEY), _KEY), raw)
        invalid = raw.replace(b'"format_version": 1', b'"format_version": 1, "format_version": 1')
        with self.assertRaises(PairedManifestError) as error:
            decode_paired_manifest(invalid)
        self.assertEqual(error.exception.code, "paired_manifest_duplicate_key")

        self.manifest["archive"]["byte_count"] += 1
        with self.assertRaises(PairedManifestError) as error:
            decode_paired_manifest(json.dumps(self.manifest).encode())
        self.assertEqual(error.exception.code, "paired_manifest_invalid_payload")
        self.manifest["archive"]["byte_count"] -= 1
        self.manifest["sqlite"]["schema_version"] = 1
        with self.assertRaises(PairedManifestError) as error:
            decode_paired_manifest(json.dumps(self.manifest).encode())
        self.assertEqual(error.exception.code, "paired_manifest_invalid_payload")


if __name__ == "__main__":
    unittest.main()
