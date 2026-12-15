"""
[INPUT]: Uses binary streams, fixture keys, and disposable legacy and versioned SQLite workspaces.
[OUTPUT]: Verifies archive framing, separate-copy import, and staging cleanup.
[POS]: Exercises Python maintenance operations. Keychain access belongs in macOS bundle qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3
import stat
import sys
import tempfile
import unittest
from contextlib import closing
from io import BytesIO
from pathlib import Path
from struct import Struct
from unittest.mock import patch
from uuid import UUID

from test_l05_workspace import _NOW, _ORGANIZATION, _evidence, _identity_counts, _insert, _legacy_database, _read
from test_l11_telemetry import _batch, _record

_KEY = bytes(range(32))
_WRONG_KEY = bytes(reversed(_KEY))
_PLAINTEXT = b"Synthetic backup payload\x00\xff" * 4096
_HEADER = Struct(">8s12sQ")
_TAG_BYTES = 16


def _encrypt(backup_crypto, plaintext):
    destination = BytesIO()
    backup_crypto.encrypt_backup(BytesIO(plaintext), destination, _KEY, len(plaintext))
    return destination.getvalue()


def _flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def _workspace_rows(database):
    with _read(database) as connection:
        telemetry = tuple(
            connection.execute(f"SELECT * FROM {table} ORDER BY {order}").fetchall()
            for table, order in (
                ("telemetry_sessions", "organization_id, sensor_id, session_id"),
                ("telemetry_receipts", "organization_id, sensor_id, session_id, seq"),
                ("telemetry_windows", "organization_id, sensor_id, session_id, seq"),
            )
        )
        return _evidence(connection), telemetry


class BackupCryptoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.local_runtime import backup_crypto

        cls.crypto = backup_crypto

    def test_round_trip_encrypts_the_same_plaintext_differently(self):
        first = _encrypt(self.crypto, _PLAINTEXT)
        second = _encrypt(self.crypto, _PLAINTEXT)
        self.assertNotEqual(first[_HEADER.size:-_TAG_BYTES], second[_HEADER.size:-_TAG_BYTES])
        for encrypted in (first, second):
            destination = BytesIO()
            self.crypto.decrypt_backup(BytesIO(encrypted), destination, _KEY)
            self.assertEqual(destination.getvalue(), _PLAINTEXT)

    def test_rejects_wrong_key_corruption_and_invalid_framing(self):
        encrypted = _encrypt(self.crypto, _PLAINTEXT)
        magic, _, _ = _HEADER.unpack_from(encrypted)
        body_offset = _HEADER.size + len(_PLAINTEXT) // 2
        for label, candidate, key in (
            ("wrong key", encrypted, _WRONG_KEY),
            ("edited magic", _flip(encrypted, 0), _KEY),
            ("edited header nonce", _flip(encrypted, len(magic)), _KEY),
            ("edited body", _flip(encrypted, body_offset), _KEY),
            ("edited tag", _flip(encrypted, len(encrypted) - 1), _KEY),
            ("truncated header", encrypted[:_HEADER.size - 1], _KEY),
            ("truncated body", encrypted[:body_offset], _KEY),
            ("truncated tag", encrypted[:-1], _KEY),
            ("trailing bytes", encrypted + b"extra", _KEY),
        ):
            with self.subTest(label=label):
                with self.assertRaises(self.crypto.BackupCryptoError) as rejected:
                    self.crypto.decrypt_backup(BytesIO(candidate), BytesIO(), key)
                self.assertEqual(rejected.exception.code, "backup_invalid")

    def test_rejects_oversized_declared_length_before_reading_body(self):
        encrypted = _encrypt(self.crypto, _PLAINTEXT)
        magic, nonce, _ = _HEADER.unpack_from(encrypted)
        header = _HEADER.pack(magic, nonce, 2 * 1024**3 + 1)
        source = BytesIO(header + encrypted[_HEADER.size:])
        destination = BytesIO()
        with self.assertRaises(self.crypto.BackupCryptoError) as rejected:
            self.crypto.decrypt_backup(source, destination, _KEY)
        self.assertEqual(rejected.exception.code, "backup_too_large")
        self.assertEqual(source.tell(), _HEADER.size)
        self.assertEqual(destination.getvalue(), b"")


class BackupArchiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.local_runtime import backup_archive, backup_crypto, paths, workspace
        from app.local_runtime.telemetry_contract import TelemetryBatch
        from app.local_runtime.telemetry_ingest import ingest_batch

        cls.archive = backup_archive
        cls.crypto = backup_crypto
        cls.paths = paths
        cls.workspace = workspace
        cls.batch = TelemetryBatch.model_validate(_batch(_record(1, "start"), _record(2, "sample")))
        cls.ingest_batch = staticmethod(ingest_batch)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="drishtinet-l12-backup-")
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name).resolve()
        self.live = self.paths.WorkspacePaths.from_root(directory / "live")
        self.recovered = self.paths.WorkspacePaths.from_root(directory / "recovered")
        self.staging = directory / "staging"
        self.staging.mkdir(mode=0o700)
        self.destination = directory / "workspace.dnbackup"

        legacy = directory / "fixture.sqlite3"
        _legacy_database(legacy)
        self.opened = self.workspace.import_legacy(legacy, self.live.root)
        principal = self.opened.principal
        with self.workspace.open_workspace(self.live.root):
            with self.workspace.write_workspace(self.live.database) as connection:
                self.ingest_batch(connection, principal.organization_id, principal.installation_id, self.batch)

    def assert_staging_cleaned(self):
        self.assertEqual(stat.S_IMODE(self.staging.stat().st_mode), 0o700)
        self.assertEqual(list(self.staging.iterdir()), [])

    def export_backup(self):
        with self.workspace.open_workspace(self.live.root), self.destination.open("xb") as destination:
            self.archive.export_encrypted_backup(self.live.database, self.staging, destination, _KEY)
        self.assert_staging_cleaned()

    def test_encrypted_workspace_round_trip_preserves_scoped_evidence_and_telemetry(self):
        expected = _workspace_rows(self.live.database)
        evidence, telemetry = expected
        self.assertEqual(tuple(map(len, evidence)), (1, 1, 1))
        self.assertEqual(tuple(map(len, telemetry)), (1, 2, 1))
        self.assertEqual(self.opened.schema_version, 22)

        self.export_backup()
        encrypted = self.destination.read_bytes()
        self.assertNotIn(b"SQLite format 3\x00", encrypted)
        with self.destination.open("rb") as source:
            revision = self.archive.recover_encrypted_backup(source, self.staging, self.recovered.root, _KEY)

        self.assertEqual(revision, 22)
        self.assertTrue(self.recovered.database.is_file())
        with self.workspace.open_workspace(self.recovered.root) as recovered:
            self.assertEqual(recovered, self.opened)
            self.assertEqual(_workspace_rows(self.recovered.database), expected)
        self.assertEqual(self.destination.read_bytes(), encrypted)
        self.assert_staging_cleaned()

    def test_failed_authentication_never_starts_publication_and_cleans_staging(self):
        self.export_backup()
        encrypted = self.destination.read_bytes()
        live_before = self.live.database.read_bytes()
        for label, candidate, key in (
            ("wrong key", encrypted, _WRONG_KEY),
            ("edited tag", _flip(encrypted, len(encrypted) - 1), _KEY),
        ):
            with self.subTest(label=label), patch.object(self.archive, "restore_backup") as restore:
                with self.assertRaises(self.crypto.BackupCryptoError) as rejected:
                    self.archive.recover_encrypted_backup(BytesIO(candidate), self.staging, self.recovered.root, key)
                self.assertEqual(rejected.exception.code, "backup_invalid")
                restore.assert_not_called()
                self.assertFalse(self.recovered.database.exists())
                self.assertEqual(self.live.database.read_bytes(), live_before)
                self.assert_staging_cleaned()

    def test_recovery_preserves_an_existing_destination_and_cleans_staging(self):
        self.export_backup()
        with self.workspace.open_workspace(self.recovered.root) as existing:
            self.assertNotEqual(existing.principal, self.opened.principal)
        before = self.recovered.database.read_bytes()

        with self.destination.open("rb") as source:
            with self.assertRaises(self.workspace.WorkspaceError) as rejected:
                self.archive.recover_encrypted_backup(source, self.staging, self.recovered.root, _KEY)

        self.assertEqual(rejected.exception.code, "workspace_already_exists")
        self.assertEqual(self.recovered.database.read_bytes(), before)
        self.assert_staging_cleaned()

    @unittest.skipUnless(sys.platform == "darwin", "Uses Darwin exclusive directory rename")
    def test_legacy_export_publishes_only_a_complete_private_copy(self):
        from app.local_runtime import backup_command, recovery_open

        root = self.live.root
        selection = root / "workspace-selection"
        selection.write_bytes(b"1 primary\n")
        selection.chmod(0o600)
        primary_before = self.live.database.read_bytes()
        source = root.parent / "selected.sqlite3"
        _legacy_database(source)
        with closing(sqlite3.connect(source)) as connection, connection:
            connection.execute("PRAGMA foreign_keys = ON")
            _insert(connection, "assets", id="fixture-target", org_id=_ORGANIZATION,
                    kind="database", asset_type="server", cvss=0, criticality=1, dollar_value=0, business_value=0,
                    status="active", is_crown_jewel=False, is_internet_exposed=False, internet_facing=False,
                    risk_score=0, blast_radius_count=0, created_at=_NOW, updated_at=_NOW)
            _insert(connection, "connections", id="fixture-link", org_id=_ORGANIZATION,
                    from_asset_id="fixture-asset", to_asset_id="fixture-target", weight=1)
        before = source.read_bytes()
        modified = source.stat().st_mtime_ns
        recoveries = root / "recoveries"

        def run(raw, length=None):
            receipt = BytesIO()
            frame = (len(raw) if length is None else length).to_bytes(8, "big") + raw
            code = backup_command.run_legacy_import(root, BytesIO(frame), receipt)
            self.assertEqual(list((root / "backup-staging").iterdir()), [])
            return code, receipt.getvalue()

        for label, raw, length in (
            ("malformed", b"x" * 100, None),
            ("interrupted", before[:-1], len(before)),
            ("trailing byte", before + b"x", len(before)),
            ("oversized", b"", 512 * 1024**2 + 1),
            ("versioned", primary_before, None),
        ):
            with self.subTest(label=label):
                self.assertEqual(run(raw, length), (11, b""))
                self.assertFalse(recoveries.exists())

        code, receipt = run(before)
        self.assertEqual(code, 0)
        receipt = json.loads(receipt)
        self.assertEqual(set(receipt), {"recovery_id"})
        recovery_id = receipt["recovery_id"]
        parsed_id = UUID(recovery_id)
        self.assertEqual((str(parsed_id), parsed_id.version), (recovery_id, 4))
        recovered_root = recoveries / recovery_id
        self.assertEqual(list(recoveries.iterdir()), [recovered_root])
        self.assertEqual(stat.S_IMODE(recovered_root.stat().st_mode), 0o700)
        recovered = self.paths.WorkspacePaths.from_root(recovered_root)
        self.assertEqual(stat.S_IMODE(recovered.database.stat().st_mode), 0o600)
        with recovery_open.open_recovered_workspace(recovered_root) as imported, _read(recovered.database) as connection:
            self.assertEqual(imported.principal.organization_id, _ORGANIZATION)
            self.assertEqual(connection.execute("SELECT id, org_id FROM assets ORDER BY id").fetchall(),
                             [("fixture-asset", _ORGANIZATION), ("fixture-target", _ORGANIZATION)])
            self.assertEqual(connection.execute("SELECT org_id, from_asset_id, to_asset_id FROM connections").fetchall(),
                             [(_ORGANIZATION, "fixture-asset", "fixture-target")])
            self.assertEqual(_identity_counts(connection), (0, 0, 0, 0))
        self.assertNotIn(b"fixture-pairing-token", recovered.database.read_bytes())

        conflict = UUID("00000000-0000-4000-8000-000000000014")
        conflict_root = recoveries / str(conflict)
        conflict_root.mkdir(mode=0o700)
        with patch.object(backup_command, "uuid4", return_value=conflict):
            self.assertEqual(run(before), (1, b""))
        self.assertEqual(list(conflict_root.iterdir()), [])
        self.assertEqual(selection.read_bytes(), b"1 primary\n")
        self.assertEqual(self.live.database.read_bytes(), primary_before)
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual(source.stat().st_mtime_ns, modified)
        self.assertEqual(list(source.parent.glob(f"{source.name}-*")), [])


if __name__ == "__main__":
    unittest.main()
