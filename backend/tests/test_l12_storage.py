"""
[INPUT]: Uses frozen SQLite revisions and disposable, scoped telemetry and evidence fixtures.
[OUTPUT]: Verifies migration history, bounded retention, rollback, quota, and free-space admission.
[POS]: Exercises L12 storage maintenance through the local runtime entry points.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

_ORGANIZATION = "00000000-0000-4000-8000-000000000101"
_SENSOR = "00000000-0000-4000-8000-000000000102"
_WORKSPACE = "00000000-0000-4000-8000-000000000103"
_FOREIGN_SENSOR = "00000000-0000-4000-8000-000000000104"
_FOREIGN_ORGANIZATION = "00000000-0000-4000-8000-000000000105"
_OLDEST = "00000000-0000-4000-8000-000000000201"
_EXPIRED = "00000000-0000-4000-8000-000000000202"
_ACTIVE = "00000000-0000-4000-8000-000000000203"
_AT_CUTOFF = "00000000-0000-4000-8000-000000000204"
_RECENT = "00000000-0000-4000-8000-000000000205"
_STARTED_MS = 1_767_225_600_000
_CUTOFF_MS = _STARTED_MS + 10_000
_NOW = "2026-01-01 00:00:00"
_EVIDENCE = ("organizations", "workspace_meta", "assets", "findings", "attack_paths")
_TELEMETRY = ("telemetry_sessions", "telemetry_receipts", "telemetry_windows")


def _insert(connection, table, **values):
    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    connection.execute(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})", tuple(values.values()))


def _seed_evidence(connection):
    _insert(connection, "organizations", id=_ORGANIZATION, name="Fixture Workspace", slug="storage-fixture",
            created_at=_NOW, updated_at=_NOW)
    _insert(connection, "workspace_meta", singleton=1, installation_id=_SENSOR, workspace_id=_WORKSPACE,
            organization_id=_ORGANIZATION)
    _insert(connection, "assets", id="fixture-asset", org_id=_ORGANIZATION, hostname="storage.example.invalid",
            ip="192.0.2.41", kind="fixture", cvss=1.5, criticality=2, dollar_value=250, business_value=170,
            status="active", is_crown_jewel=False, is_internet_exposed=True, internet_facing=False,
            asset_type="fixture", risk_score=17, blast_radius_count=1, created_at=_NOW, updated_at=_NOW)
    _insert(connection, "findings", id="fixture-finding", org_id=_ORGANIZATION, asset_id="fixture-asset",
            title="Fixture finding", cvss=2, severity="low", status="open", description="Fixture evidence",
            created_at=_NOW)
    _insert(connection, "attack_paths", id="fixture-path", org_id=_ORGANIZATION, target_asset_id="fixture-asset",
            hop_count=1, path_risk=1.25, likelihood=0.25, impact_usd=12, steps_json="[]", created_at=_NOW)


def _seed_session(connection, session_id, *, ended_at_ms=None, status="active", sensor_id=_SENSOR):
    scope = {"organization_id": _ORGANIZATION, "sensor_id": sensor_id, "session_id": session_id}
    committed = 2 if status in ("active", "interrupted") else 3
    _insert(connection, "telemetry_sessions", **scope, started_at_ms=_STARTED_MS,
            ended_at_ms=ended_at_ms, status=status, committed_through_seq=committed)
    for seq in range(1, committed + 1):
        digest = hashlib.sha256(f"{sensor_id}/{session_id}/{seq}".encode()).hexdigest()
        _insert(connection, "telemetry_receipts", **scope, seq=seq, record_digest=digest)
    observed_at_ms = ended_at_ms if status == "interrupted" else _STARTED_MS + 1000
    _insert(connection, "telemetry_windows", **scope, seq=2, observed_at_ms=observed_at_ms,
            rx_bytes=28, tx_bytes=17, rx_packets=4, tx_packets=2)


def _history(connection):
    return connection.execute("SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()


def _evidence(connection):
    return [connection.execute(f"SELECT * FROM {table}").fetchall() for table in _EVIDENCE]


def _telemetry(connection):
    return [connection.execute(
        f"SELECT * FROM {table} ORDER BY organization_id, sensor_id, session_id, rowid"
    ).fetchall() for table in _TELEMETRY]


class StorageTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="drishtinet-l12-storage-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.database = self.directory / "state.sqlite3"

    def connect(self):
        connection = sqlite3.connect(self.database, isolation_level=None)
        connection.execute("PRAGMA foreign_keys = ON")
        return closing(connection)

    def test_v3_upgrade_preserves_history_identity_and_evidence(self):
        from app.local_runtime import migrations, schema_v1, schema_v2
        from app.local_runtime.telemetry_schema import TELEMETRY_SCHEMA_V3

        with self.connect() as connection:
            connection.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)")
            revisions = (schema_v1.STATEMENTS, schema_v2.STATEMENTS, TELEMETRY_SCHEMA_V3)
            for version, statements in enumerate(revisions, start=1):
                for statement in statements:
                    connection.execute(statement)
                checksum = hashlib.sha256("\0".join(statements).encode()).hexdigest()
                connection.execute("INSERT INTO schema_migrations VALUES (?, ?)", (version, checksum))
            connection.execute("PRAGMA user_version = 3")
            _seed_evidence(connection)
            _seed_session(connection, _OLDEST, ended_at_ms=_CUTOFF_MS - 1, status="quit")
            prior_history = _history(connection)
            prior_evidence = _evidence(connection)
            prior_telemetry = _telemetry(connection)
            self.assertEqual(migrations.schema_version(connection), 3)
            self.assertEqual(migrations.migrate(connection), 22)

        with self.connect() as connection:
            self.assertEqual(migrations.schema_version(connection), 22)
            upgraded_history = _history(connection)
            self.assertEqual([version for version, _ in upgraded_history], list(range(1, 23)))
            self.assertEqual(upgraded_history[:3], prior_history)
            self.assertEqual(migrations.migrate(connection), 22)
            self.assertEqual(_history(connection), upgraded_history)
            self.assertEqual(_evidence(connection), prior_evidence)
            self.assertEqual(_telemetry(connection), prior_telemetry)

    def test_retention_prunes_bounded_batches_and_cascades_only_in_scope(self):
        from app.local_runtime.migrations import migrate
        from app.local_runtime.storage_retention import prune_expired_sessions

        with self.connect() as connection:
            migrate(connection, finalize=_seed_evidence)
            _seed_session(connection, _OLDEST, ended_at_ms=_CUTOFF_MS - 2, status="quit")
            _seed_session(connection, _EXPIRED, ended_at_ms=_CUTOFF_MS - 1, status="interrupted")
            _seed_session(connection, _ACTIVE)
            _seed_session(connection, _AT_CUTOFF, ended_at_ms=_CUTOFF_MS, status="revoked")
            _seed_session(connection, _RECENT, ended_at_ms=_CUTOFF_MS + 1, status="paused")
            _seed_session(connection, _OLDEST, ended_at_ms=_CUTOFF_MS - 3, status="quit", sensor_id=_FOREIGN_SENSOR)
            before = _telemetry(connection)
            evidence = _evidence(connection)

            self.assertEqual(prune_expired_sessions(
                connection, _FOREIGN_ORGANIZATION, _SENSOR, cutoff_ms=_CUTOFF_MS, limit=2,
            ), 0)
            self.assertEqual(_telemetry(connection), before)

            removed = set()
            for expected_count, session_id in ((1, _OLDEST), (1, _EXPIRED), (0, None)):
                self.assertEqual(prune_expired_sessions(
                    connection, _ORGANIZATION, _SENSOR, cutoff_ms=_CUTOFF_MS, limit=1,
                ), expected_count)
                if session_id is not None:
                    removed.add((_ORGANIZATION, _SENSOR, session_id))
                self.assertEqual(_telemetry(connection), [
                    [row for row in rows if row[:3] not in removed] for rows in before
                ])
            self.assertEqual(_evidence(connection), evidence)

    def test_failed_prune_rolls_back_the_session_and_its_cascades(self):
        from app.local_runtime.migrations import migrate
        from app.local_runtime.storage_retention import prune_expired_sessions
        from app.local_runtime.workspace import WorkspaceError

        with self.connect() as connection:
            migrate(connection, finalize=_seed_evidence)
            _seed_session(connection, _OLDEST, ended_at_ms=_CUTOFF_MS - 2, status="quit")
            _seed_session(connection, _EXPIRED, ended_at_ms=_CUTOFF_MS - 1, status="quit")
            before = _telemetry(connection)
            # SQLite FAIL leaves earlier changes in the statement for the transaction to roll back.
            connection.execute("""
                CREATE TEMP TRIGGER fail_second_delete BEFORE DELETE ON main.telemetry_sessions
                WHEN (SELECT count(*) FROM main.telemetry_sessions) = 1
                BEGIN
                    SELECT RAISE(FAIL, 'synthetic prune failure');
                END
            """)
            with self.assertRaises(WorkspaceError) as error:
                prune_expired_sessions(connection, _ORGANIZATION, _SENSOR, cutoff_ms=_CUTOFF_MS, limit=2)
            self.assertEqual(error.exception.code, "telemetry_storage_failed")
            self.assertFalse(connection.in_transaction)
            self.assertEqual(_telemetry(connection), before)
            with self.connect() as reader:
                self.assertEqual(_telemetry(reader), before)

            connection.execute("DROP TRIGGER temp.fail_second_delete")
            self.assertEqual(prune_expired_sessions(
                connection, _ORGANIZATION, _SENSOR, cutoff_ms=_CUTOFF_MS, limit=2,
            ), 2)
            self.assertEqual(_telemetry(connection), [[], [], []])

    def test_page_cap_rejects_growth_and_preserves_committed_rows(self):
        from app.local_runtime.migrations import migrate
        from app.local_runtime.storage_quota import apply_workspace_quota

        with self.connect() as connection:
            migrate(connection, finalize=_seed_evidence)
            _seed_session(connection, _ACTIVE)
            before = (_evidence(connection), _telemetry(connection))
            page_size, = connection.execute("PRAGMA main.page_size").fetchone()
            page_count, = connection.execute("PRAGMA main.page_count").fetchone()
            max_pages = page_count + 2
            limit = max_pages * page_size + page_size - 1
            with patch("shutil.disk_usage", return_value=SimpleNamespace(free=1024**3)):
                apply_workspace_quota(connection, self.database, limit)
            self.assertEqual(connection.execute("PRAGMA main.max_page_count").fetchone(), (max_pages,))

            with self.assertRaises(sqlite3.OperationalError) as error:
                connection.execute("UPDATE findings SET description = hex(zeroblob(?))", (8 * page_size,))
            self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertLessEqual(connection.execute("PRAGMA main.page_count").fetchone()[0], max_pages)

        with self.connect() as connection:
            self.assertEqual((_evidence(connection), _telemetry(connection)), before)

    def test_simulated_low_space_rejects_admission_and_preserves_data(self):
        from app.local_runtime.migrations import migrate
        from app.local_runtime.storage_quota import StorageQuotaError, apply_workspace_quota, require_free_space

        with self.connect() as connection:
            migrate(connection, finalize=_seed_evidence)
            _seed_session(connection, _ACTIVE)
            before = (_evidence(connection), _telemetry(connection))
            limit = 2 * self.database.stat().st_size
            with patch("shutil.disk_usage", return_value=SimpleNamespace(free=0)) as disk_usage:
                for operation, args in (
                    (require_free_space, (self.directory, 1)),
                    (apply_workspace_quota, (connection, self.database, limit)),
                ):
                    with self.subTest(operation=operation.__name__):
                        with self.assertRaises(StorageQuotaError) as error:
                            operation(*args)
                        self.assertEqual(error.exception.code, "workspace_storage_pressure")
                self.assertEqual(disk_usage.call_count, 2)

            with patch("shutil.disk_usage", return_value=SimpleNamespace(free=1024**3)):
                require_free_space(self.directory, 1)
                apply_workspace_quota(connection, self.database, limit)

        with self.connect() as connection:
            self.assertEqual((_evidence(connection), _telemetry(connection)), before)


if __name__ == "__main__":
    unittest.main()
