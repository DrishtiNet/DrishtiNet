"""
[INPUT]: Uses frozen desktop schema revisions, SQLite, and isolated SQLAlchemy metadata.
[OUTPUT]: Verifies schema parity, explicit adoption, migration history, and failure rollback.
[POS]: Exercises the versioned workspace schema without opening a user database.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
ORG_ID = "11111111-1111-4111-8111-111111111111"
CREATED_AT = "2026-01-01 00:00:00"


def legacy_database(connection: sqlite3.Connection) -> None:
    from app.local_runtime import schema_v1

    for statement in schema_v1.STATEMENTS:
        connection.execute(statement)
    connection.execute(
        "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        (ORG_ID, "Fixture Workspace", "fixture", CREATED_AT, CREATED_AT),
    )


def run_probe(workspace: Path, source: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-c", source, *arguments],
        cwd=workspace,
        env={
            "APP_ENV": "development",
            "DATABASE_URL": "sqlite:///:memory:",
            "PYTHONPATH": str(BACKEND),
        },
        capture_output=True,
        text=True,
        timeout=30,
    )


class WorkspaceMigrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.local_runtime import migrations

        cls.migrations = migrations

    def setUp(self):
        self.connection = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))

    def test_frozen_v1_matches_legacy_sqlalchemy_tables_and_indexes(self):
        probe = """
from contextlib import closing

import app.models
from app.db import Base, engine
from app.local_runtime.migrations import schema_version

try:
    Base.metadata.create_all(engine)
    with closing(engine.raw_connection()) as connection:
        database = connection.driver_connection
        assert schema_version(database, allow_legacy=True) == 1
        counts = dict(database.execute(
            "SELECT type, COUNT(*) FROM sqlite_schema WHERE sql IS NOT NULL GROUP BY type"
        ))
        assert counts == {"table": 30, "index": 50}, counts
finally:
    engine.dispose()
"""
        with tempfile.TemporaryDirectory(prefix="drishtinet-l05-schema-") as directory:
            completed = run_probe(Path(directory), probe)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_fresh_schema_records_twenty_two_revisions_and_reopens_without_setup(self):
        migrate = self.migrations.migrate
        schema_version = self.migrations.schema_version
        connection = self.connection
        self.assertEqual(schema_version(connection), 0)
        self.assertEqual(migrate(connection), self.migrations.CURRENT_SCHEMA_VERSION)
        self.assertEqual(schema_version(connection), 22)
        history = connection.execute("SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()
        self.assertEqual([version for version, _ in history], list(range(1, 23)))
        for _, checksum in history:
            self.assertRegex(checksum, r"^[0-9a-f]{64}$")

        def repeat_setup(_connection):
            self.fail("A current database must not rerun migration setup")

        self.assertEqual(migrate(connection, finalize=repeat_setup), 22)
        self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone(), (1,))
        self.assertFalse(connection.in_transaction)

    def test_revision22_preserves_schema21_counter_receipt_and_history(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        from app.local_runtime.danie_evidence.schema import immediate
        from app.local_runtime.danie_runtime import counter_scoring
        from app.local_runtime.danie_runtime.coordinator import DanieRuntime
        from app.local_runtime.endpoint_counter_store import EndpointCounterReport, persist_endpoint_counter_report
        from app.local_runtime.identity import initialize_principal
        from tests.test_danie_endpoint_flow import _register

        migrations = self.migrations
        connection = self.connection
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(migrations._HISTORY_DDL)
        for revision, statements in enumerate(migrations._REVISIONS[:21], start=1):
            for statement in statements:
                connection.execute(statement)
            migrations._record_revision(connection, revision)
        principal = initialize_principal(connection)
        connection.commit()
        self.assertEqual(migrations.schema_version(connection), 21)

        runtime = DanieRuntime(principal, 1)
        runtime.attach(connection)
        started = 1_800_000_000_000
        peer = _register(connection, principal, ec.generate_private_key(ec.SECP256R1()), started)
        for action in ("authorize_host", "authorize_endpoint"):
            status = runtime.authorize(connection, peer.endpoint_id, action, os_permission="granted",
                                       source_state="counter_only", now_ms=started)
        report = EndpointCounterReport(peer.endpoint_id, peer.fingerprint, 1, started, started + 2000, 1, 2, 100, 200)
        digest, now = bytes(range(32)), report.end_ms
        submission = counter_scoring.CounterSubmission(
            report, digest, status["authorization_id"], runtime.session_id, now, None, None, None, None, None,
        )
        with immediate(connection, runtime.lease):
            replay, inserted = persist_endpoint_counter_report(connection, principal, report, digest=digest, now_ms=now)
            self.assertTrue(inserted)
            evidence = runtime._record_counter_evidence(connection, submission, replay)
            scored = counter_scoring._score_in_transaction(connection, runtime, evidence, submission)
            original_receipt = counter_scoring._publish(connection, runtime, scored, submission)

        preserved_tables = ("schema_migrations", "endpoint_counter_checkpoint", "endpoint_counter_intervals",
                            "danie_evidence", "danie_authorized_counter", "danie_ecrnd_decision")
        snapshots = {table: connection.execute(f"SELECT * FROM {table}").fetchall() for table in preserved_tables}
        self.assertEqual(migrations.migrate(connection), 22)
        self.assertEqual(migrations.schema_version(connection), 22)
        self.assertEqual(connection.execute("SELECT * FROM schema_migrations WHERE version <= 21").fetchall(),
                         snapshots.pop("schema_migrations"))
        for table, original in snapshots.items():
            self.assertEqual(connection.execute(f"SELECT * FROM {table}").fetchall(), original)
        for table in ("danie_counter_grant_protocol", "danie_deferred_counter_job"):
            self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone(), (0,))
        self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(runtime.ingest_counter(
            connection, report, digest=digest, now_ms=now, authorization_id=submission.authorization_id,
            source_session_id=submission.source_session_id,
        ), {**original_receipt, "duplicated": True})

    def test_exact_legacy_schema_requires_explicit_adoption(self):
        migrate = self.migrations.migrate
        schema_version = self.migrations.schema_version
        connection = self.connection
        legacy_database(connection)
        baseline = list(connection.iterdump())
        with self.assertRaises(self.migrations.MigrationError):
            schema_version(connection)
        with self.assertRaises(self.migrations.MigrationError):
            migrate(connection)
        self.assertEqual(list(connection.iterdump()), baseline)

        self.assertEqual(schema_version(connection, allow_legacy=True), 1)
        self.assertEqual(migrate(connection, allow_legacy=True), 22)
        self.assertEqual(connection.execute("SELECT id, name FROM organizations").fetchall(), [
            (ORG_ID, "Fixture Workspace"),
        ])
        self.assertEqual(schema_version(connection), 22)

    def test_finalize_failure_rolls_back_schema_and_data(self):
        migrate = self.migrations.migrate
        connection = self.connection
        legacy_database(connection)
        baseline = list(connection.iterdump())

        def interrupted_setup(active):
            self.assertTrue(active.in_transaction)
            active.execute("UPDATE organizations SET name = 'Incomplete'")
            active.execute(
                "INSERT INTO workspace_meta (singleton, installation_id, workspace_id, organization_id)"
                " VALUES (1, 'fixture-installation', 'fixture-workspace', ?)",
                (ORG_ID,),
            )
            raise RuntimeError("Interrupted workspace setup")

        with self.assertRaisesRegex(RuntimeError, "Interrupted workspace setup"):
            migrate(connection, allow_legacy=True, finalize=interrupted_setup)
        self.assertEqual(list(connection.iterdump()), baseline)
        self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (0,))
        self.assertFalse(connection.in_transaction)
        self.assertEqual(migrate(connection, allow_legacy=True), 22)

    def test_process_exit_before_commit_preserves_previous_schema_and_data(self):
        probe = """
import os
import sqlite3
import sys

from app.local_runtime.migrations import migrate

database = sqlite3.connect(sys.argv[1], isolation_level=None)
database.execute("PRAGMA cache_size = 1")

def exit_before_commit(connection):
    connection.execute("UPDATE organizations SET name = 'Incomplete'")
    os._exit(75)

migrate(database, allow_legacy=True, finalize=exit_before_commit)
"""
        with tempfile.TemporaryDirectory(prefix="drishtinet-l05-interrupt-") as directory:
            workspace = Path(directory)
            database = workspace / "fixture.sqlite3"
            with closing(sqlite3.connect(database, isolation_level=None)) as connection:
                legacy_database(connection)
                baseline = list(connection.iterdump())

            completed = run_probe(workspace, probe, str(database))
            self.assertEqual(completed.returncode, 75, completed.stdout + completed.stderr)
            with closing(sqlite3.connect(database, isolation_level=None)) as connection:
                self.assertEqual(self.migrations.schema_version(connection, allow_legacy=True), 1)
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (0,))
                self.assertEqual(list(connection.iterdump()), baseline)
                self.assertEqual(self.migrations.migrate(connection, allow_legacy=True), 22)

    def test_unrecognized_schema_or_history_is_rejected_without_writes(self):
        migrate = self.migrations.migrate
        schema_version = self.migrations.schema_version
        for alteration in (
            "CREATE TABLE unexpected (value TEXT)",
            "DROP INDEX ix_assets_ip",
            "UPDATE schema_migrations SET checksum = 'incorrect' WHERE version = 1",
            "DELETE FROM schema_migrations WHERE version = 1",
            "PRAGMA user_version = 99",
        ):
            with self.subTest(alteration=alteration):
                with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
                    migrate(connection)
                    connection.execute(alteration)
                    baseline = list(connection.iterdump())
                    version = connection.execute("PRAGMA user_version").fetchone()
                    with self.assertRaises(self.migrations.MigrationError):
                        schema_version(connection, allow_legacy=True)
                    with self.assertRaises(self.migrations.MigrationError):
                        migrate(connection, allow_legacy=True)
                    self.assertEqual(list(connection.iterdump()), baseline)
                    self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), version)

    def test_legacy_foreign_key_violation_blocks_adoption(self):
        connection = self.connection
        legacy_database(connection)
        connection.execute(
            "INSERT INTO users (id, org_id, email, password_hash, role, created_at, updated_at)"
            " VALUES ('fixture-user', 'missing-org', 'test@example.invalid', 'fixture', 'viewer', ?, ?)",
            (CREATED_AT, CREATED_AT),
        )
        baseline = list(connection.iterdump())
        with self.assertRaisesRegex(self.migrations.MigrationError, "integrity check failed"):
            self.migrations.migrate(connection, allow_legacy=True)
        self.assertEqual(list(connection.iterdump()), baseline)
        self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (0,))


if __name__ == "__main__":
    unittest.main()
