"""
[INPUT]: Uses disposable SQLite exports and the desktop workspace entry points.
[OUTPUT]: Verifies bootstrap, writer ownership, import, quota-limited upgrades, backup, and rollback.
[POS]: Exercises L05 without opening an operator workspace.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

_BACKEND = Path(__file__).resolve().parents[1]
_ORGANIZATION = "00000000-0000-4000-8000-000000000101"
_OTHER_ORGANIZATION = "00000000-0000-4000-8000-000000000102"
_NOW = "2026-01-01 00:00:00.000000"
_IDENTITY_TABLES = ("users", "agents", "endpoint_agents", "endpoint_pairing_sessions")
_EVIDENCE_TABLES = ("assets", "findings", "attack_paths")


def _insert(connection, table, **values):
    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    connection.execute(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})", tuple(values.values()))


def _insert_organization(connection, identifier, slug):
    _insert(connection, "organizations", id=identifier, name="Fixture Organization", slug=slug,
            created_at=_NOW, updated_at=_NOW)


def _legacy_database(path, *, slug="fixture", versioned=False, multiple=False):
    from app.local_runtime import migrations, schema_v1

    path.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        for statement in schema_v1.STATEMENTS:
            connection.execute(statement)
        if versioned:
            connection.execute(migrations._HISTORY_DDL)
            migrations._record_revision(connection, 1)
        _insert_organization(connection, _ORGANIZATION, slug)
        if multiple:
            _insert_organization(connection, _OTHER_ORGANIZATION, "other-fixture")

        _insert(connection, "assets", id="fixture-asset", org_id=_ORGANIZATION,
                hostname="fixture.example.invalid", ip="192.0.2.40", kind="legacy-kind",
                cvss=1.5, criticality=2, dollar_value=250, business_value=170, status="active",
                is_crown_jewel=False, is_internet_exposed=True, internet_facing=False,
                asset_type="legacy-type", risk_score=17, blast_radius_count=1,
                created_at=_NOW, updated_at=_NOW)
        _insert(connection, "findings", id="fixture-finding", org_id=_ORGANIZATION,
                asset_id="fixture-asset", title="Fixture finding", cvss=2, severity="low",
                status="open", description="Fixture evidence", created_at=_NOW)
        _insert(connection, "attack_paths", id="fixture-path", org_id=_ORGANIZATION,
                target_asset_id="fixture-asset", hop_count=1, path_risk=1.25,
                likelihood=0.25, impact_usd=12, steps_json="[]", created_at=_NOW)

        _insert(connection, "users", id="fixture-user", org_id=_ORGANIZATION,
                email="operator@example.invalid", password_hash="fixture-password-hash",
                role="admin", token_version=3, created_at=_NOW, updated_at=_NOW)
        _insert(connection, "agents", id="fixture-agent", org_id=_ORGANIZATION,
                agent_key="fixture-key", status="active", token_hash="fixture-agent-hash", created_at=_NOW)
        _insert(connection, "endpoint_agents", id="fixture-endpoint", org_id=_ORGANIZATION,
                agent_id="fixture-endpoint-agent", device_id="fixture-device", hostname="fixture",
                os="fixture-os", os_version="1", agent_version="1", status="ONLINE",
                agent_token_hash="fixture-endpoint-hash", paired_at=_NOW, registered_at=_NOW,
                created_at=_NOW, updated_at=_NOW)
        _insert(connection, "endpoint_pairing_sessions", id="fixture-pairing", org_id=_ORGANIZATION,
                pairing_code_hash="fixture-pairing-hash", agent_id="fixture-endpoint-agent",
                device_id="fixture-device", hostname="fixture", os="fixture-os", os_version="1",
                agent_version="1", status="WAITING_FOR_PAIR", agent_token="fixture-pairing-token",
                created_at=_NOW, expires_at=_NOW)


def _read(path):
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True))


def _drop_schema_v11_tables(connection):
    connection.execute("DROP TABLE danie_deferred_counter_job")
    connection.execute("DROP TABLE danie_counter_grant_protocol")
    connection.execute("DROP TABLE asset_package_observations")
    connection.execute("DROP TABLE asset_package_observation_sequence")
    connection.execute("DROP INDEX ux_asset_package_parent_org_id_asset_id")
    connection.execute("DROP TRIGGER IF EXISTS danie_retire_leased_counters")
    connection.execute("DROP TRIGGER IF EXISTS danie_retire_leased_flows")
    connection.execute("DROP TRIGGER IF EXISTS danie_retire_peer_flow")
    connection.execute("DROP TRIGGER IF EXISTS danie_retire_peer_authorization")
    connection.execute("DROP INDEX IF EXISTS ix_danie_incident_scope_page")
    for table in (
        "danie_monitor_lease", "danie_monitor_renewal",
        "danie_training_artifact", "danie_training_input", "danie_training_manifest", "danie_training_consent",
        "danie_flow_timing", "danie_counter_forecast_input", "danie_counter_forecast", "danie_counter_timing",
        "danie_reference_approval", "danie_model_change_receipt", "danie_authorized_flow", "danie_flow_period",
        "danie_notification_dispatch",
        "danie_authorized_counter", "danie_pending_approval", "danie_authorization_period",
        "notification_attempts", "notification_outbox", "incident_feedback", "alert_decisions", "deletion_audit",
        "incidents", "danie_model_rollback", "danie_model_lineage", "danie_evaluation_seal",
        "danie_adaptation_candidate", "danie_training_authorization", "danie_behaviour_sample",
        "danie_ecrnd_cursor", "danie_ecrnd_decision", "danie_monitoring_session", "danie_source_loss",
        "danie_detection_decision", "danie_detector_cursor", "danie_feature_window", "danie_active_model",
        "danie_model_bundle", "danie_tombstone", "danie_security_replay", "danie_evidence", "danie_policy",
        "danie_enrolled_endpoint", "danie_writer_lease", "danie_storage_quota", "danie_schema",
        "monitor_pause_audit", "endpoint_counter_intervals", "endpoint_counter_checkpoint",
        "endpoint_peer_retirements",
    ):
        connection.execute(f"DROP TABLE IF EXISTS {table}")


def _evidence(connection):
    return tuple(connection.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
                 for table in _EVIDENCE_TABLES)


def _identity_counts(connection):
    return tuple(connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                 for table in _IDENTITY_TABLES)


class WorkspaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Test discovery must leave the legacy suite's application imports isolated.
        from app.local_runtime import identity, migrations, paths, snapshots, workspace

        cls.identity = identity
        cls.migrations = migrations
        cls.paths_module = paths
        cls.snapshots = snapshots
        cls.workspace = workspace

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="drishtinet-l05-workspace-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.paths = self.paths_module.WorkspacePaths.from_root(self.directory / "application-data")

    def test_fresh_workspace_is_private_and_keeps_its_local_principal(self):
        with self.workspace.open_workspace(self.paths.root) as initial:
            self.assertEqual(initial.schema_version, 22)
            principal = initial.principal
            identifiers = (principal.installation_id, principal.workspace_id, principal.organization_id)
            self.assertEqual(len(set(identifiers)), 3)
            self.assertTrue(all(UUID(identifier).version == 4 for identifier in identifiers))
            for path in (self.paths.root, self.paths.workspace_dir):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            for path in (self.paths.database, self.paths.writer_lock):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with _read(self.paths.database) as connection:
                self.assertEqual(_identity_counts(connection), (0, 0, 0, 0))
                self.assertEqual(_evidence(connection), ([], [], []))
                self.assertEqual(connection.execute("SELECT id FROM organizations").fetchall(),
                                 [(principal.organization_id,)])
        with self.workspace.open_workspace(self.paths.root) as reopened:
            self.assertEqual(reopened, initial)

    def test_writer_lease_blocks_another_process_and_releases_on_shutdown(self):
        probe = """
import sys
from app.local_runtime.paths import WorkspacePathError
from app.local_runtime.workspace import open_workspace
try:
    with open_workspace(sys.argv[1]):
        print("writer_acquired")
except WorkspacePathError as error:
    print(error.code)
"""
        arguments = [sys.executable, "-B", "-c", probe, str(self.paths.root)]
        environment = {"PYTHONPATH": str(_BACKEND)}
        with self.workspace.open_workspace(self.paths.root):
            blocked = subprocess.run(arguments, cwd=self.directory, env=environment,
                                     capture_output=True, text=True, timeout=15, check=True)
            self.assertEqual(blocked.stdout.strip(), "workspace_in_use")
        reopened = subprocess.run(arguments, cwd=self.directory, env=environment,
                                  capture_output=True, text=True, timeout=15, check=True)
        self.assertEqual(reopened.stdout.strip(), "writer_acquired")

    def test_unsafe_storage_paths_are_rejected_without_overwriting_files(self):
        outside = self.directory / "outside.sqlite3"
        outside.write_bytes(b"retain this file")
        outside.chmod(0o600)
        self.paths.prepare()
        for name, link in (("symlink", self.paths.database.symlink_to),
                           ("hardlink", self.paths.database.hardlink_to)):
            with self.subTest(name=name):
                link(outside)
                with self.assertRaises(self.paths_module.WorkspacePathError) as rejected:
                    with self.workspace.open_workspace(self.paths.root):
                        self.fail("Unsafe database opened")
                self.assertEqual(rejected.exception.code, "unsafe_workspace_path")
                self.assertEqual(outside.read_bytes(), b"retain this file")
                self.paths.database.unlink()
        linked_root = self.directory / "linked-root"
        linked_root.symlink_to(self.paths.root, target_is_directory=True)
        for root in (linked_root, Path("relative-root"), self.paths.root / ".." / self.paths.root.name):
            with self.subTest(root=root):
                with self.assertRaises(self.paths_module.WorkspacePathError):
                    self.paths_module.WorkspacePaths.from_root(root)
        self.paths.workspace_dir.chmod(0o755)
        with self.assertRaises(self.paths_module.WorkspacePathError):
            with self.workspace.open_workspace(self.paths.root):
                self.fail("Non-private directory opened")

    def test_import_preserves_legacy_evidence_and_only_scrubs_the_copy(self):
        source = self.directory / "selected-export.sqlite3"
        _legacy_database(source)
        before = source.read_bytes()
        modified = source.stat().st_mtime_ns
        with _read(source) as connection:
            expected_evidence = _evidence(connection)
            self.assertEqual(_identity_counts(connection), (1, 1, 1, 1))

        imported = self.workspace.import_legacy(source, self.paths.root)
        self.assertEqual(imported.schema_version, 22)
        self.assertEqual(imported.principal.organization_id, _ORGANIZATION)
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual(source.stat().st_mtime_ns, modified)
        self.assertEqual(list(self.directory.glob("selected-export.sqlite3-*")), [])
        with _read(self.paths.database) as connection:
            self.assertEqual(_evidence(connection), expected_evidence)
            self.assertEqual(_identity_counts(connection), (0, 0, 0, 0))
        self.assertNotIn(b"fixture-pairing-token", self.paths.database.read_bytes())
        with self.workspace.open_workspace(self.paths.root) as reopened:
            self.assertEqual(reopened, imported)

        active = self.paths.database.read_bytes()
        with self.assertRaises(self.workspace.WorkspaceError) as rejected:
            self.workspace.import_legacy(source, self.paths.root)
        self.assertEqual(rejected.exception.code, "workspace_already_exists")
        self.assertEqual(self.paths.database.read_bytes(), active)

    def test_import_rejects_demo_multiple_organizations_and_unknown_schema(self):
        cases = (
            ("demo", {"slug": "acme-retail"}, self.identity.PrincipalError),
            ("ambiguous", {"multiple": True}, self.identity.PrincipalError),
            ("unknown-schema", {}, self.migrations.MigrationError),
        )
        for label, options, error in cases:
            with self.subTest(label=label):
                source = self.directory / f"{label}.sqlite3"
                _legacy_database(source, **options)
                if label == "unknown-schema":
                    with closing(sqlite3.connect(source)) as connection, connection:
                        connection.execute("CREATE TABLE extra_fixture (id INTEGER)")
                expected = source.read_bytes()
                destination = self.paths_module.WorkspacePaths.from_root(self.directory / label)
                with self.assertRaises(error):
                    self.workspace.import_legacy(source, destination.root)
                self.assertFalse(destination.database.exists())
                self.assertEqual(source.read_bytes(), expected)

    def test_import_refuses_a_wal_source_and_leaves_its_bytes_intact(self):
        source = self.directory / "wal-source.sqlite3"
        _legacy_database(source)
        with closing(sqlite3.connect(source)) as connection:
            self.assertEqual(connection.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            before = {path.name: path.read_bytes() for path in self.directory.glob("wal-source.sqlite3*")}
            with self.assertRaises(self.snapshots.SnapshotError) as rejected:
                self.workspace.import_legacy(source, self.paths.root)
            self.assertEqual(rejected.exception.code, "snapshot_requires_export")
            after = {path.name: path.read_bytes() for path in self.directory.glob("wal-source.sqlite3*")}
            self.assertEqual(after, before)
        self.assertFalse(self.paths.database.exists())

    def test_schema_v4_recovery_stays_readable_without_mutation_on_current_runtime(self):
        from app.local_runtime.recovery_open import validate_recovery

        with self.workspace.open_workspace(self.paths.root) as current:
            principal = current.principal
        with closing(sqlite3.connect(self.paths.database)) as connection, connection:
            _drop_schema_v11_tables(connection)
            connection.execute("DROP TABLE live_flow_windows")
            connection.execute("DROP TABLE live_flow_checkpoint")
            connection.execute("DROP TABLE endpoint_peers")
            connection.execute("DROP TABLE device_observations")
            connection.execute("DROP TABLE topology_checkpoints")
            connection.execute("DROP TABLE ai_proposal_reviews")
            connection.execute("DROP TABLE capture_history")
            connection.execute("DELETE FROM schema_migrations WHERE version > 4")
            connection.execute("PRAGMA user_version = 4")

        source_bytes = self.paths.database.read_bytes()
        recovered = validate_recovery(self.paths.root)
        self.assertEqual(recovered.schema_version, 4)
        self.assertEqual(recovered.principal, principal)
        self.assertEqual(self.paths.database.read_bytes(), source_bytes)

        with self.workspace.open_workspace(self.paths.root) as upgraded:
            self.assertEqual(upgraded.schema_version, 22)
            self.assertEqual(upgraded.principal, principal)
        [backup] = self.paths.backups_dir.glob("schema-v4-*.sqlite3")
        with _read(backup) as connection:
            self.assertEqual(self.migrations.schema_version(connection), 4)

    def test_schema_v6_upgrade_keeps_the_recovery_copy_and_creates_checkpoint_history(self):
        from app.local_runtime.recovery_open import validate_recovery

        with self.workspace.open_workspace(self.paths.root) as current:
            principal = current.principal
        with closing(sqlite3.connect(self.paths.database)) as connection, connection:
            history = connection.execute("SELECT * FROM schema_migrations WHERE version <= 6 ORDER BY version").fetchall()
            _drop_schema_v11_tables(connection)
            connection.execute("DROP TABLE live_flow_windows")
            connection.execute("DROP TABLE live_flow_checkpoint")
            connection.execute("DROP TABLE endpoint_peers")
            connection.execute("DROP TABLE device_observations")
            connection.execute("DROP TABLE topology_checkpoints")
            connection.execute("DELETE FROM schema_migrations WHERE version > 6")
            connection.execute("PRAGMA user_version = 6")

        source_bytes = self.paths.database.read_bytes()
        recovered = validate_recovery(self.paths.root)
        self.assertEqual(recovered.schema_version, 6)
        self.assertEqual(self.paths.database.read_bytes(), source_bytes)

        with self.workspace.open_workspace(self.paths.root) as upgraded:
            self.assertEqual(upgraded.schema_version, 22)
            self.assertEqual(upgraded.principal, principal)
            with _read(self.paths.database) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM topology_checkpoints").fetchone(), (0,))
                self.assertEqual(connection.execute("SELECT * FROM schema_migrations WHERE version <= 6 ORDER BY version").fetchall(), history)
        [backup] = self.paths.backups_dir.glob("schema-v6-*.sqlite3")
        with _read(backup) as connection:
            self.assertEqual(self.migrations.schema_version(connection), 6)

    def test_schema_v7_upgrade_preserves_prior_recovery_and_creates_observation_history(self):
        from app.local_runtime.recovery_open import validate_recovery

        with self.workspace.open_workspace(self.paths.root) as current:
            principal = current.principal
        with closing(sqlite3.connect(self.paths.database)) as connection, connection:
            _drop_schema_v11_tables(connection)
            connection.execute("DROP TABLE live_flow_windows")
            connection.execute("DROP TABLE live_flow_checkpoint")
            connection.execute("DROP TABLE endpoint_peers")
            connection.execute("DROP TABLE device_observations")
            connection.execute("DELETE FROM schema_migrations WHERE version > 7")
            connection.execute("PRAGMA user_version = 7")
        source_bytes = self.paths.database.read_bytes()
        self.assertEqual(validate_recovery(self.paths.root).schema_version, 7)
        self.assertEqual(self.paths.database.read_bytes(), source_bytes)

        with self.workspace.open_workspace(self.paths.root) as upgraded:
            self.assertEqual(upgraded.schema_version, 22)
            self.assertEqual(upgraded.principal, principal)
            with _read(self.paths.database) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM device_observations").fetchone(), (0,))
        [backup] = self.paths.backups_dir.glob("schema-v7-*.sqlite3")
        with _read(backup) as connection:
            self.assertEqual(self.migrations.schema_version(connection), 7)

    def test_schema_v8_upgrade_keeps_neighbor_evidence_and_starts_an_empty_registry(self):
        from app.local_runtime.device_observations import list_device_observations, save_device_observation

        observation = {
            "version": 1,
            "source": "ipv4_neighbor_cache",
            "snapshot_id": "b" * 32,
            "interface_index": 7,
            "acquired_at_ms": 42,
            "observed_at_ms": None,
            "truncated": False,
            "observations": [],
        }
        with self.workspace.open_workspace(self.paths.root) as current:
            principal = current.principal
            with self.workspace.write_workspace(self.paths.database) as connection:
                save_device_observation(connection, principal.organization_id, observation, saved_at_ms=57)
        with closing(sqlite3.connect(self.paths.database)) as connection, connection:
            _drop_schema_v11_tables(connection)
            connection.execute("DROP TABLE live_flow_windows")
            connection.execute("DROP TABLE live_flow_checkpoint")
            connection.execute("DROP TABLE endpoint_peers")
            connection.execute("DELETE FROM schema_migrations WHERE version > 8")
            connection.execute("PRAGMA user_version = 8")

        with self.workspace.open_workspace(self.paths.root) as upgraded:
            self.assertEqual(upgraded.schema_version, 22)
            self.assertEqual(upgraded.principal, principal)
            with _read(self.paths.database) as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM endpoint_peers").fetchone(), (0,))
                [retained] = list_device_observations(connection, principal.organization_id)
        [backup] = self.paths.backups_dir.glob("schema-v8-*.sqlite3")
        with _read(backup) as connection:
            self.assertEqual(self.migrations.schema_version(connection), 8)
            self.assertEqual(list_device_observations(connection, principal.organization_id), [retained])

    def test_upgrade_retains_verified_backup_and_restores_to_an_empty_root(self):
        self.paths.prepare()
        _legacy_database(self.paths.database, versioned=True)
        with _read(self.paths.database) as connection:
            before = _evidence(connection)
        with self.workspace.open_workspace(self.paths.root) as opened:
            self.assertEqual(opened.schema_version, 22)
            self.assertEqual(opened.principal.organization_id, _ORGANIZATION)
        backups = list(self.paths.backups_dir.glob("schema-v1-*.sqlite3"))
        self.assertEqual(len(backups), 1)
        backup = backups[0]
        backup_bytes = backup.read_bytes()
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.paths.backups_dir.stat().st_mode), 0o700)
        active_bytes = self.paths.database.read_bytes()

        target = self.paths_module.WorkspacePaths.from_root(self.directory / "recovery")
        self.assertEqual(self.workspace.restore_backup(backup, target.root), 1)
        with _read(target.database) as connection:
            self.assertEqual(self.migrations.schema_version(connection), 1)
            self.assertEqual(_evidence(connection), before)
        self.assertEqual(self.paths.database.read_bytes(), active_bytes)
        self.assertEqual(backup.read_bytes(), backup_bytes)
        with self.assertRaises(self.workspace.WorkspaceError):
            self.workspace.restore_backup(backup, self.paths.root)

    def test_upgrade_rolls_back_schema_and_identity_when_finalize_fails(self):
        self.paths.prepare()
        _legacy_database(self.paths.database, versioned=True)
        before = self.paths.database.read_bytes()
        initialize = self.workspace.initialize_principal

        def interrupted(connection, *, legacy=False):
            initialize(connection, legacy=legacy)
            raise self.identity.PrincipalError("Injected interruption after principal initialization")

        with patch.object(self.workspace, "initialize_principal", side_effect=interrupted):
            with self.assertRaises(self.identity.PrincipalError):
                with self.workspace.open_workspace(self.paths.root):
                    self.fail("Uncommitted workspace opened")
        self.assertEqual(self.paths.database.read_bytes(), before)
        with _read(self.paths.database) as connection:
            self.assertEqual(self.migrations.schema_version(connection), 1)
            self.assertEqual(_identity_counts(connection), (1, 1, 1, 1))
        self.assertEqual(len(list(self.paths.backups_dir.glob("schema-v1-*.sqlite3"))), 1)
        with self.workspace.open_workspace(self.paths.root) as opened:
            self.assertEqual(opened.schema_version, 22)

    def test_upgrade_honors_existing_storage_quota_and_keeps_recovery_copy(self):
        with patch.object(self.migrations, "CURRENT_SCHEMA_VERSION", 4):
            with self.workspace.open_workspace(self.paths.root) as previous:
                self.assertEqual(previous.schema_version, 4)

        with self.workspace.write_workspace(self.paths.database) as connection:
            page_size, = connection.execute("PRAGMA page_size").fetchone()
            page_count, = connection.execute("PRAGMA page_count").fetchone()
            limit = page_size * page_count
            connection.execute("UPDATE storage_policy SET workspace_limit_bytes = ?", (limit,))
        original = self.paths.database.read_bytes()

        with self.assertRaises(self.migrations.MigrationError) as rejected:
            with self.workspace.open_workspace(self.paths.root):
                self.fail("Workspace upgraded without room for the new schema")
        self.assertEqual(rejected.exception.__cause__.sqlite_errorcode, sqlite3.SQLITE_FULL)
        self.assertEqual(self.paths.database.read_bytes(), original)

        [backup] = self.paths.backups_dir.glob("schema-v4-*.sqlite3")
        backup_bytes = backup.read_bytes()
        recovery = self.paths_module.WorkspacePaths.from_root(self.directory / "quota-recovery")
        self.assertEqual(self.workspace.restore_backup(backup, recovery.root), 4)
        with _read(recovery.database) as connection:
            self.assertEqual(self.identity.load_principal(connection), previous.principal)
            self.assertEqual(self.workspace.read_storage_policy(connection)[1], limit)

        larger_limit = self.workspace.DEFAULT_WORKSPACE_LIMIT_BYTES // 2
        with self.workspace.write_workspace(self.paths.database) as connection:
            connection.execute("UPDATE storage_policy SET workspace_limit_bytes = ?", (larger_limit,))
        with self.workspace.open_workspace(self.paths.root) as upgraded:
            self.assertEqual(upgraded.schema_version, self.migrations.CURRENT_SCHEMA_VERSION)
            self.assertEqual(upgraded.principal, previous.principal)
            with _read(self.paths.database) as connection:
                self.assertEqual(self.workspace.read_storage_policy(connection)[1], larger_limit)
        self.assertEqual(backup.read_bytes(), backup_bytes)


if __name__ == "__main__":
    unittest.main()
