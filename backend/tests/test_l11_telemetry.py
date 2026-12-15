"""
[INPUT]: Uses authenticated desktop loopback requests and disposable SQLite workspaces.
[OUTPUT]: Verifies telemetry commits, replay, recovery, coverage, scope, and workspace migration.
[POS]: Exercises the durable telemetry boundary with synthetic interval counters.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import hashlib
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Barrier

from test_l08_desktop_features import BACKEND, LOCAL_CLIENT, LOCAL_URL

BATCHES = "/desktop/v1/telemetry/batches"
RECOVER = "/desktop/v1/telemetry/recover"
COVERAGE = "/desktop/v1/telemetry/coverage"
SESSION_ID = "00000000-0000-4000-8000-000000000abc"
OTHER_SESSION_ID = "00000000-0000-4000-8000-000000000def"
FOREIGN_ID = "00000000-0000-4000-8000-000000000001"
TIMESTAMP_MS = 1_767_225_600_000
COUNTERS = (28, 17, 4, 2)


def _record(seq, kind, counters=COUNTERS):
    record = {"seq": seq, "kind": kind, "observed_at_ms": TIMESTAMP_MS + (seq - 1) * 1000}
    if kind == "sample":
        rx_bytes, tx_bytes, rx_packets, tx_packets = counters
        record.update(rx_bytes=rx_bytes, tx_bytes=tx_bytes, rx_packets=rx_packets, tx_packets=tx_packets)
    return record


def _batch(*records, session_id=SESSION_ID):
    return {"version": 1, "session_id": session_id, "records": list(records)}


def _database():
    return Path(os.environ["DRISHTI_DESKTOP_DATA_ROOT"]) / "workspace" / "state.sqlite3"


@contextmanager
def _broker(generation=1, *, lose_batch_ack=False):
    import httpx
    from fastapi.testclient import TestClient

    from app.local_runtime.broker_session import BrokerSession
    from app.main import _create_desktop_app

    token = f"{generation:02x}" * 32
    app = _create_desktop_app(BrokerSession(generation=generation, token=token))

    async def drop_ack(scope, receive, send):
        # Drop a successful response at the transport boundary after the route returns.
        async def drop_success(message):
            if message["type"] == "http.response.start" and 200 <= message["status"] < 300:
                raise httpx.ReadError("simulated lost telemetry ACK")
            await send(message)

        await app(scope, receive, drop_success if scope.get("path") == BATCHES else send)

    headers = {"Authorization": f"Bearer {token}", "X-Drishti-Generation": str(generation)}
    with TestClient(drop_ack if lose_batch_ack else app, base_url=LOCAL_URL, client=LOCAL_CLIENT) as client:
        yield client, headers, app.state.workspace.principal


def _committed_state():
    with closing(sqlite3.connect(_database().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.execute("BEGIN")
        sessions = connection.execute(
            "SELECT organization_id, sensor_id, session_id, status, committed_through_seq "
            "FROM telemetry_sessions ORDER BY organization_id, sensor_id, session_id"
        ).fetchall()
        receipts = connection.execute(
            "SELECT organization_id, sensor_id, session_id, seq, record_digest "
            "FROM telemetry_receipts ORDER BY organization_id, sensor_id, session_id, seq"
        ).fetchall()
        windows = connection.execute(
            "SELECT organization_id, sensor_id, session_id, seq, observed_at_ms, "
            "rx_bytes, tx_bytes, rx_packets, tx_packets FROM telemetry_windows "
            "ORDER BY organization_id, sensor_id, session_id, seq"
        ).fetchall()
    return sessions, receipts, windows


def _assert_ack(checks, response, seq, session_id=SESSION_ID):
    checks.assertEqual(response.status_code, 200, response.text)
    checks.assertEqual(response.json(), {"session_id": session_id, "committed_through_seq": seq})


def _assert_initial_sample(checks, state, principal):
    scope = (principal.organization_id, principal.installation_id, SESSION_ID)
    sessions, receipts, windows = state
    checks.assertEqual(sessions, [(*scope, "active", 2)])
    checks.assertEqual([row[:-1] for row in receipts], [(*scope, 1), (*scope, 2)])
    checks.assertEqual(windows, [(*scope, 2, TIMESTAMP_MS + 1000, *COUNTERS)])


def _probe_replay(checks):
    import httpx

    payload = _batch(_record(1, "start"), _record(2, "sample"))
    with _broker(lose_batch_ack=True) as (client, headers, principal):
        with checks.assertRaisesRegex(httpx.ReadError, "simulated lost telemetry ACK"):
            client.post(BATCHES, json=payload, headers=headers)
        committed = _committed_state()
        _assert_initial_sample(checks, committed, principal)

    with _broker(2) as (client, headers, restarted_principal):
        checks.assertEqual(restarted_principal, principal)
        _assert_ack(checks, client.post(BATCHES, json=payload, headers=headers), 2)
        checks.assertEqual(_committed_state(), committed)


def _probe_rejections(checks):
    start, sample, next_sample = _record(1, "start"), _record(2, "sample"), _record(3, "sample")
    with _broker() as (client, headers, principal):
        _assert_ack(checks, client.post(BATCHES, json=_batch(start, sample), headers=headers), 2)
        committed = _committed_state()
        _assert_initial_sample(checks, committed, principal)

        for label, payload in (
            ("conflicting replay with a new tail", _batch(start, {**sample, "rx_bytes": 29}, next_sample)),
            ("gap between batches", _batch(_record(4, "sample"))),
        ):
            with checks.subTest(label=label):
                response = client.post(BATCHES, json=payload, headers=headers)
                checks.assertEqual(response.status_code, 409, response.text)
                checks.assertEqual(_committed_state(), committed)

        _assert_ack(checks, client.post(BATCHES, json=_batch(sample, next_sample), headers=headers), 3)
        sessions, receipts, windows = _committed_state()
        scope = (principal.organization_id, principal.installation_id, SESSION_ID)
        checks.assertEqual(sessions, [(*scope, "active", 3)])
        checks.assertEqual([row[:-1] for row in receipts], [(*scope, 1), (*scope, 2), (*scope, 3)])
        checks.assertEqual(windows, [*committed[2], (*scope, 3, TIMESTAMP_MS + 2000, *COUNTERS)])


def _probe_race(checks):
    payload = _batch(_record(1, "start"), _record(2, "sample"))
    ready = Barrier(2, timeout=5)
    with _broker() as (client, headers, principal):
        def submit():
            ready.wait()
            response = client.post(BATCHES, json=payload, headers=headers)
            return response, _committed_state()

        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = [pool.submit(submit) for _ in range(2)]
            for request in requests:
                response, committed = request.result()
                _assert_ack(checks, response, 2)
                _assert_initial_sample(checks, committed, principal)


def _probe_scope(checks):
    payload = _batch(_record(1, "start"), _record(2, "sample"))
    with _broker() as (client, headers, principal):
        for method, path, body in (("POST", BATCHES, payload), ("POST", RECOVER, None), ("GET", COVERAGE, None)):
            with checks.subTest(path=path):
                response = client.request(method, path, json=body)
                checks.assertEqual(response.status_code, 401, response.text)
                response = client.request(method, path, json=body, headers={**headers, "X-Drishti-Generation": "2"})
                checks.assertEqual(response.status_code, 409, response.text)

        for key in ("workspace_id", "organization_id", "installation_id", "sensor_id"):
            with checks.subTest(scope_field=key):
                response = client.post(BATCHES, json={**payload, key: FOREIGN_ID}, headers=headers)
                checks.assertIn(response.status_code, (400, 422), response.text)
                checks.assertEqual(_committed_state(), ([], [], []))

        _assert_ack(checks, client.post(BATCHES, json=payload, headers=headers), 2)
        _assert_initial_sample(checks, _committed_state(), principal)


def _probe_recovery(checks):
    with _broker() as (client, headers, principal):
        payload = _batch(_record(1, "start"), _record(2, "sample"))
        _assert_ack(checks, client.post(BATCHES, json=payload, headers=headers), 2)
        _assert_initial_sample(checks, _committed_state(), principal)

    local = (principal.organization_id, principal.installation_id, SESSION_ID)
    foreign = (principal.organization_id, FOREIGN_ID, SESSION_ID)
    with closing(sqlite3.connect(_database())) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(
            "INSERT INTO telemetry_sessions (organization_id, sensor_id, session_id, started_at_ms, status) "
            "VALUES (?, ?, ?, ?, 'active')", (*foreign, TIMESTAMP_MS),
        )
    _, accepted_receipts, accepted_windows = _committed_state()

    with _broker(2) as (client, headers, restarted_principal):
        checks.assertEqual(restarted_principal, principal)
        recovery_headers = {**headers, "X-Drishti-Recovery": "1"}
        response = client.post(RECOVER, headers=recovery_headers)
        checks.assertEqual(response.status_code, 200, response.text)
        checks.assertEqual(response.json(), {"recovery_id": 1, "interrupted_sessions": 1})
        sessions, receipts, windows = _committed_state()
        checks.assertCountEqual(sessions, [(*local, "interrupted", 2), (*foreign, "active", 0)])
        checks.assertEqual(receipts, accepted_receipts)
        checks.assertEqual(windows, accepted_windows)

        fresh = _batch(_record(1, "start"), session_id=OTHER_SESSION_ID)
        _assert_ack(checks, client.post(BATCHES, json=fresh, headers=headers), 1, OTHER_SESSION_ID)
        retried = client.post(RECOVER, headers=recovery_headers)
        checks.assertEqual(retried.json(), response.json())
        sessions, receipts, windows = _committed_state()
        new_scope = (*local[:2], OTHER_SESSION_ID)
        checks.assertCountEqual(sessions, [
            (*local, "interrupted", 2), (*foreign, "active", 0), (*new_scope, "active", 1),
        ])
        checks.assertCountEqual([row[:-1] for row in receipts], [
            (*local, 1), (*local, 2), (*new_scope, 1),
        ])
        checks.assertEqual(windows, accepted_windows)


def _coverage(checks, client, headers):
    response = client.get(COVERAGE, headers=headers)
    checks.assertEqual(response.status_code, 200, response.text)
    return response.json()


def _probe_coverage(checks):
    start, sample = _record(1, "start"), _record(2, "sample")
    missing_counter = {key: value for key, value in sample.items() if key != "tx_packets"}
    with _broker() as (client, headers, principal):
        empty = _coverage(checks, client, headers)
        for label, payload in (
            ("unknown version", {**_batch(start, sample), "version": 2}),
            ("noncanonical ID", _batch(start, sample, session_id=SESSION_ID.upper())),
            ("missing interval counter", _batch(start, missing_counter)),
            ("nonconsecutive records", _batch(start, _record(3, "sample"))),
        ):
            with checks.subTest(label=label):
                response = client.post(BATCHES, json=payload, headers=headers)
                checks.assertIn(response.status_code, (400, 422), response.text)
                checks.assertEqual(_committed_state(), ([], [], []))
                checks.assertEqual(_coverage(checks, client, headers), empty)

        unavailable = _batch(start, _record(2, "unavailable"))
        _assert_ack(checks, client.post(BATCHES, json=unavailable, headers=headers), 2)
        scope = (principal.organization_id, principal.installation_id)
        sessions, _, windows = _committed_state()
        checks.assertEqual(sessions, [(*scope, SESSION_ID, "unavailable", 2)])
        checks.assertEqual(windows, [])
        unavailable_coverage = _coverage(checks, client, headers)

        zero_counters = (0, 0, 0, 0)
        observed_zero = _batch(start, _record(2, "sample", zero_counters), session_id=OTHER_SESSION_ID)
        _assert_ack(checks, client.post(BATCHES, json=observed_zero, headers=headers), 2, OTHER_SESSION_ID)
        checks.assertEqual(_committed_state()[2], [(*scope, OTHER_SESSION_ID, 2, TIMESTAMP_MS + 1000, *zero_counters)])
        checks.assertNotEqual(_coverage(checks, client, headers), unavailable_coverage)


def _probe_migration(checks):
    from app.local_runtime import schema_v1, schema_v2
    from app.local_runtime.migrations import schema_version
    from app.local_runtime.workspace import open_workspace, restore_backup

    path = _database()
    path.parent.mkdir(parents=True, mode=0o700)
    path.parent.parent.chmod(0o700)
    path.touch(mode=0o600)
    organization = (SESSION_ID, "Retained Fixture Workspace", "retained-fixture", "2026-01-01", "2026-01-01")
    principal = (1, FOREIGN_ID, OTHER_SESSION_ID, SESSION_ID)
    with closing(sqlite3.connect(path, isolation_level=None)) as connection:
        connection.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)")
        for version, statements in enumerate((schema_v1.STATEMENTS, schema_v2.STATEMENTS), start=1):
            for statement in statements:
                connection.execute(statement)
            checksum = hashlib.sha256("\0".join(statements).encode()).hexdigest()
            connection.execute("INSERT INTO schema_migrations VALUES (?, ?)", (version, checksum))
        connection.execute("PRAGMA user_version = 2")
        connection.execute(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", organization
        )
        connection.execute("INSERT INTO workspace_meta VALUES (?, ?, ?, ?)", principal)
        checks.assertEqual(schema_version(connection), 2)
    with open_workspace(path.parent.parent) as workspace:
        checks.assertEqual(workspace.schema_version, 22)
        checks.assertEqual(workspace.principal.installation_id, principal[1])

    with closing(sqlite3.connect(path)) as connection:
        checks.assertEqual(schema_version(connection), 22)
        checks.assertEqual(connection.execute(
            "SELECT id, name, slug, created_at, updated_at FROM organizations"
        ).fetchall(), [organization])
        checks.assertEqual(connection.execute("SELECT * FROM workspace_meta").fetchall(), [principal])
        checks.assertEqual(connection.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall(), [
            (1,), (2,), (3,), (4,), (5,), (6,), (7,), (8,), (9,), (10,),
            (11,), (12,), (13,), (14,), (15,), (16,), (17,), (18,), (19,), (20,), (21,), (22,),
        ])
    checks.assertEqual(_committed_state(), ([], [], []))
    backups = list((path.parent / "backups").glob("schema-v2-*.sqlite3"))
    checks.assertEqual(len(backups), 1)
    recovery = path.parent.parent.with_name("recovery")
    checks.assertEqual(restore_backup(backups[0], recovery), 2)
    with closing(sqlite3.connect(recovery / "workspace" / "state.sqlite3")) as connection:
        checks.assertEqual(schema_version(connection), 2)
        checks.assertEqual(connection.execute("SELECT * FROM workspace_meta").fetchone(), principal)


def _probe_commit_failure(checks):
    from unittest.mock import patch

    from app.local_runtime import telemetry_routes

    class CommitFailure(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            if sql == "COMMIT":
                raise sqlite3.OperationalError("synthetic failed commit")
            return super().execute(sql, parameters)

    @contextmanager
    def failing_writer(database):
        with closing(sqlite3.connect(database, factory=CommitFailure, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection

    with _broker() as (client, headers, principal):
        payload = _batch(_record(1, "start"), _record(2, "sample"))
        with patch.object(telemetry_routes, "write_workspace", failing_writer):
            response = client.post(BATCHES, json=payload, headers=headers)
        checks.assertEqual(response.status_code, 503, response.text)
        checks.assertNotIn("synthetic failed commit", response.text)
        checks.assertEqual(_committed_state(), ([], [], []))
        _assert_ack(checks, client.post(BATCHES, json=payload, headers=headers), 2)
        _assert_initial_sample(checks, _committed_state(), principal)


def _probe_storage_pressure_and_retention(checks):
    from types import SimpleNamespace
    from unittest.mock import patch

    with _broker() as (client, headers, principal):
        old = _batch(_record(1, "start"), _record(2, "sample"), _record(3, "pause"))
        _assert_ack(checks, client.post(BATCHES, json=old, headers=headers), 3)
        current = _batch(_record(1, "start"), session_id=OTHER_SESSION_ID)
        before = _committed_state()
        with patch("shutil.disk_usage", return_value=SimpleNamespace(free=0)):
            response = client.post(BATCHES, json=current, headers=headers)
            checks.assertEqual(response.status_code, 507, response.text)
            checks.assertIn("workspace_storage_pressure", response.text)
            checks.assertEqual(client.get(COVERAGE, headers=headers).status_code, 200)
        checks.assertEqual(_committed_state(), before)

        _assert_ack(checks, client.post(BATCHES, json=old, headers=headers), 3)
        retention = {**headers, "X-Drishti-Recovery": "1", "X-Drishti-Maintenance": "retention"}
        future_ns = (TIMESTAMP_MS + 31 * 86_400_000) * 1_000_000
        with patch("app.local_runtime.telemetry_routes.time.time_ns", return_value=future_ns):
            response = client.post(RECOVER, headers=retention)
        checks.assertEqual(response.status_code, 200, response.text)
        checks.assertEqual(_committed_state(), ([], [], []))
        with closing(sqlite3.connect(_database())) as connection:
            checks.assertEqual(connection.execute(
                "SELECT organization_id, sensor_id, deleted_sessions FROM storage_retention_audit"
            ).fetchall(), [(principal.organization_id, principal.installation_id, 1)])
        _assert_ack(checks, client.post(BATCHES, json=current, headers=headers), 1, OTHER_SESSION_ID)


class DesktopTelemetryTest(unittest.TestCase):
    def run_probe(self, probe):
        with tempfile.TemporaryDirectory(prefix="drishtinet-l11-") as directory:
            sandbox = Path(directory).resolve()
            completed = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), "--probe", probe.__name__],
                cwd=sandbox,
                env={"PYTHONPATH": str(BACKEND), "APP_ENV": "desktop-release",
                     "DRISHTI_DESKTOP_DATA_ROOT": str(sandbox / "private-workspace")},
                capture_output=True, text=True, timeout=30,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_replay_after_lost_ack_and_restart(self):
        self.run_probe(_probe_replay)

    def test_conflicting_replay_and_gap_leave_the_committed_prefix_intact(self):
        self.run_probe(_probe_rejections)

    def test_concurrent_duplicate_batches_commit_one_copy(self):
        self.run_probe(_probe_race)

    def test_telemetry_scope_comes_from_authenticated_workspace(self):
        self.run_probe(_probe_scope)

    def test_recovery_interrupts_only_the_local_installation_and_allows_a_fresh_session(self):
        self.run_probe(_probe_recovery)

    def test_malformed_batches_leave_coverage_empty_and_observed_zero_is_distinct(self):
        self.run_probe(_probe_coverage)

    def test_v2_migration_preserves_workspace_data_and_identity(self):
        self.run_probe(_probe_migration)

    def test_failed_commit_leaves_no_ack_or_partial_telemetry(self):
        self.run_probe(_probe_commit_failure)

    def test_storage_pressure_preserves_reads_and_retention_records_deletion(self):
        self.run_probe(_probe_storage_pressure_and_retention)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        suite = unittest.TestSuite([unittest.FunctionTestCase(lambda: globals()[sys.argv[2]](unittest.TestCase()))])
        sys.exit(not unittest.TextTestRunner().run(suite).wasSuccessful())
    unittest.main()
