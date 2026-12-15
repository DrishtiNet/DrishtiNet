"""
[INPUT]: Uses the desktop app factory with synthetic broker sessions and the operator CLI in isolated processes.
[OUTPUT]: Verifies workspace readiness, lease lifetime, and redacted failures.
[POS]: Exercises the L05 runtime contract with disposable SQLite databases.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from time import time_ns

BACKEND = Path(__file__).resolve().parents[1]
LOCAL_URL = "http://127.0.0.1"
LOCAL_CLIENT = ("127.0.0.1", 34567)


def _desktop_client(app, session):
    from fastapi.testclient import TestClient

    return TestClient(
        app,
        base_url=LOCAL_URL,
        client=LOCAL_CLIENT,
        headers={
            "Authorization": f"Bearer {session.token}",
            "X-Drishti-Generation": str(session.generation),
        },
    )


def _expected_health(app, *, generation=1, error=None):
    ready = error is None
    body = {
        "status": "ok" if ready else "unavailable",
        "service": "drishtinet",
        "version": app.version,
        "profile": "desktop-release",
        "ready": ready,
        "egress": "offline",
        "generation": generation,
        "capabilities": {"workspace": ready, "forecast": False, "monitoring": False},
    }
    if ready:
        from app.local_runtime.migrations import CURRENT_SCHEMA_VERSION

        body["schema_version"] = CURRENT_SCHEMA_VERSION
    else:
        body["error"] = {"code": error}
    return body


def _verify_startup():
    from app.local_runtime.broker_session import BrokerSession
    from app.main import _create_desktop_app

    checks = unittest.TestCase()
    session = BrokerSession(generation=1, token="a" * 64)
    app = _create_desktop_app(session)
    with _desktop_client(app, session) as client:
        response = client.get("/health")
        checks.assertEqual(response.status_code, 200, response.text)
        checks.assertEqual(response.json(), _expected_health(app))
        checks.assertEqual(response.headers["Cache-Control"], "no-store")
        checks.assertEqual(client.get("/health", headers={"Host": "localhost"}).status_code, 403)
        checks.assertEqual(client.get("/health", headers={"Origin": LOCAL_URL}).status_code, 403)
        checks.assertEqual(client.get("/api/assets").status_code, 404)
        checks.assertEqual(client.post("/api/auth/login").status_code, 404)
        checks.assertEqual(client.get("/openapi.json").status_code, 404)

        capture = {
            "record_id": "c" * 32,
            "summary": {
                "source": "imported_pcap", "format": "pcapng", "packet_count": 1,
                "captured_bytes": 60, "original_bytes": 60, "truncated_packets": 0,
                "first_timestamp_ms": 42, "last_timestamp_ms": 42,
                "protocols": [{"name": "UDP", "packet_count": 1}],
            },
        }
        saved = client.post("/desktop/v1/captures/save", json=capture)
        checks.assertEqual(saved.status_code, 200, saved.text)
        checks.assertEqual(client.post("/desktop/v1/captures/save", json=capture).json(), saved.json())
        checks.assertEqual(
            client.post("/desktop/v1/captures/history", json={}).json(),
            {"records": [saved.json()], "next_cursor": None},
        )
        checks.assertEqual(
            client.post("/desktop/v1/captures/history", json={}, headers={"Authorization": "Bearer invalid"}).status_code,
            401,
        )

        principal = app.state.workspace.principal
        observation = {
            "version": 1, "source": "ipv4_neighbor_cache", "snapshot_id": "d" * 32,
            "interface_index": 7, "acquired_at_ms": 42, "observed_at_ms": None,
            "observations": [], "truncated": False,
        }
        save_path = "/desktop/v1/device-observations/save"
        history_path = "/desktop/v1/device-observations/history"
        checks.assertNotEqual(client.post(save_path, json=observation, headers={"X-Drishti-Generation": "2"}).status_code, 200)
        checks.assertEqual(client.post(save_path, json={**observation, "organization_id": "other"}).status_code, 400)
        checks.assertEqual(client.post(history_path, json={}).json(), {"records": []})
        observation_saved = client.post(save_path, json=observation)
        checks.assertEqual(observation_saved.status_code, 200, observation_saved.text)
        checks.assertEqual(client.post(save_path, json=observation).json(), observation_saved.json())
        flow_path = "/desktop/v1/live-flow-history"
        flow_end = time_ns() // 1_000_000
        flow = {
            "version": 1, "source": "macos_pcap_bpf", "session_id": "a" * 32,
            "generation": 1, "interface_index": 7, "seq": 1, "start_ms": flow_end - 5000,
            "end_ms": flow_end, "coverage": "complete", "gaps": None, "flows": [],
        }
        checks.assertEqual(client.post(f"{flow_path}/commit", json=flow).status_code, 409)
        checks.assertEqual(client.post(f"{flow_path}/history", json={}).json(), {"windows": [], "next_cursor": None})
        approved = client.post(f"{flow_path}/approve", json={"interface_index": 7, "local_addresses": ["192.0.2.2"]})
        checks.assertEqual(approved.status_code, 200, approved.text)
        flow.update(approved.json())
        receipt = client.post(f"{flow_path}/commit", json=flow)
        checks.assertEqual(receipt.status_code, 200, receipt.text)
        checks.assertEqual(receipt.json(), {"session_id": flow["session_id"], "committed_through_seq": 1})
        checks.assertEqual(client.post(f"{flow_path}/commit", json=flow).json(), receipt.json())
        checks.assertEqual(client.post(f"{flow_path}/retire", json=approved.json()).status_code, 200)
        checks.assertEqual(client.post(f"{flow_path}/commit", json=flow).status_code, 409)
        second_session = BrokerSession(generation=2, token="b" * 64)
        second_app = _create_desktop_app(second_session)
        with _desktop_client(second_app, second_session) as second:
            locked = second.get("/health")
            checks.assertEqual(locked.status_code, 503, locked.text)
            checks.assertEqual(locked.json(), _expected_health(app, generation=2, error="workspace_in_use"))
        checks.assertEqual(client.get("/health").status_code, 200)

    checks.assertIsNone(app.state.workspace)
    with _desktop_client(second_app, second_session) as client:
        checks.assertEqual(client.get("/health").json(), _expected_health(app, generation=2))
        checks.assertEqual(second_app.state.workspace.principal, principal)
        checks.assertEqual(client.post(history_path, json={}).json(), {
            "records": [{
                **observation, **observation_saved.json(), "identity_confidence": "cache_only",
                "current_presence": "unknown", "coverage": "partial",
            }],
        })
        checks.assertEqual(client.post(f"{flow_path}/history", json={}).json(), {
            "windows": [flow], "next_cursor": None,
        })
        checks.assertEqual(client.post(f"{flow_path}/commit", json=flow).status_code, 409)
    checks.assertNotIn("app.db", sys.modules)
    checks.assertNotIn("app.services.telegram_alerts", sys.modules)


def _verify_invalid_workspace(problem):
    from app.local_runtime.broker_session import BrokerSession
    from app.local_runtime.workspace import open_workspace
    from app.main import _create_desktop_app

    checks = unittest.TestCase()
    session = BrokerSession(generation=1, token="a" * 64)
    app = _create_desktop_app(session)
    root = Path(os.environ["DRISHTI_DESKTOP_DATA_ROOT"])
    with open_workspace(root):
        pass
    database = root / "workspace" / "state.sqlite3"
    with closing(sqlite3.connect(database)) as connection, connection:
        if problem == "schema":
            connection.execute("PRAGMA user_version = 999")
        else:
            connection.execute("DELETE FROM workspace_meta")
    before = database.read_bytes()

    expected_error = {
        "schema": "workspace_schema_invalid",
        "principal": "workspace_identity_invalid",
    }[problem]
    with _desktop_client(app, session) as client:
        response = client.get("/health")
        checks.assertEqual(response.status_code, 503, response.text)
        checks.assertEqual(response.json(), _expected_health(app, error=expected_error))
        checks.assertEqual(response.headers["Cache-Control"], "no-store")
        checks.assertIsNone(app.state.workspace)
    checks.assertEqual(database.read_bytes(), before)


class DesktopReadinessTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix="drishtinet-l05-desktop-"))
        self.sandbox = Path(directory).resolve()
        self.root = self.sandbox / "operator-private-root"
        self.env = {
            "PYTHONPATH": str(BACKEND),
            "APP_ENV": "desktop-release",
            "DRISHTI_DESKTOP_DATA_ROOT": str(self.root),
            "DATABASE_URL": "postgresql://legacy-user:synthetic-secret@fixture.example.invalid/db",
        }

    def run_child(self, *arguments, **overrides):
        return subprocess.run(
            [sys.executable, "-B", *arguments],
            cwd=self.sandbox,
            env={**self.env, **overrides},
            capture_output=True,
            text=True,
            timeout=30,
        )

    def verify_probe(self, *arguments):
        completed = self.run_child(str(Path(__file__).resolve()), *arguments)
        output = completed.stdout + completed.stderr
        self.assertEqual(completed.returncode, 0, output)
        self.assertNotIn(str(self.root), output)
        self.assertNotIn("synthetic-secret", output)

    def test_fresh_desktop_health_and_writer_lifetime(self):
        self.verify_probe("startup")

    def test_invalid_schema_or_identity_denies_readiness_without_writes(self):
        for problem in ("schema", "principal"):
            with self.subTest(problem=problem):
                self.root = self.sandbox / problem
                self.env["DRISHTI_DESKTOP_DATA_ROOT"] = str(self.root)
                self.verify_probe("invalid", problem)

    def test_operator_cli_requires_desktop_profile(self):
        source = self.sandbox / "synthetic-export.sqlite3"
        completed = self.run_child(
            "-m", "app.local_runtime", "import-legacy", str(source),
            APP_ENV="development",
        )
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("Select desktop-release", completed.stderr)
        self.assertNotIn(str(source), completed.stderr)
        self.assertFalse(self.root.exists())


if __name__ == "__main__":
    if sys.argv[1] == "startup":
        _verify_startup()
    else:
        _verify_invalid_workspace(sys.argv[2])
