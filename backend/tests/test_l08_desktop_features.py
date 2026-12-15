"""
[INPUT]: Uses isolated FastAPI clients, the desktop broker session, SQLite fixtures, and a synthetic forecast engine.
[OUTPUT]: Verifies broker authorization, scoped topology reads and checkpoints, browser parity, and forecast availability.
[POS]: Exercises the L08 desktop reads and their browser equivalents in separate profile processes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import ModuleType
from unittest.mock import AsyncMock, Mock, patch

BACKEND = Path(__file__).resolve().parents[1]
LOCAL_URL = "http://127.0.0.1"
LOCAL_CLIENT = ("127.0.0.1", 34567)
GENERATION = 7
TOKEN = "a5" * 32
AUTHORIZATION = {"Authorization": f"Bearer {TOKEN}"}
GENERATION_HEADER = "X-Drishti-Generation"
BROKER_HEADERS = {**AUTHORIZATION, GENERATION_HEADER: str(GENERATION)}
INVENTORY_ROUTE = "/desktop/v1/inventory"
GRAPH_ROUTE = "/desktop/v1/graph"
FORECAST_ROUTE = "/desktop/v1/forecast/preview"

BROWSER_ORG = "00000000-0000-4000-8000-000000000001"
FOREIGN_ORG = "00000000-0000-4000-8000-000000000002"
ROUTER = "00000000-0000-4000-8000-000000000101"
DATABASE = "00000000-0000-4000-8000-000000000102"
FOREIGN_ROUTER = "00000000-0000-4000-8000-000000000103"
FOREIGN_DATABASE = "00000000-0000-4000-8000-000000000104"
TIMESTAMP = "2026-11-28 00:00:00"


def _desktop_app_and_client():
    from fastapi.testclient import TestClient

    from app.local_runtime.broker_session import BrokerSession
    from app.main import _create_desktop_app

    app = _create_desktop_app(BrokerSession(generation=GENERATION, token=TOKEN))
    return app, TestClient(app, base_url=LOCAL_URL, client=LOCAL_CLIENT)


def _desktop_database():
    return Path(os.environ["DRISHTI_DESKTOP_DATA_ROOT"]) / "workspace" / "state.sqlite3"


def _json_response(checks, response, status=200):
    checks.assertEqual(response.status_code, status, response.text)
    return response.json()


def _seed_topology(database, local_org):
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(
            "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (FOREIGN_ORG, "Foreign Fixture", "foreign-fixture", TIMESTAMP, TIMESTAMP),
        )
        connection.executemany(
            """INSERT INTO assets (
                id, org_id, hostname, ip, kind, zone, cvss, criticality, dollar_value,
                business_value, status, is_crown_jewel, is_internet_exposed, internet_facing,
                asset_type, risk_score, blast_radius_count, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 2, 0, 0, 'online', 0, 0, 0, 'server', 0, 0, ?, ?)""",
            [
                (*row, TIMESTAMP, TIMESTAMP)
                for row in (
                    (ROUTER, local_org, "router.fixture.invalid", "192.0.2.10", "router", "dmz"),
                    (DATABASE, local_org, None, "192.0.2.11", "database", None),
                    (FOREIGN_ROUTER, FOREIGN_ORG, "foreign-router.invalid", "192.0.2.20", "router", "dmz"),
                    (FOREIGN_DATABASE, FOREIGN_ORG, "foreign-db.invalid", "192.0.2.21", "database", None),
                )
            ],
        )
        connection.executemany(
            """INSERT INTO connections (id, org_id, from_asset_id, to_asset_id, weight)
            VALUES (?, ?, ?, ?, 1)""",
            (
                ("local", local_org, ROUTER, DATABASE),
                ("foreign", FOREIGN_ORG, FOREIGN_ROUTER, FOREIGN_DATABASE),
                ("foreign-owned", FOREIGN_ORG, DATABASE, ROUTER),
                ("foreign-target", local_org, ROUTER, FOREIGN_ROUTER),
                ("foreign-source", local_org, FOREIGN_DATABASE, DATABASE),
            ),
        )


def _sorted_topology(assets, nodes, edges):
    return {
        "assets": sorted(assets, key=lambda asset: asset["id"]),
        "nodes": sorted(nodes, key=lambda node: node["id"]),
        "edges": sorted(edges, key=lambda edge: (edge["source"], edge["target"])),
    }


def _probe_browser_topology():
    from fastapi.testclient import TestClient

    from app.core.security import make_token
    from app.db import SessionLocal, engine
    from app.main import app
    from app.models import Organization, User

    checks = unittest.TestCase()
    try:
        with TestClient(app) as client:
            with SessionLocal() as db:
                db.add(Organization(id=BROWSER_ORG, name="Browser Fixture", slug="browser-fixture"))
                db.flush()
                user = User(org_id=BROWSER_ORG, role="viewer", email="viewer@fixture.invalid",
                            password_hash="unused-fixture-hash")
                db.add(user)
                db.commit()
            _seed_topology(Path("browser.sqlite3"), BROWSER_ORG)
            headers = {"Authorization": f"Bearer {make_token(user.id, BROWSER_ORG, user.role)}"}
            inventory = _json_response(checks, client.get("/api/assets", headers=headers))
            graph = _json_response(checks, client.get("/api/graph", headers=headers))
    finally:
        engine.dispose()

    print(json.dumps(_sorted_topology(
        [{"id": row["id"], "name": row["hostname"] or row["ip"], "kind": row["asset_type"], "zone": row["zone"]}
         for row in inventory],
        [{"id": row["id"], "label": row["data"]["label"], "kind": row["data"]["asset_type"]}
         for row in graph["nodes"]],
        [{"source": row["source"], "target": row["target"]} for row in graph["edges"]],
    )))


def _probe_desktop_topology():
    checks = unittest.TestCase()
    app, client = _desktop_app_and_client()
    with client:
        local_org = app.state.workspace.principal.organization_id
        # The schema permits these rows. Desktop identity validation requires a single
        # organization at open, so inject them after readiness to exercise read scope.
        _seed_topology(_desktop_database(), local_org)
        inventory = _json_response(checks, client.get(INVENTORY_ROUTE, headers=BROKER_HEADERS))
        graph = _json_response(checks, client.get(GRAPH_ROUTE, headers=BROKER_HEADERS))
        isolated_id = "00000000-0000-4000-8000-000000000105"
        offline_node = {"id": isolated_id, "label": "offline.fixture.invalid", "kind": "router"}
        with closing(sqlite3.connect(_desktop_database())) as connection, connection:
            connection.execute(
                """INSERT INTO assets (
                       id, org_id, hostname, kind, cvss, criticality, dollar_value, business_value,
                       status, is_crown_jewel, is_internet_exposed, internet_facing,
                       asset_type, risk_score, blast_radius_count, created_at, updated_at
                   )
                   SELECT ?, org_id, ?, kind, cvss, criticality, dollar_value, business_value,
                          'offline', is_crown_jewel, is_internet_exposed, internet_facing,
                          asset_type, risk_score, blast_radius_count, created_at, updated_at
                   FROM assets WHERE id = ?""",
                (isolated_id, offline_node["label"], ROUTER),
            )
        nodes = [*graph["nodes"], offline_node]
        checks.assertEqual(
            _json_response(checks, client.get(GRAPH_ROUTE, headers=BROKER_HEADERS)),
            {**graph, "nodes": nodes},
        )
        with closing(sqlite3.connect(_desktop_database())) as connection, connection:
            connection.execute("DELETE FROM connections WHERE id = 'local'")
            connection.execute("UPDATE assets SET status = 'offline' WHERE org_id = ?", (local_org,))
        linkless_graph = _json_response(checks, client.get(GRAPH_ROUTE, headers=BROKER_HEADERS))
        checks.assertEqual(linkless_graph, {"nodes": nodes, "edges": [], "truncated": False})
    checks.assertEqual(inventory.keys(), {"assets", "truncated"})
    checks.assertEqual(graph.keys(), {"nodes", "edges", "truncated"})
    checks.assertIs(inventory["truncated"], False)
    checks.assertIs(graph["truncated"], False)
    print(json.dumps(_sorted_topology(inventory["assets"], graph["nodes"], graph["edges"])))


def _probe_authorization():
    checks = unittest.TestCase()
    app, client = _desktop_app_and_client()
    router = AsyncMock(wraps=app.router.__call__)
    with patch.object(app, "router", router), client:
        _json_response(checks, client.get("/health", headers=BROKER_HEADERS))
        router.assert_awaited()
        router.reset_mock()
        router.side_effect = AssertionError("Rejected request reached application routing")
        for path in (INVENTORY_ROUTE, GRAPH_ROUTE, FORECAST_ROUTE):
            for headers, status, code in (
                ({GENERATION_HEADER: str(GENERATION)}, 401, "unauthorized"),
                (AUTHORIZATION, 401, "unauthorized"),
                ({**BROKER_HEADERS, "Authorization": f"Bearer {'b0' * 32}"}, 401, "unauthorized"),
                ({**BROKER_HEADERS, GENERATION_HEADER: str(GENERATION - 1)}, 409, "stale_generation"),
            ):
                with checks.subTest(path=path, code=code):
                    response = client.get(path, headers=headers)
                    checks.assertEqual(_json_response(checks, response, status)["error"]["code"], code)
                    checks.assertNotIn(TOKEN, response.text)
        router.assert_not_called()


def _probe_fresh_workspace():
    from ml_engine.artifact_integrity import BASELINE_SHA256
    from ml_engine.forecast_contract import make_model_contract
    from test_l02_boundaries import fixture_forecast

    checks = unittest.TestCase()
    prediction = fixture_forecast()
    inference = Mock(return_value=prediction)
    synthetic_engine = ModuleType("ml_engine.engine")
    synthetic_engine.WorldModelEngine = Mock(return_value=Mock(forecast=inference))
    with patch.dict(sys.modules, {synthetic_engine.__name__: synthetic_engine}):
        app, client = _desktop_app_and_client()
        with client:
            checks.assertIsNotNone(app.state.workspace)
            checks.assertEqual(client.post("/api/auth/login", headers=BROKER_HEADERS).status_code, 404)
            inventory = _json_response(checks, client.get(INVENTORY_ROUTE, headers=BROKER_HEADERS))
            graph = _json_response(checks, client.get(GRAPH_ROUTE, headers=BROKER_HEADERS))
            preview = _json_response(checks, client.get(FORECAST_ROUTE, headers=BROKER_HEADERS))
            checks.assertEqual(inventory, {"assets": [], "truncated": False})
            checks.assertEqual(graph, {"nodes": [], "edges": [], "truncated": False})
            checks.assertEqual(preview, {"source": "bundled_sample", "forecast": {
                **prediction, "status": "completed", "job_id": None,
                "model_contract": make_model_contract(BASELINE_SHA256, topology_available=False),
                "evidence_status": "insufficient_evidence",
                "matched_assets": [], "matched_paths": [], "unresolved_hosts": [],
                "graph_exposure_usd": None, "recalculated_exposure_usd": 0.0,
                "remediation_action_id": None,
            }})
    inference.assert_called_once()
    checks.assertIsNone(inference.call_args.kwargs.get("pcap_path"))
    checks.assertEqual(Path(inference.call_args.kwargs["csv_path"]).resolve(),
                       BACKEND / "test_data" / "benign_traffic.csv")

    with closing(sqlite3.connect(_desktop_database())) as connection:
        checks.assertEqual(connection.execute("SELECT slug FROM organizations").fetchall(), [("local-workspace",)])
        for table in ("users", "agents", "endpoint_agents", "endpoint_pairing_sessions", "forecast_jobs",
                      "remediation_actions"):
            with checks.subTest(table=table):
                checks.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone(), (0,))


def _probe_forecast_unavailable():
    checks = unittest.TestCase()
    synthetic_engine = ModuleType("ml_engine.engine")
    synthetic_engine.WorldModelEngine = Mock(side_effect=RuntimeError("synthetic missing checkpoint"))
    with patch.dict(sys.modules, {synthetic_engine.__name__: synthetic_engine}):
        _, client = _desktop_app_and_client()
        with client:
            response = client.get(FORECAST_ROUTE, headers=BROKER_HEADERS)
            result = _json_response(checks, response, 503)
            checks.assertNotIn("forecast", result)
            checks.assertNotIn("synthetic missing checkpoint", response.text)
            checks.assertEqual(client.get(INVENTORY_ROUTE, headers=BROKER_HEADERS).status_code, 200)
    synthetic_engine.WorldModelEngine.assert_called_once()


def _probe_topology_checkpoints():
    checks = unittest.TestCase()
    prefix = "/desktop/v1/topology-checkpoints"
    app, client = _desktop_app_and_client()
    with client:
        database = app.state.workspace_database
        _seed_topology(database, app.state.workspace.principal.organization_id)
        evidence = _json_response(checks, client.get("/desktop/v1/evidence-graph", headers=BROKER_HEADERS))["graph"]
        selector = {"snapshot_id": evidence["snapshot_id"]}
        checks.assertEqual(_json_response(checks, client.post(f"{prefix}/list", json={}, headers=BROKER_HEADERS)), {"records": []})
        forbidden = client.post(f"{prefix}/save", json={**selector, "organization_id": FOREIGN_ORG}, headers=BROKER_HEADERS)
        checks.assertEqual(forbidden.status_code, 400)
        replayed = client.post(f"{prefix}/save", json=selector, headers={**BROKER_HEADERS, GENERATION_HEADER: "6"})
        checks.assertEqual(replayed.status_code, 409)
        saved = _json_response(checks, client.post(f"{prefix}/save", json=selector, headers=BROKER_HEADERS))
        checks.assertIsNone(saved["observed_at_ms"])
        checks.assertEqual((saved["node_count"], saved["edge_count"]), (2, 1))
        checks.assertEqual(_json_response(checks, client.post(f"{prefix}/save", json=selector, headers=BROKER_HEADERS)), saved)

        with closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("UPDATE assets SET hostname = 'renamed' WHERE id = ?", (ROUTER,))
        stale = client.post(f"{prefix}/save", json=selector, headers=BROKER_HEADERS)
        checks.assertEqual(_json_response(checks, stale, 412)["error"]["code"], "stale_snapshot")
        history = _json_response(checks, client.post(f"{prefix}/list", json={}, headers=BROKER_HEADERS))
        checks.assertEqual(history, {"records": [saved]})
        checkpoint = _json_response(checks, client.post(f"{prefix}/read", json=selector, headers=BROKER_HEADERS))
        checks.assertEqual(checkpoint, {"metadata": saved, "graph": evidence})


_PROBES = {
    "authorization": _probe_authorization,
    "fresh-workspace": _probe_fresh_workspace,
    "browser-topology": _probe_browser_topology,
    "desktop-topology": _probe_desktop_topology,
    "forecast-unavailable": _probe_forecast_unavailable,
    "topology-checkpoints": _probe_topology_checkpoints,
}


class DesktopFeaturesTest(unittest.TestCase):
    def run_probe(self, probe, *, development=False):
        with tempfile.TemporaryDirectory(prefix="drishtinet-l08-") as directory:
            sandbox = Path(directory).resolve()
            env = {"PYTHONPATH": str(BACKEND), "APP_ENV": "desktop-release",
                   "DRISHTI_DESKTOP_DATA_ROOT": str(sandbox / "private-workspace")}
            if development:
                env.update(APP_ENV="development", AUTO_SEED="false",
                           DATABASE_URL=f"sqlite:///{sandbox / 'browser.sqlite3'}",
                           JWT_SECRET="l08-synthetic-browser-fixture-secret")
            completed = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), "--probe", probe],
                cwd=sandbox, env=env, capture_output=True, text=True, timeout=30,
            )
        output = completed.stdout + completed.stderr
        self.assertNotIn(TOKEN, output)
        self.assertEqual(completed.returncode, 0, output)
        return completed.stdout

    def test_authorization_and_stale_generation_precede_routing(self):
        self.run_probe("authorization")

    def test_fresh_workspace_has_empty_reads_and_bundled_preview_without_login(self):
        self.run_probe("fresh-workspace")

    def test_scoped_inventory_and_topology_match_browser_projection(self):
        browser = json.loads(self.run_probe("browser-topology", development=True))
        desktop = json.loads(self.run_probe("desktop-topology"))
        self.assertEqual(desktop, browser)
        self.assertEqual(desktop, {
            "assets": [
                {"id": ROUTER, "name": "router.fixture.invalid", "kind": "router", "zone": "dmz"},
                {"id": DATABASE, "name": "192.0.2.11", "kind": "database", "zone": None},
            ],
            "nodes": [
                {"id": ROUTER, "label": "router.fixture.invalid", "kind": "router"},
                {"id": DATABASE, "label": "192.0.2.11", "kind": "database"},
            ],
            "edges": [{"source": ROUTER, "target": DATABASE}],
        })

    def test_unavailable_model_returns_503(self):
        self.run_probe("forecast-unavailable")

    def test_topology_checkpoints_save_read_and_reject_stale_data(self):
        self.run_probe("topology-checkpoints")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        _PROBES[sys.argv[2]]()
    else:
        unittest.main()
