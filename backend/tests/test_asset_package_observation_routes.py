"""
[INPUT]: Uses a disposable primary workspace, one synthetic asset and the authenticated desktop broker.
[OUTPUT]: Exercises exact prepare, commit, receipt and history requests and catches cross-scope publication.
[POS]: Verifies the private route without native dialogs or external advisory data.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.paths import fcntl
from app.local_runtime.workspace import read_workspace, write_workspace
from test_l05_desktop import _desktop_client

_ROUTE = "/desktop/v1/asset-package-observations"
_ASSET = "attested-package-fixture"
_NOW = 1_800_000_000_000


@unittest.skipIf(fcntl is None or sys.platform != "darwin", "Requires the macOS private package observation route")
class AssetPackageObservationRoutesTest(unittest.TestCase):
    def setUp(self):
        data = Path(self.enterContext(TemporaryDirectory(prefix="drishtinet-package-observation-"))).resolve()
        self.root = data / "primary"
        self.session = BrokerSession(generation=8, token="b" * 64)
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        self.app = _create_desktop_app(self.session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=self.root)))
        self.clock = self.enterContext(patch("app.local_runtime.asset_package_observation_routes._now_ms", return_value=_NOW))
        self.client = self.enterContext(_desktop_client(self.app, self.session))
        self.assertTrue(self.client.get("/health").json()["ready"])
        self.db_path = self.app.state.workspace_database
        principal = self.app.state.workspace.principal
        with write_workspace(self.db_path) as database, database:
            database.execute("""INSERT INTO assets (
                id, org_id, kind, cvss, criticality, dollar_value, business_value, status,
                is_crown_jewel, is_internet_exposed, internet_facing, asset_type, risk_score,
                blast_radius_count, created_at, updated_at
            ) VALUES (?, ?, 'server', 0, 2, 0, 0, 'online', 0, 0, 0, 'server', 0, 0, ?, ?)""",
                (_ASSET, principal.organization_id, "2026-01-01 00:00:00", "2026-01-01 00:00:00"),
            )
        saved_graph = self.client.get("/desktop/v1/evidence-graph").json()["graph"]
        self.prepare = {"operation": "prepare", "asset_id": _ASSET, "snapshot_id": saved_graph["snapshot_id"],
                        "package_name": "@fixture/server", "version": "1.2.3", "observed_at_ms": _NOW - 1000}
        self.history = {"operation": "list", "asset_id": _ASSET, "cutoff_ms": None, "before": None}

    def _offer(self, **changes):
        response = self.client.post(_ROUTE, json={**self.prepare, **changes})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        return {"approval_id": body["approval_id"], "proposal_digest": body["proposal_digest"]}

    def test_commit_replays_and_history_preserves_distinct_observation_and_save_times(self):
        identity = self._offer()
        self.assertRegex(identity["approval_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(self.client.post(_ROUTE, json={"operation": "receipt", **identity}).json(),
                         {"runtime_generation": 8, "record": None})
        self.assertEqual(self.client.post(_ROUTE, json=self.history).json()["items"], [])
        self.clock.return_value += 100
        commit = {"operation": "commit", **identity}
        response = self.client.post(_ROUTE, json=commit)
        self.assertEqual(response.status_code, 200, response.text)
        record = response.json()
        self.assertEqual(record, {**identity, "asset_id": _ASSET, "snapshot_id": self.prepare["snapshot_id"],
            "package_name": self.prepare["package_name"], "version": "1.2.3", "source": "operator_attested",
            "ecosystem": "npm", "observed_at_ms": _NOW - 1000, "reviewed_at_ms": _NOW,
            "saved_at_ms": _NOW + 100, "committed_runtime_generation": 8})
        self.assertEqual(self.client.post(_ROUTE, json=commit).json(), record)
        self.assertEqual(self.client.post(_ROUTE, json={"operation": "receipt", **identity}).json()["record"], record)
        self.assertEqual(self.client.post(_ROUTE, json={**self.history, "cutoff_ms": _NOW}).json()["items"], [])
        self.assertEqual(self.client.post(_ROUTE, json={**self.history, "cutoff_ms": _NOW + 100}).json()["items"], [record])
        undated = self._offer(observed_at_ms=None, version=None)
        self.assertEqual(self.client.post(_ROUTE, json={"operation": "commit", **undated}).status_code, 200)
        self.assertEqual(len(self.client.post(_ROUTE, json=self.history).json()["items"]), 2)
        self.assertEqual(self.client.post(_ROUTE, json={**self.history, "cutoff_ms": _NOW + 100}).json()["items"], [record])
        with read_workspace(self.db_path) as database:
            self.assertEqual(database.execute("SELECT COUNT(*) FROM services").fetchone()[0], 0)

    def test_rejects_forged_scope_before_any_durable_observation(self):
        identity = self._offer()
        tampered = {"operation": "commit", **identity, "proposal_digest": "f" * 64}
        self.assertEqual(self.client.post(_ROUTE, json=tampered).status_code, 409)
        self.assertEqual(self.client.post(_ROUTE, json={**self.prepare, "asset_id": "outside-workspace"}).status_code, 404)
        self.assertEqual(self.client.post(_ROUTE, json={**self.prepare, "snapshot_id": "f" * 64}).status_code, 412)
        self.assertEqual(self.client.post(_ROUTE, json={**self.prepare, "observed_at_ms": _NOW + 1}).status_code, 400)
        self.assertEqual(self.client.post(_ROUTE, json={**self.prepare, "approved": True}).status_code, 400)
        raw = json.dumps(self.history)[:-1] + ', "before":"1"}'
        self.assertEqual(self.client.post(_ROUTE, content=raw, headers={"Content-Type": "application/json"}).status_code, 400)
        self.assertEqual(self.client.post(_ROUTE, json={**self.history, "before": "01"}).status_code, 400)
        self.assertEqual(self.client.post(_ROUTE, json=self.history, headers={"X-Drishti-Generation": "9"}).status_code, 409)
        self.assertEqual(self.client.post(_ROUTE, json=self.history, headers={"Authorization": f"Bearer {'a' * 64}"}).status_code, 401)
        self.app.state.recovered_workspace = True
        try:
            self.assertEqual(self.client.post(_ROUTE, json={"operation": "commit", **identity}).status_code, 403)
            self.assertEqual(self.client.post(_ROUTE, json=self.history).status_code, 403)
        finally:
            self.app.state.recovered_workspace = False
        self.assertEqual(self.client.post(_ROUTE, json=self.history).json()["items"], [])

    def test_asset_digest_change_and_expiration_retire_prepared_commit(self):
        identity = self._offer()
        with write_workspace(self.db_path) as database, database:
            database.execute("UPDATE assets SET dollar_value = 123 WHERE id = ?", (_ASSET,))
        response = self.client.post(_ROUTE, json={"operation": "commit", **identity})
        self.assertEqual(response.status_code, 412, response.text)
        current = self.client.get("/desktop/v1/evidence-graph").json()["graph"]["snapshot_id"]
        identity = self._offer(snapshot_id=current)
        self.clock.return_value += 120_000
        response = self.client.post(_ROUTE, json={"operation": "commit", **identity})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.client.post(_ROUTE, json=self.history).json()["items"], [])
