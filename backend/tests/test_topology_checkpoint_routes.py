"""
[INPUT]: Uses an authenticated desktop ASGI app and disposable saved topology.
[OUTPUT]: Verifies exact historical replay, replacement and corruption rejection, and unchanged workspace bytes.
[POS]: Exercises checkpoint replay through the existing private broker route without native network traffic.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app.local_runtime import topology_checkpoint_routes
from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.paths import fcntl
from app.local_runtime.workspace import write_workspace
from evidence_graph_fixtures import (
    EXPECTED_MISSING_VALUE_TARGETS, EXPECTED_PATHS, FOREIGN_ENTRY, VALUED_TARGET, expected_snapshot, seed_evidence_graph,
)
from test_l05_desktop import _desktop_client

_READ = "/desktop/v1/topology-checkpoints/read"
_SAVE = "/desktop/v1/topology-checkpoints/save"


@unittest.skipIf(fcntl is None, "Requires POSIX workspace leases")
class TopologyCheckpointRouteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-checkpoint-replay-"))
        root = Path(directory).resolve() / "primary"
        session = BrokerSession(generation=3, token="a" * 64)
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        self.app = _create_desktop_app(session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)))
        self.client = self.enterContext(_desktop_client(self.app, session))
        self.assertTrue(self.client.get("/health").json()["ready"])
        self.database = self.app.state.workspace_database
        self.organization = self.app.state.workspace.principal.organization_id
        seed_evidence_graph(self.database, self.organization)
        self.snapshot_id = expected_snapshot()["snapshot_id"]
        saved = self.client.post(_SAVE, json={"snapshot_id": self.snapshot_id})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.metadata = saved.json()
        self.replay = {"snapshot_id": self.snapshot_id, "replay": True}

    def test_replay_uses_only_the_saved_paths_and_prices_without_writing(self):
        ordinary = self.client.post(_READ, json={"snapshot_id": self.snapshot_id})
        self.assertEqual(ordinary.json(), {"metadata": self.metadata, "graph": expected_snapshot()})

        with write_workspace(self.database) as connection, connection:
            connection.execute("DELETE FROM connections WHERE org_id = ?", (self.organization,))
            connection.execute("UPDATE assets SET dollar_value = 99999 WHERE id = ?", (VALUED_TARGET,))
        durable_files = (self.database, self.database.with_name(f"{self.database.name}-wal"))
        before = [path.read_bytes() if path.is_file() else None for path in durable_files]

        with patch.object(topology_checkpoint_routes, "write_workspace", side_effect=AssertionError("opened writer")), \
                patch("app.local_runtime.topology_checkpoint.project_evidence_graph", side_effect=AssertionError("read live topology")):
            replayed = self.client.post(_READ, json=self.replay)

        self.assertEqual(replayed.status_code, 200, replayed.text)
        self.assertEqual(replayed.headers["cache-control"], "no-store")
        result = replayed.json()
        self.assertEqual(set(result), {"metadata", "reachability", "financial"})
        self.assertEqual(result["metadata"], self.metadata)
        self.assertIsNone(result["metadata"]["observed_at_ms"])
        self.assertEqual(result["reachability"], {
            "paths": [{"source_id": path[0], "target_id": path[-1], "asset_ids": list(path)} for path in EXPECTED_PATHS],
            "truncated": True,
        })
        self.assertNotIn(FOREIGN_ENTRY, replayed.text)
        self.assertEqual(result["financial"], {
            "currency": "USD", "loss_fraction_bps": 10000, "quantified_targets": 1,
            "unvalued_targets": len(EXPECTED_MISSING_VALUE_TARGETS), "exposure_cents": "125050",
        })
        self.assertEqual([path.read_bytes() if path.is_file() else None for path in durable_files], before)

    def test_replay_requires_exact_mode_digest_and_broker_session(self):
        with patch.object(topology_checkpoint_routes, "compute_reachability") as compute:
            for mode in (False, 1, "true", None):
                with self.subTest(mode=mode):
                    response = self.client.post(_READ, json={**self.replay, "replay": mode})
                    self.assertEqual(response.status_code, 400, response.text)
            response = self.client.post(_READ, json={**self.replay, "workspace_id": "elsewhere"})
            self.assertEqual(response.status_code, 400, response.text)
            duplicate = f'{{"snapshot_id":"{self.snapshot_id}","replay":false,"replay":true}}'
            response = self.client.post(_READ, content=duplicate, headers={"Content-Type": "application/json"})
            self.assertEqual(response.status_code, 400, response.text)
            response = self.client.post(_READ, json={**self.replay, "snapshot_id": "a" * 63})
            self.assertEqual(response.status_code, 400, response.text)
            response = self.client.post(_READ, json={**self.replay, "snapshot_id": "f" * 64})
            self.assertEqual(response.status_code, 404, response.text)
            response = self.client.post(_READ, json=self.replay, headers={"X-Drishti-Generation": "4"})
            self.assertEqual(response.status_code, 409, response.text)
            response = self.client.post(_READ, json=self.replay, headers={"Authorization": f"Bearer {'b' * 64}"})
            self.assertEqual(response.status_code, 401, response.text)
            compute.assert_not_called()

    def test_checkpoint_corruption_is_rejected_before_projection(self):
        with write_workspace(self.database) as connection, connection:
            connection.execute("UPDATE topology_checkpoints SET payload_json = '{}' WHERE snapshot_id = ?", (self.snapshot_id,))
        with patch.object(topology_checkpoint_routes, "compute_reachability") as compute:
            response = self.client.post(_READ, json=self.replay)
            self.assertEqual(response.status_code, 503, response.text)
            self.assertEqual(response.json()["error"]["code"], "corrupt_checkpoint")
            compute.assert_not_called()

    def test_replay_retires_the_result_if_the_active_reader_changes(self):
        reader = self.app.state.workspace_reader
        project = topology_checkpoint_routes._replay_checkpoint

        def project_after_replacement(checkpoint):
            self.app.state.workspace_reader = lambda: reader()
            return project(checkpoint)

        try:
            with patch.object(topology_checkpoint_routes, "_replay_checkpoint", side_effect=project_after_replacement):
                response = self.client.post(_READ, json=self.replay)
            self.assertEqual(response.status_code, 503, response.text)
            self.assertNotIn("reachability", response.json())
        finally:
            self.app.state.workspace_reader = reader
