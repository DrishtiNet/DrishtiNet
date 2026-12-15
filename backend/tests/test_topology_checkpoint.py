"""
[INPUT]: Uses schema v7, workspace identity, and synthetic stored assets and connections.
[OUTPUT]: Exercises scope, stale saves, retries, retention, coverage, and payload rejection.
[POS]: Covers checkpoint storage without migration registration or desktop routes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sqlite3
import unittest
from contextlib import closing

from app.local_runtime import schema_v2
from app.local_runtime.evidence_graph_contract import MAX_EVIDENCE_GRAPH_NODES, build_stored_evidence_graph
from app.local_runtime.evidence_graph_snapshot import project_evidence_graph
from app.local_runtime.topology_checkpoint import (
    TOPOLOGY_CHECKPOINT_SCHEMA_V7,
    TopologyCheckpointError,
    list_topology_checkpoints,
    read_topology_checkpoint,
    save_topology_checkpoint,
)

_ORG = "10000000-0000-4000-8000-000000000001"
_FOREIGN = "10000000-0000-4000-8000-000000000002"


class TopologyCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.connection = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA trusted_schema = OFF")
        self.connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
        for statement in (*schema_v2.STATEMENTS, *TOPOLOGY_CHECKPOINT_SCHEMA_V7):
            self.connection.execute(statement)
        self.connection.executemany("INSERT INTO organizations VALUES (?)", [(_ORG,), (_FOREIGN,)])
        self.connection.execute("INSERT INTO workspace_meta VALUES (1, 'installation', 'workspace', ?)", (_ORG,))
        self.connection.execute("""CREATE TABLE assets (
            id TEXT PRIMARY KEY, org_id TEXT REFERENCES organizations(id), hostname TEXT,
            kind TEXT, is_internet_exposed INTEGER, dollar_value REAL
        )""")
        self.connection.execute("""CREATE TABLE connections (
            id TEXT PRIMARY KEY, org_id TEXT REFERENCES organizations(id),
            from_asset_id TEXT REFERENCES assets(id), to_asset_id TEXT REFERENCES assets(id)
        )""")
        self.connection.executemany(
            "INSERT INTO assets VALUES (?, ?, ?, 'server', ?, ?)",
            (
                ("local-a", _ORG, "original", 1, 12.5),
                ("local-b", _ORG, "target", 0, 0),
                ("foreign-a", _FOREIGN, "foreign", 1, 25),
            ),
        )
        self.connection.executemany(
            "INSERT INTO connections VALUES (?, ?, ?, ?)",
            (
                ("local-edge", _ORG, "local-a", "local-b"),
                ("foreign-edge", _FOREIGN, "local-b", "local-a"),
                ("foreign-target", _ORG, "local-b", "foreign-a"),
                ("foreign-source", _ORG, "foreign-a", "local-a"),
            ),
        )

    def _snapshot_id(self, organization_id=_ORG):
        return build_stored_evidence_graph(**project_evidence_graph(self.connection, organization_id)).snapshot_id

    def _save(self, saved_at_ms=1, *, snapshot_id=None, organization_id=_ORG):
        return save_topology_checkpoint(
            self.connection, organization_id, saved_at_ms=saved_at_ms,
            expected_snapshot_id=self._snapshot_id(organization_id) if snapshot_id is None else snapshot_id,
        )

    def _history(self):
        return list_topology_checkpoints(self.connection, _ORG)

    def _read(self, snapshot_id):
        return read_topology_checkpoint(self.connection, _ORG, snapshot_id)

    def test_checkpoints_bind_to_the_workspace_and_exclude_foreign_records(self):
        metadata = self._save()
        snapshot_id = metadata["snapshot_id"]
        graph = self._read(snapshot_id)["graph"]
        self.assertEqual([node["asset_id"] for node in graph["nodes"]], ["local-a", "local-b"])
        self.assertEqual([edge["connection_id"] for edge in graph["edges"]], ["local-edge"])

        with self.assertRaisesRegex(TopologyCheckpointError, "^invalid_scope$"):
            self._save(organization_id=_FOREIGN)
        with self.assertRaisesRegex(TopologyCheckpointError, "^invalid_scope$"):
            list_topology_checkpoints(self.connection, _FOREIGN)
        with self.assertRaisesRegex(TopologyCheckpointError, "^invalid_scope$"):
            read_topology_checkpoint(self.connection, _FOREIGN, snapshot_id)
        self.assertEqual(self._history(), [metadata])

    def test_save_requires_a_valid_current_fingerprint(self):
        with self.assertRaisesRegex(TopologyCheckpointError, "^invalid_snapshot_id$"):
            self._save(snapshot_id="A" * 64)
        with self.assertRaisesRegex(TopologyCheckpointError, "^invalid_saved_at_ms$"):
            self._save(saved_at_ms=True)
        with self.assertRaisesRegex(TopologyCheckpointError, "^stale_snapshot$"):
            self._save(snapshot_id="a" * 64)
        self.assertEqual(self._history(), [])
        with self.assertRaisesRegex(TopologyCheckpointError, "^checkpoint_not_found$"):
            self._read(self._snapshot_id())

    def test_retry_preserves_the_first_explicit_save_time(self):
        metadata = self._save(saved_at_ms=100)
        self.assertEqual(self._save(saved_at_ms=200), metadata)
        self.assertEqual(self._history(), [{
            "snapshot_id": self._snapshot_id(), "saved_at_ms": 100, "observed_at_ms": None,
            "node_count": 2, "edge_count": 1, "nodes_truncated": False, "edges_truncated": False,
        }])

    def test_saved_graph_survives_topology_changes(self):
        first = self._save(saved_at_ms=100)
        original = self._read(first["snapshot_id"])
        self.assertEqual(original["metadata"], first)
        self.connection.execute("UPDATE assets SET hostname = 'changed' WHERE id = 'local-a'")
        self.connection.execute("DELETE FROM connections WHERE id = 'local-edge'")

        with self.assertRaisesRegex(TopologyCheckpointError, "^stale_snapshot$"):
            self._save(saved_at_ms=200, snapshot_id=first["snapshot_id"])
        second = self._save(saved_at_ms=200)
        self.assertNotEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertEqual(self._history(), [second, first])
        self.assertEqual(self._read(first["snapshot_id"]), original)
        self.assertEqual(original["graph"]["nodes"][0]["label"], "original")
        self.assertEqual(original["graph"]["edges"][0]["connection_id"], "local-edge")
        self.assertEqual(self._read(second["snapshot_id"])["graph"]["edges"], [])

    def test_saved_checkpoint_preserves_graph_truncation_flags(self):
        self.connection.executemany(
            "INSERT INTO assets VALUES (?, ?, NULL, 'server', 0, 0)",
            [(f"local-z-{index:03}", _ORG) for index in range(MAX_EVIDENCE_GRAPH_NODES)],
        )
        self.connection.execute(
            "INSERT INTO connections VALUES ('omitted-edge', ?, 'local-b', ?)",
            (_ORG, f"local-z-{MAX_EVIDENCE_GRAPH_NODES - 1:03}"),
        )
        metadata = self._save()
        graph = self._read(metadata["snapshot_id"])["graph"]
        self.assertEqual(metadata["node_count"], MAX_EVIDENCE_GRAPH_NODES)
        self.assertEqual(metadata["edge_count"], 1)
        for field in ("nodes_truncated", "edges_truncated"):
            with self.subTest(field=field):
                self.assertIs(metadata[field], True)
                self.assertIs(graph[field], True)

    def test_full_history_accepts_retries_and_sorts_timestamp_ties(self):
        records = []
        for index in range(32):
            self.connection.execute("UPDATE assets SET hostname = ? WHERE id = 'local-a'", (f"asset-{index}",))
            records.append(self._save(saved_at_ms=100 if index < 31 else 200))

        self.assertEqual(self._save(saved_at_ms=300), records[-1])
        self.connection.execute("UPDATE assets SET hostname = 'new' WHERE id = 'local-a'")
        with self.assertRaises(TopologyCheckpointError) as error:
            self._save(saved_at_ms=300)
        self.assertEqual(error.exception.code, "checkpoint_limit")
        self.assertEqual(self._history(), sorted(records, key=lambda row: (-row["saved_at_ms"], row["snapshot_id"])))

    def test_corrupt_payloads_are_rejected_without_loading_them_in_history(self):
        metadata = self._save()
        snapshot_id = metadata["snapshot_id"]
        original = self._read(snapshot_id)["graph"]
        self.connection.execute("UPDATE assets SET hostname = 'changed' WHERE id = 'local-a'")
        other_graph = build_stored_evidence_graph(**project_evidence_graph(self.connection, _ORG))
        changed = other_graph.model_dump(mode="json") | {"snapshot_id": snapshot_id}
        valid_json = json.dumps(original)
        self.connection.execute("PRAGMA ignore_check_constraints = ON")
        for payload in ("{", json.dumps(changed), other_graph.model_dump_json(), valid_json.ljust(4 * 1024 * 1024)):
            with self.subTest(payload_size=len(payload)):
                self.connection.execute(
                    "UPDATE topology_checkpoints SET payload_json = ? WHERE organization_id = ? AND snapshot_id = ?",
                    (payload, _ORG, snapshot_id),
                )
                self.assertEqual(self._history(), [metadata])
                with self.assertRaisesRegex(TopologyCheckpointError, "^corrupt_checkpoint$"):
                    self._read(snapshot_id)
