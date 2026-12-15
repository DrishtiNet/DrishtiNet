"""
[INPUT]: Disposable leased workspaces, signed flow metadata, timing witnesses, and stored topology.
[OUTPUT]: Twin tests for observed provenance, historical selected paths, cutoff, retention, and read-only broker access.
[POS]: Exercises production snapshot reads without opening a capture source.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64encode
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from sqlite3 import connect
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.local_runtime import migrations
from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_runtime import endpoint_flow, flow_grants
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.intelligence import retain_endpoint
from app.local_runtime.danie_twin.observed import read_twin_snapshot
from app.local_runtime.evidence_graph_contract import build_stored_evidence_graph
from app.local_runtime.evidence_graph_snapshot import project_evidence_graph
from app.local_runtime.identity import initialize_principal
from app.local_runtime.topology_checkpoint import save_topology_checkpoint
from app.main import _create_desktop_app
from tests.evidence_graph_fixtures import ENTRY_A, FOREIGN_ENTRY, seed_evidence_graph
from tests.test_danie_endpoint_flow import _INTERFACE, _LOCAL, _fixture_window, _proof, _register


def _save_graph(connection, runtime, saved_at, assets, connections, *, nodes_truncated=False):
    projection = {
        "nodes": [{"asset_id": asset, "label": asset, "kind": "fixture", "recorded_exposed": None,
                   "asset_value_cents": None} for asset in assets],
        "edges": [{"connection_id": connection_id, "source_id": source, "target_id": target,
                   "evidence": "stored_connection"} for connection_id, source, target in connections],
        "nodes_truncated": nodes_truncated,
        "edges_truncated": False,
    }
    snapshot_id = build_stored_evidence_graph(**projection).snapshot_id
    with patch("app.local_runtime.topology_checkpoint.project_evidence_graph", return_value=projection):
        save_topology_checkpoint(
            connection, runtime.principal.organization_id, saved_at_ms=saved_at, expected_snapshot_id=snapshot_id,
        )
    return snapshot_id


class ObservedTwinTests(TestCase):
    now = 1_810_000_000_000

    def workspace(self):
        connection = self.enterContext(closing(connect(":memory:", isolation_level=None)))
        connection.execute("PRAGMA foreign_keys = ON")
        holder = {}
        migrations.migrate(connection, finalize=lambda db: holder.update(principal=initialize_principal(db)))
        runtime = DanieRuntime(holder["principal"], 17)
        runtime.attach(connection)
        return connection, runtime

    def setUp(self):
        self.connection, self.runtime = self.workspace()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.peer = _register(self.connection, self.runtime.principal, self.key, self.now)

    def snapshot(self, cutoff, checkpoint=None, endpoint=None, *, asset=None):
        return read_twin_snapshot(
            self.connection, self.runtime, endpoint or self.peer.endpoint_id, cutoff,
            checkpoint, now_ms=self.now + 600_000, checkpoint_asset_id=asset,
        )

    def commit(self, *, partial=False):
        grant = flow_grants.approve_host(
            self.connection, self.runtime, self.peer.endpoint_id, self.peer.fingerprint.hex(), self.now + 1,
        )
        context = self.runtime.flow_challenges.get(self.runtime, grant["session_id"], self.now + 2, report=False)
        flow_grants.approve_endpoint(
            self.connection, self.runtime, grant["session_id"],
            _proof(self.key, context.permission_transcript(_INTERFACE, _LOCAL)),
            _INTERFACE, _LOCAL, self.now + 2,
        )
        start = self.now + 100
        report = flow_grants.issue(self.connection, self.runtime, self.peer.endpoint_id, start, report=True)
        window = _fixture_window(report, start, partial=partial)
        available = window["end_ms"] + 20
        frame = json.dumps(window, separators=(",", ":")).encode("ascii")
        context = self.runtime.flow_challenges.get(self.runtime, report["session_id"], available, report=True)
        signature = _proof(self.key, context.report_transcript(window["seq"], sha256(frame).digest()))
        receipt = endpoint_flow.submit(
            self.connection, self.runtime, report["session_id"], signature, b64encode(frame).decode("ascii"),
            available,
        )
        return window, available, receipt["evidence_id"]

    def test_scoped_directional_observations_require_visible_committed_evidence(self):
        window, available, evidence_id = self.commit(partial=True)
        writes = self.connection.total_changes
        self.connection.execute("PRAGMA query_only = ON")
        self.assertEqual(self.snapshot(available - 1)["observed"]["edges"], [])
        twin = self.snapshot(available)
        self.assertEqual(twin, self.snapshot(available))
        observed = twin["observed"]
        self.assertEqual(observed["state"], "partial")
        self.assertFalse(observed["complete"])
        self.assertEqual(observed["visible_ids"], [evidence_id])
        self.assertEqual(len(observed["edges"]), 2)
        self.assertEqual({edge["relation"] for edge in observed["edges"]}, {"observed"})
        self.assertEqual({edge["evidence_id"] for edge in observed["edges"]}, {evidence_id})
        self.assertEqual({edge["source"]["kind"] for edge in observed["edges"]}, {"enrolled_endpoint", "unknown_remote"})
        self.assertTrue(all(node["ip_only"] for node in observed["nodes"] if node["kind"] == "unknown_remote"))
        self.assertNotIn("198.51.100.3", json.dumps(twin))
        record, = observed["evidence"]
        self.assertEqual(record["available_at_ms"], available)
        self.assertEqual(record["source_session_id"], window["session_id"])
        self.assertEqual(record["credential_revision"], self.peer.fingerprint.hex())
        self.assertEqual(record["clock"], {
            "basis": "broker_admission", "lower_ms": None, "upper_ms": None, "committed_at_ms": None,
        })
        self.assertEqual(self.connection.total_changes, writes)
        later = self.snapshot(available + 301_000)
        self.assertEqual(later["observed"]["state"], "unavailable")
        self.assertEqual(later["observed"]["visible_ids"], [])

    def test_timing_witness_must_precede_cutoff(self):
        window, available, evidence_id = self.commit()
        self.connection.execute(
            """INSERT INTO danie_flow_timing
                   (evidence_id, collection_session_id, lower_ms, upper_ms, before_proof, after_proof,
                    attested_at_ms, attested_monotonic_ns)
               VALUES (?, ?, -10, 15, ?, ?, ?, 0)""",
            (evidence_id, "a" * 32, "b" * 64, "c" * 64, available),
        )
        self.assertEqual(self.snapshot(available + 50)["observed"]["visible_ids"], [])
        witness = available + 50
        self.connection.execute(
            "UPDATE danie_flow_timing SET committed_at_ms = ? WHERE evidence_id = ?", (witness, evidence_id),
        )
        self.assertEqual(self.snapshot(witness - 1)["observed"]["visible_ids"], [])
        record, = self.snapshot(witness)["observed"]["evidence"]
        self.assertEqual(record["observed_latest_end_ms"], window["end_ms"] + 15)
        self.assertEqual(record["available_at_ms"], witness)
        self.assertEqual(record["clock"], {
            "basis": "certified", "lower_ms": -10, "upper_ms": 15, "committed_at_ms": witness,
        })

    def test_uses_the_enrolled_peer_and_live_workspace_lease(self):
        self.commit()
        second = _register(
            self.connection, self.runtime.principal, ec.generate_private_key(ec.SECP256R1()), self.now,
        )
        snapshot = self.snapshot(self.now + 1_000, endpoint=second.endpoint_id)
        self.assertEqual(snapshot["observed"]["reason"], "no_flow_authorization_at_cutoff")
        self.assertEqual(snapshot["observed"]["evidence"], [])
        with self.assertRaisesRegex(DanieRuntimeError, "^peer_not_found$"):
            self.snapshot(self.now - 1)
        with self.assertRaisesRegex(DanieRuntimeError, "^peer_not_found$"):
            self.snapshot(self.now, endpoint=str(uuid4()))
        with self.assertRaisesRegex(DanieRuntimeError, "^invalid_clock$"):
            self.snapshot(self.now + 600_001)
        foreign, _ = self.workspace()
        with self.assertRaisesRegex(DanieEvidenceError, "^lease_rejected$"):
            read_twin_snapshot(foreign, self.runtime, second.endpoint_id, self.now, None, now_ms=self.now)

    def test_checkpoint_save_time_stays_separate_from_observed_flow(self):
        organization_id = self.runtime.principal.organization_id
        graph = build_stored_evidence_graph(**project_evidence_graph(self.connection, organization_id))
        save_topology_checkpoint(
            self.connection, organization_id, saved_at_ms=self.now + 50, expected_snapshot_id=graph.snapshot_id,
        )
        early = self.snapshot(self.now + 49, graph.snapshot_id)
        missing = self.snapshot(self.now + 49, "f" * 64)
        self.assertEqual(early, missing)
        current = self.snapshot(self.now + 50, graph.snapshot_id)
        checkpoint = current["topology_checkpoint"]
        self.assertEqual(checkpoint["state"], "stored")
        self.assertEqual(checkpoint["metadata"]["saved_at_ms"], self.now + 50)
        self.assertIsNone(checkpoint["metadata"]["observed_at_ms"])
        self.assertEqual(current["observed"]["edges"], [])

    def test_selected_checkpoint_inference_is_sorted_historical_and_separate_from_flow(self):
        _, available, evidence_id = self.commit()
        source = "source-🔗"
        destination = "z"
        first = "\ue000"
        second = "\U00010000"
        checkpoint = _save_graph(
            self.connection, self.runtime, available, (second, source, destination, first),
            [("second-target", second, destination), ("first-target", first, destination),
             ("to-second", source, second), ("to-first", source, first), ("cycle", destination, source)],
        )
        self.assertNotIn("inferred_reachability", self.snapshot(available, checkpoint))
        # A later topology exists, but the selected checkpoint still supplies every path.
        newer = _save_graph(self.connection, self.runtime, available + 1, (source, destination), [])
        self.assertNotEqual(checkpoint, newer)
        writes = self.connection.total_changes
        self.connection.execute("PRAGMA query_only = ON")

        legacy = self.snapshot(available + 1, checkpoint)
        selected = self.snapshot(available + 1, checkpoint, asset=source)
        self.assertEqual(selected["observed"], legacy["observed"])
        self.assertEqual(selected["observed"]["visible_ids"], [evidence_id])
        self.assertEqual(selected["topology_checkpoint"], legacy["topology_checkpoint"])
        self.assertIsNone(selected["topology_checkpoint"]["metadata"]["observed_at_ms"])
        self.assertEqual(selected["inferred_reachability"], {
            "checkpoint_id": checkpoint, "source_asset_id": source, "state": "complete", "reason": None,
            "paths": [
                {"target_id": destination, "asset_ids": [source, first, destination],
                 "connection_ids": ["to-first", "first-target"]},
                {"target_id": first, "asset_ids": [source, first], "connection_ids": ["to-first"]},
                {"target_id": second, "asset_ids": [source, second], "connection_ids": ["to-second"]},
            ],
        })
        self.assertNotEqual(selected["snapshot_digest"], legacy["snapshot_digest"])
        self.assertEqual(selected, self.snapshot(available + 1, checkpoint, asset=source))
        response_body = {key: value for key, value in selected.items() if key != "snapshot_digest"}
        canonical = json.dumps(response_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.assertEqual(selected["snapshot_digest"], sha256(canonical).hexdigest())
        self.assertEqual(self.snapshot(available + 1, newer, asset=source)["inferred_reachability"]["paths"], [])
        self.assertEqual(self.connection.total_changes, writes)

    def test_inference_cannot_fall_back_for_missing_future_foreign_or_corrupt_checkpoint(self):
        source = "selected-stored-asset"
        cutoff = self.now + 5
        local = _save_graph(self.connection, self.runtime, cutoff, (source,), [])
        future = _save_graph(self.connection, self.runtime, cutoff + 1, (source, "future-asset"), [])
        foreign_db, foreign_runtime = self.workspace()
        foreign = _save_graph(foreign_db, foreign_runtime, cutoff, (source, "foreign-asset"), [])
        corrupt = _save_graph(self.connection, self.runtime, cutoff, (source, "corrupt-asset"), [])
        self.connection.execute("UPDATE topology_checkpoints SET payload_json = '{}' WHERE snapshot_id = ?", (corrupt,))
        writes = self.connection.total_changes
        self.connection.execute("PRAGMA query_only = ON")

        for checkpoint in ("f" * 64, future, foreign, corrupt):
            with self.subTest(checkpoint=checkpoint):
                reply = self.snapshot(cutoff, checkpoint, asset=source)
                self.assertEqual(reply["topology_checkpoint"]["state"], "unavailable")
                self.assertEqual(reply["inferred_reachability"], {
                    "checkpoint_id": checkpoint, "source_asset_id": source, "state": "unavailable",
                    "reason": "checkpoint_unavailable", "paths": [],
                })
                self.assertNotIn("foreign-asset", json.dumps(reply))
                self.assertNotIn("future-asset", json.dumps(reply))
        absent = self.snapshot(cutoff, local, asset="foreign-asset")["inferred_reachability"]
        self.assertEqual((absent["state"], absent["reason"], absent["paths"]), ("unavailable", "asset_not_in_checkpoint", []))
        self.assertEqual(self.connection.total_changes, writes)

    def test_exact_twin_reread_respects_flow_retention_and_missing_checkpoint(self):
        _, cutoff, evidence_id = self.commit()
        source, target = "stored-source", "stored-target"
        checkpoint = _save_graph(
            self.connection, self.runtime, cutoff, (source, target),
            [("historical-link", source, target)],
        )
        before = self.snapshot(cutoff, checkpoint, asset=source)
        self.assertEqual(before["observed"]["visible_ids"], [evidence_id])
        self.assertEqual(before["inferred_reachability"]["paths"], [{
            "target_id": target, "asset_ids": [source, target], "connection_ids": ["historical-link"],
        }])

        retained = retain_endpoint(self.runtime, self.connection, self.peer.endpoint_id, cutoff + 31 * 86_400_000)
        self.assertEqual(retained["removed"], [evidence_id])
        self.assertTrue(retained["replay_preserved"])
        self.assertEqual(self.connection.execute("SELECT last_sequence FROM danie_flow_period").fetchall(), [(1,)])
        writes = self.connection.total_changes
        after = self.snapshot(cutoff, checkpoint, asset=source)
        self.assertEqual(self.connection.total_changes, writes)
        self.assertEqual(after["observed"]["visible_ids"], [])
        self.assertEqual(after["observed"]["evidence"], [])
        self.assertEqual(after["observed"]["edges"], [])
        self.assertEqual(after["topology_checkpoint"], before["topology_checkpoint"])
        self.assertEqual(after["inferred_reachability"], before["inferred_reachability"])
        self.assertNotEqual(after["snapshot_digest"], before["snapshot_digest"])

        self.connection.execute(
            "DELETE FROM topology_checkpoints WHERE organization_id = ? AND snapshot_id = ?",
            (self.runtime.principal.organization_id, checkpoint),
        )
        self.connection.execute("PRAGMA query_only = ON")
        missing = self.snapshot(cutoff, checkpoint, asset=source)
        self.assertEqual(missing["observed"], after["observed"])
        self.assertEqual(missing["topology_checkpoint"]["state"], "unavailable")
        self.assertEqual(missing["inferred_reachability"], {
            "checkpoint_id": checkpoint, "source_asset_id": source, "state": "unavailable",
            "reason": "checkpoint_unavailable", "paths": [],
        })
        self.assertNotEqual(missing["snapshot_digest"], after["snapshot_digest"])

    def test_checkpoint_inference_distinguishes_partial_empty_bounded_and_unusable_graphs(self):
        cutoff = self.now + 5
        source = "entry"
        chain = [source, *(f"chain-{number}" for number in range(1, 8))]
        leaves = [f"leaf-{number:02d}" for number in range(45)]
        pairs = [*zip(chain, chain[1:]), *((source, leaf) for leaf in leaves)]
        edges = [(f"connection-{index:02d}", start, end) for index, (start, end) in enumerate(pairs)]
        bounded = _save_graph(self.connection, self.runtime, cutoff, (*chain, *leaves), edges)
        partial_empty = _save_graph(self.connection, self.runtime, cutoff, (source,), [], nodes_truncated=True)
        unusable = _save_graph(self.connection, self.runtime, cutoff, (source, " "), [])
        self.connection.execute("PRAGMA query_only = ON")

        reachability = self.snapshot(cutoff, bounded, asset=source)["inferred_reachability"]
        self.assertEqual((reachability["state"], reachability["reason"]), ("partial", "stored_coverage_partial"))
        self.assertEqual(len(reachability["paths"]), 50)
        self.assertEqual(reachability["paths"][5], {
            "target_id": chain[6], "asset_ids": chain[:7],
            "connection_ids": [f"connection-{index:02d}" for index in range(6)],
        })
        self.assertNotIn(chain[7], [path["target_id"] for path in reachability["paths"]])
        empty = self.snapshot(cutoff, partial_empty, asset=source)["inferred_reachability"]
        self.assertEqual((empty["state"], empty["reason"], empty["paths"]), ("partial", "stored_coverage_partial", []))
        malformed = self.snapshot(cutoff, unusable, asset=source)
        self.assertEqual(malformed["topology_checkpoint"]["state"], "stored")
        result = malformed["inferred_reachability"]
        self.assertEqual((result["state"], result["reason"], result["paths"]), ("unavailable", "stored_graph_unusable", []))

    def test_private_route_validates_request_and_generation(self):
        session = BrokerSession(generation=17, token="d6" * 32)
        app = _create_desktop_app(session)
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "17"}
        route = "/desktop/v1/danie/graph"
        with (
            TemporaryDirectory(prefix="drishti-twin-") as directory,
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=Path(directory).resolve())),
            patch("app.local_runtime.danie_runtime.routes.time_ns", return_value=self.now * 1_000_000),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
            closing(connect(app.state.workspace_database, isolation_level=None)) as writer,
        ):
            peer = _register(writer, app.state.danie_runtime.principal, self.key, self.now)
            request = {"operation": "twin_snapshot", "endpoint_id": peer.endpoint_id,
                       "cutoff_ms": self.now, "checkpoint_id": None}
            self.assertEqual(client.post(route, json=request).status_code, 401)
            stale = {**headers, "X-Drishti-Generation": "18"}
            self.assertEqual(client.post(route, json=request, headers=stale).status_code, 409)
            self.assertEqual(client.post(route, json={**request, "scope": "foreign"}, headers=headers).status_code, 400)
            response = client.post(route, json=request, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["endpoint_id"], peer.endpoint_id)
            self.assertEqual(response.json()["observed"]["state"], "unavailable")
            self.assertNotIn("inferred_reachability", response.json())

            organization = app.state.workspace.principal.organization_id
            seed_evidence_graph(app.state.workspace_database, organization)
            graph = build_stored_evidence_graph(**project_evidence_graph(writer, organization))
            save_topology_checkpoint(writer, organization, saved_at_ms=self.now, expected_snapshot_id=graph.snapshot_id)
            # Remove the selected source's live edges after the historical checkpoint is saved.
            writer.execute("DELETE FROM connections WHERE org_id = ? AND from_asset_id = ?", (organization, ENTRY_A))
            selected = {**request, "checkpoint_id": graph.snapshot_id, "checkpoint_asset_id": ENTRY_A}
            database = app.state.workspace_database
            durable_files = [database.with_name(f"{database.name}{suffix}") for suffix in ("", "-wal", "-journal")]

            def file_bytes():
                return [path.read_bytes() if path.is_file() else None for path in durable_files]

            before = file_bytes()
            with patch("app.local_runtime.danie_runtime.routes.write_workspace", side_effect=AssertionError("opened writer")):
                self.assertEqual(client.post(route, json=selected).status_code, 401)
                self.assertEqual(client.post(route, json=selected, headers=stale).status_code, 409)
                extension = client.post(route, json=selected, headers=headers)
                self.assertEqual(extension.status_code, 200, extension.text)
                reply = extension.json()["inferred_reachability"]
                self.assertEqual(reply["source_asset_id"], ENTRY_A)
                self.assertEqual(reply["state"], "partial")
                self.assertEqual(reply["paths"][0]["connection_ids"], ["l17-connection-01"])
                self.assertNotIn(FOREIGN_ENTRY, extension.text)

                for asset in (FOREIGN_ENTRY, "\U0001f680" * 128):
                    absent = client.post(route, json={**selected, "checkpoint_asset_id": asset}, headers=headers)
                    self.assertEqual(absent.status_code, 200, absent.text)
                    self.assertEqual(absent.json()["inferred_reachability"]["reason"], "asset_not_in_checkpoint")
                for asset in (None, "", 1, "\U0001f680" * 129, "\ud800"):
                    invalid = client.post(route, content=json.dumps({**selected, "checkpoint_asset_id": asset}),
                                          headers={**headers, "content-type": "application/json"})
                    self.assertEqual(invalid.status_code, 400, invalid.text)
                missing_checkpoint = client.post(route, json={**selected, "checkpoint_id": None}, headers=headers)
                self.assertEqual(missing_checkpoint.status_code, 400, missing_checkpoint.text)
            self.assertEqual(file_bytes(), before)
