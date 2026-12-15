"""
[INPUT]: Uses disposable migrated SQLite workspaces, stored L17 fixtures, and synthetic model frames.
[OUTPUT]: Checks scope, redaction, typed proposals, and summary coverage.
[POS]: Exercises the provider-independent foundation and existing evidence read path.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.local_runtime.advisory_review_service import AdvisoryReviewSession
from app.local_runtime.counterfactual_budget import SimulationRegistry
from app.local_runtime.identity import LocalPrincipal
from app.local_runtime.ai_evidence import project_remediation_evidence
from app.local_runtime.ai_proposal import ValidatedRemediationProposal, validate_remediation_proposal
from app.local_runtime.desktop_intelligence_routes import _read_graph, router, evidence_graph
from app.local_runtime.migrations import migrate
from app.local_runtime.workspace import read_workspace
from evidence_graph_fixtures import ENTRY_A, FOREIGN_ENTRY, FOREIGN_ORG, LOCAL_ORG, expected_snapshot, seed_evidence_graph


class LocalAITests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="drishtinet-l22-")
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "state.sqlite3"
        with closing(sqlite3.connect(self.database)) as connection:
            migrate(connection)
        seed_evidence_graph(self.database)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("INSERT INTO workspace_meta VALUES (1, 'installation', 'workspace', ?)", (LOCAL_ORG,))
            connection.execute(
                """INSERT INTO vulnerabilities (id, title, cvss, severity, exploitability)
                VALUES ('catalog-id', 'private fixture title', 4, 'medium', 0.1)""",
            )
            connection.executemany(
                """INSERT INTO asset_vulnerabilities (id, org_id, asset_id, vulnerability_id, status, detected_at)
                VALUES (?, ?, ?, 'catalog-id', 'open', '2099-01-01 00:00:00')""",
                (("local-finding", LOCAL_ORG, ENTRY_A), ("foreign-finding", FOREIGN_ORG, FOREIGN_ENTRY)),
            )
        self.snapshot_id = expected_snapshot()["snapshot_id"]

    def project(self, finding_id="local-finding", asset_id=ENTRY_A, snapshot_id=None):
        with read_workspace(self.database) as connection:
            return project_remediation_evidence(
                connection, LOCAL_ORG, finding_id=finding_id, asset_id=asset_id,
                snapshot_id=self.snapshot_id if snapshot_id is None else snapshot_id,
            )

    def test_ownership_checked_before_staleness_and_closed_findings_are_inaccessible(self):
        self.assertEqual(self.project(snapshot_id="stale"), {"status": "stale_snapshot"})
        self.assertEqual(self.project("foreign-finding", FOREIGN_ENTRY, "stale"), {"status": "inaccessible_selection"})
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute("UPDATE asset_vulnerabilities SET status = 'resolved' WHERE id = 'local-finding'")
        self.assertEqual(self.project(), {"status": "inaccessible_selection"})

    def test_proposal_resolves_only_offered_local_aliases(self):
        evidence = self.project()
        self.assertEqual(evidence["status"], "ready")
        projection = json.dumps(evidence["model_input"])
        for private_value in (LOCAL_ORG, ENTRY_A, "local-finding", "catalog-id", self.snapshot_id, "l17-connection"):
            self.assertNotIn(private_value, projection)
        context = evidence["validation_context"]
        args = {key: context[key] for key in ("reference_kinds", "allowed_pairs", "finding_ref", "asset_ref")}
        proposal = {
            "schema_version": 1, "status": "proposal", "operation_id": "block_recorded_connection",
            "target_ref": "c1", "evidence_refs": [
                {"kind": "finding", "ref": "f1"}, {"kind": "asset", "ref": "a1"}, {"kind": "connection", "ref": "c1"},
            ],
        }
        validated = validate_remediation_proposal(json.dumps(proposal).encode(), **args)
        self.assertIsInstance(validated, ValidatedRemediationProposal)
        self.assertEqual(context["reference_ids"][validated.target_ref], "l17-connection-01")
        self.assertEqual(validate_remediation_proposal(json.dumps({**proposal, "target_ref": "c99"}).encode(), **args),
                         "unoffered_pair")
        self.assertEqual(validate_remediation_proposal(b'{"status":1,"status":2}', **args), "duplicate_key")
        self.assertEqual(validate_remediation_proposal(b" " * 2049, **args), "too_large")

    def test_complete_preview_offers_scoped_review_and_persists_one_decision(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        principal = LocalPrincipal(
            "10000000-0000-4000-8000-000000000001",
            "10000000-0000-4000-8000-000000000002",
            LOCAL_ORG,
        )
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE workspace_meta SET installation_id = ?, workspace_id = ?",
                (principal.installation_id, principal.workspace_id),
            )
            connection.execute(
                "DELETE FROM connections WHERE org_id = ? AND id <> 'l17-connection-01'", (LOCAL_ORG,),
            )
        with read_workspace(self.database) as connection:
            snapshot = _read_graph(connection, LOCAL_ORG)["snapshot_id"]

        app = FastAPI()
        app.include_router(router)
        app.state.workspace = SimpleNamespace(principal=principal, schema_version=6)
        app.state.workspace_paths = SimpleNamespace(database=self.database)
        app.state.simulations = SimulationRegistry()
        app.state.advisory_reviews = AdvisoryReviewSession()

        def preview(client, run_id):
            result = client.post("/desktop/v1/counterfactual/preview", json={
                "schema_version": 1, "run_id": run_id, "snapshot_id": snapshot,
                "operation": "remove_recorded_exposure", "target_id": ENTRY_A,
            })
            self.assertEqual(result.status_code, 200, result.text)
            return result.json()["advisory_review"]

        with TestClient(app) as client:
            offer = preview(client, "a" * 32)
            self.assertEqual(offer["finding_id"], "local-finding")
            self.assertEqual(client.post("/desktop/v1/advisory/history", json={}).json()["records"], [])
            request = {"proposal_id": offer["proposal_id"], "decision": "reviewed"}
            prepare = {**request, "operation": "prepare"}
            proposed = client.post("/desktop/v1/advisory/review", json=prepare)
            self.assertEqual(proposed.status_code, 200, proposed.text)
            binding = proposed.json()["binding"]
            self.assertEqual(proposed.json()["status"], "pending")
            self.assertEqual(binding, {
                **request, "finding_id": "local-finding", "target_id": ENTRY_A, "snapshot_id": snapshot,
                "operation_id": "remove_recorded_exposure", "evidence_digest": binding["evidence_digest"],
            })
            with patch("app.local_runtime.desktop_intelligence_routes.write_workspace",
                       side_effect=AssertionError("receipt read opened the writer")):
                unsigned = client.post("/desktop/v1/advisory/review", json=request)
            self.assertEqual(unsigned.status_code, 412, unsigned.text)
            mismatched = client.post("/desktop/v1/advisory/review", json={**request, "evidence_digest": "0" * 64})
            self.assertEqual(mismatched.status_code, 412, mismatched.text)
            unexpected = client.post("/desktop/v1/advisory/review", json={**prepare, "evidence_digest": "0" * 64})
            self.assertEqual(unexpected.status_code, 400, unexpected.text)
            self.assertEqual(client.post("/desktop/v1/advisory/history", json={}).json()["records"], [])

            saved = client.post("/desktop/v1/advisory/review", json={**request, "evidence_digest": binding["evidence_digest"]})
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertEqual(saved.json()["preview_id"], "a" * 32)
            with patch("app.local_runtime.desktop_intelligence_routes.write_workspace",
                       side_effect=AssertionError("committed receipt opened the writer")):
                self.assertEqual(client.post("/desktop/v1/advisory/review", json=request).json(), saved.json())
            self.assertEqual(client.post("/desktop/v1/advisory/history", json={}).json()["records"], [saved.json()])

            pending = preview(client, "b" * 32)
            with closing(sqlite3.connect(self.database)) as connection, connection:
                connection.execute("UPDATE asset_vulnerabilities SET status = 'resolved' WHERE id = 'local-finding'")
            invalidated = client.post("/desktop/v1/advisory/review", json={
                "proposal_id": pending["proposal_id"], "decision": "dismissed", "operation": "prepare",
            })
            self.assertEqual(invalidated.status_code, 412, invalidated.text)
            stale = client.post("/desktop/v1/advisory/review", json={
                "proposal_id": pending["proposal_id"], "decision": "dismissed",
            })
            self.assertEqual(stale.status_code, 412, stale.text)
            self.assertEqual(client.post("/desktop/v1/advisory/history", json={}).json()["records"], [saved.json()])
            app.state.advisory_reviews = AdvisoryReviewSession()
            self.assertEqual(
                client.post("/desktop/v1/advisory/review", json=prepare).json(),
                {"status": "committed", "record": saved.json()},
            )
            self.assertEqual(
                client.post("/desktop/v1/advisory/review", json={**prepare, "decision": "dismissed"}).json(),
                {"status": "conflict"},
            )
            app.state.workspace.principal = LocalPrincipal(
                principal.installation_id, "10000000-0000-4000-8000-000000000003", principal.organization_id,
            )
            foreign = client.post("/desktop/v1/advisory/review", json=prepare)
            self.assertEqual(foreign.status_code, 409, foreign.text)
            self.assertEqual(foreign.json()["error"]["code"], "invalid_scope")
            app.state.workspace.principal = principal
            recovered = client.post("/desktop/v1/advisory/review", json=request)
            self.assertEqual(recovered.status_code, 200, recovered.text)
            self.assertEqual(recovered.json(), saved.json())
            conflict = client.post("/desktop/v1/advisory/review", json={**request, "decision": "dismissed"})
            self.assertEqual(conflict.status_code, 409, conflict.text)
            self.assertEqual(conflict.json()["error"]["code"], "conflicting_review")
            self.assertEqual(client.post("/desktop/v1/advisory/history", json={}).json()["records"], [saved.json()])

    def test_local_summary_distinguishes_committed_zero_from_a_gap(self):
        paths = SimpleNamespace(database=self.database)
        principal = SimpleNamespace(organization_id=LOCAL_ORG, installation_id="installation")
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(
            workspace_paths=paths, workspace=SimpleNamespace(principal=principal),
        )))

        def read():
            with patch("app.local_runtime.desktop_intelligence_routes.read_intel_status", return_value={"status": "missing"}):
                response = evidence_graph(request)
            self.assertEqual(response.status_code, 200)
            return json.loads(response.body)

        missing = read()
        self.assertEqual(missing["coverage"]["counter_coverage"], "unavailable")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "INSERT INTO telemetry_sessions VALUES (?, 'installation', 'session', 1, NULL, 'active', 2)",
                (LOCAL_ORG,),
            )
            connection.executemany(
                "INSERT INTO telemetry_windows VALUES (?, 'installation', 'session', ?, ?, ?, 0, 0, 0)",
                ((LOCAL_ORG, 2, 2, 0), (LOCAL_ORG, 3, 3, 10)),
            )
        observed = read()
        self.assertEqual(observed, read())
        self.assertEqual(observed["coverage"]["last_counter_interval_at_ms"], 2)
        self.assertIn("The latest committed interval recorded zero bytes and zero packets.", observed["local_summary"]["summary"])
        self.assertEqual(self.project()["validation_context"]["coverage"]["last_counter_interval_at_ms"], 2)
