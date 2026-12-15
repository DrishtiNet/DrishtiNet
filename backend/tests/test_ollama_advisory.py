"""
[INPUT]: Uses a leased disposable workspace, stored finding, and synthetic model replies.
[OUTPUT]: Checks the broker's bounded evidence binding, allowlisted proposal, and read-only scope fences.
[POS]: Exercises local advisory admission without a provider connection or native mitigation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from contextlib import contextmanager
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch, sentinel

from app.local_runtime.ai_evidence import project_remediation_evidence
from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.desktop_intelligence_routes import advisory_model_proposal
from app.local_runtime.paths import fcntl
from app.local_runtime.workspace import write_workspace
from evidence_graph_fixtures import CHAIN, ENTRY_A, FOREIGN_ENTRY, FOREIGN_ORG, seed_evidence_graph
from test_l05_desktop import _desktop_client

_ROUTE = "/desktop/v1/advisory/model-proposal"
_FIXED_FINDING = "scoped-finding"
_PROPOSAL = {
    "schema_version": 1,
    "status": "proposal",
    "operation_id": "block_recorded_connection",
    "target_ref": "c1",
    "evidence_refs": [{"kind": "finding", "ref": "f1"}, {"kind": "asset", "ref": "a1"},
                      {"kind": "connection", "ref": "c1"}],
}


@unittest.skipIf(fcntl is None, "Requires a POSIX workspace lease")
class LocalModelAdvisoryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishti-model-advisory-"))
        self.root = Path(directory).resolve()
        self.generation = 31

    @contextmanager
    def client(self, name="primary", generation=None, *, seed=True):
        generation = self.generation if generation is None else generation
        session = BrokerSession(generation=generation, token="f4" * 32)
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        app = _create_desktop_app(session)
        if sys.platform != "darwin":
            app.add_api_route(_ROUTE, advisory_model_proposal, methods=["POST"])
        settings = SimpleNamespace(desktop_data_root=self.root / name)
        with patch("app.main.get_settings", return_value=settings), _desktop_client(app, session) as client:
            self.assertTrue(client.get("/health").json()["ready"])
            database = app.state.workspace_database
            organization = app.state.workspace.principal.organization_id
            if seed:
                seed_evidence_graph(database, organization)
                with write_workspace(database) as connection, connection:
                    connection.execute(
                        """INSERT INTO vulnerabilities (id, title, cvss, severity, exploitability)
                           VALUES ('catalog-fiction', 'private fixture title', 4, 'medium', 0.1)""",
                    )
                    connection.executemany(
                        """INSERT INTO asset_vulnerabilities (id, org_id, asset_id, vulnerability_id, status, detected_at)
                           VALUES (?, ?, ?, 'catalog-fiction', 'open', '2099-01-01 00:00:00')""",
                        ((_FIXED_FINDING, organization, ENTRY_A), ("foreign-finding", FOREIGN_ORG, FOREIGN_ENTRY)),
                    )
            graph = client.get("/desktop/v1/evidence-graph").json()["graph"]
            prepare = {"operation": "prepare", "finding_id": _FIXED_FINDING, "asset_id": ENTRY_A,
                       "snapshot_id": graph["snapshot_id"]}
            yield client, app, prepare

    def ready(self, client, prepare):
        response = client.post(_ROUTE, json=prepare)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response.json()

    def validate(self, client, prepare, digest, model_output=_PROPOSAL):
        text = model_output if type(model_output) is str else json.dumps(model_output, ensure_ascii=False)
        return client.post(_ROUTE, json={**prepare, "operation": "validate", "evidence_digest": digest,
                                        "model_output": text})

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(set(response.json()), {"error"})
        self.assertEqual(response.json()["error"]["code"], code)

    def test_exact_prepare_proposal_and_decline_are_read_only(self):
        with self.client() as (client, app, prepare):
            database = app.state.workspace_database
            tracked = [database.with_name(f"{database.name}{suffix}") for suffix in ("", "-wal", "-journal")]

            def contents():
                return [path.read_bytes() if path.is_file() else None for path in tracked]

            before = contents()
            with patch("app.local_runtime.desktop_intelligence_routes.write_workspace", side_effect=AssertionError("opened writer")):
                ready = self.ready(client, prepare)
                self.assertEqual(set(ready), {"status", "runtime_generation", "evidence_digest", "model_input"})
                self.assertEqual(ready["runtime_generation"], self.generation)
                self.assertEqual(self.ready(client, prepare), ready)
                model_input = json.dumps(ready["model_input"], ensure_ascii=False, separators=(",", ":"))
                self.assertLessEqual(len(model_input.encode("utf-8")), 1024)
                for value in (ENTRY_A, _FIXED_FINDING, "private fixture title", "catalog-fiction", "l17-connection", prepare["snapshot_id"]):
                    self.assertNotIn(value, model_input)
                digest = ready["evidence_digest"]
                proposal = self.validate(client, prepare, digest)
                self.assertEqual(proposal.status_code, 200, proposal.text)
                self.assertEqual(proposal.json(), {
                    "status": "proposal", "runtime_generation": self.generation, "evidence_digest": digest,
                    "finding_id": _FIXED_FINDING, "asset_id": ENTRY_A, "snapshot_id": prepare["snapshot_id"],
                    "operation_id": "block_recorded_connection", "target_id": "l17-connection-01",
                    "evidence_refs": [{"kind": "finding", "id": _FIXED_FINDING}, {"kind": "asset", "id": ENTRY_A},
                                      {"kind": "connection", "id": "l17-connection-01"}],
                    "limitation_codes": ready["model_input"]["limitation_codes"],
                })
                declined = self.validate(client, prepare, digest,
                                         {"schema_version": 1, "status": "no_proposal", "reason": "declined"})
                self.assertEqual(declined.json(), {
                    "status": "no_proposal", "runtime_generation": self.generation,
                    "evidence_digest": digest, "reason": "declined",
                })
            self.assertEqual(contents(), before)

    def test_prepare_fences_workspace_and_generation_before_any_projection(self):
        with self.client() as (client, app, prepare):
            with patch("app.local_runtime.ollama_advisory.project_remediation_evidence") as project:
                unauthenticated = client.build_request("POST", _ROUTE, json=prepare)
                del unauthenticated.headers["authorization"]
                self.assertEqual(client.send(unauthenticated).status_code, 401)
                self.assertEqual(client.post(_ROUTE, json=prepare, headers={"X-Drishti-Generation": "30"}).status_code, 409)
                with patch.object(app.state, "workspace_writer_lease", None):
                    self.assert_error(client.post(_ROUTE, json=prepare), 503, "model_advisory_unavailable")
                with patch.object(app.state, "recovered_workspace", True):
                    self.assert_error(client.post(_ROUTE, json=prepare), 403, "model_advisory_reauthorization_required")
                with patch.object(app.state, "paired_recovery_activation", sentinel.activation):
                    self.assert_error(client.post(_ROUTE, json=prepare), 403, "model_advisory_reauthorization_required")
                project.assert_not_called()

            def retire_during_projection(*args, **kwargs):
                result = project_remediation_evidence(*args, **kwargs)
                app.state.broker_session = BrokerSession(generation=self.generation + 1, token="b1" * 32)
                return result

            original = app.state.broker_session
            try:
                with patch("app.local_runtime.ollama_advisory.project_remediation_evidence", side_effect=retire_during_projection):
                    self.assert_error(client.post(_ROUTE, json=prepare), 503, "model_advisory_unavailable")
            finally:
                app.state.broker_session = original

    def test_scope_digest_revision_and_generation_changes_retire_result(self):
        with self.client() as (client, app, prepare):
            digest = self.ready(client, prepare)["evidence_digest"]
            self.assert_error(self.validate(client, prepare, "0" * 64), 412, "stale_model_advisory")
            stale_snapshot = {**prepare, "snapshot_id": "1" * 64}
            self.assert_error(client.post(_ROUTE, json=stale_snapshot), 412, "stale_snapshot")
            foreign = {**stale_snapshot, "finding_id": "foreign-finding", "asset_id": FOREIGN_ENTRY}
            self.assert_error(client.post(_ROUTE, json=foreign), 404, "inaccessible_selection")
            self.assert_error(self.validate(client, foreign, digest), 412, "stale_model_advisory")
            with write_workspace(app.state.workspace_database) as connection, connection:
                connection.execute("UPDATE asset_vulnerabilities SET detected_at = '2099-01-02 00:00:00' WHERE id = ?",
                                   (_FIXED_FINDING,))
            self.assert_error(self.validate(client, prepare, digest), 412, "stale_model_advisory")
            revised = self.ready(client, prepare)["evidence_digest"]
            self.assertNotEqual(revised, digest)
            # Restore a valid single-organization fixture before reopening the workspace.
            with write_workspace(app.state.workspace_database) as connection, connection:
                connection.execute("DELETE FROM asset_vulnerabilities WHERE org_id = ?", (FOREIGN_ORG,))
                connection.execute("DELETE FROM services WHERE org_id = ?", (FOREIGN_ORG,))
                connection.execute(
                    """DELETE FROM connections WHERE org_id = ?
                       OR from_asset_id IN (SELECT id FROM assets WHERE org_id = ?)
                       OR to_asset_id IN (SELECT id FROM assets WHERE org_id = ?)""",
                    (FOREIGN_ORG, FOREIGN_ORG, FOREIGN_ORG),
                )
                connection.execute("DELETE FROM assets WHERE org_id = ?", (FOREIGN_ORG,))
                connection.execute("DELETE FROM organizations WHERE id = ?", (FOREIGN_ORG,))
        with self.client(generation=self.generation + 1, seed=False) as (client, _, prepare):
            self.assert_error(self.validate(client, prepare, revised), 412, "stale_model_advisory")
            self.assertNotEqual(self.ready(client, prepare)["evidence_digest"], revised)
        with self.client(name="foreign-workspace") as (client, _, replacement):
            self.assertEqual(replacement, prepare)
            self.assert_error(self.validate(client, replacement, digest), 412, "stale_model_advisory")

    def test_rejects_raw_model_fields_unknown_aliases_and_invalid_transport(self):
        with self.client() as (client, _, prepare):
            digest = self.ready(client, prepare)["evidence_digest"]
            for payload in (
                {**_PROPOSAL, "generated_command": "private fixture"},
                {**_PROPOSAL, "target_ref": "c99"},
                {**_PROPOSAL, "operation_id": "host_mutation"},
                {**_PROPOSAL, "evidence_refs": [*(_PROPOSAL["evidence_refs"]), {"kind": "asset", "ref": "a1"}]},
                '{"schema_version":1,"schema_version":1}',
                "🔗" * 513,
            ):
                with self.subTest(payload_type=type(payload).__name__):
                    result = self.validate(client, prepare, digest, payload)
                    self.assert_error(result, 422, "model_output_rejected")
                    self.assertNotIn("private fixture", result.text)
            invalid = client.post(_ROUTE, json={**prepare, "provider": "external"})
            self.assert_error(invalid, 400, "invalid_model_advisory_request")
            for encoded in (json.dumps(prepare).encode("utf-16"), b'{"operation":"prepare","operation":"prepare"}'):
                invalid = client.post(_ROUTE, content=encoded, headers={"content-type": "application/json"})
                self.assert_error(invalid, 400, "invalid_model_advisory_request")

    def test_byte_limit_removes_only_the_tail_and_rejects_omitted_aliases(self):
        with self.client() as (client, app, prepare):
            organization = app.state.workspace.principal.organization_id
            with write_workspace(app.state.workspace_database) as connection, connection:
                connection.executemany(
                    "INSERT INTO connections (id, org_id, from_asset_id, to_asset_id, weight) VALUES (?, ?, ?, ?, 1)",
                    [(f"extra-{index}", organization, node, ENTRY_A) for index, node in enumerate(CHAIN)],
                )
            prepare["snapshot_id"] = client.get("/desktop/v1/evidence-graph").json()["graph"]["snapshot_id"]
            ready = self.ready(client, prepare)
            projected = ready["model_input"]
            self.assertLessEqual(len(json.dumps(projected, ensure_ascii=False, separators=(",", ":")).encode("utf-8")), 1024)
            self.assertTrue(projected["asset"]["recorded_exposed"])
            self.assertIn("candidate_cap", projected["limitation_codes"])
            self.assertEqual([item["target_ref"] for item in projected["eligible_pairs"]],
                             ["a1", "c1", "c2", "c3", "c4", "c5", "c6"])
            self.assertEqual([item["ref"] for item in projected["connections"]], ["c1", "c2", "c3", "c4", "c5", "c6"])
            self.assert_error(self.validate(client, prepare, ready["evidence_digest"], {
                **_PROPOSAL, "target_ref": "c7",
                "evidence_refs": [*_PROPOSAL["evidence_refs"][:2], {"kind": "connection", "ref": "c7"}],
            }), 422, "model_output_rejected")
