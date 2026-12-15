"""
[INPUT]: Uses stored synthetic topology, the authenticated desktop ASGI app, and a disposable workspace.
[OUTPUT]: Checks exact path changes, scoped asset segmentation, withheld partial results, bounds, and byte preservation.
[POS]: Qualifies read-only path changes through the existing counterfactual preview route.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.counterfactual_compare import compare_counterfactual
from app.local_runtime.counterfactual_scenario import derive_counterfactual_scenario
from app.local_runtime.evidence_graph_contract import build_stored_evidence_graph
from app.local_runtime.evidence_graph_financial import project_conditional_exposure
from app.local_runtime.evidence_graph_paths import compute_reachability
from app.local_runtime.paths import fcntl
from app.local_runtime.workspace import write_workspace
from counterfactual_fixtures import EXCLUSIVE_TARGET, LOSS_FRACTION_BPS, baseline_snapshot, qualification_cases
from evidence_graph_fixtures import (
    CHAIN, DUPLICATE_CONNECTION, ENTRY_A, FOREIGN_ENTRY, OVER_HOP_LIMIT, RETAINED_CONNECTION, UNVALUED_TARGET,
    VALUED_TARGET, VIA_A, VIA_B, seed_evidence_graph,
)
from test_l05_desktop import _desktop_client

_PREVIEW = "/desktop/v1/counterfactual/preview"
_GRAPH = "/desktop/v1/evidence-graph"


def _compare(baseline, scenario, *, reverse_paths=False):
    def project(graph):
        paths = compute_reachability(graph["nodes"], graph["edges"])
        if reverse_paths:
            paths["paths"].reverse()
        financial = project_conditional_exposure(graph["nodes"], paths["paths"], loss_fraction_bps=LOSS_FRACTION_BPS)
        return paths, financial

    baseline_paths, baseline_financial = project(baseline)
    scenario_paths, scenario_financial = project(scenario)
    return compare_counterfactual(
        baseline_paths, scenario_paths, baseline_financial, scenario_financial,
        baseline_edges=baseline["edges"], scenario_edges=scenario["edges"],
        baseline_graph_truncated=baseline["nodes_truncated"] or baseline["edges_truncated"],
        scenario_graph_truncated=scenario["nodes_truncated"] or scenario["edges_truncated"],
    )


def _path(asset_ids, connection_ids):
    return {"asset_ids": asset_ids, "connection_ids": connection_ids}


class CounterfactualPathChangeTests(unittest.TestCase):
    def test_existing_qualification_cases_and_ordering(self):
        for name, case in qualification_cases().items():
            with self.subTest(name=name):
                baseline = case["baseline"]
                request = case["request"]
                expected = case["expected"]
                scenario = derive_counterfactual_scenario(
                    baseline, request["snapshot_id"], request["operation"], request["target_id"],
                )
                if "error" in expected:
                    self.assertEqual(scenario, expected)
                    continue
                self.assertEqual(_compare(baseline, scenario), expected)
                self.assertEqual(_compare(baseline, scenario, reverse_paths=True), expected)

    def test_isolation_removes_only_incident_recorded_edges_from_a_copy(self):
        baseline = baseline_snapshot()
        before = deepcopy(baseline)
        scenario = derive_counterfactual_scenario(
            baseline, baseline["snapshot_id"], "isolate_recorded_asset", EXCLUSIVE_TARGET,
        )
        self.assertEqual(scenario, {
            **{key: value for key, value in before.items() if key != "snapshot_id"},
            "edges": [
                edge for edge in before["edges"]
                if edge["connection_id"] not in {"l18-connection-01", "l18-connection-02"}
            ],
        })
        comparison = _compare(baseline, scenario)
        self.assertEqual(comparison["removed_pairs"], 1)
        self.assertEqual(comparison["exposure_reduction_cents"], "25000")
        scenario["nodes"][0]["recorded_exposed"] = False
        scenario["edges"][0]["target_id"] = "different"
        self.assertEqual(baseline, before)

    def test_all_changed_pairs_fit_existing_bounds_and_overflow_is_withheld(self):
        chain = [f"chain-{index}" for index in range(7)]
        for branches in (44, 45):
            with self.subTest(branches=branches):
                leaves = [f"leaf-{index:02d}" for index in range(branches)]
                nodes = [{"asset_id": asset, "label": asset, "kind": "fixture",
                          "recorded_exposed": asset == chain[0], "asset_value_cents": "100"}
                         for asset in (*chain, *leaves)]
                pairs = [*zip(chain, chain[1:]), *((chain[0], leaf) for leaf in leaves)]
                edges = [{"connection_id": f"connection-{index:02d}", "source_id": source,
                          "target_id": target, "evidence": "stored_connection"}
                         for index, (source, target) in enumerate(pairs)]
                baseline = build_stored_evidence_graph(
                    nodes=nodes, edges=edges, nodes_truncated=False, edges_truncated=False,
                ).model_dump(mode="json")
                for operation in ("remove_recorded_exposure", "isolate_recorded_asset"):
                    with self.subTest(operation=operation):
                        scenario = derive_counterfactual_scenario(
                            baseline, baseline["snapshot_id"], operation, chain[0],
                        )
                        comparison = _compare(baseline, scenario)
                        self.assertEqual(comparison["baseline_pairs"], 50)
                        if branches == 45:
                            self.assertEqual(comparison["status"], "partial")
                            self.assertIsNone(comparison["removed_pairs"])
                            self.assertIsNone(comparison["path_changes"])
                            continue
                        self.assertEqual(comparison["status"], "complete")
                        self.assertEqual(comparison["removed_pairs"], 50)
                        self.assertEqual(len(comparison["path_changes"]), 50)
                        self.assertEqual(comparison["path_changes"][5], {
                            "before": _path(chain, [f"connection-{index:02d}" for index in range(6)]),
                            "after": None,
                        })


@unittest.skipIf(fcntl is None, "Requires POSIX workspace leases")
class CounterfactualPathChangeRouteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-path-changes-"))
        root = Path(directory).resolve() / "primary"
        session = BrokerSession(generation=3, token="a" * 64)
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        app = _create_desktop_app(session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)))
        self.client = self.enterContext(_desktop_client(app, session))
        self.assertTrue(self.client.get("/health").json()["ready"])
        self.database = app.state.workspace_database
        self.organization = app.state.workspace.principal.organization_id
        seed_evidence_graph(self.database, self.organization)
        # Keep the fixture's alternative paths and make the live graph complete at six hops.
        with write_workspace(self.database) as connection, connection:
            connection.execute(
                "DELETE FROM connections WHERE org_id = ? AND id = 'l17-connection-14'", (self.organization,),
            )
        self.graph = self.client.get(_GRAPH).json()["graph"]
        self.request = {
            "schema_version": 1, "run_id": "a" * 32, "snapshot_id": self.graph["snapshot_id"],
            "operation": "block_recorded_connection", "target_id": RETAINED_CONNECTION,
        }

    def test_exact_route_reports_removed_and_rerouted_paths_without_writing(self):
        files = [self.database.with_name(f"{self.database.name}{suffix}") for suffix in ("", "-wal", "-journal")]

        def read_files():
            return [path.read_bytes() if path.is_file() else None for path in files]

        before = read_files()
        with patch("app.local_runtime.desktop_intelligence_routes.write_workspace", side_effect=AssertionError("opened writer")):
            response = self.client.post(_PREVIEW, json=self.request)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.headers["cache-control"], "no-store")
            result = response.json()
            self.assertEqual(result["snapshot_id"], self.graph["snapshot_id"])
            comparison = result["comparison"]
            self.assertEqual(comparison["status"], "complete")
            self.assertEqual(comparison["removed_pairs"], 1)
            self.assertEqual(comparison["path_changes"], [
                {"before": _path([ENTRY_A, VIA_A], [RETAINED_CONNECTION]), "after": None},
                {"before": _path([ENTRY_A, VIA_A, VALUED_TARGET], [RETAINED_CONNECTION, "l17-connection-02"]),
                 "after": _path([ENTRY_A, VIA_B, VALUED_TARGET], ["l17-connection-03", "l17-connection-04"])},
                {"before": _path([ENTRY_A, VIA_A, VALUED_TARGET, UNVALUED_TARGET],
                                 [RETAINED_CONNECTION, "l17-connection-02", "l17-connection-07"]),
                 "after": _path([ENTRY_A, VIA_B, VALUED_TARGET, UNVALUED_TARGET],
                                ["l17-connection-03", "l17-connection-04", "l17-connection-07"])},
            ])
            self.assertNotIn(FOREIGN_ENTRY, response.text)
            self.assertNotIn(DUPLICATE_CONNECTION, response.text)
            unchanged = self.client.post(_PREVIEW, json={**self.request, "target_id": "l17-connection-06"})
            self.assertEqual(unchanged.status_code, 200, unchanged.text)
            self.assertEqual(unchanged.json()["comparison"]["path_changes"], [])
            self.assertIsNone(unchanged.json()["recommendation"])
        self.assertEqual(read_files(), before)
        self.assertEqual(self.client.get(_GRAPH).json()["graph"], self.graph)

    def test_isolation_route_returns_exact_paths_and_manual_recommendation_without_writing(self):
        request = {**self.request, "operation": "isolate_recorded_asset", "target_id": VIA_A}
        files = [self.database.with_name(f"{self.database.name}{suffix}") for suffix in ("", "-wal", "-journal")]

        def read_files():
            return [path.read_bytes() if path.is_file() else None for path in files]

        before = read_files()
        with (
            patch("app.local_runtime.desktop_intelligence_routes.write_workspace",
                  side_effect=AssertionError("opened writer")),
            patch("app.local_runtime.advisory_review_service.AdvisoryReviewSession.offer",
                  side_effect=AssertionError("opened advisory review")),
        ):
            response = self.client.post(_PREVIEW, json=request)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        result = response.json()
        self.assertEqual(set(result), {"schema_version", "operation", "target_id", "snapshot_id", "comparison",
                                       "recommendation"})
        self.assertEqual(result["operation"], "isolate_recorded_asset")
        self.assertEqual(result["target_id"], VIA_A)
        self.assertEqual(result["snapshot_id"], self.graph["snapshot_id"])
        self.assertEqual(result["comparison"]["removed_pairs"], 1)
        self.assertEqual(result["comparison"]["path_changes"], [
            {"before": _path([ENTRY_A, VIA_A], [RETAINED_CONNECTION]), "after": None},
            {"before": _path([ENTRY_A, VIA_A, VALUED_TARGET], [RETAINED_CONNECTION, "l17-connection-02"]),
             "after": _path([ENTRY_A, VIA_B, VALUED_TARGET], ["l17-connection-03", "l17-connection-04"])},
            {"before": _path([ENTRY_A, VIA_A, VALUED_TARGET, UNVALUED_TARGET],
                             [RETAINED_CONNECTION, "l17-connection-02", "l17-connection-07"]),
             "after": _path([ENTRY_A, VIA_B, VALUED_TARGET, UNVALUED_TARGET],
                            ["l17-connection-03", "l17-connection-04", "l17-connection-07"])},
        ])
        self.assertEqual(result["recommendation"], {
            "kind": "review_recorded_asset_isolation", "snapshot_id": self.graph["snapshot_id"],
            "target_id": VIA_A, "removed_pairs": 1,
        })
        self.assertEqual(read_files(), before)
        self.assertEqual(self.client.get(_GRAPH).json()["graph"], self.graph)

    def test_isolation_rejects_foreign_wrong_kind_unconnected_and_stale_targets(self):
        request = {**self.request, "operation": "isolate_recorded_asset", "target_id": VIA_A}
        self.assertIn(OVER_HOP_LIMIT, [node["asset_id"] for node in self.graph["nodes"]])
        for target in (FOREIGN_ENTRY, RETAINED_CONNECTION, OVER_HOP_LIMIT):
            with self.subTest(target=target):
                response = self.client.post(_PREVIEW, json={**request, "target_id": target})
                self.assertEqual(response.status_code, 404, response.text)
                self.assertEqual(set(response.json()), {"error"})
                self.assertEqual(response.json()["error"]["code"], "target_unavailable")
        with write_workspace(self.database) as connection, connection:
            connection.execute("UPDATE assets SET is_internet_exposed = 1 WHERE org_id = ? AND id = ?",
                               (self.organization, VIA_A))
        self.assertNotEqual(self.client.get(_GRAPH).json()["graph"]["snapshot_id"], request["snapshot_id"])
        response = self.client.post(_PREVIEW, json=request)
        self.assertEqual(response.status_code, 412, response.text)
        self.assertEqual(set(response.json()), {"error"})
        self.assertEqual(response.json()["error"]["code"], "stale_snapshot")

    def test_isolation_withholds_reductions_when_the_recorded_paths_are_partial(self):
        with write_workspace(self.database) as connection, connection:
            connection.execute(
                """INSERT INTO connections (id, org_id, from_asset_id, to_asset_id, weight)
                   VALUES ('l17-connection-14', ?, ?, ?, 1)""",
                (self.organization, CHAIN[-2], OVER_HOP_LIMIT),
            )
        graph = self.client.get(_GRAPH).json()["graph"]
        response = self.client.post(_PREVIEW, json={
            **self.request, "operation": "isolate_recorded_asset", "target_id": VIA_A,
            "snapshot_id": graph["snapshot_id"],
        })
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["comparison"]["status"], "partial")
        for field in ("removed_pairs", "path_changes", "exposure_reduction_cents"):
            self.assertIsNone(result["comparison"][field])
        self.assertIsNone(result["recommendation"])
        self.assertNotIn("advisory_review", result)

    def test_scope_rejections_never_return_path_changes(self):
        for changes, status, code in (
            ({"snapshot_id": "0" * 64}, 412, "stale_snapshot"),
            ({"target_id": "l17-connection-90"}, 404, "target_unavailable"),
            ({"target_id": "l17-connection-92"}, 404, "target_unavailable"),
        ):
            with self.subTest(code=code, changes=changes):
                response = self.client.post(_PREVIEW, json={**self.request, **changes})
                self.assertEqual(response.status_code, status, response.text)
                self.assertEqual(set(response.json()), {"error"})
                self.assertEqual(response.json()["error"]["code"], code)
        unauthenticated = self.client.build_request("POST", _PREVIEW, json=self.request)
        del unauthenticated.headers["authorization"]
        self.assertEqual(self.client.send(unauthenticated).status_code, 401)
