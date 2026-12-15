"""
[INPUT]: Uses disposable stored graph snapshots, workspace scopes, counter coverage, and advisory associations.
[OUTPUT]: Covers exact asset detail results, scope rejection, and bounded directional reachability.
[POS]: Exercises the read-only analyst asset projection without a workspace database.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import unittest

from app.local_runtime.asset_detail_projection import project_asset_detail
from app.local_runtime.evidence_graph_contract import build_stored_evidence_graph
from app.local_runtime.evidence_graph_coverage import project_evidence_graph_coverage

_WORKSPACE = "fixture-workspace"
_SELECTED = "asset"


def _node(asset_id):
    return {
        "asset_id": asset_id,
        "label": "shared-label",
        "kind": "unknown",
        "recorded_exposed": None,
        "asset_value_cents": None,
    }


def _edge(connection_id, source_id, target_id):
    return {
        "connection_id": connection_id,
        "source_id": source_id,
        "target_id": target_id,
        "evidence": "stored_connection",
    }


def _snapshot(nodes, edges=(), *, nodes_truncated=False, edges_truncated=False):
    return build_stored_evidence_graph(
        nodes=nodes, edges=edges, nodes_truncated=nodes_truncated, edges_truncated=edges_truncated,
    )


class AssetDetailProjectionTests(unittest.TestCase):
    def project(self, graph, **overrides):
        return project_asset_detail(**{
            "workspace_id": _WORKSPACE,
            "graph_workspace_id": _WORKSPACE,
            "graph": graph,
            "asset_id": _SELECTED,
            **overrides,
        })

    def test_foreign_scope_is_rejected_even_when_selection_is_absent(self):
        graph = _snapshot([_node(_SELECTED)])
        for selection in (_SELECTED, None, "absent"):
            with self.subTest(selection=selection):
                with self.assertRaisesRegex(ValueError, "^invalid_asset_detail_scope$"):
                    self.project(graph, graph_workspace_id="foreign-workspace", asset_id=selection)

    def test_missing_selection_never_falls_back_to_a_matching_label(self):
        graph = _snapshot([_node(_SELECTED)], nodes_truncated=True)
        for asset_id, reason in ((None, "no_selection"), ("shared-label", "asset_not_in_snapshot")):
            with self.subTest(asset_id=asset_id):
                self.assertEqual(self.project(graph, asset_id=asset_id), {
                    "status": "missing",
                    "asset_id": asset_id,
                    "reason": reason,
                    "provenance": {
                        "source": "stored_evidence_graph",
                        "workspace_id": _WORKSPACE,
                        "schema_version": 1,
                        "snapshot_id": graph.snapshot_id,
                        "observed_at_ms": None,
                    },
                    "coverage": None,
                    "nodes_truncated": True,
                    "edges_truncated": False,
                })

    def test_missing_evidence_preserves_unknown_asset_fields(self):
        asset = _node(_SELECTED)
        graph = _snapshot([asset])
        self.assertEqual(self.project(graph.model_dump(mode="json")), {
            "status": "found",
            "asset_id": _SELECTED,
            "asset": asset,
            "provenance": {
                "source": "stored_evidence_graph",
                "workspace_id": _WORKSPACE,
                "schema_version": 1,
                "snapshot_id": graph.snapshot_id,
                "observed_at_ms": None,
            },
            "coverage": None,
            "nodes_truncated": False,
            "edges_truncated": False,
            "connections": [],
            "connections_truncated": False,
            "advisories": {"items": [], "truncated": False},
            "reachability": {"targets": [], "truncated": False},
        })

    def test_incident_connections_are_bounded_in_connection_id_order(self):
        peers = [f"peer-{index:02}" for index in range(1, 51)]
        nodes = [_node(_SELECTED), *map(_node, peers)]
        incident = [
            _edge("connection-000", _SELECTED, _SELECTED),
            _edge("connection-001", peers[0], _SELECTED),
            *(
                _edge(f"connection-{index:03}", _SELECTED, peer)
                for index, peer in enumerate(peers[1:], start=2)
            ),
        ]
        unrelated = _edge("connection-000-other", peers[0], peers[1])

        at_limit = self.project(_snapshot(nodes, [unrelated, *incident[:50]]))
        self.assertEqual(at_limit["connections"], incident[:50])
        self.assertFalse(at_limit["connections_truncated"])

        graph = _snapshot(nodes, [unrelated, *incident])
        reordered = _snapshot(nodes[::-1], [*incident[::-1], unrelated])
        result = self.project(graph)
        self.assertEqual(result, self.project(reordered))
        self.assertEqual(result["connections"], incident[:50])
        self.assertTrue(result["connections_truncated"])
        self.assertFalse(result["edges_truncated"])

    def test_partial_graph_retains_supplied_time_and_only_selected_advisory(self):
        graph = _snapshot([_node(_SELECTED), _node("peer")], nodes_truncated=True)
        coverage = project_evidence_graph_coverage(
            node_count=2, edge_count=0, graph_truncated=True, paths_truncated=False,
            intel_pack="stale", last_counter_interval_at_ms=500,
        )
        associations = (
            {"asset_id": "peer", "cve_id": "CVE-2099-1001", "applicability": "exact_match"},
            {"asset_id": _SELECTED, "cve_id": "CVE-2099-1002", "applicability": "version_unknown"},
        )
        result = self.project(graph, observed_at_ms=0, coverage=coverage, advisory_associations=associations)

        self.assertEqual(result["provenance"]["observed_at_ms"], 0)
        self.assertEqual(result["coverage"], {
            "topology": "partial",
            "paths": "bounded",
            "counter_coverage": "observed",
            "last_counter_interval_at_ms": 500,
            "intel_pack": "stale",
        })
        self.assertIsNone(self.project(graph, coverage=coverage)["provenance"]["observed_at_ms"])
        self.assertTrue(result["nodes_truncated"])
        self.assertFalse(result["edges_truncated"])
        self.assertEqual(result["connections"], [])
        self.assertFalse(result["connections_truncated"])
        self.assertEqual(result["advisories"], {
            "items": [{**associations[1], "historical": True}],
            "truncated": False,
        })
        self.assertEqual(self.project(graph, coverage=coverage)["advisories"], {"items": [], "truncated": False})
        for malformed in ({}, {**coverage, "paths": "unknown"}, {**coverage, "extra": True}):
            with self.assertRaisesRegex(ValueError, "^invalid_asset_detail_coverage$"):
                self.project(graph, coverage=malformed)

    def test_conflicting_identities_and_invalid_graph_edges_are_rejected(self):
        asset, peer = _node(_SELECTED), _node("peer")
        edge = _edge("connection", _SELECTED, "peer")
        graph = _snapshot([asset, peer], [edge]).model_dump(mode="json")
        invalid_graph_fields = (
            {"nodes": [asset, {**asset, "label": "conflicting-label"}]},
            {"edges": [edge, {**edge, "source_id": "peer", "target_id": _SELECTED}]},
            {"edges": [edge, {**edge, "connection_id": "duplicate-pair"}]},
            {"edges": [{**edge, "target_id": "foreign-asset"}]},
            {"edges": [{**edge, "evidence": "inferred"}]},
            {"snapshot_id": "0" * 64},
        )
        for fields in invalid_graph_fields:
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ValueError, "^invalid_asset_detail_graph$"):
                    self.project({**graph, **fields})

    def test_reachability_uses_shortest_stored_outgoing_connections_even_when_exposure_is_unknown(self):
        nodes = [_node(asset_id) for asset_id in (_SELECTED, "relay", "target", "inbound", "last")]
        edges = [
            _edge("a", _SELECTED, "relay"), _edge("b", "relay", "target"),
            _edge("c", _SELECTED, "target"), _edge("d", "target", _SELECTED),
            _edge("e", "target", "last"), _edge("f", "inbound", _SELECTED),
        ]
        self.assertEqual(self.project(_snapshot(nodes, edges))["reachability"], {
            "targets": [{"asset_id": "last", "hops": 2}, {"asset_id": "relay", "hops": 1},
                        {"asset_id": "target", "hops": 1}],
            "truncated": False,
        })

    def test_reachability_limits_depth_and_destinations_independently(self):
        chain = [f"hop-{number}" for number in range(8)]
        chain_edges = [_edge(str(index), source, target) for index, (source, target) in enumerate(zip(chain, chain[1:]))]
        star = [_SELECTED, *(f"peer-{index:02}" for index in range(51))]
        star_edges = [_edge(target, _SELECTED, target) for target in star[1:]]
        for nodes, edges, targets in (
            (chain, chain_edges, [{"asset_id": node, "hops": index} for index, node in enumerate(chain[1:7], 1)]),
            (star, star_edges, [{"asset_id": node, "hops": 1} for node in star[1:51]]),
        ):
            with self.subTest(nodes=len(nodes)):
                graph = _snapshot(list(map(_node, nodes)), edges)
                result = self.project(graph, asset_id=nodes[0])
                self.assertEqual(result["reachability"], {"targets": targets, "truncated": True})
