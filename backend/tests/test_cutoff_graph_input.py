"""
[INPUT]: Uses synthetic owned asset IDs, UTC timestamps, and versioned graph observations.
[OUTPUT]: Exercises cutoff alignment, scope, ordering, coverage, and resource caps.
[POS]: Covers the pure ML02 adapter independently of the model artifact.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from math import isqrt

from ml_engine.cutoff_graph_input import (
    MAX_EDGE_OBSERVATIONS,
    MAX_GRAPH_ASSETS,
    MAX_GRAPH_EDGES,
    MAX_GRAPH_FEATURE_WIDTH,
    MAX_NODE_OBSERVATIONS,
    CutoffGraphInput,
    GraphEdgeObservation,
    GraphNodeObservation,
    GraphProvenance,
    GraphUnavailable,
    build_cutoff_graph_input,
)

_WORKSPACE = "synthetic-workspace"
_SCHEMA = "synthetic-node-features-v1"
_WIDTH = 32
_CUTOFF = datetime(2099, 1, 15, 12, tzinfo=timezone.utc)
_BEFORE = _CUTOFF - timedelta(minutes=1)
_AFTER = _CUTOFF + timedelta(microseconds=1)


def _provenance(record, *, workspace=_WORKSPACE, observed=_BEFORE, available=_BEFORE):
    return GraphProvenance(workspace, "synthetic-source", record, observed, available)


def _node(asset, marker=1.0, *, provenance=None):
    return GraphNodeObservation(asset, _SCHEMA, (marker,) * _WIDTH, provenance or _provenance(asset))


def _edge(source, target, *, provenance=None):
    return GraphEdgeObservation(source, target, provenance or _provenance(f"{source}:{target}"))


def _build(*, assets=("asset-a", "asset-b"), nodes=(), edges=(), cutoff=_CUTOFF, width=_WIDTH):
    return build_cutoff_graph_input(
        workspace_id=_WORKSPACE,
        cutoff=cutoff,
        owned_asset_ids=assets,
        feature_schema=_SCHEMA,
        state_dims=width,
        node_observations=nodes,
        edge_observations=edges,
    )


class CutoffGraphInputTests(unittest.TestCase):
    def test_future_events_and_late_arrivals_cannot_replace_cutoff_evidence(self):
        at_cutoff = _provenance("at-cutoff", observed=_CUTOFF, available=_CUTOFF)
        late = _provenance("late-arrival", observed=_CUTOFF, available=_AFTER)
        future = _provenance("future-event", observed=_AFTER, available=_AFTER)
        graph = _build(
            nodes=(
                _node("asset-a", 1.0),
                _node("asset-a", 2.0, provenance=at_cutoff),
                _node("asset-a", 99.0, provenance=late),
                _node("asset-b", 3.0),
                _node("asset-b", 99.0, provenance=future),
            ),
            edges=(
                _edge("asset-a", "asset-b", provenance=at_cutoff),
                _edge("asset-a", "asset-b", provenance=late),
                _edge("asset-b", "asset-a", provenance=future),
            ),
        )
        self.assertIsInstance(graph, CutoffGraphInput)
        self.assertEqual(graph.context.schema_version, 1)
        self.assertEqual(graph.context.cutoff, _CUTOFF)
        self.assertEqual(graph.x_graph, ((2.0,) * _WIDTH, (3.0,) * _WIDTH))
        self.assertEqual(graph.edge_index, ((0,), (1,)))
        self.assertEqual(graph.batch, (0, 0))
        self.assertEqual(graph.node_provenance[0], at_cutoff)
        self.assertEqual(graph.edge_provenance, (at_cutoff,))
        self.assertEqual(graph.coverage.node_rejections, (("post_cutoff", 2),))
        self.assertEqual(graph.coverage.edge_rejections, (("post_cutoff", 2),))
        self.assertEqual(graph.coverage.oldest_observed_at, _BEFORE)
        self.assertEqual(graph.coverage.newest_observed_at, _CUTOFF)

    def test_mixed_workspaces_and_dangling_references_are_excluded(self):
        foreign = _provenance("foreign-record", workspace="foreign-workspace")
        graph = _build(
            assets=("asset-a", "asset-b", "asset-unsampled"),
            nodes=(
                _node("asset-a"), _node("asset-b"),
                _node("asset-a", 99.0, provenance=foreign),
                _node("asset-foreign", provenance=foreign),
                _node("asset-dangling"),
            ),
            edges=(
                _edge("asset-a", "asset-b"),
                _edge("asset-b", "asset-a", provenance=foreign),
                _edge("asset-a", "asset-foreign"),
                _edge("asset-dangling", "asset-b"),
                _edge("asset-a", "asset-unsampled"),
            ),
        )
        self.assertIsInstance(graph, CutoffGraphInput)
        self.assertEqual(graph.asset_ids, ("asset-a", "asset-b"))
        self.assertEqual(graph.x_graph[0], (1.0,) * _WIDTH)
        self.assertEqual(graph.edge_index, ((0,), (1,)))
        self.assertEqual(graph.coverage.owned_asset_count, 3)
        self.assertEqual(dict(graph.coverage.node_rejections), {"foreign_workspace": 2, "unowned_asset": 1})
        self.assertEqual(dict(graph.coverage.edge_rejections), {
            "foreign_workspace": 1,
            "unowned_asset": 2,
            "missing_node_features": 1,
        })

    def test_input_order_does_not_change_indices_or_selected_provenance(self):
        assets = ("asset-isolated", "asset-b", "asset-a")
        newest_record = _provenance("z-revision")
        nodes = (
            _node("asset-isolated"), _node("asset-b"), _node("asset-a"),
            _node("asset-a", 2.0, provenance=newest_record),
        )
        edges = (
            _edge("asset-b", "asset-a"), _edge("asset-a", "asset-b"),
            _edge("asset-a", "asset-b", provenance=newest_record),
        )
        graph = _build(assets=assets, nodes=nodes, edges=edges)
        self.assertIsInstance(graph, CutoffGraphInput)
        self.assertEqual(graph, _build(assets=assets[::-1], nodes=nodes[::-1], edges=edges[::-1]))
        self.assertEqual(graph.asset_ids, ("asset-a", "asset-b", "asset-isolated"))
        self.assertEqual(graph.x_graph[0], (2.0,) * _WIDTH)
        self.assertEqual(graph.edge_index, ((0, 1), (1, 0)))
        self.assertEqual(graph.node_provenance[0], newest_record)
        self.assertEqual(graph.edge_provenance[0], newest_record)

    def test_missing_and_incompatible_features_do_not_become_model_values(self):
        known = _node("asset-b")
        unknown_times = _provenance("unknown-time", available=None)
        missing = replace(known, features=(None,) * _WIDTH, provenance=_provenance(
            "missing", observed=_CUTOFF, available=_CUTOFF,
        ))
        graph = _build(
            nodes=(
                _node("asset-a"), known, missing,
                _node("asset-b", provenance=unknown_times),
                replace(known, feature_schema="other-schema"),
                replace(known, features=(float("inf"),) * _WIDTH),
            ),
            edges=(_edge("asset-a", "asset-b"),),
        )
        self.assertIsInstance(graph, GraphUnavailable)
        self.assertEqual(graph.reason, "no_usable_edges")
        self.assertEqual(graph.coverage.node_count, 1)
        self.assertEqual(dict(graph.coverage.node_rejections), {
            "unknown_time": 1, "missing_features": 1, "incompatible_features": 2,
        })
        self.assertEqual(graph.coverage.edge_rejections, (("missing_node_features", 1),))

    def test_conflicting_winning_observations_are_unavailable_in_either_order(self):
        nodes = (_node("asset-a"), _node("asset-b", 1.0), _node("asset-b", 2.0))
        edges = (_edge("asset-a", "asset-b"),)
        graph = _build(nodes=nodes, edges=edges)
        self.assertIsInstance(graph, GraphUnavailable)
        self.assertEqual(graph.reason, "conflicting_node_observation")
        self.assertEqual(graph, _build(nodes=nodes[::-1], edges=edges))

    def test_empty_graphs_preserve_the_reason_for_temporal_fallback(self):
        empty = _build(assets=())
        self.assertIsInstance(empty, GraphUnavailable)
        self.assertEqual(empty.reason, "no_usable_nodes")
        self.assertEqual(empty.coverage.owned_asset_count, 0)
        self.assertIsNone(empty.coverage.newest_observed_at)
        isolated = _build(nodes=(_node("asset-a"),))
        self.assertIsInstance(isolated, GraphUnavailable)
        self.assertEqual(isolated.reason, "no_usable_edges")
        self.assertEqual(isolated.coverage.node_count, 1)
        self.assertEqual(isolated.coverage.edge_count, 0)

    def test_cutoff_requires_an_explicit_utc_offset(self):
        for cutoff in (_CUTOFF.replace(tzinfo=None), _CUTOFF.astimezone(timezone(timedelta(hours=1)))):
            with self.subTest(cutoff=cutoff), self.assertRaisesRegex(ValueError, "explicit UTC cutoff"):
                _build(cutoff=cutoff)

    def test_caps_reject_oversized_inputs_and_outputs(self):
        with self.assertRaisesRegex(ValueError, "feature width"):
            _build(width=MAX_GRAPH_FEATURE_WIDTH + 1)
        cases = (
            ("asset_limit", {"assets": ("asset-a",) * (MAX_GRAPH_ASSETS + 1)}),
            ("node_observation_limit", {"nodes": (_node("asset-a"),) * (MAX_NODE_OBSERVATIONS + 1)}),
            ("edge_observation_limit", {"edges": (_edge("asset-a", "asset-b"),) * (MAX_EDGE_OBSERVATIONS + 1)}),
        )
        for reason, arguments in cases:
            with self.subTest(reason=reason):
                graph = _build(**arguments)
                self.assertIsInstance(graph, GraphUnavailable)
                self.assertEqual(graph.reason, reason)

        assets = tuple(f"asset-{index:02}" for index in range(isqrt(MAX_GRAPH_EDGES) + 2))
        nodes = tuple(_node(asset) for asset in assets)
        edges = tuple(_edge(source, target) for source in assets for target in assets if source != target)
        at_cap = _build(assets=assets, nodes=nodes, edges=edges[:MAX_GRAPH_EDGES])
        self.assertIsInstance(at_cap, CutoffGraphInput)
        self.assertEqual(at_cap.coverage.edge_count, MAX_GRAPH_EDGES)
        over_cap = _build(assets=assets, nodes=nodes, edges=edges[:MAX_GRAPH_EDGES + 1])
        self.assertIsInstance(over_cap, GraphUnavailable)
        self.assertEqual(over_cap.reason, "edge_limit")
