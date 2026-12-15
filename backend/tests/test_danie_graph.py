"""
[INPUT]: Synthetic relation events, category windows, behaviour windows, and committed evidence ids.
[OUTPUT]: Mechanics checks for DN-G01 through DN-G05.
[POS]: Locks causal exclusion, fixture C novelty, persistence leakage, fusion bounds, and twin unavailability.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import permutations
from math import exp, isclose, log
from pathlib import Path

from app.local_runtime.danie_twin import TwinCheckpoint, TwinEdge, TwinEvidence, project_twin
from ml_engine.danie_graph.prediction import score_frozen_prediction
from ml_engine.danie_graph import (
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    BehaviourWindow,
    CategoryEvent,
    NodeRef,
    NoveltyWindow,
    ProfileError,
    RelationEvent,
    build_causal_graph,
    calibration_manifest,
    freeze_vocabulary,
    fuse_components,
    predict_next,
    replay_persistence,
    score_novelty,
)

UTC = timezone.utc
CUTOFF = datetime(2026, 6, 1, tzinfo=UTC)
BEFORE = CUTOFF - timedelta(hours=1)
AFTER = CUTOFF + timedelta(microseconds=1)
WS = "workspace-1"
GEN = "generation-1"
DEVICE = "device-1"


def _enrolled(stable_id):
    return NodeRef("enrolled_endpoint", stable_id, False)


def _remote(address):
    return NodeRef("unknown_remote", address, True)


def _event(
    source, target, observation_id, *,
    when=BEFORE, available=..., workspace=WS, generation=GEN,
    relation="observed", evidence="flow", category=None, checkpoint=None,
):
    available_at = when if available is ... else available
    return RelationEvent(
        workspace, generation, source, target, relation,
        when, available_at, observation_id, evidence, category, checkpoint,
    )


def _graph(events, *, source_present=True, cutoff=CUTOFF, generation=GEN):
    return build_causal_graph(
        workspace_id=WS,
        generation=generation,
        cutoff=cutoff,
        source_present=source_present,
        events=events,
    )


def _category(
    observation_id, category, start, end, *,
    kind="flow", device=DEVICE, workspace=WS, generation=GEN,
):
    return CategoryEvent(
        observation_id, workspace, device, generation, category, start, end, end, kind,
    )


def _novelty(observations, reference, *, complete=True, source_present=True, vocabulary=("cdn", "mail", "other")):
    start = CUTOFF - timedelta(hours=2)
    end = CUTOFF - timedelta(hours=1)
    window = NoveltyWindow(
        WS, DEVICE, GEN, CUTOFF, start, end, end, complete, source_present, tuple(observations),
    )
    return score_novelty(vocabulary=vocabulary, window=window, reference=reference), start


def _reference(category, count, *, kind="flow", device=DEVICE, end_offset=timedelta(0)):
    start = CUTOFF - timedelta(hours=2)
    events = []
    for index in range(count):
        ref_end = start + end_offset
        ref_start = ref_end - timedelta(minutes=1)
        events.append(_category(
            f"ref-{category}-{index}-{device}",
            category,
            ref_start,
            ref_end,
            kind=kind,
            device=device,
        ))
    return tuple(events)


def _behaviour(observation_id, index, values, *, schema="danie-counter-v1", device=DEVICE, available_delay=0, gap_hours=0):
    start = datetime(2026, 5, 1, tzinfo=UTC) + timedelta(hours=index + gap_hours)
    end = start + timedelta(hours=1)
    return BehaviourWindow(
        observation_id=observation_id,
        workspace_id=WS,
        device_id=device,
        generation=GEN,
        schema=schema,
        start=start,
        end=end,
        available_at=end + timedelta(microseconds=available_delay),
        values=tuple(values),
    )


def _expected_novelty(count, total, vocabulary_size):
    probability = (count + 1) / (total + vocabulary_size)
    return 1.0 - exp(-((-log(probability)) / 1))


class CausalGraphTests(unittest.TestCase):
    def _sample_events(self):
        endpoint_a = _enrolled("endpoint-a")
        endpoint_b = _enrolled("endpoint-b")
        return (
            _event(endpoint_a, endpoint_b, "edge-ab"),
            _event(endpoint_b, endpoint_a, "edge-ba"),
            _event(endpoint_a, endpoint_b, "edge-inferred", relation="inferred"),
            _event(endpoint_a, _remote("10.0.0.8"), "edge-unknown-8"),
            _event(endpoint_a, _remote("10.0.0.9"), "edge-unknown-9"),
            _event(NodeRef("enrolled_endpoint", "10.0.0.8", True), endpoint_a, "edge-ip-enrolled"),
            _event(_enrolled("10.0.0.4"), endpoint_a, "edge-ip-id"),
            _event(endpoint_a, _enrolled("endpoint-c"), "edge-foreign", workspace="foreign-workspace"),
            _event(endpoint_a, _enrolled("endpoint-d"), "edge-stale", generation="generation-0"),
            _event(endpoint_a, endpoint_b, "edge-future", when=AFTER),
            _event(endpoint_a, _enrolled("endpoint-e"), "edge-late", available=AFTER),
            _event(endpoint_a, _enrolled("endpoint-f"), "edge-checkpoint-time", when=None, available=None, checkpoint=BEFORE),
            _event(endpoint_a, _enrolled("endpoint-g"), "edge-checkpoint-kind", evidence="checkpoint"),
            _event(endpoint_a, _enrolled("endpoint-h"), "edge-counter", evidence="counter"),
        )

    def test_excludes_future_foreign_stale_ambiguous_and_counter_evidence(self):
        graph = _graph(self._sample_events())
        self.assertEqual(graph.state, "available")
        self.assertTrue(graph.complete)
        self.assertEqual(graph.unknown_count, 2)
        self.assertEqual({(edge.source.stable_id, edge.target.stable_id, edge.relation) for edge in graph.edges}, {
            ("endpoint-a", "endpoint-b", "observed"),
            ("endpoint-b", "endpoint-a", "observed"),
            ("endpoint-a", "endpoint-b", "inferred"),
            ("endpoint-a", "10.0.0.8", "observed"),
            ("endpoint-a", "10.0.0.9", "observed"),
        })
        self.assertEqual(
            {(node.kind, node.stable_id, node.ip_only) for node in graph.nodes if node.kind == "unknown_remote"},
            {("unknown_remote", "10.0.0.8", True), ("unknown_remote", "10.0.0.9", True)},
        )
        self.assertFalse(any(node.kind == "enrolled_endpoint" and node.ip_only for node in graph.nodes))
        self.assertNotIn("endpoint-h", {node.stable_id for node in graph.nodes})
        self.assertEqual(dict(graph.coverage.rejections), {
            "ambiguous_identity": 2,
            "checkpoint_not_observation": 1,
            "counter_only": 1,
            "foreign_workspace": 1,
            "post_cutoff": 2,
            "stale_generation": 1,
            "unknown_time": 1,
        })
        self.assertIn("no_attack_probability", graph.limits)

    def test_snapshot_digest_is_stable_under_event_order(self):
        events = self._sample_events()
        forward = _graph(events)
        backward = _graph(tuple(reversed(events)))
        self.assertEqual(forward.digest, backward.digest)
        self.assertEqual(len(forward.digest), 64)
        self.assertNotEqual(forward.nodes, ())

    def test_missing_source_is_unavailable_rather_than_a_complete_empty_graph(self):
        missing = _graph(self._sample_events(), source_present=False)
        repeated = _graph(self._sample_events(), source_present=False)
        self.assertEqual(missing.state, "unavailable")
        self.assertEqual(missing.reason, "missing_source")
        self.assertFalse(missing.complete)
        self.assertEqual(missing.nodes, ())
        self.assertEqual(missing.edges, ())
        self.assertEqual(missing.digest, repeated.digest)
        empty = _graph(())
        self.assertEqual(empty.state, "unavailable")
        self.assertEqual(empty.reason, "no_eligible_relations")
        self.assertFalse(empty.complete)

    def test_caps_report_truncated_coverage(self):
        self.assertEqual((MAX_GRAPH_NODES, MAX_GRAPH_EDGES), (256, 512))
        hub = _enrolled("hub")
        node_events = tuple(
            _event(hub, _enrolled(f"n{index:03d}"), f"hub-n{index:03d}")
            for index in range(300)
        )
        capped_nodes = _graph(node_events)
        retained_targets = {edge.target.stable_id for edge in capped_nodes.edges}
        self.assertEqual(capped_nodes.state, "truncated")
        self.assertEqual(capped_nodes.reason, "truncated")
        self.assertFalse(capped_nodes.complete)
        self.assertTrue(capped_nodes.coverage.truncated)
        self.assertEqual(capped_nodes.coverage.admitted_node_count, 301)
        self.assertEqual(capped_nodes.coverage.node_count, 256)
        self.assertIn("n000", retained_targets)
        self.assertNotIn("n299", retained_targets)
        self.assertEqual(capped_nodes.unknown_count, 0)

        edge_events = tuple(
            _event(_enrolled(f"s{source:02d}"), _enrolled(f"t{target:02d}"), f"s{source:02d}:t{target:02d}")
            for source in range(16)
            for target in range(33)
        )
        capped_edges = _graph(edge_events)
        retained_ids = {edge.observation_id for edge in capped_edges.edges}
        self.assertEqual(capped_edges.coverage.admitted_edge_count, 528)
        self.assertEqual(capped_edges.coverage.edge_count, 512)
        self.assertEqual(capped_edges.coverage.omitted_by_cap, 16)
        self.assertIn("s00:t00", retained_ids)
        self.assertIn("s15:t16", retained_ids)
        self.assertNotIn("s15:t17", retained_ids)
        self.assertEqual(_graph(tuple(reversed(edge_events))).digest, capped_edges.digest)


class NoveltyTests(unittest.TestCase):
    def test_fixture_c_new_category_is_more_novel_than_a_repeated_category(self):
        reference = _reference("cdn", 4)
        repeated, _start = _novelty((_category("window-cdn", "cdn", CUTOFF - timedelta(hours=2), CUTOFF - timedelta(hours=1)),), reference)
        fresh, _start = _novelty((_category("window-mail", "mail", CUTOFF - timedelta(hours=2), CUTOFF - timedelta(hours=1)),), reference)
        self.assertEqual(repeated.state, "scored")
        self.assertEqual(fresh.state, "scored")
        self.assertGreater(fresh.score, repeated.score)
        self.assertTrue(0 <= repeated.score <= 1)
        self.assertTrue(0 <= fresh.score <= 1)
        self.assertTrue(isclose(repeated.score, _expected_novelty(4, 4, 3)))
        self.assertTrue(isclose(fresh.score, _expected_novelty(0, 4, 3)))
        self.assertEqual(repeated.categories[0].reference_count, 4)
        self.assertEqual(fresh.categories[0].reference_count, 0)
        self.assertEqual(repeated.smoothing_lambda, 1)
        self.assertEqual(repeated.kappa, 1)
        self.assertEqual(repeated.reference_total, 4)
        self.assertIn("other", repeated.vocabulary)
        self.assertEqual(repeated.score_kind, "graph_category_novelty")

    def test_fixture_c_excludes_future_foreign_and_counter_state(self):
        start = CUTOFF - timedelta(hours=2)
        end = CUTOFF - timedelta(hours=1)
        reference = _reference("cdn", 4)
        leaked = reference + (
            _category("future-mail", "mail", start, end),
            _category("foreign-mail", "mail", start - timedelta(minutes=2), start, device="other-device"),
            _category("counter-mail", "mail", start - timedelta(minutes=2), start, kind="counter"),
        )
        held, _start = _novelty((_category("window-mail", "mail", start, end),), reference)
        contaminated, _start = _novelty((_category("window-mail", "mail", start, end),), leaked)
        self.assertEqual(contaminated.reference_total, held.reference_total)
        self.assertEqual(contaminated.score, held.score)
        self.assertEqual(contaminated.categories[0].reference_count, 0)
        self.assertIn("future_window", dict(contaminated.rejections))
        self.assertIn("foreign_device", dict(contaminated.rejections))
        self.assertIn("counter_only", dict(contaminated.rejections))

    def test_empty_complete_window_and_counter_only_input_abstain(self):
        empty, _start = _novelty((), _reference("cdn", 4))
        counters, _start = _novelty(
            (_category("counter-window", "mail", CUTOFF - timedelta(hours=2), CUTOFF - timedelta(hours=1), kind="counter"),),
            _reference("cdn", 4),
        )
        missing, _start = _novelty(
            (_category("window-mail", "mail", CUTOFF - timedelta(hours=2), CUTOFF - timedelta(hours=1)),),
            (),
            source_present=False,
        )
        self.assertEqual(empty.reason, "empty_complete_window")
        self.assertIsNone(empty.score)
        self.assertEqual(counters.reason, "counter_only")
        self.assertIsNone(counters.score)
        self.assertEqual(missing.reason, "missing_source")
        self.assertIsNone(missing.score)

    def test_conflicting_category_cannot_reappear_after_an_exact_duplicate(self):
        start = CUTOFF - timedelta(hours=2)
        end = CUTOFF - timedelta(hours=1)
        prior = _reference("cdn", 1)[0]
        target = _category("target", "cdn", start, end)
        for reference in permutations((prior, replace(prior, category="mail"), prior)):
            result, _ = _novelty((target,), reference)
            self.assertEqual(result.reference_total, 0)
            self.assertEqual(dict(result.rejections), {"contradictory": 1})
        for observations in permutations((target, replace(target, category="mail"), target)):
            result, _ = _novelty(observations, (prior,))
            self.assertIsNone(result.score)
            self.assertEqual(dict(result.rejections), {"contradictory": 1})

    def test_vocabulary_is_capped_and_unknown_labels_use_other(self):
        self.assertEqual(freeze_vocabulary(("mail", "other", "cdn")), ("cdn", "mail", "other"))
        with self.assertRaises(ValueError):
            freeze_vocabulary(tuple(f"c{index:02d}" for index in range(64)) + ("other",))
        named = tuple(f"c{index:02d}" for index in range(63)) + ("other",)
        start = CUTOFF - timedelta(hours=2)
        end = CUTOFF - timedelta(hours=1)
        result, _start = _novelty(
            (_category("window-new", "zz-new", start, end),),
            (),
            vocabulary=named,
        )
        self.assertEqual(result.vocabulary_size, 64)
        self.assertEqual(result.unknown_category_count, 1)
        self.assertEqual(result.categories[0].category, "other")
        self.assertTrue(0 <= result.score <= 1)
        alpha, _start = _novelty(
            (_category("window-alpha", "alpha", start, end),),
            (),
            vocabulary=("alpha", "other"),
        )
        self.assertTrue(isclose(alpha.score, _expected_novelty(0, 0, 2)))
        self.assertGreater(alpha.score, 0)


class PredictionTests(unittest.TestCase):
    def test_fixture_a_persistence_does_not_read_the_target_window(self):
        windows = tuple(_behaviour(f"w{index}", index, (1.0, 2.0, 3.0, 4.0)) for index in range(120))
        forward = replay_persistence(windows, scales=(1.0, 1.0, 1.0, 1.0))
        backward = replay_persistence(tuple(reversed(windows)), scales=(1.0, 1.0, 1.0, 1.0))
        self.assertEqual(forward.eligible_windows, 119)
        self.assertEqual(forward.mean_score_denominator, 119)
        self.assertEqual(forward.mean_absolute_error_denominator, 119)
        self.assertEqual(forward.mean_score, 0.0)
        self.assertEqual(forward.mean_absolute_error, (0.0, 0.0, 0.0, 0.0))
        self.assertEqual(forward.metrics_state, "ok")
        self.assertEqual(forward.predictor, "persistence")
        self.assertEqual(forward.ewma, "not_fitted")
        self.assertEqual(forward.horizon_windows, 1)
        by_id = {decision.observation_id: decision for decision in forward.decisions}
        self.assertEqual(by_id["w0"].reason, "no_prior")
        self.assertIsNone(by_id["w0"].prediction)
        self.assertEqual(by_id["w119"].prediction, (1.0, 2.0, 3.0, 4.0))
        self.assertEqual(by_id["w119"].prior_observation_id, "w118")
        self.assertNotEqual(by_id["w119"].observation_id, by_id["w119"].prior_observation_id)
        self.assertEqual(
            [(item.observation_id, item.state, item.prediction, item.prior_observation_id, item.score) for item in forward.decisions],
            [(item.observation_id, item.state, item.prediction, item.prior_observation_id, item.score) for item in backward.decisions],
        )
        changed = predict_next(windows[10], _behaviour("changed", 11, (9.0, 2.0, 3.0, 40.0)), scales=(1.0, 1.0, 1.0, 1.0))
        again = predict_next(windows[10], _behaviour("changed", 11, (50.0, 2.0, 3.0, 4.0)), scales=(1.0, 1.0, 1.0, 1.0))
        self.assertEqual(changed.prediction, windows[10].values)
        self.assertEqual(again.prediction, windows[10].values)
        self.assertNotEqual(changed.prediction, changed.target_values)
        self.assertGreater(changed.score, 0.0)
        self.assertLessEqual(changed.score, 1.0)

    def test_frozen_prediction_uses_the_same_residual_as_offline_replay(self):
        prior = _behaviour("frozen-prior", 0, (2.0, 4.0, 8.0, 16.0))
        target = _behaviour("matched-target", 1, (3.0, 4.0, 8.0, 25.0))
        scales = (1.0, 2.0, 1.0, 3.0)
        replay = predict_next(prior, target, scales=scales)
        residual = score_frozen_prediction(prior.values, target.values, scales=scales)
        self.assertEqual(residual.score, replay.score)
        self.assertEqual(residual.absolute_errors, replay.absolute_errors)
        self.assertEqual(residual.contributions, (1 - exp(-1), 0.0, 0.0, 1 - exp(-3)))
        with self.assertRaises(ValueError):
            score_frozen_prediction(prior.values, (float("inf"), 4.0, 8.0, 25.0), scales=scales)

    def test_gap_schema_and_late_prior_abstain_and_denominator_excludes_them(self):
        first = _behaviour("constant-0", 0, (1.0, 1.0, 1.0, 1.0))
        second = _behaviour("constant-1", 1, (1.0, 1.0, 1.0, 1.0))
        gapped = _behaviour("gapped", 2, (100.0, 100.0, 100.0, 100.0), gap_hours=2)
        report = replay_persistence((gapped, first, second), scales=(1.0, 1.0, 1.0, 1.0))
        by_id = {decision.observation_id: decision for decision in report.decisions}
        self.assertEqual(report.eligible_windows, 1)
        self.assertEqual(report.mean_score_denominator, 1)
        self.assertEqual(report.mean_score, 0.0)
        self.assertEqual(report.mean_absolute_error, (0.0, 0.0, 0.0, 0.0))
        self.assertEqual(by_id["gapped"].reason, "gap")
        self.assertIsNone(by_id["gapped"].prediction)
        self.assertTrue(all(decision.prediction in (None, (1.0, 1.0, 1.0, 1.0)) for decision in report.decisions))

        schema = predict_next(first, _behaviour("other-schema", 1, (1.0, 1.0, 1.0, 1.0), schema="danie-flow-v1"), scales=(1.0, 1.0, 1.0, 1.0))
        self.assertEqual(schema.reason, "schema_mismatch")
        self.assertIsNone(schema.prediction)
        late = predict_next(
            _behaviour("late", 0, (4.0, 4.0, 4.0, 4.0), available_delay=1),
            second,
            scales=(1.0, 1.0, 1.0, 1.0),
        )
        self.assertEqual(late.reason, "late_prior")
        self.assertIsNone(late.prediction)
        alone = replay_persistence((first,), scales=(1.0, 1.0, 1.0, 1.0))
        self.assertEqual(alone.eligible_windows, 0)
        self.assertIsNone(alone.mean_score)
        self.assertIsNone(alone.mean_absolute_error)
        self.assertEqual(alone.metrics_state, "unavailable")

        small = predict_next(first, _behaviour("small", 1, (2.0, 1.0, 1.0, 1.0)), scales=(1.0, 1.0, 1.0, 1.0))
        large = predict_next(first, _behaviour("large", 1, (8.0, 1.0, 1.0, 1.0)), scales=(1.0, 1.0, 1.0, 1.0))
        capped = predict_next(first, _behaviour("capped", 1, (1000.0, 1.0, 1.0, 1.0)), scales=(1.0, 1.0, 1.0, 1.0), z_cap=12.0)
        beyond = predict_next(first, _behaviour("beyond", 1, (2000.0, 1.0, 1.0, 1.0)), scales=(1.0, 1.0, 1.0, 1.0), z_cap=12.0)
        self.assertGreater(large.score, small.score)
        self.assertEqual(capped.score, beyond.score)
        self.assertLessEqual(beyond.score, 1.0)

        other_device = _behaviour("other-device", 0, (9.0, 9.0, 9.0, 9.0), device="device-2")
        separated = replay_persistence((other_device, first, second), scales=(1.0, 1.0, 1.0, 1.0))
        separated_by_id = {decision.observation_id: decision for decision in separated.decisions}
        self.assertEqual(separated_by_id["constant-1"].prediction, (1.0, 1.0, 1.0, 1.0))
        self.assertEqual(separated_by_id["constant-1"].prior_observation_id, "constant-0")


class FusionTests(unittest.TestCase):
    def test_fusion_stays_in_unit_interval_and_missing_component_abstains(self):
        corners = ((0, 0), (0, 1), (1, 0), (1, 1), (0.25, 0.75))
        for device_score, predictive in corners:
            fused = fuse_components("D+P", {"D": device_score, "P": predictive})
            self.assertEqual(fused.state, "scored")
            self.assertEqual(fused.role, "shadow")
            self.assertTrue(0 <= fused.fused <= 1)
            self.assertTrue(isclose(fused.fused, (device_score + predictive) / 2))
        production = fuse_components("D", {"D": 0.25, "P": 1})
        self.assertEqual(production.role, "production_candidate")
        self.assertEqual(production.fused, 0.25)
        missing = fuse_components("D+P+G", {"D": 1, "P": 0, "G": None})
        self.assertEqual(missing.state, "abstain")
        self.assertEqual(missing.reason, "missing_component")
        self.assertIsNone(missing.fused)
        self.assertIsNone(missing.decision)
        self.assertIsNone(missing.threshold)
        self.assertIn("no_certified_detection", missing.limits)

    def test_shadow_profile_cannot_reuse_the_production_threshold(self):
        production = calibration_manifest(profile="D", cohort_size=40, fit_data=False, candidate_threshold=0.4)
        shadow = calibration_manifest(profile="D+P", cohort_size=40, fit_data=False, candidate_threshold=0.9)
        self.assertTrue(production.promoted)
        self.assertEqual(production.role, "production_candidate")
        self.assertTrue(shadow.promoted)
        self.assertEqual(shadow.role, "shadow")
        self.assertEqual(shadow.profile, "D+P")
        with self.assertRaises(ProfileError):
            fuse_components("D+P", {"D": 1, "P": 1}, production)
        with self.assertRaises(ProfileError):
            fuse_components("D", {"D": 1}, shadow)
        with self.assertRaises(ProfileError):
            fuse_components("P+G", {"P": 1, "G": 1})
        applied = fuse_components("D+P", {"D": 1, "P": 1}, shadow)
        self.assertEqual(applied.role, "shadow")
        self.assertEqual(applied.threshold, 0.9)
        self.assertEqual(applied.decision, "threshold_met")
        small = calibration_manifest(profile="D", cohort_size=29, fit_data=False, candidate_threshold=0.2)
        fitted = calibration_manifest(profile="D", cohort_size=80, fit_data=True, candidate_threshold=0.2)
        both = calibration_manifest(profile="D", cohort_size=5, fit_data=True, candidate_threshold=0.2)
        self.assertEqual(small.cohort_size, 29)
        self.assertFalse(small.promoted)
        self.assertIsNone(small.promoted_threshold)
        self.assertEqual(small.refusal_reasons, ("insufficient_sample",))
        self.assertEqual(fitted.refusal_reasons, ("fit_data",))
        self.assertFalse(fitted.promoted)
        self.assertEqual(both.refusal_reasons, ("insufficient_sample", "fit_data"))
        refused = fuse_components("D", {"D": 0.95}, small)
        self.assertEqual(refused.fused, 0.95)
        self.assertIsNone(refused.decision)
        self.assertIsNone(refused.threshold)
        self.assertEqual(refused.reason, "threshold_not_promoted")


class TwinProjectionTests(unittest.TestCase):
    def test_inferred_evidence_cannot_produce_an_observed_edge(self):
        evidence = (
            TwinEvidence("ev-observed", WS, "flow-source", True, GEN, BEFORE, BEFORE),
            TwinEvidence("ev-inferred", WS, "flow-source", True, GEN, BEFORE, BEFORE, inferred=True),
        )
        projected = project_twin(
            workspace_id=WS,
            evidence=evidence,
            graph_state="available",
            graph_edges=(
                TwinEdge("ev-observed", "endpoint-a", "endpoint-b", "observed"),
                TwinEdge("ev-observed", "endpoint-a", "endpoint-c", "inferred"),
                TwinEdge("ev-inferred", "endpoint-b", "endpoint-c", "observed"),
            ),
        )
        self.assertEqual(
            [(edge.relation, edge.inferred) for edge in projected.edges],
            [("inferred", True), ("observed", False), ("inferred", True)],
        )

    def test_incomplete_graph_and_old_checkpoint_are_explicit(self):
        observed = BEFORE
        saved = datetime(2024, 1, 1, tzinfo=UTC)
        evidence = (
            TwinEvidence("ev-1", WS, "flow-source", True, GEN, observed, observed),
            TwinEvidence("ev-hidden", WS, "flow-source", False, GEN, observed, observed),
        )
        checkpoint = TwinCheckpoint("cp-old", WS, ("ev-1", "ev-missing"), committed=True, saved_at=saved, observation_time=None)
        hidden_edge = TwinEdge("ev-1", "endpoint-a", "endpoint-b", "observed")
        unavailable = project_twin(
            workspace_id=WS,
            evidence=evidence,
            checkpoints=(checkpoint,),
            graph_state="unavailable",
            graph_reason="missing_source",
            graph_edges=(hidden_edge,),
        )
        self.assertEqual(unavailable.state, "unavailable")
        self.assertEqual(unavailable.reason, "missing_source")
        self.assertEqual(unavailable.edges, ())
        self.assertEqual(tuple(item.evidence_id for item in unavailable.evidence), ("ev-1",))
        self.assertEqual(unavailable.evidence[0].source_id, "flow-source")
        self.assertEqual(unavailable.omitted_uncommitted, 1)
        self.assertEqual(unavailable.system_effects, ())
        self.assertTrue(unavailable.read_only)
        self.assertEqual(unavailable.prevention, "not_claimed")
        self.assertEqual(len(unavailable.checkpoints), 1)
        projected = unavailable.checkpoints[0]
        self.assertTrue(projected.valid)
        self.assertEqual(projected.observation_time, "unknown")
        self.assertEqual(projected.checkpoint_save_time, saved)
        self.assertNotEqual(projected.observation_time, projected.checkpoint_save_time)
        self.assertEqual(projected.evidence_ids, ("ev-1",))

        truncated = project_twin(
            workspace_id=WS,
            evidence=evidence,
            graph_state="truncated",
            graph_reason="truncated",
            graph_edges=(hidden_edge,),
        )
        self.assertEqual(truncated.state, "unavailable")
        self.assertEqual(truncated.edges, ())

        visible = project_twin(
            workspace_id=WS,
            evidence=evidence,
            graph_state="available",
            graph_edges=(hidden_edge, TwinEdge("ev-hidden", "endpoint-a", "endpoint-c", "observed")),
        )
        self.assertEqual(visible.state, "available")
        self.assertEqual(tuple(edge.evidence_id for edge in visible.edges), ("ev-1",))
        self.assertEqual(visible.edges[0].source_id, "flow-source")
        self.assertEqual(visible.edges[0].workspace_id, WS)

        source = Path(project_twin.__globals__["__file__"]).read_text(encoding="utf-8")
        self.assertNotIn("subprocess", source)
        self.assertNotIn("socket", source)
        self.assertNotIn("APIRouter", source)


if __name__ == "__main__":
    unittest.main()
