"""
[INPUT]: Uses the synthetic danie-counter-v1 fixtures and the unqualified D-profile policy.
[OUTPUT]: Checks feature rejection, causal median/MAD, abstention, replay digests, and bundle refusal.
[POS]: Fixture coverage for DN-E01 through DN-E05 without live traffic or a model checkpoint.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import math
import statistics
import subprocess
import sys
import unittest
from pathlib import Path

from ml_engine.adaptive_network.bundle import BundleError, export_bundle, load_bundle, score_with_bundle
from ml_engine.adaptive_network.contract import (
    CONTRACT_ID,
    EPSILON,
    FEATURE_ORDER,
    MAD_SCALE,
    MAX_BUNDLE_BYTES,
    MAX_COUNT,
    MAX_REFERENCE,
    MIN_REFERENCE,
    Z_CAP,
    contract_sha256,
)
from ml_engine.adaptive_network.features import (
    FeatureRejection,
    counter_mapping,
    dump_counter,
    graph_features_for_counter,
    parse_counter_document,
    transform_observation,
)
from ml_engine.adaptive_network.jsonutil import canonical_json, loads_strict
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory, ReferenceSnapshot
from ml_engine.adaptive_network.replay import DEVICE_A, DEVICE_B, run_replay, synthetic_manifest
from ml_engine.adaptive_network.score import (
    FixturePolicy,
    PolicyCursor,
    advance_policy,
    decide_against,
    evaluate,
    robust_deviation,
    tx_contributions,
)

_BACKEND = Path(__file__).resolve().parents[1]
_PACKAGE = _BACKEND / "ml_engine" / "adaptive_network"
_SHIFT = {"tx_bytes": 5_000_000, "tx_packets": 5_000}
_LARGER_SHIFT = {"tx_bytes": 50_000_000, "tx_packets": 50_000}


def _parsed(**kwargs: object):
    values = {
        "endpoint_id": DEVICE_A,
        "evidence_id": "e-0001",
        "sequence": 1,
        "interval_start_ms": 0,
    }
    values.update(kwargs)
    return parse_counter_document(dump_counter(counter_mapping(**values)))


def _admit_constant(memory: ReferenceMemory, count: int, **kwargs: object) -> object:
    context = None
    for index in range(count):
        observation = _parsed(
            evidence_id=f"ref-{kwargs.get('credential_revision', 'cred-1')}-{kwargs.get('endpoint_id', DEVICE_A)[:8]}-{index:04d}",
            sequence=index + 1,
            interval_start_ms=index * 5000,
            **kwargs,
        )
        result = memory.admit(observation, approved=True)
        if result.status != "admitted":
            raise AssertionError(result.status)
        context = observation.context
    return context


def _query(start_index: int = 120, **kwargs: object):
    return _parsed(
        evidence_id=kwargs.pop("evidence_id", "query-0001"),
        sequence=start_index + 1,
        interval_start_ms=start_index * 5000,
        **kwargs,
    )


def _reseal(document: dict[str, object]) -> bytes:
    body = dict(document)
    body["digest"] = ""
    body["digest"] = hashlib.sha256(canonical_json(body)).hexdigest()
    return canonical_json(body)


class DanieCounterFeatureTests(unittest.TestCase):
    def test_contract_order_and_digest_are_stable(self) -> None:
        self.assertEqual(
            FEATURE_ORDER,
            (
                "log1p_rx_bytes_per_s",
                "log1p_tx_bytes_per_s",
                "log1p_rx_packets_per_s",
                "log1p_tx_packets_per_s",
                "log1p_byte_count_ratio",
            ),
        )
        self.assertEqual(contract_sha256(), contract_sha256())
        self.assertEqual(len(contract_sha256()), 64)
        self.assertEqual(CONTRACT_ID, "danie-counter-v1")

    def test_golden_vector_zero_and_duration(self) -> None:
        vector = transform_observation(_parsed(
            rx_bytes=1000, tx_bytes=4000, rx_packets=10, tx_packets=40,
        ))
        self.assertEqual(
            vector.values,
            (
                math.log1p(200),
                math.log1p(800),
                math.log1p(2),
                math.log1p(8),
                math.log1p(4000) - math.log1p(1000),
            ),
        )
        zero = transform_observation(_parsed(evidence_id="zero-1"))
        self.assertEqual(zero.values, (0.0, 0.0, 0.0, 0.0, 0.0))
        short = transform_observation(_parsed(
            evidence_id="short-1", duration_ms=1000, rx_bytes=1000, tx_bytes=4000, rx_packets=10, tx_packets=40,
        ))
        self.assertNotEqual(short.values[0], vector.values[0])
        self.assertEqual(short.values[4], vector.values[4])
        scaled = transform_observation(_parsed(
            evidence_id="scaled-1", duration_ms=1500, rx_bytes=1500, tx_bytes=0, rx_packets=3, tx_packets=0,
        ))
        self.assertEqual(scaled.values[0], math.log1p(1000))

    def test_rejections_have_no_vector(self) -> None:
        cases = {
            "wrong_source": {"source_contract": "danie-flow-v1"},
            "negative": {"rx_bytes": -1},
            "overflow": {"tx_bytes": MAX_COUNT + 1},
            "bad_timestamp": {"duration_ms": 0},
        }
        for reason, overrides in cases.items():
            with self.subTest(reason=reason):
                with self.assertRaises(FeatureRejection) as caught:
                    _parsed(**overrides)
                self.assertEqual(caught.exception.reason, reason)
        reversed_interval = counter_mapping(
            endpoint_id=DEVICE_A, evidence_id="bad-time", sequence=1, interval_start_ms=5000, duration_ms=-1000,
        )
        with self.assertRaises(FeatureRejection) as caught:
            parse_counter_document(dump_counter(reversed_interval))
        self.assertEqual(caught.exception.reason, "bad_timestamp")
        missing = loads_strict(dump_counter(counter_mapping(
            endpoint_id=DEVICE_A, evidence_id="missing", sequence=1, interval_start_ms=0,
        )))
        del missing["interval_end_ms"]
        decision, _cursor = evaluate(canonical_json(missing), ReferenceMemory(), PolicyCursor())
        self.assertIsNone(decision.score)
        self.assertEqual(decision.status, "unavailable")
        self.assertEqual(decision.reasons, ("missing_field",))
        duplicate = dump_counter(counter_mapping(
            endpoint_id=DEVICE_A, evidence_id="dup", sequence=1, interval_start_ms=0,
        )).replace(b"{", b'{"sequence":1,', 1)
        with self.assertRaises(FeatureRejection) as caught:
            parse_counter_document(duplicate)
        self.assertEqual(caught.exception.reason, "duplicate_field")
        nonfinite = dump_counter(counter_mapping(
            endpoint_id=DEVICE_A, evidence_id="nan", sequence=1, interval_start_ms=0,
        )).replace(b'"rx_bytes":0', b'"rx_bytes":NaN', 1)
        with self.assertRaises(FeatureRejection) as caught:
            parse_counter_document(nonfinite)
        self.assertEqual(caught.exception.reason, "nonfinite")

    def test_gap_is_missing_and_complete_zero_is_scored(self) -> None:
        gap = _parsed(evidence_id="gap-1", coverage="unavailable", coverage_reasons=["gap"])
        with self.assertRaises(FeatureRejection) as caught:
            transform_observation(gap)
        self.assertEqual(caught.exception.reason, "gap")
        self.assertIsNone(graph_features_for_counter(gap))
        memory = ReferenceMemory()
        _admit_constant(memory, MIN_REFERENCE)
        gap_decision, _cursor = evaluate(gap, memory, PolicyCursor())
        zero_decision, _cursor = evaluate(_query(evidence_id="zero-query"), memory, PolicyCursor())
        self.assertIsNone(gap_decision.score)
        self.assertIsNone(gap_decision.features)
        self.assertEqual(gap_decision.status, "abstain")
        self.assertIn("gap", gap_decision.reasons)
        self.assertEqual(zero_decision.score, 0.0)
        self.assertEqual(zero_decision.features, (0.0, 0.0, 0.0, 0.0, 0.0))
        self.assertIsNone(zero_decision.as_dict()["graph_features"])
        self.assertNotIn("threat_probability", zero_decision.as_dict())
        self.assertIsNone(zero_decision.severity)
        self.assertIsNone(zero_decision.confidence)

    def test_incomplete_partial_clock_and_implausible_do_not_score(self) -> None:
        memory = ReferenceMemory()
        _admit_constant(memory, MIN_REFERENCE)
        mask = {name: True for name in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}
        mask["rx_packets"] = False
        incomplete, _cursor = evaluate(_parsed(evidence_id="mask", availability_mask=mask), memory, PolicyCursor())
        partial, _cursor = evaluate(
            _parsed(evidence_id="partial", coverage="observed_partial"), memory, PolicyCursor(),
        )
        clock, _cursor = evaluate(_parsed(evidence_id="clock", clock_quality="unknown"), memory, PolicyCursor())
        uncertain, _cursor = evaluate(
            _parsed(evidence_id="odd", tx_bytes=10, tx_packets=0), memory, PolicyCursor(),
        )
        self.assertEqual(
            (incomplete.status, partial.status, clock.status, uncertain.status),
            ("abstain", "abstain", "abstain", "abstain"),
        )
        self.assertEqual(incomplete.reasons, ("incomplete_window",))
        self.assertEqual(partial.reasons, ("partial_capture",))
        self.assertEqual(clock.reasons, ("unavailable_clock",))
        self.assertEqual(uncertain.reasons, ("validation_uncertainty",))
        for decision in (incomplete, partial, clock, uncertain):
            self.assertIsNone(decision.score)
            self.assertIsNone(decision.contributions)


class DanieReferenceMemoryTests(unittest.TestCase):
    def test_defaults_constant_baseline_and_saturation(self) -> None:
        config = MemoryConfig()
        self.assertEqual((config.min_reference, config.max_reference, config.z_cap), (120, 2048, 12.0))
        self.assertTrue(all(item == EPSILON for item in config.epsilon))
        memory = ReferenceMemory()
        context = _admit_constant(memory, MIN_REFERENCE)
        query = _query()
        before = memory.state_token()
        decision, _cursor = evaluate(query, memory, PolicyCursor())
        self.assertEqual(memory.state_token(), before)
        self.assertEqual(decision.score, 0.0)
        self.assertEqual(decision.reference_sample_count, 120)
        self.assertEqual(decision.reference_age_ms, 600_000)
        self.assertTrue(all(item.sigma == EPSILON and math.isfinite(item.sigma) for item in decision.contributions))
        shift, _cursor = evaluate(_query(evidence_id="shift", **_SHIFT), memory, PolicyCursor())
        larger, _cursor = evaluate(_query(evidence_id="larger", **_LARGER_SHIFT), memory, PolicyCursor())
        self.assertEqual(memory.evidence_ids(context), before[0][0][1])
        self.assertGreater(shift.score, decision.score)
        self.assertGreaterEqual(larger.score, shift.score)
        self.assertTrue(all(0.0 <= item.score <= 1.0 for item in (shift, larger)))
        self.assertAlmostEqual(shift.score, 3.0 * (1.0 - math.exp(-12.0)) / 5.0)
        base_tx = tx_contributions(decision)
        shift_tx = tx_contributions(shift)
        larger_tx = tx_contributions(larger)
        for name in shift_tx:
            self.assertGreater(shift_tx[name], base_tx[name])
            self.assertGreaterEqual(larger_tx[name], shift_tx[name])
            matched = next(item for item in shift.contributions if item.feature == name)
            self.assertEqual(matched.direction, "above")
            self.assertGreater(matched.signed_residual, 0.0)
            self.assertEqual(matched.z, 12.0)
        self.assertAlmostEqual(sum(item.contribution for item in shift.contributions), shift.score)

    def test_one_sample_math_is_finite_and_underfilled_buffer_abstains(self) -> None:
        scored = robust_deviation((0.0, 0.0, 0.0, 0.0, 0.0), [(0.0, 0.0, 0.0, 0.0, 0.0)])
        self.assertIsNotNone(scored)
        self.assertEqual(scored.score, 0.0)
        self.assertTrue(all(item.sigma == EPSILON for item in scored.contributions))
        memory = ReferenceMemory()
        _admit_constant(memory, 1)
        one, _cursor = evaluate(_query(start_index=1, evidence_id="after-one"), memory, PolicyCursor())
        self.assertEqual(one.status, "warming")
        self.assertIsNone(one.score)
        self.assertEqual(one.reasons, ("immature_reference",))
        memory = ReferenceMemory()
        _admit_constant(memory, MIN_REFERENCE - 1)
        under, _cursor = evaluate(_query(start_index=119, evidence_id="after-119"), memory, PolicyCursor())
        self.assertEqual(under.status, "warming")
        self.assertIsNone(under.score)
        self.assertEqual(under.reference_sample_count, 119)

    def test_outlier_does_not_move_constant_median(self) -> None:
        memory = ReferenceMemory()
        for index in range(MIN_REFERENCE):
            counts = _SHIFT if index >= 110 else {}
            observation = _parsed(
                evidence_id=f"mix-{index:04d}",
                sequence=index + 1,
                interval_start_ms=index * 5000,
                **counts,
            )
            self.assertEqual(memory.admit(observation, approved=True).status, "admitted")
        calm, _cursor = evaluate(_query(evidence_id="calm"), memory, PolicyCursor())
        spiked, _cursor = evaluate(_query(evidence_id="spiked", **_SHIFT), memory, PolicyCursor())
        self.assertEqual(calm.score, 0.0)
        self.assertLessEqual(spiked.score, 1.0)
        self.assertTrue(all(item.z <= 12.0 and math.isfinite(item.d) for item in spiked.contributions))

    def test_endpoint_source_revision_duplicate_and_late_isolation(self) -> None:
        memory = ReferenceMemory()
        context = _admit_constant(memory, MIN_REFERENCE)
        other, _cursor = evaluate(_query(evidence_id="other", endpoint_id=DEVICE_B), memory, PolicyCursor())
        self.assertEqual(other.status, "warming")
        self.assertIsNone(other.score)
        self.assertEqual(memory.contexts(), (context,))
        snapshot = memory.snapshot(context, 1_000_000)
        foreign = ReferenceSnapshot(
            (DEVICE_B, "danie-counter-v1", "cred-1", "scope-1"),
            snapshot.cutoff_ms,
            tuple((1.0, 1.0, 1.0, 1.0, 1.0) for _ in range(MIN_REFERENCE)),
            tuple(f"foreign-{index}" for index in range(MIN_REFERENCE)),
            MIN_REFERENCE,
            0,
            5000,
            5000,
            MIN_REFERENCE,
        )
        home = _query(evidence_id="home-zero")
        mismatched, _cursor = decide_against(
            home, transform_observation(home), foreign, PolicyCursor(), FixturePolicy(), memory.config,
        )
        self.assertIsNone(mismatched.score)
        self.assertEqual(mismatched.reasons, ("endpoint_mismatch",))
        stale_snapshot = ReferenceSnapshot(
            (DEVICE_A, "danie-counter-v1", "cred-1", "scope-1"),
            snapshot.cutoff_ms,
            foreign.values,
            foreign.evidence_ids,
            MIN_REFERENCE,
            0,
            5000,
            5000,
            MIN_REFERENCE,
        )
        revised = _query(evidence_id="revised", credential_revision="cred-2")
        stale, _cursor = decide_against(
            revised, transform_observation(revised), stale_snapshot, PolicyCursor(), FixturePolicy(), memory.config,
        )
        self.assertIsNone(stale.score)
        self.assertEqual(stale.reasons, ("stale_credential",))
        flow_snapshot = ReferenceSnapshot(
            (DEVICE_A, "danie-flow-v1", "cred-1", "scope-1"),
            snapshot.cutoff_ms,
            foreign.values,
            tuple(f"flow-{index}" for index in range(MIN_REFERENCE)),
            MIN_REFERENCE,
            0,
            5000,
            5000,
            MIN_REFERENCE,
        )
        incompatible, _cursor = decide_against(
            _query(evidence_id="same-device"), transform_observation(_query(evidence_id="same-device")),
            flow_snapshot, PolicyCursor(), FixturePolicy(), memory.config,
        )
        self.assertIsNone(incompatible.score)
        self.assertEqual(incompatible.reasons, ("incompatible_source",))
        before = memory.state_token()
        active, _cursor = evaluate(
            _query(evidence_id="active-check"),
            memory,
            PolicyCursor(),
            active_credentials={(DEVICE_A, "scope-1"): "cred-2"},
        )
        self.assertIsNone(active.score)
        self.assertEqual(active.reasons, ("stale_credential",))
        self.assertEqual(memory.state_token(), before)
        first = _parsed(evidence_id="once", sequence=1, interval_start_ms=2_000_000)
        self.assertTrue(memory.admit(first, approved=True).updated)
        self.assertFalse(memory.admit(first, approved=True).updated)
        self.assertEqual(memory.admit(first, approved=True).status, "duplicate")
        self.assertEqual(
            memory.admit(_parsed(evidence_id="nope", sequence=2, interval_start_ms=2_005_000), approved=False).status,
            "not_approved",
        )
        memory.seal(context, 1_000_000)
        late = _parsed(evidence_id="late", sequence=3, interval_start_ms=0)
        self.assertEqual(memory.admit(late, approved=True).status, "late")
        self.assertEqual(memory.admit(late, approved=True).status, "duplicate")
        self.assertNotIn("late", memory.evidence_ids(context))
        self.assertEqual(len(memory.evidence_ids(context)), MIN_REFERENCE + 1)

    def test_half_open_boundary_and_buffer_cap(self) -> None:
        memory = ReferenceMemory()
        first = _parsed(evidence_id="edge-1", sequence=1, interval_start_ms=0)
        second = _parsed(evidence_id="edge-2", sequence=2, interval_start_ms=5000)
        overlap = _parsed(evidence_id="edge-3", sequence=3, interval_start_ms=2500)
        self.assertEqual(memory.admit(first, approved=True).status, "admitted")
        self.assertEqual(memory.admit(second, approved=True).status, "admitted")
        self.assertEqual(memory.admit(overlap, approved=True).status, "overlap")
        self.assertEqual(memory.evidence_ids(first.context), ("edge-1", "edge-2"))
        capped = ReferenceMemory()
        for index in range(MAX_REFERENCE + 1):
            observation = _parsed(
                evidence_id=f"cap-{index:04d}",
                sequence=index + 1,
                interval_start_ms=index * 5000,
            )
            capped.admit(observation, approved=True)
        retained = capped.evidence_ids(observation.context)
        self.assertEqual(len(retained), MAX_REFERENCE)
        self.assertNotIn("cap-0000", retained)
        self.assertIn(f"cap-{MAX_REFERENCE:04d}", retained)

    def test_median_mad_is_monotonic_before_the_cap_and_abstains_without_a_denominator(self) -> None:
        reference = [(0.0, 0.0, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 0.0, 0.0), (2.0, 0.0, 0.0, 0.0, 0.0), (2.0, 0.0, 0.0, 0.0, 0.0)]
        low = robust_deviation((1.0, 0.0, 0.0, 0.0, 0.0), reference)
        mid = robust_deviation((1.0 + MAD_SCALE, 0.0, 0.0, 0.0, 0.0), reference)
        high = robust_deviation((1.0 + (2.0 * MAD_SCALE), 0.0, 0.0, 0.0, 0.0), reference)
        self.assertEqual(low.score, 0.0)
        self.assertAlmostEqual(mid.score, (1.0 - math.exp(-1.0)) / 5.0)
        self.assertAlmostEqual(high.score, (1.0 - math.exp(-2.0)) / 5.0)
        self.assertGreater(high.contributions[0].contribution, mid.contributions[0].contribution)
        self.assertGreater(mid.score, low.score)
        odd = [1.0, 2.0, 3.0]
        self.assertEqual(statistics.median(odd), 2.0)
        self.assertIsNone(robust_deviation((0.0, 0.0, 0.0, 0.0, 0.0), reference, mask=(False, False, False, False, False)))
        self.assertIsNone(robust_deviation((0.0, 0.0, 0.0, 0.0, 0.0), reference, weights=(0, 0, 0, 0, 0)))


class DanieDecisionPolicyTests(unittest.TestCase):
    def test_fixture_persistence_hysteresis_and_gap_reset(self) -> None:
        policy = FixturePolicy()
        self.assertFalse(policy.qualified)
        self.assertLess(policy.clear_threshold, policy.alert_threshold)
        with self.assertRaises(ValueError):
            FixturePolicy(alert_threshold=0.5, clear_threshold=0.5)
        cursor = PolicyCursor()
        statuses = []
        notes = []
        for score in (0.75, 0.75, 0.0):
            status, note, cursor = advance_policy(cursor, score, policy)
            statuses.append(status)
            notes.append(note)
        self.assertEqual(statuses, ["normal_score", "normal_score", "anomaly_candidate"])
        self.assertEqual(notes[-1], "open")
        status, note, cursor = advance_policy(cursor, 0.75, policy)
        self.assertEqual((status, note), ("anomaly_candidate", "suppressed"))
        status, note, cursor = advance_policy(cursor, 0.375, policy)
        self.assertEqual(status, "anomaly_candidate")
        self.assertTrue(cursor.incident_open)
        status, note, cursor = advance_policy(cursor, 0.125, policy)
        self.assertEqual((status, note, cursor.incident_open), ("normal_score", "cleared", False))

        memory = ReferenceMemory()
        _admit_constant(memory, MIN_REFERENCE)
        cursor = PolicyCursor()
        opened = []
        for index, counts in enumerate(({ }, _SHIFT, _SHIFT, _SHIFT)):
            decision, cursor = evaluate(
                _query(start_index=120 + index, evidence_id=f"run-{index}", **counts), memory, cursor,
            )
            opened.append((decision.status, decision.notification, decision.incident_open, decision.score))
        self.assertEqual(opened[0][0], "normal_score")
        self.assertEqual(opened[1][0], "normal_score")
        self.assertEqual(opened[2][0], "anomaly_candidate")
        self.assertEqual(opened[2][1], "open")
        self.assertTrue(opened[2][2])
        self.assertIsNotNone(opened[1][3])
        self.assertGreater(opened[1][3], opened[0][3])
        gap, cursor = evaluate(
            _parsed(
                evidence_id="run-gap",
                sequence=500,
                interval_start_ms=130 * 5000,
                coverage="unavailable",
                coverage_reasons=["gap"],
            ),
            memory,
            cursor,
        )
        self.assertEqual(gap.status, "abstain")
        self.assertEqual(gap.persistence_window, 0)
        self.assertTrue(gap.incident_open)
        self.assertIsNone(gap.score)
        held, cursor = evaluate(_query(start_index=131, evidence_id="run-held", **_SHIFT), memory, cursor)
        self.assertEqual(held.persistence_window, 1)
        self.assertEqual(held.status, "anomaly_candidate")
        self.assertEqual(held.notification, "suppressed")
        cleared, cursor = evaluate(_query(start_index=132, evidence_id="run-clear"), memory, cursor)
        self.assertEqual(cleared.score, 0.0)
        self.assertEqual(cleared.status, "normal_score")
        self.assertEqual(cleared.notification, "cleared")
        self.assertFalse(cursor.incident_open)

    def test_counter_evidence_cannot_create_graph_features(self) -> None:
        self.assertIsNone(graph_features_for_counter(_parsed()))
        extra = counter_mapping(endpoint_id=DEVICE_A, evidence_id="graph", sequence=1, interval_start_ms=0)
        extra["edges"] = []
        decision, _cursor = evaluate(dump_counter(extra), ReferenceMemory(), PolicyCursor())
        self.assertIsNone(decision.score)
        self.assertEqual(decision.status, "unavailable")
        self.assertEqual(decision.reasons, ("unsupported_field",))
        mask = {name: True for name in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}
        mask["destinations"] = True
        masked = counter_mapping(
            endpoint_id=DEVICE_A, evidence_id="mask-graph", sequence=1, interval_start_ms=0, availability_mask=mask,
        )
        masked_decision, _cursor = evaluate(dump_counter(masked), ReferenceMemory(), PolicyCursor())
        self.assertIsNone(masked_decision.score)
        self.assertIsNone(masked_decision.graph_features)
        self.assertEqual(set(masked_decision.as_dict()["components"]), {"D"})


class DanieReplayAndBundleTests(unittest.TestCase):
    def test_modules_do_not_import_a_provider_or_torch(self) -> None:
        self.assertNotIn("torch", sys.modules)
        self.assertNotIn("ml_engine.engine", sys.modules)
        for path in _PACKAGE.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for banned in ("import torch", "import pickle", "import socket", "import numpy", "import requests"):
                self.assertNotIn(banned, text, path.name)

    def test_replay_is_reproducible_and_records_digests(self) -> None:
        manifest = synthetic_manifest()
        first = run_replay(manifest)
        second = run_replay(manifest)
        self.assertEqual(canonical_json(first), canonical_json(second))
        self.assertEqual(first["input_manifest_sha256"], hashlib.sha256(canonical_json(manifest)).hexdigest())
        self.assertEqual(len(first["model_config_digest"]), 64)
        self.assertEqual(first["model_config_digest"], second["model_config_digest"])
        self.assertFalse(first["accuracy_claim"])
        self.assertFalse(first["live_traffic"])
        self.assertIn("not a detection-accuracy result", first["disclaimer"])
        self.assertEqual(first["counts"]["by_status"], {
            "warming": 240,
            "normal_score": 4,
            "anomaly_candidate": 3,
            "abstain": 3,
            "unavailable": 0,
        })
        self.assertEqual(first["counts"]["devices"], [DEVICE_A, DEVICE_B])
        self.assertEqual(
            (first["counts"]["duplicate_events"], first["counts"]["gap_events"], first["counts"]["late_events"]),
            (1, 1, 1),
        )
        retained_ids = [f"a-{index:04d}" for index in range(1, 121)] + [f"b-{index:04d}" for index in range(1, 121)]
        self.assertEqual(
            first["retained_reference"]["evidence_sha256"],
            hashlib.sha256("\n".join(sorted(retained_ids)).encode("utf-8")).hexdigest(),
        )
        self.assertEqual(first["retained_reference"]["by_endpoint"], {DEVICE_A: 120, DEVICE_B: 120})
        rows = {row["evidence_id"]: row for row in first["decisions"] if row["kind"] != "duplicate"}
        self.assertEqual(rows["a-0001"]["status"], "warming")
        self.assertEqual(rows["a-0001"]["reference"]["sample_count"], 0)
        self.assertEqual(rows["a-0120"]["reference"]["sample_count"], 119)
        self.assertEqual(rows["a-0121"]["score"], 0.0)
        self.assertEqual(rows["b-0121"]["score"], 0.0)
        self.assertGreater(rows["a-0121"]["global_robust_score"], 0.0)
        self.assertAlmostEqual(rows["a-0121"]["global_robust_score"], rows["b-0121"]["global_robust_score"])
        pooled = 1.0 - math.exp(-1.0 / MAD_SCALE)
        self.assertAlmostEqual(rows["a-0121"]["global_robust_score"], 4.0 * pooled / 5.0)
        self.assertGreater(rows["a-0122"]["score"], rows["a-0121"]["score"])
        self.assertAlmostEqual(rows["a-0122"]["score"], 3.0 * (1.0 - math.exp(-12.0)) / 5.0)
        self.assertEqual(
            [rows[key]["status"] for key in ("a-0121", "a-0122", "a-0123", "a-0124", "gap-a-0001", "a-0125", "a-0126", "a-late")],
            [
                "normal_score",
                "normal_score",
                "anomaly_candidate",
                "anomaly_candidate",
                "abstain",
                "anomaly_candidate",
                "normal_score",
                "abstain",
            ],
        )
        duplicate = [row for row in first["decisions"] if row["kind"] == "duplicate"][0]
        self.assertEqual(duplicate["status"], "abstain")
        self.assertIsNone(duplicate["score"])
        self.assertEqual(duplicate["decision"]["persistence"]["window"], 1)
        self.assertTrue(duplicate["decision"]["incident_open"])
        self.assertEqual(rows["a-0126"]["decision"]["notification"], "cleared")
        self.assertFalse(rows["a-0126"]["decision"]["incident_open"])
        self.assertIn("late_evidence", rows["a-late"]["decision"]["reasons"])
        self.assertIsNone(rows["a-0122"]["security_label"])
        rendered = canonical_json(first)
        self.assertNotIn(b"threat_probability", rendered)
        self.assertNotIn(b"attack_probability", rendered)

    def test_replay_cli_matches_the_library(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-B", "-m", "ml_engine.adaptive_network.replay"],
            cwd=_BACKEND,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        again = subprocess.run(
            [sys.executable, "-B", "-m", "ml_engine.adaptive_network.replay"],
            cwd=_BACKEND,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.stdout, again.stdout)
        self.assertEqual(completed.stdout, canonical_json(run_replay(synthetic_manifest())) + b"\n")

    def test_bundle_round_trip_and_refusals(self) -> None:
        memory = ReferenceMemory()
        _admit_constant(memory, MIN_REFERENCE)
        raw = export_bundle(memory)
        self.assertLessEqual(len(raw), MAX_BUNDLE_BYTES)
        loaded = load_bundle(raw)
        self.assertEqual(loaded.digest, hashlib.sha256(
            canonical_json({**loads_strict(raw), "digest": ""})
        ).hexdigest())
        query = _query(evidence_id="bundled-zero")
        decision, _cursor = score_with_bundle(loaded, query, PolicyCursor())
        self.assertEqual(decision.score, 0.0)
        self.assertEqual(decision.model_digest, loaded.digest)
        self.assertIsNone(loaded.ai_provider)
        self.assertNotIn("torch", sys.modules)

        altered = raw.replace(b"1e-6", b"1e-5", 1)
        with self.assertRaises(BundleError) as caught:
            load_bundle(altered)
        self.assertEqual(caught.exception.reason, "digest_mismatch")
        flipped = bytearray(raw)
        flipped[len(flipped) // 2] ^= 0x01
        with self.assertRaises(BundleError):
            load_bundle(bytes(flipped))
        with self.assertRaises(BundleError) as caught:
            load_bundle(b"")
        self.assertEqual(caught.exception.reason, "missing_bundle")
        with self.assertRaises(BundleError) as caught:
            load_bundle(b"x" * (MAX_BUNDLE_BYTES + 1))
        self.assertEqual(caught.exception.reason, "oversize")

        document = loads_strict(raw)
        document["schema"] = "danie-reference-bundle-v0"
        with self.assertRaises(BundleError) as caught:
            load_bundle(_reseal(document))
        self.assertEqual(caught.exception.reason, "unsupported_schema")
        document = loads_strict(raw)
        document["epsilon"] = ["NaN"] * 5
        with self.assertRaises(BundleError) as caught:
            load_bundle(_reseal(document))
        self.assertEqual(caught.exception.reason, "nonfinite_parameter")
        document = loads_strict(raw)
        document["z_cap"] = 0
        with self.assertRaises(BundleError) as caught:
            load_bundle(_reseal(document))
        self.assertEqual(caught.exception.reason, "nonfinite_parameter")
        document = loads_strict(raw)
        document["weights"] = [1, 1, 1, 1, -1]
        with self.assertRaises(BundleError) as caught:
            load_bundle(_reseal(document))
        self.assertEqual(caught.exception.reason, "nonfinite_parameter")
        document = loads_strict(raw)
        document["mad_scale"] = "Infinity"
        with self.assertRaises(BundleError) as caught:
            load_bundle(_reseal(document))
        self.assertEqual(caught.exception.reason, "nonfinite_parameter")


if __name__ == "__main__":
    unittest.main()
