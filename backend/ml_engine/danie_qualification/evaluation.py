"""Replay bounded counter and synthetic aligned-flow profiles against frozen partitions.

[INPUT]: Validated rights, frozen configuration, chronological counters, and optional synthetic flow fixtures.
[OUTPUT]: Sealed-cohort diagnostics with full test event starts, calibration-only policies, and synthetic prediction comparisons.
[POS]: Offline research only. The runner neither admits production evidence nor promotes models.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from pathlib import Path
import platform
from time import perf_counter, process_time
import tracemalloc

from ml_engine.adaptive_network.contract import CONTRACT_ID, FEATURE_ORDER, contract_sha256
from ml_engine.adaptive_network.features import FeatureVector, classify_observation, transform_observation
from ml_engine.adaptive_network.jsonutil import canonical_json
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory
from ml_engine.adaptive_network.score import FixturePolicy, evaluate, robust_deviation
from ml_engine.danie_graph.fusion import fuse_components
from ml_engine.danie_graph.prediction import BehaviourWindow, predict_next

from .calibration import PolicyWindow, calibrate_profile, fixture_policy, replay_policy
from .evaluation_input import (
    FLOW_METHODS,
    METHODS,
    EvaluationError,
    EvaluationInput,
    LabeledWindow,
    utc_from_ms,
    validate_evaluation,
)
from .evaluation_metrics import Outcome, report_metrics
from .ewma_experiment import evaluate_ewma
from .flow_experiment import (
    COMPARISON_METHODS, FLOW_MODEL_SHA256, SOURCE, FlowPartition, GraphPoint, flow_partitions, graph_point,
)
from .paired_uncertainty import paired_uncertainty

_SUPPLEMENTAL_METHODS = ("static_tx_rate", "global_median_mad", "D_approved_update")


@dataclass(frozen=True, slots=True)
class _Fit:
    frozen: ReferenceMemory
    updated: ReferenceMemory
    pool: tuple[tuple[float, ...], ...]
    residual_scales: tuple[float, ...] | None
    admission: dict[str, dict]
    model_digests: dict[str, str]


def _fit(evidence: EvaluationInput) -> _Fit:
    plan = evidence.plan
    config = MemoryConfig(min_reference=plan["min_reference"], max_reference=plan["max_reference"])
    frozen, updated = ReferenceMemory(config), ReferenceMemory(config)
    pool: list[tuple[float, ...]] = []
    admission: dict[str, dict] = {}
    for name in ("train", "validation"):
        counts: Counter[str] = Counter()
        for row in evidence.partitions[name]:
            if not row.authorized:
                counts["unauthorized"] += 1
            elif not row.reference_approved:
                counts["not_approved"] += 1
            elif row.label:
                counts["contaminated_approval_excluded"] += 1
            else:
                result = updated.admit(row.observation, approved=True)
                counts[result.status] += 1
                if name == "train" and result.updated:
                    frozen.admit(row.observation, approved=True)
                    pool.append(transform_observation(row.observation).values)
        admission[name] = dict(sorted(counts.items()))

    pooled = tuple(pool[-config.max_reference:])
    robust = robust_deviation(pooled[-1], pooled) if len(pooled) >= config.min_reference else None
    scales = tuple(part.sigma for part in robust.contributions) if robust is not None else None
    cutoff = max(row.observation.available_at_ms for row in evidence.partitions["validation"])
    frozen_digest = _reference_digest(frozen, cutoff)
    persistence_digest = _digest({"algorithm": "causal_persistence", "scales": scales})
    return _Fit(frozen, updated, pooled, scales, admission, {
        "D": frozen_digest,
        "D_approved_update": _reference_digest(updated, cutoff),
        "global_median_mad": _digest({"algorithm": "global_median_mad", "vectors": pooled}),
        "static_tx_rate": _digest({"algorithm": "bounded_tx_rate", "anchor": plan["static_tx_bytes_per_second"]}),
        "P": persistence_digest,
        "D+P": _digest({"algorithm": "equal_weight_fusion", "components": [frozen_digest, persistence_digest]}),
    })


def _digest(value: object) -> str:
    return sha256(canonical_json(value)).hexdigest()


def _reference_digest(memory: ReferenceMemory, cutoff: int) -> str:
    references = []
    for context in memory.contexts():
        snapshot = memory.snapshot(context, cutoff)
        references.append((context, snapshot.evidence_ids, snapshot.values))
    return _digest({"algorithm": "device_median_mad", "references": references})


def _behaviour(row: LabeledWindow, values: tuple[float, ...]) -> BehaviourWindow:
    counter = row.observation
    return BehaviourWindow(
        observation_id=counter.evidence_id,
        workspace_id="offline-evaluation",
        device_id=counter.endpoint_id,
        generation=_digest(counter.context),
        schema=counter.source_contract,
        start=utc_from_ms(counter.interval_start_ms),
        end=utc_from_ms(counter.interval_end_ms),
        available_at=utc_from_ms(counter.available_at_ms),
        values=values,
    )


def _score_partition(
    rows: tuple[LabeledWindow, ...], fit: _Fit, plan: dict, flow_source: FlowPartition | None = None,
) -> tuple[dict[str, list[PolicyWindow]], list[GraphPoint]]:
    prior_windows: dict[str, LabeledWindow] = {}
    prior_vectors: dict[str, BehaviourWindow] = {}
    prior_graph_scopes: dict[str, str] = {}
    methods = METHODS + FLOW_METHODS if flow_source is not None else METHODS
    by_method: dict[str, list[PolicyWindow]] = {method: [] for method in methods}
    graph_points = []
    for row in rows:
        counter = row.observation
        device = counter.endpoint_id
        previous = prior_windows.get(device)
        changed_context = previous is None or previous.observation.context != counter.context
        separated = previous is not None and (
            previous.observation.interval_end_ms < counter.interval_start_ms
            or counter.sequence - previous.observation.sequence != 1
        )
        state, reasons = classify_observation(counter) if row.authorized else ("abstain", ("unauthorized",))
        eligible = state == "eligible"
        common_reason = reasons[0] if reasons else "evidence_unavailable"
        prior = None
        if eligible:
            vector = transform_observation(counter)
            current = _behaviour(row, vector.values)
            prior = None if changed_context or separated else prior_vectors.get(device)
            scores, prediction_error = _score(row, vector, current, prior, fit, plan)
            prior_vectors[device] = current
        else:
            scores, prediction_error = {}, None
            prior_vectors.pop(device, None)
        prior_windows[device] = row
        if flow_source is not None:
            graph = graph_point(row, flow_source) if eligible else GraphPoint(None, common_reason)
            graph_points.append(graph)
            scores.update(_aligned_scores(graph, scores, prior))
        for method in METHODS:
            score, reason = scores.get(method, (None, common_reason))
            by_method[method].append(PolicyWindow(
                row, score, reason, eligible, changed_context, separated,
                prediction_error if method == "P" else None,
            ))
        if flow_source is not None:
            graph_row = _at_cutoff(row, graph)
            prior_scope = prior_graph_scopes.get(device)
            graph_context_changed = (
                changed_context or (graph.scope_sha256 is not None and graph.scope_sha256 != prior_scope)
            )
            if graph.scope_sha256 is not None:
                prior_graph_scopes[device] = graph.scope_sha256
            for method in FLOW_METHODS:
                score, reason = scores[method]
                by_method[method].append(PolicyWindow(
                    graph_row, score, reason, graph.score is not None, graph_context_changed, separated,
                ))
    return by_method, graph_points


def _at_cutoff(row: LabeledWindow, graph: GraphPoint) -> LabeledWindow:
    return row if graph.cutoff_ms is None else replace(
        row, observation=replace(row.observation, available_at_ms=graph.cutoff_ms),
    )


def _aligned_scores(
    point: GraphPoint, scores: dict, prior: BehaviourWindow | None,
) -> dict[str, tuple[float | None, str | None]]:
    if point.score is None:
        return {method: (None, point.reason) for method in FLOW_METHODS}
    d_score, d_reason = scores["D"]
    p_score, p_reason = scores["P"]
    if p_score is not None and (prior is None or point.counter_earliest_ms is None
                                or prior.available_at > utc_from_ms(point.counter_earliest_ms)):
        p_score, p_reason = None, "prior_after_counter_cutoff"
    dg = fuse_components("D+G", {"D": d_score, "G": point.score})
    dpg = fuse_components("D+P+G", {"D": d_score, "P": p_score, "G": point.score})
    return {
        "G": (point.score, None),
        "D+G": (dg.fused, d_reason or dg.reason),
        "D+P+G": (dpg.fused, d_reason or p_reason or dpg.reason),
    }


def _policies(
    evidence: EvaluationInput, fit: _Fit, flow_source: FlowPartition | None, model_digests: dict[str, str],
) -> tuple[dict[str, FixturePolicy | None], dict | None]:
    plan = evidence.plan
    if plan["schema_version"] == 1:
        return {method: fixture_policy(plan["thresholds"][method]) for method in METHODS}, None

    settings = plan["calibration"]
    rows = evidence.partitions["calibration"]
    scored, _ = _score_partition(rows, fit, plan, flow_source)
    partition = [asdict(row) for row in rows]
    partition_sha256 = _digest(partition if flow_source is None else {
        "counter_windows": partition, "flow_fixture_sha256": flow_source.digest,
    })
    limits = {key: value for key, value in settings.items() if key != "candidates"}
    policies, profiles = {}, {}
    for method in scored:
        candidates = settings["candidates"][method]
        policies[method], report = calibrate_profile(scored[method], candidates, limits)
        profiles[method] = {
            **report,
            "policy_evidence_sha256": _digest({
                "algorithm": "benign_alert_budget_v1", "split_id": evidence.split_id,
                "calibration_partition_sha256": partition_sha256,
                "fitted_model_sha256": model_digests[method],
                "profile": method, "candidates": candidates, "limits": limits, "report": report,
            }),
        }
    return policies, {
        "algorithm": "benign_alert_budget_v1",
        "partition": "calibration",
        "calibration_partition_sha256": partition_sha256,
        "profiles": profiles,
    }


def _matched_comparison(
    scores: dict[str, list[PolicyWindow]], points: list[GraphPoint],
    policies: dict[str, FixturePolicy | None], known_devices: frozenset[str],
) -> dict:
    rows: dict[str, list[PolicyWindow]] = {method: [] for method in (*COMPARISON_METHODS, *_SUPPLEMENTAL_METHODS)}
    cohort = []
    common_indices = []
    eligible_devices = set()
    event_starts: dict[str, int] = {}
    all_policies_available = all(policies[method] is not None for method in COMPARISON_METHODS)
    for index, point in enumerate(points):
        row = scores["D"][index].row
        counter = row.observation
        if row.event_id is not None:
            start_ms = counter.interval_start_ms
            event_starts[row.event_id] = min(event_starts.get(row.event_id, start_ms), start_ms)
        common = all(scores[method][index].score is not None for method in COMPARISON_METHODS)
        if common:
            cohort.append((counter.evidence_id, point.flow_evidence_id, point.reference_evidence_ids, point.cutoff_ms))
            common_indices.append(index)
            eligible_devices.add(counter.endpoint_id)
        for method in rows:
            window = scores[method][index]
            rows[method].append(
                replace(window, row=_at_cutoff(window.row, point), eligible_evidence=window.score is not None,
                        changed_context=scores["G"][index].changed_context)
                if common else replace(window, score=None, reason="outside_matched_cohort", eligible_evidence=False)
            )
    replays: dict[str, list[Outcome]] = {
        method: [outcome for outcome, _ in replay_policy(rows[method], policies[method])]
        for method in COMPARISON_METHODS if all_policies_available
    }
    supplemental = {}
    for method in _SUPPLEMENTAL_METHODS:
        policy = policies[method]
        if policy is None:
            supplemental[method] = {"state": "missing_profile_policy", "metrics": None}
            continue
        outcomes = [outcome for outcome, _ in replay_policy(rows[method], policy)]
        matched = [outcomes[index] for index in common_indices]
        supplemental[method] = {
            "state": "available" if any(outcome.score is not None for outcome in matched) else "no_eligible_matched_windows",
            "metrics": report_metrics(matched, known_devices, event_starts=event_starts),
        }
    return {
        "counter_windows": len(points),
        "aligned_flow_windows": sum(point.score is not None for point in points),
        "common_scored_windows": len(cohort),
        "distinct_target_flow_windows": len({entry[1] for entry in cohort}),
        "common_evidence_sha256": _digest(cohort),
        "policy_state": "available" if all_policies_available else "missing_profile_policy",
        "profiles": {method: report_metrics(outcomes, known_devices) for method, outcomes in replays.items()},
        "supplemental_profiles": supplemental,
        "paired_uncertainty": paired_uncertainty(
            {method: [outcomes[index] for index in common_indices] for method, outcomes in replays.items()},
            eligible_devices, policies_available=all_policies_available,
        ),
    }


def _score(
    row: LabeledWindow,
    vector: FeatureVector,
    current: BehaviourWindow,
    prior: BehaviourWindow | None,
    fit: _Fit,
    plan: dict,
) -> tuple[dict[str, tuple[float | None, str | None]], tuple[float, ...] | None]:
    counter = row.observation
    d, _ = evaluate(counter, fit.frozen)
    updated, _ = evaluate(counter, fit.updated)
    tx_rate = counter.tx_bytes / counter.duration_s
    static_score = tx_rate / (tx_rate + plan["static_tx_bytes_per_second"])
    pooled = robust_deviation(vector.values, fit.pool) if fit.residual_scales is not None else None
    residual = (
        predict_next(prior, current, scales=fit.residual_scales)
        if fit.residual_scales is not None else None
    )
    p = residual.score if residual is not None else None
    fusion = fuse_components("D+P", {"D": d.score, "P": p})
    errors = residual.absolute_errors if residual is not None else None
    # Complete counter vectors enter persistence without a feature mask.
    return ({
        "D": (d.score, d.reasons[0] if d.reasons else None),
        "D_approved_update": (updated.score, updated.reasons[0] if updated.reasons else None),
        "static_tx_rate": (static_score, None),
        "global_median_mad": (pooled.score, None) if pooled is not None else (None, "immature_global_reference"),
        "P": (p, residual.reason if residual is not None else "immature_global_reference"),
        "D+P": (fusion.fused, fusion.reason),
    }, tuple(error for error in errors if error is not None) if errors is not None else None)


def run_evaluation(
    manifest_raw: bytes,
    *,
    plan_raw: bytes,
    plan_sha256: str,
    observations_raw: bytes,
    source_revision: str | None = None,
    measure: bool = False,
) -> dict:
    """Run the locked holdout once, with optional runtime measurements outside deterministic metrics."""
    evidence = validate_evaluation(
        manifest_raw, plan_raw=plan_raw, plan_sha256=plan_sha256, observations_raw=observations_raw,
    )
    if measure and tracemalloc.is_tracing():
        raise EvaluationError("resource_measurement_already_running")
    if measure:
        tracemalloc.start()
    wall_start, cpu_start = perf_counter(), process_time()
    try:
        fit = _fit(evidence)
        flows = flow_partitions(evidence)
        model_digests = fit.model_digests
        if flows:
            model_digests = {**model_digests, "G": FLOW_MODEL_SHA256}
            for method in ("D+G", "D+P+G"):
                model_digests[method] = _digest({
                    "algorithm": "equal_weight_fusion",
                    "components": [model_digests[name] for name in method.split("+")],
                })
        policies, calibration = _policies(evidence, fit, flows.get("calibration"), model_digests)
        test_scores, graph_points = _score_partition(evidence.partitions["test"], fit, evidence.plan, flows.get("test"))
        results = {
            method: report_metrics([outcome for outcome, _ in replay_policy(rows, policies[method])],
                                   evidence.known_devices)
            for method, rows in test_scores.items()
        }
        unavailable = {
            method: (
                "no_attributable_flow_evidence" if not flows else
                "calibration_unavailable" if policies[method] is None else "no_eligible_aligned_observations"
            )
            for method in FLOW_METHODS if not flows or not results[method]["overall"]["windows"]["scored"]
        }
        aligned_flow = ({
            "source_contract": SOURCE,
            "prediction_contract": "offline_contiguous_persistence_v1",
            "partition_sha256": {name: flow.digest for name, flow in flows.items()},
            "matched_cohort": _matched_comparison(test_scores, graph_points, policies, evidence.known_devices),
        } if flows else None)
        ewma = evaluate_ewma(evidence) if "ewma" in evidence.plan else None
        resources = {
            "wall_seconds": perf_counter() - wall_start,
            "process_cpu_seconds": process_time() - cpu_start,
            "peak_python_traced_bytes": tracemalloc.get_traced_memory()[1],
        } if measure else None
    finally:
        if measure:
            tracemalloc.stop()
    return {
        "schema_version": evidence.plan["schema_version"],
        "state": "fixture_verified" if evidence.source_kind == "synthetic" else "offline_results",
        "empirical_qualification": "blocked_empirical",
        "promoted": False,
        "source_kind": evidence.source_kind,
        "split_id": evidence.split_id,
        "split_counts": {name: len(rows) for name, rows in evidence.partitions.items()},
        "reference_admission": fit.admission,
        "score_semantics": "bounded_deviation_or_residual",
        "probability_calibration": "inapplicable",
        "feature_order": list(FEATURE_ORDER),
        "contract": CONTRACT_ID,
        "contract_sha256": contract_sha256(),
        "experiment": {
            "plan_sha256": plan_sha256,
            "manifest_sha256": evidence.plan["manifest_sha256"],
            "observations_sha256": evidence.plan["observations_sha256"],
            "configuration": evidence.plan,
            "source_revision": source_revision,
            "runner_sha256": _runner_digest(),
            "seed": None,
            "fitted_model_sha256": model_digests,
            **({"operating_point_calibration": calibration} if calibration is not None else {}),
            "environment": {
                "python": platform.python_version(),
                "system": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "processor": platform.processor(),
            },
        },
        "profiles": results,
        "unavailable_profiles": unavailable,
        **({"synthetic_aligned_flow": aligned_flow} if aligned_flow is not None else {}),
        **({"synthetic_ewma": ewma} if ewma is not None else {}),
        "resources": resources,
    }


def _runner_digest() -> str:
    package = Path(__file__).parent
    modules = (
        "evaluation.py", "evaluation_input.py", "evaluation_metrics.py", "calibration.py", "flow_experiment.py", "manifest.py",
        "paired_uncertainty.py", "ewma_experiment.py",
        "../adaptive_network/contract.py", "../adaptive_network/features.py",
        "../adaptive_network/jsonutil.py", "../adaptive_network/memory.py", "../adaptive_network/score.py",
        "../danie_graph/common.py", "../danie_graph/fusion.py", "../danie_graph/novelty.py",
        "../danie_graph/prediction.py", "../evaluation_metrics.py",
    )
    return _digest({module: sha256((package / module).read_bytes()).hexdigest() for module in modules})
