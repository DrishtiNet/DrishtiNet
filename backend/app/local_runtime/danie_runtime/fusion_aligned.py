"""
[INPUT]: An exact retained evidence selector, two independently authorized sources, and a retrospective broker cutoff.
[OUTPUT]: Versioned shadow profiles with exact component lineage, bounded alignment, or an explicit abstention.
[POS]: Combines an unchanged counter observation and the entire certified flow window that covers it.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import asdict
import json
from re import fullmatch

from ml_engine.danie_graph.fusion import PROFILES, fuse_components

from .counter_cadence import BOUNDARY_TOLERANCE_MS, CADENCE_MS, MAX_OFFSET_WIDTH_MS
from .errors import DanieRuntimeError
from .flow_reads import _MAX_UTC_MS
from .flow_shadow import aligned_graph_shadow
from .prospective import _digest, _verified_forecast

_ENVELOPE = "danie-certified-flow-envelope-v1"
_EXACT = "danie-certified-counter-v1"
_SINGLE = {"P": ("P",), "G": ("G",)}
ALIGNED_PROFILES = {**PROFILES, **_SINGLE}
_COUNTER = """
    SELECT e.credential_revision, e.policy_revision, e.interval_start_ms, e.interval_end_ms,
           e.available_at_ms, c.authorization_id, c.source_session_id, t.collection_session_id,
           t.lower_ms, t.upper_ms, t.start_proof, t.end_proof,
           t.decision_committed_at_ms, d.decision_id, d.score_milli, d.model_digest, d.policy_revision,
           t.decision_reference_digest, t.decision_reference_count, t.decision_reference_cutoff_ms,
           t.residual_committed_at_ms, f.forecast_id, f.forecast_json, f.result_json, f.commit_observed_at_ms,
           t.received_at_ms, t.received_monotonic_ns
    FROM danie_evidence AS e
    JOIN danie_authorized_counter AS c ON c.evidence_id = e.commit_evidence_id
    JOIN danie_counter_timing AS t USING (evidence_id)
    LEFT JOIN danie_ecrnd_decision AS d
      ON d.evidence_id = c.evidence_id AND d.workspace_id = e.workspace_id AND d.endpoint_id = e.endpoint_id
      AND d.credential_revision = e.credential_revision AND d.sequence = c.sequence
    LEFT JOIN danie_counter_forecast AS f ON f.target_id = c.evidence_id AND f.workspace_id = e.workspace_id
      AND f.endpoint_id = e.endpoint_id AND f.authorization_id = c.authorization_id
      AND f.collection_session_id = t.collection_session_id
    WHERE e.commit_evidence_id = ? AND e.workspace_id = ? AND e.endpoint_id = ?
      AND e.source_kind = 'endpoint_counter_v1' AND e.coverage = 'observed_complete'
"""


def _counter_components(connection, runtime, endpoint_id, evidence_id, cutoff_ms, requested):
    row = connection.execute(_COUNTER, (evidence_id, runtime.principal.workspace_id, endpoint_id)).fetchone()
    if row is None:
        return None, {}, None, "no_certified_counter"
    (credential, counter_policy, start, end, available, authorization, source, collection, lower, upper, start_proof,
     end_proof, d_commit, decision, score, model, policy, reference, reference_count, reference_cutoff,
     p_commit, forecast, frozen, residual, forecast_commit, received_ms, received_monotonic_ns) = row
    current = runtime._active_period(connection, endpoint_id)
    if current is None or current[0] != authorization or current[1].hex() != credential:
        return None, {}, None, "stale_counter_scope"
    if (abs(end - start - CADENCE_MS) > BOUNDARY_TOLERANCE_MS
            or not 0 <= upper - lower <= MAX_OFFSET_WIDTH_MS or start + lower < current[2]):
        return None, {}, None, "counter_clock_ineligible"
    if d_commit is None or max(d_commit, available, end + upper) > cutoff_ms:
        return None, {}, None, "counter_after_cutoff"
    target = {"evidence_id": evidence_id, "credential_revision": credential, "authorization_id": authorization,
              "start_ms": start, "end_ms": end, "outer_start_ms": start + lower, "outer_end_ms": end + upper,
              "available_at_ms": max(d_commit, available, end + upper), "coverage": "observed_complete",
              "lower_offset_ms": lower, "upper_offset_ms": upper, "clock_proof_ids": [start_proof, end_proof],
              "source_session_id": source, "collection_session_id": collection, "policy": counter_policy,
              "runtime_generation": runtime.generation, "writer_generation": runtime.lease.generation}
    components = {}
    if "D" in requested and score is not None and reference is not None and reference_cutoff <= d_commit:
        components["D"] = {"id": decision, "evidence_id": evidence_id, "score": score / 1000,
                           "model_digest": model, "policy": policy, "reference_digest": reference,
                           "reference_count": reference_count, "reference_cutoff_ms": reference_cutoff,
                           "available_at_ms": d_commit}
    if ("P" in requested and forecast is not None and p_commit is not None and p_commit <= cutoff_ms
            and forecast_commit is not None and forecast_commit < start + lower):
        manifest = _verified_forecast(frozen, forecast)
        if (manifest is not None and manifest["credential_revision"] == credential
                and manifest["policy_revision"] == counter_policy):
            components["P"] = {"id": forecast, "evidence_id": evidence_id, "score": json.loads(residual)["score"],
                               "model_digest": manifest["model_digest"], "policy": counter_policy,
                               "issuance_commit_ms": forecast_commit, "reference": manifest["reference"],
                               "available_at_ms": p_commit}
    return target, components, (received_ms, received_monotonic_ns), None


def read_aligned_shadow(connection, runtime, endpoint_id, evidence_id, profile, cutoff_ms, now_ms):
    runtime._endpoint(endpoint_id)
    if (type(profile) is not str or profile not in ALIGNED_PROFILES
            or type(evidence_id) is not str or not fullmatch(r"[0-9a-f]{64}", evidence_id)
            or type(cutoff_ms) is not int or not 0 <= cutoff_ms <= min(now_ms, _MAX_UTC_MS)):
        raise DanieRuntimeError("invalid_fusion_selector")

    requested = ALIGNED_PROFILES[profile]
    target, flow, components, counter_clock, reason = None, None, {}, None, None
    alignment = "exact_flow_evidence" if profile == "G" else "exact_counter_evidence"
    if profile != "G":
        target, components, counter_clock, reason = _counter_components(connection, runtime, endpoint_id, evidence_id,
                                                         cutoff_ms, requested)
    eligibility = {name: {"eligible": name in components, "reason": (
        None if name in components else reason or "no_cutoff_visible_component"
    )} for name in requested}
    if "G" in requested and (profile == "G" or target is not None):
        flow = aligned_graph_shadow(connection, runtime, endpoint_id, cutoff_ms, now_ms, counter=target, counter_clock=counter_clock,
                                    flow_evidence_id=evidence_id if profile == "G" else None)
        eligibility["G"] = {"eligible": flow["state"] == "scored", "reason": flow["reason"]}
        if profile == "G":
            target = flow["target"]
        else:
            alignment = "certified_flow_contains_counter" if flow["target"] else "flow_unaligned"
        if flow["state"] == "scored":
            components["G"] = {
                "id": flow["target"]["evidence_id"], "evidence_id": flow["target"]["evidence_id"],
                "score": flow["score"], "model_digest": flow["model_digest"], "policy": flow["target"]["policy"],
                "reference_evidence_ids": flow["reference_evidence_ids"], "reference_cutoff_ms": flow["reference_cutoff_ms"],
                "available_at_ms": flow["target"]["available_at_ms"],
            }
    if reason is not None:
        alignment = reason
    elif profile == "G" and target is None:
        alignment = "no_certified_flow"

    if profile in PROFILES:
        fusion = asdict(fuse_components(profile, {name: value["score"] for name, value in components.items()}))
    else:
        component = components.get(profile)
        fusion = {"profile": profile, "role": "shadow", "state": "scored" if component else "abstain",
                  "reason": eligibility[profile]["reason"], "fused": component["score"] if component else None,
                  "threshold": None, "decision": None}
    document = {
        "schema": "danie-fusion-shadow-v2", "endpoint_id": endpoint_id, "profile": profile,
        "cutoff_ms": cutoff_ms, "selected_evidence_id": evidence_id, "target": target,
        "clock_alignment": alignment,
        "interval_contract": (_EXACT if "G" not in requested else
                              "danie-certified-flow-v1" if profile == "G" else _ENVELOPE),
        "flow": flow, "eligibility": eligibility, "components": components, "fusion": fusion,
        "calibration_claim": "uncalibrated_shadow", "confirmed_attack": False,
    }
    return {**document, "snapshot_id": _digest(document)}
