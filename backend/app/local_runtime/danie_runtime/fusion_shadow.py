"""
[INPUT]: Exact retained counter evidence, its D decision and a committed P shadow receipt.
[OUTPUT]: Read-only, profile-specific shadow fusion or a named missing component.
[POS]: Shares the DANIE fusion math without using it for incidents or learning.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import asdict
import json
from re import fullmatch

from ml_engine.danie_graph.fusion import PROFILES, fuse_components

from .errors import DanieRuntimeError
from .prospective import _digest, _verified_forecast

SHADOW_PROFILES = frozenset(PROFILES) - {"D"}


def read_fusion_shadow(connection, runtime, endpoint_id: str, evidence_id: str, profile: str) -> dict:
    runtime._endpoint(endpoint_id)
    if (
        type(profile) is not str or profile not in SHADOW_PROFILES
        or type(evidence_id) is not str or not fullmatch(r"[0-9a-f]{64}", evidence_id)
    ):
        raise DanieRuntimeError("invalid_fusion_selector")
    row = connection.execute(
        """SELECT e.credential_revision, e.policy_revision, e.interval_start_ms, e.interval_end_ms,
                  c.authorization_id, d.decision_id, d.score_milli, d.model_digest, d.policy_revision,
                  f.forecast_id, f.forecast_json, f.result_json
           FROM danie_evidence AS e
           JOIN danie_authorized_counter AS c ON c.evidence_id = e.commit_evidence_id
           JOIN danie_counter_timing AS t USING (evidence_id)
           LEFT JOIN danie_ecrnd_decision AS d ON d.evidence_id = c.evidence_id AND d.workspace_id = e.workspace_id
             AND d.endpoint_id = e.endpoint_id AND d.credential_revision = e.credential_revision AND d.sequence = c.sequence
           LEFT JOIN danie_counter_forecast AS f ON f.target_id = c.evidence_id AND f.workspace_id = e.workspace_id
             AND f.endpoint_id = e.endpoint_id AND f.authorization_id = c.authorization_id
             AND f.collection_session_id = t.collection_session_id
             AND f.commit_observed_at_ms IS NOT NULL AND t.residual_committed_at_ms IS NOT NULL
             AND f.result_json IS NOT NULL
           WHERE e.commit_evidence_id = ? AND e.workspace_id = ? AND e.endpoint_id = ?
             AND e.source_kind = 'endpoint_counter_v1' AND e.coverage = 'observed_complete'""",
        (evidence_id, runtime.principal.workspace_id, endpoint_id),
    ).fetchone()
    components = {}
    target = None
    alignment = "not_certified_for_flow" if "G" in PROFILES[profile] else "no_eligible_counter"
    if row is not None:
        credential, counter_policy, start, end, authorization, decision, score, model, policy, forecast, frozen, residual = row
        period = runtime._active_period(connection, endpoint_id)
        if period is None or period[0] != authorization or period[1].hex() != credential:
            alignment = "stale_counter_scope"
        else:
            if alignment == "no_eligible_counter":
                alignment = "exact_counter_evidence"
            target = {"evidence_id": evidence_id, "credential_revision": credential, "authorization_id": authorization,
                      "start_ms": start, "end_ms": end, "counter_policy": counter_policy}
            if score is not None:
                components["D"] = {"id": decision, "score": score / 1000, "model_digest": model, "policy": policy}
            if "P" in PROFILES[profile] and forecast is not None:
                manifest = _verified_forecast(frozen, forecast)
                if manifest is not None and manifest["credential_revision"] == credential and manifest["policy_revision"] == counter_policy:
                    components["P"] = {"id": forecast, "score": json.loads(residual)["score"],
                                       "model_digest": manifest["model_digest"], "policy": counter_policy}
    # G's flow projection currently lacks numerical endpoint clock bounds for cross-source alignment.
    fusion = asdict(fuse_components(profile, {key: value["score"] for key, value in components.items()}))
    document = {
        "schema": "danie-fusion-shadow-v1", "endpoint_id": endpoint_id, "profile": profile,
        "clock_alignment": alignment,
        "target": target, "components": components, "fusion": fusion,
        "calibration_claim": "uncalibrated_shadow", "confirmed_attack": False,
    }
    return {**document, "snapshot_id": _digest(document)}
