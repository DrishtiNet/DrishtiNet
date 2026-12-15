"""
[INPUT]: Accepted signed counter evidence, certified time bounds and explicitly approved references.
[OUTPUT]: Bounded P forecasts, exactly-once residual receipts and cutoff witnesses for fusion.
[POS]: Runs after counter admission and never updates D decisions, alerts, or reference state.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import hashlib
import json
from dataclasses import dataclass

from ml_engine.adaptive_network.contract import FEATURE_ORDER, contract_sha256
from ml_engine.adaptive_network.features import FeatureRejection, transform_observation
from ml_engine.adaptive_network.memory import MemoryConfig
from ml_engine.adaptive_network.score import robust_deviation
from ml_engine.danie_graph.prediction import score_frozen_prediction

from ..danie_evidence.schema import immediate
from .counter_cadence import (
    BOUNDARY_TOLERANCE_MS, CADENCE_MS, CADENCE_VERSION, BrokerClock, CounterTarget, EndpointClockBound,
    next_counter_target,
)
from .reference import load_prospective_reference, math_observation

_SHADOW_REFERENCE = MemoryConfig(min_reference=3, max_reference=12)
_HISTORY_LIMIT = 32
_READ_LIMIT = 4


def _json(document) -> str:
    return json.dumps(document, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False)


def _digest(document) -> str:
    return hashlib.sha256(_json(document).encode("ascii")).hexdigest()


_CONFIG = {
    "algorithm": "persistence-v1", "cadence": CADENCE_VERSION, "counter_contract": contract_sha256(),
    "features": FEATURE_ORDER, "normalization": "approved-reference-mad-v1",
    "minimum_reference": _SHADOW_REFERENCE.min_reference, "maximum_reference": _SHADOW_REFERENCE.max_reference,
    "mad_scale": _SHADOW_REFERENCE.mad_scale, "epsilon": _SHADOW_REFERENCE.epsilon,
    "weights": _SHADOW_REFERENCE.weights, "z_cap": _SHADOW_REFERENCE.z_cap,
}
_MODEL_DIGEST = _digest(_CONFIG)


def record_counter_timing(connection, evidence_id, start_ms, end_ms, anchors) -> None:
    if anchors is None:
        return
    previous, current = anchors
    if current is None or previous is None or (bound := current.certify(previous, start_ms, end_ms)) is None:
        return
    connection.execute(
        """INSERT INTO danie_counter_timing
           (evidence_id, collection_session_id, start_proof, end_proof, lower_ms, upper_ms,
            received_at_ms, received_monotonic_ns) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (evidence_id, current.collection_session_id, previous.proof_digest, current.proof_digest, bound.lower_ms, bound.upper_ms,
         current.received.utc_ms, current.received.monotonic_ns),
    )


@dataclass(frozen=True, slots=True)
class CertifiedCounter:
    endpoint_id: str
    credential: str
    policy: str
    authorization: str
    session: str
    received: BrokerClock
    bounds: EndpointClockBound
    projection: dict


def _load_counter(connection, runtime, evidence_id: str) -> CertifiedCounter | None:
    row = connection.execute(
        """SELECT e.endpoint_id, e.credential_revision, e.policy_revision, c.authorization_id, t.collection_session_id,
                  t.received_at_ms, t.received_monotonic_ns, t.lower_ms, t.upper_ms,
                  e.interval_start_ms, e.interval_end_ms, e.projection_json
           FROM danie_counter_timing AS t JOIN danie_authorized_counter AS c USING (evidence_id)
           JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           WHERE e.workspace_id = ? AND t.evidence_id = ? AND e.coverage = 'observed_complete'""",
        (runtime.principal.workspace_id, evidence_id),
    ).fetchone()
    if row is None:
        return None
    endpoint, credential, policy, authorization, session, utc, mono, low, high, start, end, projection = row
    active = runtime._active_period(connection, endpoint)
    if active is None or active[0] != authorization or active[1].hex() != credential or start + low < active[2]:
        return None
    return CertifiedCounter(endpoint, credential, policy, authorization, session, BrokerClock(utc, mono),
                            EndpointClockBound(low, high, start + low, end + high), json.loads(projection))


def _evaluate(connection, counter: CertifiedCounter, observation, now: BrokerClock) -> None:
    candidates = connection.execute(
        """SELECT forecast_id, commit_observed_at_ms, commit_observed_monotonic_ns,
                  target_start_ms, target_end_ms, expires_at_ms, forecast_json
           FROM danie_counter_forecast
           WHERE authorization_id = ? AND collection_session_id = ? AND target_id IS NULL
             AND commit_observed_at_ms IS NOT NULL AND expires_at_ms > ?
             AND target_start_ms BETWEEN ? AND ?""",
        (counter.authorization, counter.session, now.utc_ms,
         observation.interval_start_ms + counter.bounds.upper_ms - BOUNDARY_TOLERANCE_MS,
         observation.interval_start_ms + counter.bounds.lower_ms + BOUNDARY_TOLERANCE_MS),
    )
    for forecast_id, witnessed, monotonic_ns, start, end, expiry, document in candidates:
        if not BrokerClock(witnessed, monotonic_ns).consistent_with(counter.received):
            continue
        if witnessed >= observation.interval_start_ms + counter.bounds.lower_ms:
            continue
        if not CounterTarget(start, end, expiry).matches(
            observation.interval_start_ms, observation.interval_end_ms, counter.bounds,
        ):
            continue
        frozen = _verified_forecast(document, forecast_id)
        if frozen is None:
            continue
        bridge = _continuity_bridge(connection, counter, frozen["prior_id"], observation)
        if bridge is None:
            continue
        actual = transform_observation(observation).values
        residual = score_frozen_prediction(frozen["prediction"], actual, scales=frozen["scales"],
                                           weights=_SHADOW_REFERENCE.weights, z_cap=_SHADOW_REFERENCE.z_cap)
        updated = connection.execute(
            """UPDATE danie_counter_forecast SET target_id = ?, result_json = ?
               WHERE forecast_id = ? AND target_id IS NULL
                 AND NOT EXISTS (SELECT 1 FROM danie_counter_forecast WHERE target_id = ?)""",
            (observation.evidence_id, _json({
                "absolute_errors": residual.absolute_errors, "contributions": residual.contributions,
                "evaluated_at_ms": now.utc_ms, "score": residual.score,
                "target_received_at_ms": counter.received.utc_ms,
                "target_available_at_ms": now.utc_ms,
            }), forecast_id, observation.evidence_id),
        ).rowcount
        if updated:
            connection.executemany(
                """INSERT INTO danie_counter_forecast_input VALUES (?, ?) ON CONFLICT DO NOTHING""",
                ((forecast_id, evidence_id) for evidence_id in bridge),
            )


def _continuity_bridge(connection, counter: CertifiedCounter, prior_id: str, target) -> tuple[str, ...] | None:
    rows = connection.execute(
        """SELECT c.sequence, e.interval_start_ms, e.interval_end_ms, c.evidence_id
           FROM danie_authorized_counter AS c
           JOIN danie_counter_timing AS t USING (evidence_id)
           JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           WHERE c.authorization_id = ? AND t.collection_session_id = ?
             AND c.sequence BETWEEN (SELECT sequence FROM danie_authorized_counter WHERE evidence_id = ?) AND ?
           ORDER BY c.sequence DESC LIMIT 5""",
        (counter.authorization, counter.session, prior_id, target.sequence),
    ).fetchall()
    if not 2 <= len(rows) <= 4 or rows[0][3] != target.evidence_id or rows[-1][3] != prior_id:
        return None
    if not all(new[0] == old[0] + 1 and new[1] == old[2] for new, old in zip(rows, rows[1:])):
        return None
    return tuple(row[3] for row in rows[1:-1])


def _verified_forecast(document: str, forecast_id: str) -> dict | None:
    try:
        frozen = json.loads(document)
        if (
            type(frozen) is not dict or _digest(frozen) != forecast_id
            or frozen.get("model_digest") != _MODEL_DIGEST or _digest(frozen.get("model")) != _MODEL_DIGEST
        ):
            return None
        return frozen
    except (ValueError, RecursionError):
        return None


def _stage(connection, workspace_id, counter: CertifiedCounter, observation, now: BrokerClock) -> tuple[str, int] | None:
    target = next_counter_target(now.utc_ms)
    earliest = target.start_ms - BOUNDARY_TOLERANCE_MS
    # A missed sample or long-latency report cannot seed a new forecast.
    nominal_end = (observation.interval_end_ms + counter.bounds.lower_ms + CADENCE_MS // 2) // CADENCE_MS * CADENCE_MS
    if now.utc_ms - nominal_end >= CADENCE_MS:
        return None
    source = CounterTarget(nominal_end - CADENCE_MS, nominal_end, nominal_end)
    if not source.matches(observation.interval_start_ms, observation.interval_end_ms, counter.bounds):
        return None
    reference = load_prospective_reference(
        connection, workspace_id=workspace_id, endpoint_id=counter.endpoint_id, credential_revision=counter.credential,
        authorization_id=counter.authorization, source_session_id=counter.session, policy_revision=counter.policy,
        issue_clock=now, target_earliest_ms=earliest, clock=None, config=_SHADOW_REFERENCE,
    )
    if len(reference) < _SHADOW_REFERENCE.min_reference:
        return None
    vector = transform_observation(observation).values
    scale = robust_deviation(vector, [transform_observation(row.observation).values for row in reference])
    if scale is None:
        return None
    frozen = {
        "model_digest": _MODEL_DIGEST, "model": _CONFIG,
        "prior_id": observation.evidence_id, "prediction": vector,
        "scales": [part.sigma for part in scale.contributions],
        "reference": [{"evidence_id": row.evidence_id, "approval_id": row.approval_id,
                       "approval_observed_at_ms": row.commit_observed_at_ms} for row in reference],
        "workspace_id": workspace_id, "endpoint_id": counter.endpoint_id, "credential_revision": counter.credential,
        "policy_revision": counter.policy, "authorization_id": counter.authorization,
        "collection_session_id": counter.session,
        "target_start_ms": target.start_ms, "target_end_ms": target.end_ms,
        "issued_at_ms": now.utc_ms, "expires_at_ms": target.expires_at_ms,
    }
    forecast_id = _digest(frozen)
    saved = connection.execute(
        """INSERT INTO danie_counter_forecast (
               forecast_id, workspace_id, endpoint_id, authorization_id, collection_session_id, prior_id,
               issued_at_ms, target_start_ms, target_end_ms, expires_at_ms, forecast_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT DO NOTHING""",
        (forecast_id, workspace_id, counter.endpoint_id, counter.authorization, counter.session, observation.evidence_id,
         now.utc_ms, target.start_ms, target.end_ms, target.expires_at_ms, _json(frozen)),
    ).rowcount
    if saved != 1:
        return None
    connection.executemany("INSERT INTO danie_counter_forecast_input VALUES (?, ?)",
                           ((forecast_id, row.evidence_id) for row in reference))
    connection.execute(
        """DELETE FROM danie_counter_forecast WHERE forecast_id IN (
               SELECT forecast_id FROM danie_counter_forecast WHERE workspace_id = ? AND endpoint_id = ?
               ORDER BY target_start_ms DESC, forecast_id DESC LIMIT -1 OFFSET ?
           )""",
        (workspace_id, counter.endpoint_id, _HISTORY_LIMIT),
    )
    return forecast_id, earliest


def advance(connection, runtime, evidence_id: str) -> None:
    """Advance once from a committed counter. A crash leaves either a receipt or an unwitnessed stage."""
    with immediate(connection, runtime.lease):
        counter = _load_counter(connection, runtime, evidence_id)
        now = BrokerClock.read()
        if counter is None or not counter.received.consistent_with(now):
            return
        observation = math_observation(counter.projection, counter.policy)
        try:
            transform_observation(observation)
        except FeatureRejection:
            return
        connection.execute(
            """UPDATE danie_counter_timing SET decision_committed_at_ms = ?
               WHERE evidence_id = ? AND decision_committed_at_ms IS NULL""",
            (now.utc_ms, evidence_id),
        )
        _evaluate(connection, counter, observation, now)
        staged = _stage(connection, runtime.principal.workspace_id, counter, observation, now)
        pending_residual = connection.execute(
            """SELECT 1 FROM danie_counter_forecast AS f JOIN danie_counter_timing AS t
               ON t.evidence_id = f.target_id
               WHERE t.evidence_id = ? AND t.residual_committed_at_ms IS NULL""", (evidence_id,),
        ).fetchone() is not None
    if staged is None and not pending_residual:
        return
    witnessed = BrokerClock.read()
    if not now.consistent_with(witnessed):
        return
    with immediate(connection, runtime.lease):
        if _load_counter(connection, runtime, evidence_id) is None:
            return
        if pending_residual:
            connection.execute(
                """UPDATE danie_counter_timing SET residual_committed_at_ms = ?
                   WHERE evidence_id = ? AND residual_committed_at_ms IS NULL""",
                (witnessed.utc_ms, evidence_id),
            )
        if staged is not None and witnessed.utc_ms < staged[1]:
            connection.execute(
                """UPDATE danie_counter_forecast SET commit_observed_at_ms = ?, commit_observed_monotonic_ns = ?
                   WHERE forecast_id = ? AND commit_observed_at_ms IS NULL""",
                (witnessed.utc_ms, witnessed.monotonic_ns, staged[0]),
            )


def read_shadow(connection, runtime, endpoint_id: str, now: BrokerClock) -> dict:
    runtime._endpoint(endpoint_id)
    rows = connection.execute(
        """SELECT f.forecast_id, f.forecast_json, f.target_id, f.result_json, f.expires_at_ms,
                  f.commit_observed_at_ms, f.commit_observed_monotonic_ns, a.retired_at_ms,
                  t.residual_committed_at_ms
           FROM danie_counter_forecast AS f JOIN danie_authorization_period AS a USING (authorization_id)
           LEFT JOIN danie_counter_timing AS t ON t.evidence_id = f.target_id
           WHERE f.workspace_id = ? AND f.endpoint_id = ?
           ORDER BY f.target_start_ms DESC, f.forecast_id DESC LIMIT ?""",
        (runtime.principal.workspace_id, endpoint_id, _READ_LIMIT),
    )
    items = []
    for forecast_id, frozen, target_id, result, expiry, witness, mono, retired, residual_witness in rows:
        frozen = _verified_forecast(frozen, forecast_id)
        if frozen is None:
            continue
        if witness is None:
            state, reason = "abstain", "issuance_unwitnessed"
        elif target_id is not None:
            if residual_witness is None or residual_witness > now.utc_ms or result is None:
                state, reason = "abstain", "residual_unwitnessed"
            else:
                state, reason = "eligible_shadow", None
        elif retired is not None:
            state, reason = "expired", "authorization_retired"
        elif now.utc_ms >= expiry:
            state, reason = "expired", "target_missing_or_ineligible"
        elif not BrokerClock(witness, mono).consistent_with(now):
            state, reason = "abstain", "clock_uncertain"
        else:
            state, reason = "pending_target", None
        items.append({
            "forecast_id": forecast_id, "state": state, "reason": reason, "forecast": frozen,
            "commit_observed_at_ms": witness, "target_id": target_id if state == "eligible_shadow" else None,
            "evaluation": json.loads(result) if state == "eligible_shadow" else None,
        })
    return {"schema": "danie-prediction-shadow-v1", "profile": "P", "endpoint_id": endpoint_id,
            "calibration_claim": "uncalibrated_shadow", "confirmed_attack": False, "records": items,
            "state": "available" if items else "unavailable", "reason": None if items else "no_eligible_forecast"}
