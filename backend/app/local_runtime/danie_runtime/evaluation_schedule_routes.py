"""
[INPUT]: Exact native schedule selectors, current training consent and an approved laboratory pool.
[OUTPUT]: Returns redacted offers and schedule status. Arming binds the exact selected plan and candidate.
[POS]: Owns only the existing private model broker's candidate schedule actions.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from ..danie_evidence.schema import immediate
from ..identity import _canonical_uuid
from .errors import DanieRuntimeError
from .evaluation_schedule import _baseline_sha256, _freeze_plan, _ready_candidate, _require_pool

_CADENCE_MS = 60_000
SCHEDULE_FIELDS = {
    "evaluation_schedule_status": {"operation", "endpoint_id"},
    "evaluation_schedule_arm": {
        "operation", "endpoint_id", "consent_id", "manifest_id", "candidate_digest",
        "plan_sha256", "baseline_sha256", "cadence_ms", "expires_at_ms",
    },
    "evaluation_schedule_stop": {"operation", "endpoint_id", "schedule_id"},
}


def schedule_action(connection, runtime, payload, now_ms, *, worker_ready):
    endpoint = payload["endpoint_id"]
    runtime._endpoint(endpoint)
    schedule = runtime.evaluation_schedule
    pool = runtime.evaluation_pool
    base = {"version": 1, "runtime_generation": runtime.generation, "endpoint_id": endpoint}
    operation = payload["operation"]
    if not worker_ready or pool is None or pool.selection.endpoint_id != endpoint:
        if operation != "evaluation_schedule_status":
            raise DanieRuntimeError("independent_evaluation_pool_required")
        return {**base, "offer": None, "schedule": None}

    if operation == "evaluation_schedule_stop":
        schedule_id = payload["schedule_id"]
        if not _canonical_uuid(schedule_id):
            raise DanieRuntimeError("stale_evaluation_schedule")
        return {**base, "offer": None, "schedule": schedule.stop(schedule_id=schedule_id)}

    status = schedule.status()
    if status["state"] in ("scheduled", "running"):
        if operation == "evaluation_schedule_arm":
            raise DanieRuntimeError("evaluation_schedule_busy")
        return {**base, "offer": None, "schedule": status}
    # A read may report an old plan's outcome even when consent has ended.
    try:
        selection = pool.selection
        _require_pool(selection, pool)
        with immediate(connection, runtime.lease):
            consent, artifact = _ready_candidate(connection, runtime, selection, now_ms)
            baseline, _ = _freeze_plan(connection, runtime, artifact, pool.cohorts, now_ms, selection.manifest_id)
        offer = {
            "consent_id": selection.consent_id, "manifest_id": selection.manifest_id,
            "candidate_digest": selection.candidate_digest, "plan_sha256": pool.plan_sha256,
            "baseline_sha256": _baseline_sha256(baseline),
            "cadence_ms": _CADENCE_MS, "expires_at_ms": consent[2], "operation_count": len(pool.cohorts),
        } if now_ms + _CADENCE_MS * len(pool.cohorts) < consent[2] else None
    except DanieRuntimeError:
        offer = None

    if operation == "evaluation_schedule_arm":
        fields = ("consent_id", "manifest_id", "candidate_digest", "plan_sha256", "baseline_sha256", "cadence_ms", "expires_at_ms")
        if offer is None or any(type(payload[field]) is not type(offer[field]) or payload[field] != offer[field]
                                for field in fields):
            raise DanieRuntimeError("stale_evaluation_schedule")
        status = schedule.arm(connection, runtime, selection, pool,
                              cadence_ms=offer["cadence_ms"], expires_at_ms=offer["expires_at_ms"],
                              baseline_sha256=offer["baseline_sha256"])
        offer = None
    return {**base, "offer": offer, "schedule": status}
