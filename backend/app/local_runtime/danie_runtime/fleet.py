"""
[INPUT]: One pinned workspace snapshot, its active runtime and a broker clock reading.
[OUTPUT]: Bounded enrolled devices with separate counter and flow coverage, and exact fleet counts.
[POS]: Joins current consent to retained observations. Transport reachability remains a native fact.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from ..danie_evidence.schema import _require_lease
from ..danie_flows.codec import SAMPLE_INTERVAL_MS
from ..endpoint_peer_registry import MAX_ENDPOINT_PEERS, list_endpoint_peers
from .counter_cadence import CADENCE_MS
from .errors import DanieRuntimeError
from .flow_grants import active_flow_period
from .monitoring_renewal import Lease, Policy


_SOURCE_TABLES = {
    "counter": ("danie_authorized_counter", "danie_authorization_period"),
    "flow": ("danie_authorized_flow", "danie_flow_period"),
}
_FRESHNESS_MS = {"counter": 3 * CADENCE_MS, "flow": 3 * SAMPLE_INTERVAL_MS}
_COUNTER_STATES = {
    "authorization_pending": "awaiting_consent",
    "authorized": "awaiting_observation",
    "paused": "paused",
    "disconnected": "disconnected",
    "permission_revoked": "permission_denied",
    "source_unavailable": "unavailable",
    "runtime_retired": "unavailable",
}


def _source(state, *, authorization_id=None, lease_expires_at_ms=None, latest=None):
    return {"state": state, "authorization_id": authorization_id, "lease_expires_at_ms": lease_expires_at_ms,
            "latest": latest}


def _lease_view(connection, runtime, source, authorization, fingerprint, now_ms):
    policy = Policy.read(connection, runtime, authorization)
    if policy is None:
        return None, None, 0
    if (policy.scope.source != source or policy.fingerprint != fingerprint
            or policy.runtime_generation != runtime.generation or policy.writer_generation != runtime.lease.generation):
        return "unavailable", None, 0
    lease = Lease.current(connection, authorization)
    if now_ms >= policy.scope.absolute_deadline_ms:
        return "expired", policy.scope.absolute_deadline_ms, 0
    if lease is None:
        return "awaiting_consent", None, 0
    if now_ms >= lease.lease_expires_at_ms:
        return "expired", lease.lease_expires_at_ms, 0
    if not lease.active_at(now_ms):
        return "unavailable", None, 0
    return None, lease.lease_expires_at_ms, lease.valid_from_ms


def _authorized_source(connection, runtime, peer, source, authorization, allowed_from, now_ms, *, expires=None):
    state, lease_expiry, lease_start = _lease_view(connection, runtime, source, authorization, peer.fingerprint, now_ms)
    if lease_expiry is not None:
        expires = min(expires, lease_expiry) if expires is not None else lease_expiry
    if state is not None:
        return _source(state, authorization_id=authorization, lease_expires_at_ms=expires)

    links, grants = _SOURCE_TABLES[source]
    row = connection.execute(
        f"""SELECT e.commit_evidence_id, e.source_session_id, e.policy_revision, o.sequence,
                   e.interval_start_ms, e.interval_end_ms, e.available_at_ms, e.coverage
            FROM {links} AS o JOIN {grants} AS a USING (authorization_id)
            JOIN danie_evidence AS e ON e.commit_evidence_id = o.evidence_id
            WHERE o.authorization_id = ? AND e.workspace_id = ? AND e.endpoint_id = ?
              AND e.credential_revision = ? AND e.policy_revision = a.policy_revision
              AND e.source_session_id = {"o" if source == "counter" else "a"}.source_session_id
              AND e.source_kind = ? AND e.interval_start_ms >= ?
              AND e.interval_end_ms <= e.available_at_ms AND e.available_at_ms <= ?
            ORDER BY o.sequence DESC LIMIT 1""",
        (authorization, runtime.principal.workspace_id, peer.endpoint_id, peer.fingerprint.hex(),
         "endpoint_counter_v1" if source == "counter" else "endpoint_flow_v1",
         max(allowed_from, lease_start), now_ms),
    ).fetchone()
    if row is None:
        return _source("awaiting_observation", authorization_id=authorization, lease_expires_at_ms=expires)
    latest = dict(zip(("evidence_id", "source_session_id", "policy_revision", "sequence",
                       "start_ms", "end_ms", "available_at_ms", "coverage"), row, strict=True))
    if now_ms - latest["end_ms"] > _FRESHNESS_MS[source]:
        state = "stale"
    else:
        state = "monitoring" if latest["coverage"] == "observed_complete" else "partial"
    return _source(state, authorization_id=authorization, lease_expires_at_ms=expires, latest=latest)


def _counters(connection, runtime, peer, now_ms):
    period = runtime._active_period(connection, peer.endpoint_id)
    if period is not None and period[1] == peer.fingerprint and period[2] <= now_ms:
        return _authorized_source(connection, runtime, peer, "counter", period[0], period[2], now_ms)
    _, _, recorded_state = runtime._grant(connection, peer.endpoint_id)
    return _source(_COUNTER_STATES.get(recorded_state, "enrolled"))


def _flows(connection, runtime, peer, now_ms):
    try:
        period = active_flow_period(connection, runtime, peer.endpoint_id, now_ms)
    except DanieRuntimeError as error:
        if error.code != "flow_not_authorized":
            raise
        last = connection.execute(
            """SELECT retired_at_ms, expires_at_ms FROM danie_flow_period
               WHERE workspace_id = ? AND organization_id = ? AND endpoint_id = ? AND fingerprint = ?
                 AND runtime_generation = ? AND writer_generation = ? AND host_approved_at_ms <= ?
               ORDER BY host_approved_at_ms DESC, authorization_id LIMIT 1""",
            (runtime.principal.workspace_id, runtime.principal.organization_id, peer.endpoint_id, peer.fingerprint,
             runtime.generation, runtime.lease.generation, now_ms),
        ).fetchone()
        if last is None:
            return _source("enrolled")
        retired, expiry = last
        return _source("expired" if expiry <= now_ms and (retired is None or retired >= expiry) else "unavailable",
                       lease_expires_at_ms=expiry)

    if period.endpoint_approved_at_ms is None:
        return _source("awaiting_consent", authorization_id=period.authorization_id,
                       lease_expires_at_ms=period.expires_at_ms)
    if period.endpoint_approved_at_ms > now_ms:
        return _source("unavailable")
    return _authorized_source(connection, runtime, peer, "flow", period.authorization_id,
                              period.endpoint_approved_at_ms, now_ms, expires=period.expires_at_ms)


def read_fleet_coverage(connection, runtime, now_ms):
    runtime._live()
    runtime._clock(now_ms)
    if not connection.in_transaction:
        raise DanieRuntimeError("workspace_transaction_required")
    _require_lease(connection, runtime.lease, allow_retired=False)
    peers = list_endpoint_peers(connection, runtime.principal)
    if len(peers) > MAX_ENDPOINT_PEERS:
        raise DanieRuntimeError("invalid_fleet_scope")
    devices = []
    counter_counts, flow_counts = {}, {}
    for peer in peers:
        if peer.enrolled_at_ms > now_ms:
            continue
        if peer.revoked_at_ms is None:
            counters = _counters(connection, runtime, peer, now_ms)
            flows = _flows(connection, runtime, peer, now_ms)
        else:
            counters, flows = _source("revoked"), _source("revoked")
        for totals, observation in ((counter_counts, counters), (flow_counts, flows)):
            state = observation["state"]
            totals[state] = totals.get(state, 0) + 1
        devices.append({"endpoint_id": peer.endpoint_id, "credential_revision": peer.fingerprint.hex(),
                        "enrolled_at_ms": peer.enrolled_at_ms, "revoked_at_ms": peer.revoked_at_ms,
                        "counters": counters, "flows": flows})
    return {"schema": "danie-fleet-coverage-v1", "runtime_generation": runtime.generation,
            "writer_generation": runtime.lease.generation, "cutoff_ms": now_ms, "devices": devices,
            "coverage": {"total_devices": len(devices), "counters": counter_counts, "flows": flow_counts}}
