"""
[INPUT]: Authenticated desktop broker requests and the attached DANIE runtime.
[OUTPUT]: Typed private routes for signed observations, retained counter history, shadow and Twin reads, incident review, and model controls.
[POS]: Private loopback routes. Counter submissions keep the ingress proof clock through bounded per-endpoint dispatch.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
import json
import sqlite3
from time import time_ns

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from app.core.errors import DomainError, envelope

from ..danie_alerts.inbox import InboxError
from ..danie_evidence.schema import MAX_SEQUENCE, DanieEvidenceError, _require_lease, immediate
from ..danie_peer_status import read_peer_monitoring
from ..danie_twin.observed import read_twin_snapshot, valid_checkpoint_asset_id
from ..desktop_intelligence_routes import _read_body
from ..desktop_routes import _response, _workspace_unavailable
from ..endpoint_peer_registry import EndpointPeerStoreError
from ..identity import _canonical_uuid
from ..workspace import write_workspace
from .coordinator import DanieRuntimeError, pairing_contract
from . import counter_broker, endpoint_flow, flow_grants, monitoring_renewal, peer_permission
from .counter_admission import CounterAdmission
from .deferred_counter_admission import deferred_counter_receipt
from .evaluation_schedule_routes import SCHEDULE_FIELDS, schedule_action
from .flow_reads import endpoint_flow_history, lookup_remote_projection
from .flow_shadow import read_graph_shadow
from .fleet import read_fleet_coverage
from .flows import project_committed_flow_window
from .intelligence import graph_status, prediction_status, retain_endpoint
from .counter_cadence import BrokerClock
from .counter_history import read_counter_history
from .prospective import read_shadow as read_prediction_shadow
from .fusion_aligned import read_aligned_shadow
from .fusion_shadow import read_fusion_shadow
from .model_activation import served_bundle
from .notifications import claim_notifications, record_notification_receipt, resolve_notification
from .reads import read_endpoint_monitor
from .review import incident_detail, incident_evidence, native_review, page_incident_snapshot
from .training import training_action

router = APIRouter(prefix="/desktop/v1/danie")
deferred_router = APIRouter(prefix="/desktop/v1/danie")

_FIELDS = {
    "runtime": set(),
    "pairing": set(),
    "monitoring": {"endpoint_id", "action", "os_permission", "source_state"},
    "incidents": {"limit", "before"},
    "notifications": {"operation", "notification_id", "token", "outcome"},
    "flow": {"endpoint_id", "session_id", "sequence"},
    "graph": {"endpoint_id", "cutoff_ms"},
    "prediction": set(),
    "retention": {"endpoint_id"},
    "monitor": {"endpoint_id"},
    "counters": {"operation", "session_id", "frame"},
    "model": {"operation", "approval_id"},
    "reference": {"endpoint_id", "authorization_id", "through_sequence"},
    "peer_permission": {"operation", "session_id", "signature"},
    "incident": {"incident_id"},
    "review": {"operation", "incident_id", "action", "feedback_id"},
}

_FLOW_FIELDS = {
    "approve_host": {"operation", "endpoint_id", "fingerprint"},
    "permission_challenge": {"operation", "endpoint_id"},
    "permission_submit": {"operation", "session_id", "signature", "interface_index", "local_addresses"},
    "challenge": {"operation", "endpoint_id"},
    "clock_offer": {"operation", "session_id", "stage"},
    "clock_observe": {"operation", "session_id", "proof"},
    "submit": {"operation", "session_id", "signature", "window"},
    "retire": {"operation", "endpoint_id", "authorization_id", "fingerprint", "reason"},
    "history": {"operation", "endpoint_id", "limit", "before"},
}


_TRAINING_FIELDS = {
    "training_status": {"operation", "endpoint_id"},
    "training_approve": {"operation", "endpoint_id", "fingerprint", "cutoff_ms"},
    "training_revoke": {"operation", "endpoint_id"},
    "training_manifest": {"operation", "endpoint_id", "consent_id"},
    "training_build": {"operation", "endpoint_id", "consent_id"},
    "training_cancel": {"operation", "endpoint_id", "consent_id"},
    "training_evaluate": {"operation", "endpoint_id", "consent_id", "manifest_id", "candidate_digest"},
}


def _run_peer_flow(connection, runtime, payload, now_ms, clock: BrokerClock | None):
    operation = payload["operation"]
    params = {key: value for key, value in payload.items() if key != "operation"}
    if operation == "approve_host":
        return flow_grants.approve_host(connection, runtime, now_ms=now_ms, **params)
    if operation in ("permission_challenge", "challenge"):
        return flow_grants.issue(connection, runtime, now_ms=now_ms, report=operation == "challenge", **params)
    if operation == "permission_submit":
        return flow_grants.approve_endpoint(connection, runtime, now_ms=now_ms, **params)
    if operation == "clock_offer":
        return runtime.flow_clocks.offer(connection, runtime, sent=clock, **params)
    if operation == "clock_observe":
        return runtime.flow_clocks.observe(connection, runtime, received=clock, **params)
    if operation == "history":
        return endpoint_flow_history(connection, runtime.principal, **params)
    if operation == "submit":
        return endpoint_flow.submit(
            connection, runtime, payload["session_id"], payload["signature"], payload["window"], now_ms, received=clock, lease_id=payload.get("lease_id"),
        )
    return flow_grants.retire(connection, runtime, now_ms=now_ms, **params)


def _project_flow(connection, runtime, payload: dict, now_ms: int) -> dict:
    endpoint_id = payload["endpoint_id"]
    session_id = payload["session_id"]
    sequence = payload["sequence"]
    if (
        not _canonical_uuid(endpoint_id) or not _canonical_uuid(session_id)
        or type(sequence) is not int or not 1 <= sequence < 1 << 63
    ):
        raise DanieRuntimeError("invalid_endpoint")
    remote = lookup_remote_projection(connection, runtime.principal, endpoint_id, session_id, sequence)
    if remote is not None:
        return remote
    row = connection.execute(
        """SELECT window_json FROM live_flow_windows
           WHERE organization_id = ? AND session_id = ? AND seq = ?""",
        (runtime.principal.organization_id, session_id, sequence),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("missing_commit")
    window = json.loads(row[0])
    projected = project_committed_flow_window(
        runtime, connection, window, endpoint_id=endpoint_id, now_ms=now_ms,
    )
    return {
        "status": projected.status,
        "score": projected.score,
        "evidence_id": projected.evidence_id,
        "duplicated": projected.duplicated,
        "source_kind": projected.source_kind,
        "coverage": projected.coverage,
        "sequence": projected.sequence,
        "session_id": projected.session_id,
        "decision_recorded": projected.decision_recorded,
        "bpf_qualification": projected.bpf_qualification,
        "confirmed_attack": False,
    }


def _error(code: str, status: int):
    return _response(envelope(code, "DANIE operation failed"), status)


def _denied(state) -> object | None:
    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("danie_reauthorization_required", 403)
    return None


async def _payload(request: Request, operation: str) -> dict:
    limit = {"peer_flow": endpoint_flow.MAX_BROKER_BODY, "peer_permission": 4096}.get(operation, 2048)
    raw = await _read_body(request, "application/json", limit)
    payload = json.loads(raw.decode("utf-8"), object_pairs_hook=endpoint_flow.strict_object)
    action = payload.get("operation") if type(payload) is dict else None
    if operation == "deferred_counters":
        if action == "clock_challenge" and payload.keys() == {"operation", "endpoint_id", "consent_expires_at_ms"}:
            return payload
        submit_fields = {"operation", "session_id", "frame"}
        if action == "submit" and submit_fields <= payload.keys() <= submit_fields | {"clock"}:
            return payload
        if action == "receipt" and payload.keys() == {"operation", "current_session_id", "selector"}:
            selector = payload["selector"]
            if (type(selector) is dict and selector.keys() == {"authorization_id", "session_id", "sequence", "frame_sha256"}
                    and all(_canonical_uuid(item) for item in (payload["current_session_id"], selector["authorization_id"],
                                                               selector["session_id"]))
                    and type(selector["sequence"]) is int and 1 <= selector["sequence"] <= MAX_SEQUENCE
                    and type(selector["frame_sha256"]) is str and len(selector["frame_sha256"]) == 64
                    and all(character in "0123456789abcdef" for character in selector["frame_sha256"])):
                return payload
        raise ValueError("unexpected deferred counter request fields")
    if operation in ("peer_permission", "peer_flow") and type(action) is str:
        renewal = monitoring_renewal.TRANSPORT_FIELDS.get(action)
        if renewal is not None:
            if set(payload) != renewal:
                raise ValueError("unexpected renewal request fields")
            if action == "renewal_offer" and payload["source"] != ("flow" if operation == "peer_flow" else "counter"):
                raise ValueError("unexpected renewal source")
            return payload
    if operation == "peer_flow":
        fields = _FLOW_FIELDS.get(action) if type(action) is str else None
        if fields is None or (set(payload) != fields
                              and (action not in ("challenge", "submit") or set(payload) != fields | {"lease_id"})):
            raise ValueError("unexpected flow request fields")
        return payload
    if operation == "prediction" and type(payload) is dict:
        if payload.keys() == {"operation", "endpoint_id", "cutoff_ms"} and payload["operation"] == "graph_shadow":
            return payload
        if payload.keys() == {"operation", "endpoint_id"} and payload["operation"] == "counter_shadow":
            return payload
        fusion_fields = {"operation", "endpoint_id", "evidence_id", "profile"}
        if payload.keys() in (fusion_fields, fusion_fields | {"cutoff_ms"}) and payload["operation"] == "fusion_shadow":
            return payload
    if operation == "graph" and action == "twin_snapshot":
        fields = {"operation", "endpoint_id", "cutoff_ms", "checkpoint_id"}
        if payload.keys() == fields:
            return payload
        if (
            payload.keys() == fields | {"checkpoint_asset_id"}
            and payload["checkpoint_id"] is not None
            and valid_checkpoint_asset_id(payload["checkpoint_asset_id"])
        ):
            return payload
        raise ValueError("unexpected twin request fields")
    if operation == "monitoring" and type(payload) is dict:
        if payload == {"operation": "fleet_coverage"}:
            return payload
        if action == "counter_history" and payload.keys() == {"operation", "endpoint_id", "before"}:
            return payload
        if set(payload) == {"endpoint_id"}:
            return payload
        if set(payload) == {"endpoint_id", "version"} and type(payload["version"]) is int and payload["version"] == 2:
            return payload
        if set(payload) == {"endpoint_id", "operation", "fingerprint"} and payload["operation"] == "approve_host":
            return payload
    if operation == "notifications" and type(payload) is dict:
        if payload == {"operation": "claim"}:
            return payload
        if set(payload) == {"operation", "notification_id"} and payload["operation"] == "resolve":
            return payload
    if operation == "incidents" and type(payload) is dict:
        if set(payload) == {"version", "limit", "cursor"} and type(payload["version"]) is int and payload["version"] == 2:
            return payload
    if operation == "model" and type(payload) is dict:
        action = payload.get("operation")
        if type(action) is str and (payload.keys() == _TRAINING_FIELDS.get(action)
                                    or payload.keys() == SCHEDULE_FIELDS.get(action)):
            return payload
        if payload == {"operation": "status"}:
            return payload
        if set(payload) == {"operation", "action", "candidate_digest"} and payload["operation"] == "prepare":
            return payload
    if operation == "peer_permission" and type(payload) is dict:
        if set(payload) == {"operation", "endpoint_id"} and payload["operation"] == "challenge":
            return payload
        retire_fields = {"operation", "endpoint_id", "authorization_id", "fingerprint"}
        if set(payload) in (retire_fields, retire_fields | {"reason"}) and payload["operation"] == "retire":
            return payload
    if operation == "incident" and type(payload) is dict and set(payload) == {"incident_id", "evidence_ref"}:
        return payload
    if operation == "counters" and type(payload) is dict:
        if action in ("challenge", "clock_challenge") and set(payload) in (
            {"operation", "endpoint_id"}, {"operation", "endpoint_id", "lease_id"},
        ):
            return payload
        if action == "submit" and _FIELDS[operation] <= payload.keys() <= _FIELDS[operation] | {"clock", "lease_id"}:
            return payload
    if type(payload) is not dict or set(payload) != _FIELDS[operation]:
        raise ValueError("unexpected request fields")
    return payload


async def _admit_connected_counter(
    request: Request, admission: CounterAdmission, endpoint: str, work: Callable[[], dict],
) -> dict:
    submission = asyncio.create_task(admission.run(endpoint, work))

    async def cancel_on_disconnect():
        # The bounded parser has already consumed the complete HTTP body.
        while (await request.receive())["type"] != "http.disconnect":
            pass
        return submission.cancel()

    watcher = asyncio.create_task(cancel_on_disconnect())
    try:
        return await submission
    except asyncio.CancelledError:
        if watcher.done() and not watcher.cancelled() and watcher.exception() is None and watcher.result():
            raise ClientDisconnect() from None
        raise
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)


async def _handle(request: Request, operation: str):
    state = request.app.state
    denied = _denied(state)
    if denied is not None:
        return denied
    workspace = state.workspace
    lease = state.workspace_writer_lease
    reader = state.workspace_reader
    runtime = state.danie_runtime
    database = state.workspace_database
    broker = state.broker_session
    try:
        payload = await _payload(request, operation)
    except DomainError as error:
        return _response(envelope(error.code, error.message), error.status)
    except (ValueError, RecursionError):
        return _error("invalid_danie_request", 400)
    if operation == "pairing":
        return _response(pairing_contract())
    def current() -> bool:
        return (
            runtime is not None and runtime is state.danie_runtime and not runtime.retired
            and database is not None and database == state.workspace_database
            and workspace is not None and workspace is state.workspace and workspace.principal == runtime.principal
            and lease is not None and lease is state.workspace_writer_lease and not lease.closed
            and reader is not None and reader is state.workspace_reader
            and broker is not None and broker is state.broker_session and runtime.generation == broker.generation
            and not state.recovered_workspace and state.paired_recovery_activation is None
        )

    if not current():
        return _workspace_unavailable()

    deferred = operation == "deferred_counters"
    worker = getattr(state, "deferred_counter_worker", None)
    if deferred and worker is None:
        return _workspace_unavailable()
    read_deferred = deferred and payload.get("operation") == "receipt"
    read_monitoring = operation == "monitoring" and "action" not in payload and "operation" not in payload
    read_fleet = operation == "monitoring" and payload.get("operation") == "fleet_coverage"
    read_history = operation == "monitoring" and payload.get("operation") == "counter_history"
    read_shadow = operation == "prediction" and bool(payload)
    read_twin = operation == "graph" and payload.get("operation") == "twin_snapshot"
    if read_monitoring or read_shadow or read_fleet or read_history or read_twin:
        def read() -> dict:
            with reader() as connection:
                if not current():
                    raise DanieRuntimeError("runtime_retired")
                if read_twin:
                    return read_twin_snapshot(
                        connection, runtime, payload["endpoint_id"], payload["cutoff_ms"],
                        payload["checkpoint_id"], now_ms=time_ns() // 1_000_000,
                        checkpoint_asset_id=payload.get("checkpoint_asset_id"),
                    )
                if read_shadow:
                    _require_lease(connection, runtime.lease, allow_retired=False)
                    if payload["operation"] == "counter_shadow":
                        return read_prediction_shadow(connection, runtime, payload["endpoint_id"], BrokerClock.read())
                    if payload["operation"] == "fusion_shadow":
                        if "cutoff_ms" in payload:
                            return read_aligned_shadow(
                                connection, runtime, payload["endpoint_id"], payload["evidence_id"], payload["profile"],
                                payload["cutoff_ms"], time_ns() // 1_000_000,
                            )
                        return read_fusion_shadow(
                            connection, runtime, payload["endpoint_id"], payload["evidence_id"], payload["profile"],
                        )
                    return read_graph_shadow(
                        connection, runtime, payload["endpoint_id"], payload["cutoff_ms"], time_ns() // 1_000_000,
                    )
                if read_fleet:
                    _require_lease(connection, runtime.lease, allow_retired=False)
                    return read_fleet_coverage(connection, runtime, time_ns() // 1_000_000)
                if read_history:
                    return read_counter_history(
                        connection, runtime, payload["endpoint_id"], payload["before"], now_ms=time_ns() // 1_000_000,
                    )
                if "version" in payload:
                    return read_peer_monitoring(connection, runtime, payload["endpoint_id"], version=2)
                return read_peer_monitoring(connection, runtime, payload["endpoint_id"])

        try:
            result = await run_in_threadpool(read)
        except DanieRuntimeError as error:
            if error.code == "runtime_retired":
                return _workspace_unavailable()
            return _error(error.code, 404 if error.code == "peer_not_found" else 400)
        except (sqlite3.Error, DanieEvidenceError, EndpointPeerStoreError):
            return _workspace_unavailable()
        return _response(result) if current() else _workspace_unavailable()

    if operation == "monitoring" and "action" in payload:
        return _error("native_monitoring_approval_required", 403)

    submit_counter = (operation == "counters" or deferred) and payload.get("operation") == "submit"
    counter_ingress = BrokerClock.read() if submit_counter else None
    counter_endpoint = None
    if counter_ingress is not None:
        session_id = payload["session_id"]
        if not _canonical_uuid(session_id):
            return _error("invalid_counter_submission", 400)
        context = runtime.counter_challenges.get(session_id, counter_ingress.utc_ms)
        if context is None or context.protocol_version != (2 if deferred else 1):
            return _error("counter_session_expired", 400)
        counter_endpoint = context.challenge.endpoint_id

    def run() -> dict:
        if counter_ingress is not None and not current():
            raise DanieRuntimeError("runtime_retired")
        broker_clock = BrokerClock.read() if operation == "peer_flow" and payload["operation"] in (
            "clock_offer", "clock_observe", "submit",
        ) else None
        now_ms = time_ns() // 1_000_000
        with write_workspace(database) as connection:
            if not current():
                raise DanieRuntimeError("runtime_retired")
            _require_lease(connection, runtime.lease, allow_retired=False)
            if operation in ("peer_permission", "peer_flow") and payload["operation"] in monitoring_renewal.TRANSPORT_FIELDS:
                return monitoring_renewal.run(connection, runtime, payload, now_ms)
            if operation == "peer_flow":
                return _run_peer_flow(connection, runtime, payload, now_ms, broker_clock)
            if operation == "monitoring":
                fingerprint = payload["fingerprint"]
                if type(fingerprint) is not str or len(fingerprint) != 64 or any(
                    char not in "0123456789abcdef" for char in fingerprint
                ):
                    raise DanieRuntimeError("invalid_monitoring_credential")
                runtime.authorize(
                    connection, payload["endpoint_id"], "authorize_host",
                    os_permission="unknown", source_state="unknown", now_ms=now_ms,
                    expected_fingerprint=bytes.fromhex(fingerprint),
                )
                return read_peer_monitoring(connection, runtime, payload["endpoint_id"])
            if operation == "runtime":
                return {
                    "generation": runtime.generation,
                    "retired": runtime.retired,
                    "calibration_claim": "lab_only",
                    "confirmed_attack": False,
                }
            if operation == "incidents":
                if "version" in payload:
                    return page_incident_snapshot(connection, runtime, payload["limit"], payload["cursor"])
                return runtime.list_incidents(connection, limit=payload["limit"], before=payload["before"])
            if operation == "flow":
                return _project_flow(connection, runtime, payload, now_ms)
            if operation == "graph":
                endpoint_id = payload["endpoint_id"]
                cutoff_ms = payload["cutoff_ms"]
                if not _canonical_uuid(endpoint_id) or type(cutoff_ms) is not int:
                    raise DanieRuntimeError("invalid_endpoint")
                return graph_status(connection, runtime.principal.workspace_id, endpoint_id, cutoff_ms)
            if operation == "prediction":
                return prediction_status()
            if operation == "retention":
                endpoint_id = payload["endpoint_id"]
                if not _canonical_uuid(endpoint_id):
                    raise DanieRuntimeError("invalid_endpoint")
                return retain_endpoint(runtime, connection, endpoint_id, now_ms)
            if operation == "monitor":
                endpoint_id = payload["endpoint_id"]
                if not _canonical_uuid(endpoint_id):
                    raise DanieRuntimeError("invalid_endpoint")
                return read_endpoint_monitor(
                    connection, runtime.principal, endpoint_id, runtime.generation,
                )
            if operation == "incident":
                if "evidence_ref" in payload:
                    return incident_evidence(
                        connection, runtime.principal.workspace_id, payload["incident_id"], payload["evidence_ref"],
                    )
                return incident_detail(
                    connection, runtime.principal.workspace_id, payload["incident_id"],
                )
            if operation == "review":
                return native_review(
                    connection, runtime, payload["operation"], payload["incident_id"],
                    payload["action"], payload["feedback_id"], now_ms,
                )
            if operation == "reference":
                endpoint_id = payload["endpoint_id"]
                authorization_id = payload["authorization_id"]
                through_sequence = payload["through_sequence"]
                if not _canonical_uuid(authorization_id):
                    raise DanieRuntimeError("invalid_reference_approval")
                admitted = runtime.approve_reference(
                    connection, endpoint_id, through_sequence, authorization_id=authorization_id,
                )
                return {
                    "runtime_generation": runtime.generation, "endpoint_id": endpoint_id,
                    "authorization_id": authorization_id, "through_sequence": through_sequence,
                    "admitted": admitted,
                }
            if operation == "counters" or deferred:
                protocol = 2 if deferred else 1
                if read_deferred:
                    # On an exact miss, serialize the checkpoint read with an old submission before authorizing resampling.
                    with immediate(connection, runtime.lease):
                        read_at = time_ns() // 1_000_000
                        context = runtime.counter_challenges.get(payload["current_session_id"], read_at)
                        if context is None:
                            raise DanieRuntimeError("counter_session_expired")
                        selector = payload["selector"]
                        return deferred_counter_receipt(
                            connection, runtime, context, authorization_id=selector["authorization_id"],
                            source_session_id=selector["session_id"], sequence=selector["sequence"],
                            frame_digest=bytes.fromhex(selector["frame_sha256"]), now_ms=read_at,
                        )
                if "endpoint_id" in payload:
                    return counter_broker.issue(
                        connection, runtime, payload["endpoint_id"], now_ms,
                        with_clock=payload["operation"] == "clock_challenge", lease_id=payload.get("lease_id"),
                        protocol_version=protocol, consent_expires_at_ms=payload.get("consent_expires_at_ms"),
                    )
                if payload["operation"] == "submit":
                    result = counter_broker.submit(
                        connection, runtime, payload["session_id"], payload["frame"], now_ms,
                        clock=payload.get("clock"), received=counter_ingress, lease_id=payload.get("lease_id"), live_scoring=True,
                        protocol_version=protocol,
                    )
                    if deferred:
                        worker.notify_committed()
                    return result
                raise DanieRuntimeError("invalid_counter_submission")
            if operation == "model":
                if payload["operation"] in SCHEDULE_FIELDS:
                    return schedule_action(connection, runtime, payload, now_ms,
                                           worker_ready=state.evaluation_schedule_worker is not None)
                if payload["operation"] in _TRAINING_FIELDS:
                    return training_action(connection, runtime, payload, now_ms)
                if payload["operation"] == "status":
                    with immediate(connection, runtime.lease):
                        digest, artifact, revision = served_bundle(connection, runtime.principal.workspace_id)
                    return {
                        "active_digest": digest, "artifact_loaded": artifact is not None,
                        "model_revision": revision, "runtime_generation": runtime.generation,
                        "calibration_claim": "lab_only",
                    }
                if payload["operation"] == "prepare":
                    return runtime.model_activation.prepare(
                        connection, runtime, payload["action"], payload["candidate_digest"], now_ms,
                    )
                if payload["operation"] == "commit":
                    return runtime.model_activation.commit(connection, runtime, payload["approval_id"], now_ms)
                if payload["operation"] == "receipt":
                    return runtime.model_activation.receipt(connection, runtime, payload["approval_id"], now_ms)
                raise DanieRuntimeError("invalid_model_action")
            if operation == "peer_permission":
                if payload["operation"] == "challenge":
                    return peer_permission.issue(connection, runtime, payload["endpoint_id"], now_ms)
                if payload["operation"] == "submit":
                    return peer_permission.submit(connection, runtime, payload["session_id"], payload["signature"], now_ms)
                if payload["operation"] == "retire":
                    return peer_permission.retire(
                        connection, runtime, payload["endpoint_id"], payload["authorization_id"], payload["fingerprint"], now_ms,
                        reason=payload.get("reason", "disconnected"),
                    )
                raise DanieRuntimeError("invalid_peer_permission")
            if payload["operation"] == "resolve":
                return resolve_notification(connection, runtime, payload["notification_id"])
            if payload["operation"] == "claim":
                if len(payload) != 1:
                    raise DanieRuntimeError("invalid_danie_request")
                return claim_notifications(connection, runtime, now_ms)
            if payload["operation"] != "receipt":
                raise DanieRuntimeError("invalid_danie_request")
            return record_notification_receipt(
                connection, runtime, payload["notification_id"], payload["token"], payload["outcome"], now_ms,
            )
        raise DanieRuntimeError("invalid_danie_request")

    try:
        if counter_endpoint is not None:
            result = await _admit_connected_counter(request, runtime.counter_admission, counter_endpoint, run)
        else:
            result = await run_in_threadpool(run)
        if not current():
            return _workspace_unavailable()
        if operation == "model" and payload.get("operation") == "evaluation_schedule_arm":
            state.evaluation_schedule_worker.notify()
        return _response(result)
    except ClientDisconnect:
        return _error("counter_client_disconnected", 499)
    except DanieRuntimeError as error:
        if error.code == "runtime_retired":
            return _workspace_unavailable()
        if error.code in {"counter_admission_busy", "counter_admission_timeout"}:
            return _error(error.code, 429)
        status = 409 if error.code in {
            "monitoring_not_authorized", "monitoring_credential_changed", "host_approval_required",
            "invalid_transition", "unsealed", "not_authorized",
            "missing_reference_cutoff", "reference_authorization_mismatch",
            "counter_protocol_mismatch", "deferred_counter_model_unavailable", "deferred_counter_authority_stale",
            "flow_not_authorized", "flow_challenge_expired", "flow_sequence_conflict", "flow_scope_changed",
            "stale_training_manifest", "training_candidate_mismatch", "evaluation_cohort_already_used",
            "stale_evaluation_schedule", "evaluation_schedule_busy",
        } else 400
        if error.code == "flow_storage_full":
            status = 507
        return _error(error.code, status)
    except InboxError as error:
        return _error(error.code, 400)
    except DomainError as error:
        return _response(envelope(error.code, error.message), error.status)
    except (sqlite3.Error, DanieEvidenceError, EndpointPeerStoreError):
        return _workspace_unavailable()


@router.post("/runtime")
async def runtime_status(request: Request):
    return await _handle(request, "runtime")


@router.post("/pairing")
async def pairing_status(request: Request):
    return await _handle(request, "pairing")


@router.post("/monitoring")
async def monitoring(request: Request):
    return await _handle(request, "monitoring")


@router.post("/counters")
async def endpoint_counters(request: Request):
    return await _handle(request, "counters")


@deferred_router.post("/counters-deferred")
async def endpoint_deferred_counters(request: Request):
    return await _handle(request, "deferred_counters")


@router.post("/reference")
async def approve_reference(request: Request):
    return await _handle(request, "reference")


@router.post("/peer-flow")
async def endpoint_peer_flow(request: Request):
    return await _handle(request, "peer_flow")


@router.post("/peer-permission")
async def endpoint_peer_permission(request: Request):
    return await _handle(request, "peer_permission")


@router.post("/model")
async def model_activation(request: Request):
    return await _handle(request, "model")


@router.post("/incidents")
async def incidents(request: Request):
    return await _handle(request, "incidents")


@router.post("/notifications")
async def notifications(request: Request):
    return await _handle(request, "notifications")


@router.post("/flow")
async def flow(request: Request):
    return await _handle(request, "flow")


@router.post("/graph")
async def graph(request: Request):
    return await _handle(request, "graph")


@router.post("/prediction")
async def prediction(request: Request):
    return await _handle(request, "prediction")


@router.post("/retention")
async def retention(request: Request):
    return await _handle(request, "retention")


@router.post("/monitor")
async def monitor(request: Request):
    return await _handle(request, "monitor")


@router.post("/incident")
async def incident(request: Request):
    return await _handle(request, "incident")


@router.post("/review")
async def review(request: Request):
    return await _handle(request, "review")
