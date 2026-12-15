"""
[INPUT]: A verified counter submission and the exact active workspace writer.
[OUTPUT]: A durable counter v2 acknowledgment or an exact scoped D receipt snapshot.
[POS]: Stores evidence before acknowledging. D scoring runs separately from admission.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from ml_engine.adaptive_network.contract import contract_sha256

from ..danie_evidence.schema import immediate
from ..endpoint_counter_store import EndpointCounterReport, persist_endpoint_counter_report
from ..endpoint_peer_registry import resolve_endpoint_peer
from ..identity import _canonical_uuid
from . import monitoring_renewal
from .counter_scoring import _check_deadline, _read_reference, _require_admission
from .deferred_counter_queue import (
    DeferredCounterBinding,
    claim_counter_protocol,
    deferred_consent_deadline,
    persist_deferred_counter,
    select_deferred_counter,
)
from .deferred_counter_scoring import deferred_scoring_digests
from .errors import DanieRuntimeError
from .model_activation import model_pointer


def _selector(authorization_id, source_session_id, sequence, frame_digest):
    return {"authorization_id": authorization_id, "session_id": source_session_id,
            "sequence": sequence, "frame_sha256": frame_digest.hex()}


def submit_deferred_counter(connection, runtime, submission):
    """Commit the counter, retained evidence and pending D job in one bounded writer transaction."""
    runtime._live()
    runtime._clock(submission.now_ms)
    report = submission.report
    if type(report) is not EndpointCounterReport or not _canonical_uuid(report.endpoint_id):
        raise DanieRuntimeError("invalid_report")
    lease = runtime.lease
    if lease is None:
        raise DanieRuntimeError("runtime_retired")
    with immediate(connection, lease):
        deadline = _require_admission(connection, runtime, lease, submission)
        admitted_at_ms = _check_deadline(runtime, submission, deadline)
        context = runtime.counter_challenges.get(submission.source_session_id, admitted_at_ms)
        if context is None or context.protocol_version != 2 or context.authorization_id != submission.authorization_id:
            raise DanieRuntimeError("counter_session_expired")
        consent_expires_at_ms = deferred_consent_deadline(connection, submission.authorization_id, now_ms=admitted_at_ms)
        deadline = consent_expires_at_ms if deadline is None else min(deadline, consent_expires_at_ms)
        replay, inserted = persist_endpoint_counter_report(
            connection, runtime.principal, report, digest=submission.digest, now_ms=submission.now_ms,
        )
        if inserted:
            claim_counter_protocol(connection, submission.authorization_id, version=2, sequence=report.seq)
            model, revision = model_pointer(connection, runtime.principal.workspace_id)
            if model is not None:
                raise DanieRuntimeError("deferred_counter_model_unavailable")
            configuration, references = deferred_scoring_digests(runtime.memory.config,
                                                                 _read_reference(connection, runtime, submission))
            mapped = runtime._record_counter_evidence(connection, submission, replay)
            binding = DeferredCounterBinding(
                mapped["commit_evidence_id"], submission.authorization_id, submission.source_session_id,
                runtime.generation, lease.generation, submission.lease_id, replay, submission.digest,
                contract_sha256(), revision, references, configuration,
            )
            job = persist_deferred_counter(connection, runtime.principal, lease, binding,
                                           now_ms=_check_deadline(runtime, submission, deadline))
        else:
            job = select_deferred_counter(
                connection, runtime.principal, lease, endpoint_id=report.endpoint_id, fingerprint=report.fingerprint,
                authorization_id=submission.authorization_id, source_session_id=submission.source_session_id,
                sequence=report.seq, frame_digest=submission.digest,
            )
            if job is None:
                raise DanieRuntimeError("counter_authorization_mismatch")
        _check_deadline(runtime, submission, deadline)
    return {
        "version": 2, "runtime_generation": runtime.generation, "evidence_id": job.binding.evidence_id,
        "selector": _selector(submission.authorization_id, submission.source_session_id, report.seq, submission.digest),
        "duplicated": not inserted,
    }


def deferred_counter_receipt(connection, runtime, context, *, authorization_id, source_session_id,
                             sequence, frame_digest, now_ms):
    """Read an older exact receipt using a live session of the same active grant and credential."""
    runtime._live()
    runtime._clock(now_ms)
    challenge = context.challenge
    if (context.protocol_version != 2 or context.authorization_id != authorization_id
            or not challenge.issued_at_ms <= now_ms < challenge.expires_at_ms):
        raise DanieRuntimeError("counter_authorization_mismatch")
    lease = runtime.lease
    if lease is None:
        raise DanieRuntimeError("runtime_retired")
    peer = resolve_endpoint_peer(connection, runtime.principal, challenge.key_fingerprint)
    period = runtime._active_period(connection, challenge.endpoint_id)
    if peer is None or peer.endpoint_id != challenge.endpoint_id or period is None or tuple(period[:2]) != (
        context.authorization_id, challenge.key_fingerprint,
    ):
        raise DanieRuntimeError("counter_authorization_mismatch")
    monitoring_renewal.require_lease(connection, runtime, "counter", authorization_id, context.lease_id, now_ms)
    deferred_consent_deadline(connection, authorization_id, now_ms=now_ms)
    job = select_deferred_counter(
        connection, runtime.principal, lease, endpoint_id=peer.endpoint_id, fingerprint=peer.fingerprint,
        authorization_id=authorization_id, source_session_id=source_session_id,
        sequence=sequence, frame_digest=frame_digest,
    )
    receipt = None
    can_resample = False
    if job is not None:
        state = {"status": job.outcome}
        if job.outcome == "decided":
            state.update(decision_id=job.decision_id, finished_at_ms=job.finished_at_ms)
        elif job.outcome == "unavailable":
            state.update(reason=job.unavailable_reason, finished_at_ms=job.finished_at_ms)
        receipt = {"evidence_id": job.binding.evidence_id, "d_state": state}
    elif source_session_id != context.source_session_id:
        checkpoint = connection.execute(
            """SELECT committed_through_seq FROM main.endpoint_counter_checkpoint
               WHERE organization_id = ? AND endpoint_id = ? AND fingerprint = ?""",
            (runtime.principal.organization_id, peer.endpoint_id, peer.fingerprint),
        ).fetchone()
        can_resample = ((checkpoint is None or checkpoint[0] < sequence)
                        and runtime.counter_challenges.retire_expired(authorization_id, source_session_id, now_ms))
    return {
        "version": 2, "runtime_generation": runtime.generation,
        "selector": _selector(authorization_id, source_session_id, sequence, frame_digest),
        "receipt": receipt, "can_resample": can_resample,
    }
