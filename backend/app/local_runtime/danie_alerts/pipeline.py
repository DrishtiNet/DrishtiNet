"""
[INPUT]: Orchestration gate, a supplied observation, and the local inbox.
[OUTPUT]: One advisory ingest result. Collection stays closed until both approvals exist.
[POS]: Joins consent, the fixture policy, and the durable inbox without changing host controls.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from .inbox import CommitReceipt, InboxError, NotificationPermit, commit_decision, mark_incidents_stale
from .orchestration import MonitoringOrchestrator, ScoreDisposition
from .policy import Decision, FixturePolicy, Observation, PolicyCursor, interrupt_stream, reduce_observation


@dataclass(frozen=True, slots=True)
class IngestResult:
    disposition: ScoreDisposition
    decision: Decision | None
    receipt: CommitReceipt | None


def sync_stop(connection, orchestrator: MonitoringOrchestrator, scope_id: str, device_id: str) -> int:
    """Mark stored incidents stale after revoke or retire. Pause leaves them reviewable."""
    if orchestrator.phase in {"revoked", "retired"}:
        return mark_incidents_stale(connection, scope_id, device_id)
    return 0


def ingest(
    orchestrator: MonitoringOrchestrator,
    cursor: PolicyCursor,
    policy: FixturePolicy,
    connection,
    observation: Observation,
    permit: NotificationPermit,
    *,
    now_ms: int,
) -> IngestResult:
    disposition = orchestrator.consider(observation.window_seq)
    if disposition.reason == "duplicate":
        decision = reduce_observation(cursor, _bound(orchestrator, observation, stale=observation.stale), policy)
        receipt = commit_decision(connection, decision, permit, now_ms=now_ms)
        return IngestResult(disposition, decision, receipt)
    if not disposition.accepted:
        if disposition.reason == "stale":
            decision = reduce_observation(cursor, _bound(orchestrator, observation, stale=True), policy)
            receipt = commit_decision(connection, decision, permit, now_ms=now_ms)
            if orchestrator.phase in {"revoked", "retired"}:
                mark_incidents_stale(connection, observation.scope_id, observation.device_id)
            return IngestResult(disposition, decision, receipt)
        interrupt_stream(cursor, observation.scope_id, observation.device_id, observation.model_profile)
        return IngestResult(disposition, None, None)
    decision = reduce_observation(cursor, _bound(orchestrator, observation, stale=False), policy)
    if decision.control_actions:
        raise InboxError("advisory_only")
    receipt = commit_decision(connection, decision, permit, now_ms=now_ms)
    return IngestResult(disposition, decision, receipt)


def _bound(orchestrator: MonitoringOrchestrator, observation: Observation, *, stale: bool) -> Observation:
    session_id = orchestrator.session_id or orchestrator.closed_session_id or observation.session_id
    return replace(
        observation,
        session_id=session_id,
        scope_epoch=orchestrator.epoch,
        stale=True if stale else observation.stale,
        eligible=False if stale else observation.eligible,
    )
