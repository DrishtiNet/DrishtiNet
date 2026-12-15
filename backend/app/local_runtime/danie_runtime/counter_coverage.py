"""
[INPUT]: A newly accepted signed counter interval and its current authorization in the leased transaction.
[OUTPUT]: An inbox-only health warning when two retained signed intervals leave an endpoint-clock gap.
[POS]: Keeps counter coverage warnings and their durable identity separate from D scores and incident receipts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
from uuid import uuid5

from ml_engine.adaptive_network.features import CounterObservation

from ..danie_alerts.inbox import InboxError, NotificationPermit, persist_alert_decision
from ..danie_alerts.policy import INCIDENT_NAMESPACE, Decision

_POLICY = "counter-coverage-gap-v1"
_INBOX_ONLY = NotificationPermit(permission="granted", min_severity="elevated")


def persist_counter_gap(
    connection: sqlite3.Connection,
    observation: CounterObservation,
    *,
    workspace_id: str,
    authorization_id: str,
    generation: int,
    model_profile: str,
    now_ms: int,
) -> None:
    """Record an observed break in signed interval boundaries under the same grant."""
    predecessor = connection.execute(
        """SELECT 1 FROM danie_authorized_counter AS c
           JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           WHERE c.authorization_id = ? AND c.sequence = ? AND e.sequence = CAST(c.sequence AS TEXT)
             AND e.workspace_id = ? AND e.endpoint_id = ? AND e.credential_revision = ?
             AND e.policy_revision = ? AND e.source_kind = 'endpoint_counter_v1'
             AND e.coverage = 'observed_complete' AND e.interval_end_ms < ?""",
        (authorization_id, observation.sequence - 1, workspace_id, observation.endpoint_id,
         observation.credential_revision, observation.scope_revision, observation.interval_start_ms),
    ).fetchone()
    if predecessor is None:
        return
    incident_id = str(uuid5(
        INCIDENT_NAMESPACE,
        f"{_POLICY}:{workspace_id}:{observation.endpoint_id}:{observation.credential_revision}:{authorization_id}",
    ))
    existing = connection.execute(
        """SELECT scope_id, device_id, session_id, scope_epoch, kind, reason, policy_revision
           FROM incidents WHERE incident_id = ?""",
        (incident_id,),
    ).fetchone()
    if existing is not None and tuple(existing) != (
        workspace_id, observation.endpoint_id, authorization_id, generation, "coverage_warning", "gap", _POLICY,
    ):
        raise InboxError("counter_coverage_scope_conflict")
    opening = existing is None
    decision = Decision(
        kind="coverage_warning",
        reason="gap",
        scope_id=workspace_id,
        device_id=observation.endpoint_id,
        session_id=authorization_id,
        scope_epoch=generation,
        window_seq=observation.sequence,
        observed_at_ms=observation.interval_end_ms,
        score=None,
        policy_revision=_POLICY,
        model_profile=model_profile,
        calibration_claim="not_claimed",
        threshold_tau="not_applicable",
        threshold_clear="not_applicable",
        evidence_ref=observation.evidence_id,
        source_kind="endpoint_counter",
        coverage="gap",
        contributions=(),
        baseline_label="Counter continuity",
        reference_count=0,
        persistence=0,
        opens_incident=opening,
        incident_id=incident_id,
        incident_action="open_coverage" if opening else "update_coverage",
        severity="info",
        severity_rationale="Retained signed counter intervals leave a gap on the endpoint clock.",
        security_anomaly=False,
        verified_indicator=False,
        would_alert=False,
        stale=False,
    )
    row_factory = connection.row_factory
    try:
        connection.row_factory = sqlite3.Row
        persist_alert_decision(
            connection, decision, _INBOX_ONLY, now_ms=now_ms,
            credential_revision=observation.credential_revision,
        )
    finally:
        connection.row_factory = row_factory
