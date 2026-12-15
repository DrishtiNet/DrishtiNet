"""
[INPUT]: A migrated workspace, broker clock, enrolled peer, and authorization-bound signed counters.
[OUTPUT]: Scoped counter admission, monitoring state, artifact-bound ECRND decisions, evidence-bound laboratory incidents, and reference approval provenance.
[POS]: Delegates atomic counter scoring and carries votes only across contiguous signed evidence in one grant.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from time import time_ns
from uuid import uuid4, uuid5

from ml_engine.adaptive_network.contract import (
    FIXTURE_ALERT_TEXT,
    FIXTURE_CLEAR_TEXT,
    FIXTURE_POLICY_NAME,
)
from ml_engine.adaptive_network.memory import ReferenceMemory
from ml_engine.adaptive_network.score import PolicyCursor

from ..danie_alerts.inbox import NotificationPermit, persist_alert_decision, record_platform_outcome
from ..danie_alerts.policy import Decision, INCIDENT_NAMESPACE
from ..danie_evidence.mapping import CounterIntervalFixture, map_counter_interval, persist_records
from ..danie_evidence.decisions import persist_enrolled_endpoint, persist_policy
from ..danie_evidence.schema import (
    MAX_TIMESTAMP_MS,
    WriterLease,
    canonical_json,
    digest_hex,
    immediate,
    rebind_writer_lease,
    require_active_policy,
    retire_writer_lease,
)
from ..endpoint_counter_contract import verify_endpoint_counter_report
from ..endpoint_counter_store import EndpointCounterReport
from ..endpoint_peer_registry import _require_scope, persist_peer_revocation, resolve_endpoint_peer
from ..identity import LocalPrincipal, _canonical_uuid
from .authorization import (
    BoundCounterChallenge,
    CounterChallenges,
    active_counter_period,
    record_approval,
    retire_monitoring,
    sync_period,
)
from .errors import DanieRuntimeError
from .counter_admission import CounterAdmission
from .counter_cadence import BrokerClock, EndpointClockBound
from .counter_clock import CounterClocks
from .counter_scoring import POLICY, PROFILE, CounterSubmission, submit_counter
from .deferred_counter_queue import bind_deferred_consent, require_counter_protocol
from .evaluation_schedule import AuthorizedEvaluationPool, EvaluationSchedule
from .flow_clock import FlowClocks
from .training import TrainingBuilds
from .flow_grants import FlowChallenges, retire_flow_grants
from . import monitoring_renewal
from .model_activation import LaboratoryCohort, ModelActivation, served_bundle
from .prospective import record_counter_timing
from .reference import (
    ApprovedCounter, load_prospective_reference, load_reference,
    persist_reference_approvals, reference_sample_count,
)

_MAX_GENERATION = (1 << 63) - 1
_COLLECTING = frozenset({"monitoring", "warming"})


@dataclass(frozen=True, slots=True)
class DesktopNotificationAdapter:
    """In-process adapter. It cannot observe an OS notification center.

    `unavailable` means this process did not deliver a notification. Callers must
    not treat an outbox insert as delivery.
    """

    def deliver(self, text: str) -> str:
        if text != "Advisory notice":
            return "denied"
        return "unavailable"


class DanieRuntime:
    """One engine generation. Collection follows the stored grant for that generation only."""

    def __init__(
        self, principal: LocalPrincipal, generation: int, adapter: DesktopNotificationAdapter | None = None,
        *, laboratory_cohort: LaboratoryCohort | None = None,
        evaluation_pool: AuthorizedEvaluationPool | None = None,
    ) -> None:
        if type(principal) is not LocalPrincipal or type(generation) is not int or not 1 <= generation <= _MAX_GENERATION:
            raise DanieRuntimeError("invalid_generation")
        self.principal = principal
        self.generation = generation
        self.adapter = adapter or DesktopNotificationAdapter()
        self.session_id = str(uuid4())
        self.model_activation = ModelActivation(laboratory_cohort)
        self.evaluation_pool = evaluation_pool
        self.evaluation_schedule = EvaluationSchedule(clock_ms=lambda: time_ns() // 1_000_000)
        self.memory = ReferenceMemory()
        self.counter_admission = CounterAdmission()
        self.counter_challenges = CounterChallenges()
        self.counter_clocks = CounterClocks()
        self.flow_challenges = FlowChallenges()
        self.flow_clocks = FlowClocks()
        self.training_builds = TrainingBuilds()
        from .peer_permission import PeerPermissions
        self.peer_permissions = PeerPermissions()
        self.lease: WriterLease | None = None
        self.retired = False

    def attach(self, connection: sqlite3.Connection) -> None:
        """Bind a new evidence token and rebuild memory from approved samples."""
        if self.retired:
            raise DanieRuntimeError("runtime_retired")
        _require_scope(connection, self.principal)
        self.lease = rebind_writer_lease(connection, self.principal.workspace_id)
        with immediate(connection, self.lease):
            now_ms = time_ns() // 1_000_000
            retire_monitoring(connection, self.principal.workspace_id, now_ms)
            if connection.execute("PRAGMA user_version").fetchone()[0] >= 14:
                retire_flow_grants(connection, self.principal.workspace_id, now_ms)
            served_bundle(connection, self.principal.workspace_id)
        self._load_memory(connection)

    def retire(self, connection: sqlite3.Connection) -> None:
        """Stop this generation. Later calls from this object fail closed."""
        self.evaluation_schedule.stop()
        if self.lease is None:
            self.retired = True
            return
        with immediate(connection, self.lease):
            now_ms = time_ns() // 1_000_000
            retire_monitoring(connection, self.principal.workspace_id, now_ms)
            if connection.execute("PRAGMA user_version").fetchone()[0] >= 14:
                retire_flow_grants(connection, self.principal.workspace_id, now_ms)
        retire_writer_lease(connection, self.lease)
        self.retired = True
        self.lease = None

    def status(self, connection: sqlite3.Connection, endpoint_id: str) -> dict[str, object]:
        self._endpoint(endpoint_id)
        row = connection.execute(
            """SELECT state, host_authorized, endpoint_authorized, os_permission, source_state, identity_valid
               FROM danie_monitoring_session
               WHERE workspace_id = ? AND endpoint_id = ? AND runtime_generation = ?""",
            (self.principal.workspace_id, endpoint_id, self.generation),
        ).fetchone()
        if row is None:
            state = "enrolled_not_authorized" if self._peer_active(connection, endpoint_id) else "unenrolled"
            return self._public_status(state, 0, 0, "unknown", "unknown", state == "enrolled_not_authorized")
        view = self._public_status(*row)
        period = self._active_period(connection, endpoint_id) if view["collecting"] else None
        return {
            **view, "authorization_id": period[0] if period else None, "collecting": period is not None,
            "reference_samples": self._sample_count(connection, endpoint_id, period[1]) if period else 0,
        }

    def authorize(
        self,
        connection: sqlite3.Connection,
        endpoint_id: str,
        action: str,
        *,
        os_permission: str,
        source_state: str,
        now_ms: int,
        expected_fingerprint: bytes | None = None,
    ) -> dict[str, object]:
        """Commit one explicit authorization event for this generation."""
        self._live()
        with immediate(connection, self.lease):
            self.persist_authorization(
                connection, endpoint_id, action, os_permission=os_permission, source_state=source_state,
                now_ms=now_ms, expected_fingerprint=expected_fingerprint,
            )
        return self.status(connection, endpoint_id)

    def persist_authorization(
        self, connection, endpoint_id, action, *, os_permission, source_state, now_ms,
        expected_fingerprint=None, require_host=False,
    ) -> None:
        """Write a trusted approval in the caller's leased transaction."""
        self._live()
        self._endpoint(endpoint_id)
        self._clock(now_ms)
        if os_permission not in {"unknown", "granted", "denied", "unavailable"}:
            raise DanieRuntimeError("invalid_permission")
        if source_state not in {"unknown", "available", "unavailable", "counter_only"}:
            raise DanieRuntimeError("invalid_source")
        if action not in {
            "authorize_host", "authorize_endpoint", "pause", "resume", "revoke", "disconnect", "source_unavailable",
        }:
            raise DanieRuntimeError("invalid_transition")
        if not connection.in_transaction:
            raise DanieRuntimeError("workspace_transaction_required")
        if action == "revoke":
            persist_peer_revocation(connection, self.principal, endpoint_id, revoked_at_ms=now_ms)
            return
        _require_scope(connection, self.principal)
        peer = connection.execute(
            """SELECT fingerprint, revoked_at_ms FROM endpoint_peers
               WHERE organization_id = ? AND endpoint_id = ?""",
            (self.principal.organization_id, endpoint_id),
        ).fetchone()
        if peer is None or peer[1] is not None:
            raise DanieRuntimeError("device_revoked")
        if expected_fingerprint is not None and peer[0] != expected_fingerprint:
            raise DanieRuntimeError("monitoring_credential_changed")
        host, endpoint_flag, current = self._grant(connection, endpoint_id)
        if require_host and (
            action != "authorize_endpoint" or expected_fingerprint is None or not host
            or current not in _COLLECTING | {"authorization_pending", "authorized"}
        ):
            raise DanieRuntimeError("host_approval_required")
        if expected_fingerprint is not None and host and action == "authorize_host":
            return
        if action in {"authorize_host", "authorize_endpoint"}:
            record_approval(
                connection, self.principal.workspace_id, endpoint_id,
                peer[0], self.lease.generation, action, now_ms,
            )
            host = int(host or action == "authorize_host")
            endpoint_flag = int(endpoint_flag or action == "authorize_endpoint")
        if action == "source_unavailable":
            source_state = "unavailable"
        samples = self._sample_count(connection, endpoint_id, peer[0])
        state = self._resolve(host, endpoint_flag, os_permission, source_state, samples)
        if action == "pause":
            if current not in _COLLECTING:
                raise DanieRuntimeError("invalid_transition")
            state = "paused"
        elif action == "disconnect":
            state = "disconnected"
        elif action == "resume" and current != "paused":
            raise DanieRuntimeError("invalid_transition")
        self._write_grant(
            connection, endpoint_id, state, host, endpoint_flag, os_permission, source_state, 1, now_ms,
        )

    def persist_permission_retirement(
        self, connection, endpoint_id, *, authorization_id, expected_fingerprint, now_ms, reason="disconnected",
    ) -> None:
        """Retire one exact grant and clear its approval flags inside the caller's transaction."""
        self._live()
        self._endpoint(endpoint_id)
        self._clock(now_ms)
        if not connection.in_transaction:
            raise DanieRuntimeError("workspace_transaction_required")
        period = self._active_period(connection, endpoint_id)
        if period is None or period[:2] != (authorization_id, expected_fingerprint):
            raise DanieRuntimeError("counter_authorization_mismatch")
        connection.execute(
            "DELETE FROM danie_pending_approval WHERE workspace_id = ? AND endpoint_id = ?",
            (self.principal.workspace_id, endpoint_id),
        )
        permission, source = {
            "disconnected": ("unknown", "unknown"),
            "permission_revoked": ("denied", "unknown"),
            "source_unavailable": ("unavailable", "unavailable"),
        }[reason]
        self._write_grant(connection, endpoint_id, reason, 0, 0, permission, source, 1, now_ms)

    def _active_period(self, connection, endpoint_id):
        if self.lease is None:
            return None
        return active_counter_period(
            connection, self.principal, endpoint_id, self.generation, self.lease.generation,
        )

    def issue_counter_challenge(
        self, connection, endpoint_id: str, now_ms: int, *, lease_id=None, with_clock=False, protocol_version=1,
        consent_expires_at_ms=None,
    ) -> BoundCounterChallenge:
        self._live()
        self._endpoint(endpoint_id)
        self._clock(now_ms)
        with immediate(connection, self.lease):
            period = self._active_period(connection, endpoint_id)
            if period is None or now_ms < period[2]:
                raise DanieRuntimeError("monitoring_not_authorized")
            expiry = monitoring_renewal.require_lease(connection, self, "counter", period[0], lease_id, now_ms)
            if protocol_version == 2:
                expiry = bind_deferred_consent(connection, period[0], expires_at_ms=consent_expires_at_ms, now_ms=now_ms)
            else:
                require_counter_protocol(connection, period[0], version=protocol_version)
            context = self.counter_challenges.issue(
                self.principal, endpoint_id, period[1], period[0], now_ms,
                lease_id=lease_id, lease_expiry=expiry, with_clock=with_clock, protocol_version=protocol_version,
            )
            if context is None:
                raise DanieRuntimeError("counter_sessions_full")
            return context

    def ingest_signed_counter(
        self, connection: sqlite3.Connection, raw: bytes, context: BoundCounterChallenge, *, now_ms: int,
        clock: object = None, received: BrokerClock | None = None, lease_id=None, scoring_clock=None,
    ) -> dict[str, object]:
        """Commit the v1 receipt using a server-owned authorization context."""
        submission = self.verify_signed_counter(connection, raw, context, now_ms=now_ms, clock=clock,
                                                received=received, lease_id=lease_id, scoring_clock=scoring_clock)
        return submit_counter(connection, self, submission)

    def verify_signed_counter(
        self, connection: sqlite3.Connection, raw: bytes, context: BoundCounterChallenge, *, now_ms: int,
        clock: object = None, received: BrokerClock | None = None, lease_id=None, scoring_clock=None, protocol_version=1,
    ) -> CounterSubmission:
        """Verify the established transcript under the explicitly selected receipt protocol."""
        self._live()
        if (type(context) is not BoundCounterChallenge or context.lease_id != lease_id
                or context.protocol_version != protocol_version):
            raise DanieRuntimeError("invalid_counter_challenge")
        challenge = context.challenge
        peer = resolve_endpoint_peer(connection, self.principal, challenge.key_fingerprint)
        if peer is None:
            raise DanieRuntimeError("inactive_endpoint_counter_credential")
        verified = verify_endpoint_counter_report(
            raw, principal=self.principal, endpoint_id=peer.endpoint_id,
            public_key_der=peer.public_key_der, challenge=challenge, now_ms=now_ms, last_sequence=0,
        )
        anchors = None
        if clock is not None:
            if type(clock) is not dict or clock.get("endpoint_ms") != verified.interval_end_ms:
                raise DanieRuntimeError("invalid_counter_clock_proof")
            anchors = self.counter_clocks.observe(
                connection, self, context.source_session_id, clock, received or BrokerClock.read(),
            )
        return CounterSubmission(
            EndpointCounterReport(
                peer.endpoint_id, peer.fingerprint, verified.sequence, verified.interval_start_ms,
                verified.interval_end_ms, verified.rx_packets, verified.tx_packets, verified.rx_bytes, verified.tx_bytes,
            ),
            hashlib.sha256(raw).digest(), context.authorization_id, context.source_session_id, now_ms, anchors,
            lease_id, challenge.issued_at_ms, challenge.expires_at_ms, scoring_clock,
        )

    def ingest_counter(
        self,
        connection: sqlite3.Connection,
        report: EndpointCounterReport,
        *,
        digest: bytes,
        authorization_id: str,
        source_session_id: str,
        now_ms: int,
        anchors=None,
        lease_id=None,
        challenge_issued_at_ms=None,
        challenge_expires_at_ms=None,
        scoring_clock=None,
    ) -> dict[str, object]:
        """Commit trusted evidence and its scoring effects through the leased publisher."""
        submission = CounterSubmission(
            report, digest, authorization_id, source_session_id, now_ms, anchors, lease_id,
            challenge_issued_at_ms, challenge_expires_at_ms, scoring_clock,
        )
        return submit_counter(connection, self, submission)

    def _map_counter(self, report, replay, source_session_id, now_ms):
        return map_counter_interval(self._fixture(report, replay, source_session_id, now_ms))

    def _record_counter_evidence(self, connection, submission, replay):
        report = submission.report
        mapped = self._map_counter(report, replay, submission.source_session_id, submission.now_ms)
        persist_records(connection, (mapped,))
        evidence_id = mapped["commit_evidence_id"]
        connection.execute(
            """INSERT INTO danie_authorized_counter (evidence_id, authorization_id, sequence, source_session_id)
               VALUES (?, ?, ?, ?)""",
            (evidence_id, submission.authorization_id, report.seq, submission.source_session_id),
        )
        record_counter_timing(connection, evidence_id, report.start_ms, report.end_ms, submission.anchors)
        return mapped

    def approve_reference(
        self, connection: sqlite3.Connection, endpoint_id: str, through_sequence: int, *,
        authorization_id: str | None = None,
    ) -> int:
        """Approve retained eligible windows through an exact current-period counter."""
        self._live()
        self._endpoint(endpoint_id)
        if type(through_sequence) is not int or not 1 <= through_sequence <= (1 << 53) - 1:
            raise DanieRuntimeError("invalid_sequence")
        approval_id = str(uuid4())
        with immediate(connection, self.lease):
            _require_scope(connection, self.principal)
            period = self._active_period(connection, endpoint_id)
            if period is None:
                raise DanieRuntimeError("monitoring_not_authorized")
            if authorization_id is not None and authorization_id != period[0]:
                raise DanieRuntimeError("reference_authorization_mismatch")
            started = BrokerClock.read()
            self._clock(started.utc_ms)
            admitted = persist_reference_approvals(
                connection, self.principal.workspace_id, endpoint_id, period[1].hex(),
                period[0], through_sequence, POLICY, self.memory.config,
                approval_id=approval_id, approval_started_at_ms=started.utc_ms,
            )
            self._update_reference_state(connection, endpoint_id, period[1])
        witnessed = BrokerClock.read()
        if started.consistent_with(witnessed):
            with immediate(connection, self.lease):
                if self._active_period(connection, endpoint_id) == period:
                    connection.execute(
                        """UPDATE danie_reference_approval
                           SET commit_observed_at_ms = ?, commit_observed_monotonic_ns = ?
                           WHERE approval_id = ? AND commit_observed_at_ms IS NULL""",
                        (witnessed.utc_ms, witnessed.monotonic_ns, approval_id),
                    )
        self._load_memory(connection)
        return admitted

    def prospective_reference(
        self, connection: sqlite3.Connection, endpoint_id: str, *,
        authorization_id: str, source_session_id: str, issue_clock: BrokerClock,
        target_earliest_ms: int, clock: EndpointClockBound,
    ) -> tuple[ApprovedCounter, ...]:
        """Read a prospective reference from one caller-pinned workspace snapshot."""
        self._live()
        if not connection.in_transaction:
            raise DanieRuntimeError("workspace_transaction_required")
        _require_scope(connection, self.principal)
        period = self._active_period(connection, endpoint_id)
        if period is None or period[0] != authorization_id:
            raise DanieRuntimeError("reference_authorization_mismatch")
        return load_prospective_reference(
            connection, workspace_id=self.principal.workspace_id, endpoint_id=endpoint_id,
            credential_revision=period[1].hex(), authorization_id=authorization_id, source_session_id=source_session_id,
            policy_revision=POLICY, issue_clock=issue_clock, target_earliest_ms=target_earliest_ms,
            clock=clock, config=self.memory.config,
        )

    def deliver_pending(self, connection: sqlite3.Connection, now_ms: int) -> list[str]:
        """Ask the in-process adapter about pending notices and record that outcome."""
        self._live()
        self._clock(now_ms)
        if connection.row_factory is not sqlite3.Row:
            connection.row_factory = sqlite3.Row
        pending = connection.execute(
            """SELECT notification_id, lock_screen_text FROM notification_outbox
               WHERE scope_id = ? AND state = 'pending' ORDER BY enqueued_at_ms""",
            (self.principal.workspace_id,),
        ).fetchall()
        states: list[str] = []
        for row in pending:
            outcome = self.adapter.deliver(row["lock_screen_text"])
            view = record_platform_outcome(
                connection,
                notification_id=row["notification_id"],
                attempt_token=f"platform:{row['notification_id']}:{outcome}",
                outcome=outcome,
                now_ms=now_ms,
            )
            states.append(view.state)
        return states

    def list_incidents(self, connection: sqlite3.Connection, *, limit: int, before: str | None) -> dict:
        from .review import page_incident_summaries
        return page_incident_summaries(connection, self.principal.workspace_id, limit, before)

    def _live(self) -> None:
        if self.retired or self.lease is None:
            raise DanieRuntimeError("runtime_retired")

    def _endpoint(self, endpoint_id: str) -> None:
        if not _canonical_uuid(endpoint_id):
            raise DanieRuntimeError("invalid_endpoint")

    def _clock(self, now_ms: int) -> None:
        if type(now_ms) is not int or not 0 <= now_ms <= MAX_TIMESTAMP_MS:
            raise DanieRuntimeError("invalid_clock")

    def _peer_active(self, connection: sqlite3.Connection, endpoint_id: str) -> bool:
        row = connection.execute(
            """SELECT 1 FROM endpoint_peers
               WHERE organization_id = ? AND endpoint_id = ? AND revoked_at_ms IS NULL""",
            (self.principal.organization_id, endpoint_id),
        ).fetchone()
        return row is not None

    def _grant(self, connection: sqlite3.Connection, endpoint_id: str) -> tuple[int, int, str]:
        row = connection.execute(
            """SELECT host_authorized, endpoint_authorized, state FROM danie_monitoring_session
               WHERE workspace_id = ? AND endpoint_id = ? AND runtime_generation = ?""",
            (self.principal.workspace_id, endpoint_id, self.generation),
        ).fetchone()
        if row is None:
            return 0, 0, "enrolled_not_authorized"
        return int(row[0]), int(row[1]), row[2]

    def _resolve(
        self, host: int, endpoint_flag: int, permission: str, source: str, reference_samples: int,
    ) -> str:
        if permission == "denied":
            return "permission_revoked"
        if source == "unavailable" or permission == "unavailable":
            return "source_unavailable"
        if not host or not endpoint_flag:
            return "authorization_pending" if host or endpoint_flag else "enrolled_not_authorized"
        if permission != "granted" or source not in {"available", "counter_only"}:
            return "authorized"
        if reference_samples < self.memory.config.min_reference:
            return "warming"
        return "monitoring"

    def _sample_count(self, connection, endpoint_id: str, fingerprint: bytes) -> int:
        return reference_sample_count(connection, self.principal.workspace_id, endpoint_id, fingerprint.hex(), POLICY)

    def _write_grant(
        self, connection, endpoint_id, state, host, endpoint_flag, permission, source, identity_valid, now_ms,
    ) -> None:
        connection.execute(
            """INSERT INTO danie_monitoring_session (
                   workspace_id, endpoint_id, runtime_generation, state, host_authorized, endpoint_authorized,
                   os_permission, source_state, identity_valid, policy_revision, updated_at_ms
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (workspace_id, endpoint_id, runtime_generation) DO UPDATE SET
                   state = excluded.state,
                   host_authorized = excluded.host_authorized,
                   endpoint_authorized = excluded.endpoint_authorized,
                   os_permission = excluded.os_permission,
                   source_state = excluded.source_state,
                   identity_valid = excluded.identity_valid,
                   updated_at_ms = excluded.updated_at_ms""",
            (
                self.principal.workspace_id, endpoint_id, self.generation, state, host, endpoint_flag,
                permission, source, identity_valid, POLICY, now_ms,
            ),
        )
        if state in _COLLECTING:
            self._prepare_endpoint(connection, endpoint_id)
        sync_period(
            connection, self.principal, endpoint_id, self.generation, self.lease.generation,
            POLICY, state in _COLLECTING, now_ms,
        )

    def _update_reference_state(self, connection: sqlite3.Connection, endpoint_id: str, fingerprint: bytes) -> None:
        samples = self._sample_count(connection, endpoint_id, fingerprint)
        state = "warming" if samples < self.memory.config.min_reference else "monitoring"
        connection.execute(
            """UPDATE danie_monitoring_session SET state = ?
               WHERE workspace_id = ? AND endpoint_id = ? AND runtime_generation = ?""",
            (state, self.principal.workspace_id, endpoint_id, self.generation),
        )

    def _public_status(self, state, host, endpoint_flag, permission, source, identity_valid) -> dict[str, object]:
        return {
            "state": state,
            "runtime_generation": self.generation,
            "host_authorized": bool(host),
            "endpoint_authorized": bool(endpoint_flag),
            "os_permission": permission,
            "source_state": source,
            "identity_valid": bool(identity_valid),
            "collecting": state in _COLLECTING and not self.retired,
            "authorization_id": None,
            "reference_samples": 0,
            "calibration_claim": "lab_only",
            "confirmed_attack": False,
        }

    def _prepare_endpoint(self, connection: sqlite3.Connection, endpoint_id: str) -> None:
        persist_enrolled_endpoint(connection, self.lease, endpoint_id)
        persist_policy(
            connection, self.lease, endpoint_id=endpoint_id, revision=POLICY,
            storage_permitted=True, export_permitted=False, delete_permitted=True, retention_days=30,
        )
        require_active_policy(
            connection, self.principal.workspace_id, endpoint_id, POLICY, permission="storage",
        )

    def _fixture(self, report, replay: bytes, source_session_id: str, now_ms: int) -> CounterIntervalFixture:
        return CounterIntervalFixture(
            workspace_id=self.principal.workspace_id,
            endpoint_id=report.endpoint_id,
            fingerprint=report.fingerprint,
            sequence=report.seq,
            start_ms=report.start_ms,
            end_ms=report.end_ms,
            rx_packets=str(report.rx_packets),
            tx_packets=str(report.tx_packets),
            rx_bytes=str(report.rx_bytes),
            tx_bytes=str(report.tx_bytes),
            replay_digest=replay,
            policy_revision=POLICY,
            available_at_ms=now_ms,
            source_session_id=source_session_id,
        )

    def _read_decision(self, connection, endpoint_id: str, credential: str, sequence: int) -> dict[str, object] | None:
        row = connection.execute(
            """SELECT decision_id, evidence_id, status, score_milli, notification, incident_id, canonical_json
               FROM danie_ecrnd_decision
               WHERE workspace_id = ? AND endpoint_id = ? AND credential_revision = ? AND sequence = ?""",
            (self.principal.workspace_id, endpoint_id, credential, sequence),
        ).fetchone()
        if row is None:
            return None
        return {
            "decision_id": row[0],
            "evidence_id": row[1],
            "sequence": sequence,
            "status": row[2],
            "score": None if row[3] is None else row[3] / 1000,
            "notification": row[4],
            "incident_id": row[5],
            "calibration_claim": "lab_only",
            "confirmed_attack": False,
            "canonical_json": row[6],
        }

    def _persist_decision(self, connection, observation, decision, updated: PolicyCursor) -> dict[str, object]:
        score = decision.score
        milli = None if score is None else int(round(score * 1000))
        if milli is not None and not 0 <= milli <= 1000:
            raise DanieRuntimeError("invalid_score")
        body = {
            "schema": "danie-ecrnd-decision-v1",
            "calibration_claim": "lab_only",
            "confirmed_attack": False,
            "status": decision.status,
            "score": None if score is None else format(score, ".6f"),
            "notification": decision.notification,
            "evidence_id": observation.evidence_id,
            "sequence": observation.sequence,
            "model_digest": decision.model_digest,
            "profile": "D",
        }
        payload = canonical_json(body)
        decision_id = digest_hex({
            "evidence_id": observation.evidence_id,
            "endpoint_id": observation.endpoint_id,
            "sequence": observation.sequence,
            "workspace_id": self.principal.workspace_id,
        })
        recent = json.dumps(list(updated.recent_above), separators=(",", ":"))
        connection.execute(
            """INSERT INTO danie_ecrnd_decision (
                   decision_id, workspace_id, endpoint_id, evidence_id, credential_revision, sequence,
                   status, score_milli, notification, incident_id, model_digest, policy_revision, canonical_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)""",
            (
                decision_id, self.principal.workspace_id, observation.endpoint_id, observation.evidence_id,
                observation.credential_revision, observation.sequence, decision.status, milli,
                decision.notification, decision.model_digest, FIXTURE_POLICY_NAME, payload,
            ),
        )
        connection.execute(
            """INSERT INTO danie_ecrnd_cursor (
                   workspace_id, endpoint_id, credential_revision, scope_revision, recent_json, incident_open
               ) VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (workspace_id, endpoint_id, credential_revision, scope_revision) DO UPDATE SET
                   recent_json = excluded.recent_json, incident_open = excluded.incident_open""",
            (
                self.principal.workspace_id, observation.endpoint_id, observation.credential_revision,
                observation.scope_revision, recent, int(updated.incident_open),
            ),
        )
        return {
            "decision_id": decision_id,
            "evidence_id": observation.evidence_id,
            "sequence": observation.sequence,
            "status": decision.status,
            "score": None if score is None else milli / 1000,
            "notification": decision.notification,
            "incident_id": None,
            "calibration_claim": "lab_only",
            "confirmed_attack": False,
            "canonical_json": payload,
        }

    def _open_incident(self, connection, observation, decision, now_ms: int) -> str:
        incident_id = str(uuid5(INCIDENT_NAMESPACE, f"counter-opening:{observation.evidence_id}"))
        contributions = ()
        if decision.contributions is not None:
            contributions = tuple((item.feature, float(item.contribution)) for item in decision.contributions)
        record = Decision(
            kind="security_anomaly",
            reason="lab_k_of_n",
            scope_id=self.principal.workspace_id,
            device_id=observation.endpoint_id,
            session_id=self.session_id,
            scope_epoch=self.generation,
            window_seq=observation.sequence,
            observed_at_ms=observation.interval_end_ms,
            score=None if decision.score is None else format(decision.score, ".6f"),
            policy_revision=FIXTURE_POLICY_NAME,
            model_profile=PROFILE,
            calibration_claim="lab_only",
            threshold_tau=FIXTURE_ALERT_TEXT,
            threshold_clear=FIXTURE_CLEAR_TEXT,
            evidence_ref=observation.evidence_id,
            source_kind="endpoint_counter",
            coverage="complete",
            contributions=contributions,
            baseline_label="device-median",
            reference_count=decision.reference_sample_count or 0,
            persistence=decision.persistence_above,
            opens_incident=True,
            incident_id=incident_id,
            incident_action="open",
            severity="elevated",
            severity_rationale="Laboratory robust deviation. Not a confirmed attack.",
            security_anomaly=True,
            verified_indicator=False,
            would_alert=True,
            stale=False,
        )
        if connection.row_factory is not sqlite3.Row:
            connection.row_factory = sqlite3.Row
        persist_alert_decision(
            connection, record, NotificationPermit(permission="granted"), now_ms=now_ms,
            credential_revision=observation.credential_revision,
        )
        return incident_id

    def _attach_incident(self, connection, decision_id: str, incident_id: str) -> None:
        connection.execute(
            "UPDATE danie_ecrnd_decision SET incident_id = ? WHERE decision_id = ? AND incident_id IS NULL",
            (incident_id, decision_id))

    def _load_memory(self, connection: sqlite3.Connection) -> None:
        self.memory = load_reference(connection, self.principal.workspace_id, self.memory.config)

    def _cursor(self, connection: sqlite3.Connection, observation, model_digest: str, authorization_id: str) -> tuple[PolicyCursor, str | None]:
        row = connection.execute(
            """SELECT recent_json, incident_open FROM danie_ecrnd_cursor
               WHERE workspace_id = ? AND endpoint_id = ? AND credential_revision = ? AND scope_revision = ?""",
            (
                self.principal.workspace_id, observation.endpoint_id, observation.credential_revision,
                observation.scope_revision,
            ),
        ).fetchone()
        if row is None:
            return PolicyCursor(), None
        predecessor = connection.execute(
            """SELECT d.decision_id FROM danie_ecrnd_decision AS d
               JOIN danie_authorized_counter AS c USING (evidence_id)
               JOIN danie_evidence AS e ON e.commit_evidence_id = d.evidence_id
               WHERE d.workspace_id = ? AND d.endpoint_id = ? AND d.credential_revision = ?
                 AND d.sequence = ? AND d.model_digest = ? AND c.authorization_id = ? AND e.interval_end_ms = ?""",
            (self.principal.workspace_id, observation.endpoint_id, observation.credential_revision,
             observation.sequence - 1, model_digest, authorization_id, observation.interval_start_ms),
        ).fetchone()
        if predecessor is None:
            return PolicyCursor((), bool(row[1])), None
        recent = json.loads(row[0])
        if type(recent) is not list or any(type(item) is not bool for item in recent):
            raise DanieRuntimeError("invalid_cursor")
        return PolicyCursor(tuple(recent), bool(row[1])), predecessor[0]


def pairing_contract() -> dict[str, object]:
    """Typed pairing status. The QR secret is not part of this document."""
    return {
        "invitation_file": "drishti-pair-v1",
        "qr_codec": "danie-qr-v1",
        "qr_grants_capture": False,
        "short_code": "spake2_native",
        "short_code_is_credential": False,
        "short_code_grants_capture": False,
        "manual_code": "long_hex_only",
    }
