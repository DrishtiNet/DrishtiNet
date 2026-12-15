"""
[INPUT]: Explicit host and endpoint approval events. No scores, packets, or OS controls.
[OUTPUT]: Monitoring phase, session id, and whether a window may be collected.
[POS]: Post-consent orchestration for advisory alerts. It never starts collection from one approval.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from uuid import uuid4

POLICY_REVISION = "fixture-k2of3-v1"
NATIVE_C05_EVIDENCE_AVAILABLE = False
NATIVE_F05_EVIDENCE_AVAILABLE = False
DN_A06_STATUS = "BLOCKED"
DN_A06_REASON = (
    "Native end-to-end notification click-through is blocked because native C05 evidence is not available."
)

PHASES = (
    "enrolled_not_monitoring",
    "monitoring",
    "paused",
    "unavailable",
    "revoked",
    "retired",
)
EVENTS = (
    "approve_host",
    "approve_endpoint",
    "deny_host",
    "deny_endpoint",
    "cancel",
    "pause",
    "resume",
    "revoke",
    "retire",
    "unavailable",
    "boot",
)
_STOP_PHASES = frozenset({"paused", "unavailable", "revoked", "retired"})
_MAX_SEQ = 1_000_000

# Legal cells only. Every other phase/event pair is an illegal transition.
_LEGAL: dict[tuple[str, str], str] = {
    ("enrolled_not_monitoring", "approve_host"): "grant",
    ("enrolled_not_monitoring", "approve_endpoint"): "grant",
    ("enrolled_not_monitoring", "deny_host"): "deny_idle",
    ("enrolled_not_monitoring", "deny_endpoint"): "deny_idle",
    ("enrolled_not_monitoring", "cancel"): "cancel_idle",
    ("enrolled_not_monitoring", "revoke"): "stop_revoked",
    ("enrolled_not_monitoring", "retire"): "stop_retired",
    ("enrolled_not_monitoring", "boot"): "boot_reset",
    ("monitoring", "approve_host"): "idempotent_grant",
    ("monitoring", "approve_endpoint"): "idempotent_grant",
    ("monitoring", "deny_host"): "deny_active",
    ("monitoring", "deny_endpoint"): "deny_active",
    ("monitoring", "cancel"): "cancel_active",
    ("monitoring", "pause"): "stop_paused",
    ("monitoring", "unavailable"): "stop_unavailable",
    ("monitoring", "revoke"): "stop_revoked",
    ("monitoring", "retire"): "stop_retired",
    ("monitoring", "boot"): "boot_reset",
    ("paused", "approve_host"): "idempotent_grant",
    ("paused", "approve_endpoint"): "idempotent_grant",
    ("paused", "deny_host"): "deny_active",
    ("paused", "deny_endpoint"): "deny_active",
    ("paused", "cancel"): "cancel_active",
    ("paused", "resume"): "resume_grant",
    ("paused", "revoke"): "stop_revoked",
    ("paused", "retire"): "stop_retired",
    ("paused", "boot"): "boot_reset",
    ("unavailable", "approve_host"): "idempotent_grant",
    ("unavailable", "approve_endpoint"): "idempotent_grant",
    ("unavailable", "deny_host"): "deny_active",
    ("unavailable", "deny_endpoint"): "deny_active",
    ("unavailable", "cancel"): "cancel_active",
    ("unavailable", "resume"): "resume_grant",
    ("unavailable", "revoke"): "stop_revoked",
    ("unavailable", "retire"): "stop_retired",
    ("unavailable", "boot"): "boot_reset",
    ("revoked", "retire"): "stop_retired",
    ("revoked", "boot"): "boot_terminal",
    ("retired", "boot"): "boot_terminal",
}


def _build_transitions() -> dict[tuple[str, str], str]:
    unknown = set(_LEGAL).difference((phase, event) for phase in PHASES for event in EVENTS)
    if unknown or any(action == "illegal" for action in _LEGAL.values()):
        raise RuntimeError("orchestration transition table is inconsistent")
    table = {(phase, event): "illegal" for phase in PHASES for event in EVENTS}
    table.update(_LEGAL)
    return table


TRANSITIONS = _build_transitions()


class OrchestrationError(Exception):
    """A refused orchestration event. The code is safe to show in a fixture log."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ScoreDisposition:
    accepted: bool
    stale: bool
    reason: str


@dataclass(frozen=True, slots=True)
class OrchestrationSnapshot:
    phase: str
    host_approval: str
    endpoint_approval: str
    session_id: str | None
    closed_session_id: str | None
    intake_open: bool
    last_admitted_seq: int | None
    stale_after_seq: int | None
    admitted_seqs: tuple[int, ...]
    stale_seqs: tuple[int, ...]
    policy_revision: str
    epoch: int
    native_c05: str = "not_available"
    control_actions: tuple[str, ...] = ()


class MonitoringOrchestrator:
    """Enrolled device consent. Collection starts only after host and endpoint approval."""

    def __init__(self, session_ids: Callable[[], str] | None = None) -> None:
        self._session_ids = session_ids or (lambda: str(uuid4()))
        self.phase = "enrolled_not_monitoring"
        self.host_approval = "absent"
        self.endpoint_approval = "absent"
        self.session_id: str | None = None
        self.closed_session_id: str | None = None
        self.intake_open = False
        self.last_admitted_seq: int | None = None
        self.stale_after_seq: int | None = None
        self.admitted_seqs: set[int] = set()
        self.stale_seqs: set[int] = set()
        self.policy_revision = POLICY_REVISION
        self.epoch = 1
        self.control_actions: tuple[str, ...] = ()

    @property
    def collection_allowed(self) -> bool:
        return (
            self.phase == "monitoring"
            and self.intake_open
            and self.host_approval == "granted"
            and self.endpoint_approval == "granted"
            and self.session_id is not None
        )

    def native_prerequisite(self) -> dict[str, str]:
        """Report missing native evidence. This does not fabricate a C05 or F05 record."""
        return {"c05": "not_available", "f05": "not_available", "dn_a06": DN_A06_STATUS}

    def apply(self, event: str) -> None:
        if event not in EVENTS or self.phase not in PHASES:
            raise OrchestrationError("unknown_event")
        action = TRANSITIONS[(self.phase, event)]
        if action == "illegal":
            raise OrchestrationError("illegal_transition")
        handler = getattr(self, f"_on_{action}")
        handler(event)
        if self.control_actions:
            raise OrchestrationError("advisory_only")

    def consider(self, seq: int) -> ScoreDisposition:
        """Admit one window sequence number. Approval is not requested again per window."""
        if type(seq) is not int or seq < 0 or seq > _MAX_SEQ:
            raise OrchestrationError("invalid_seq")
        if seq in self.admitted_seqs:
            return ScoreDisposition(False, False, "duplicate")
        if seq in self.stale_seqs:
            return ScoreDisposition(False, True, "stale")
        if self.collection_allowed:
            if self.stale_after_seq is not None and seq <= self.stale_after_seq:
                self.stale_seqs.add(seq)
                return ScoreDisposition(False, True, "stale")
            self.admitted_seqs.add(seq)
            self.last_admitted_seq = seq
            return ScoreDisposition(True, False, "collected")
        if self.phase in _STOP_PHASES:
            self.stale_seqs.add(seq)
            self._mark_stopped()
            return ScoreDisposition(False, True, "stale")
        return ScoreDisposition(False, False, "not_collecting")

    def snapshot(self) -> OrchestrationSnapshot:
        return OrchestrationSnapshot(
            phase=self.phase,
            host_approval=self.host_approval,
            endpoint_approval=self.endpoint_approval,
            session_id=self.session_id,
            closed_session_id=self.closed_session_id,
            intake_open=self.intake_open,
            last_admitted_seq=self.last_admitted_seq,
            stale_after_seq=self.stale_after_seq,
            admitted_seqs=tuple(sorted(self.admitted_seqs)),
            stale_seqs=tuple(sorted(self.stale_seqs)),
            policy_revision=self.policy_revision,
            epoch=self.epoch,
        )

    @classmethod
    def from_snapshot(
        cls,
        snapshot: OrchestrationSnapshot,
        *,
        boot: bool,
        session_ids: Callable[[], str] | None = None,
    ) -> MonitoringOrchestrator:
        if type(snapshot) is not OrchestrationSnapshot:
            raise OrchestrationError("invalid_snapshot")
        if snapshot.native_c05 != "not_available" or snapshot.control_actions:
            raise OrchestrationError("advisory_only" if snapshot.control_actions else "native_c05_not_available")
        if snapshot.phase not in PHASES:
            raise OrchestrationError("invalid_snapshot")
        machine = cls(session_ids=session_ids)
        machine._copy(snapshot)
        if boot:
            machine.apply("boot")
            return machine
        if machine.phase == "monitoring" and not machine.collection_allowed:
            machine.phase = "enrolled_not_monitoring"
            machine.intake_open = False
            machine.closed_session_id = machine.session_id or machine.closed_session_id
            machine.session_id = None
        return machine

    def _copy(self, snapshot: OrchestrationSnapshot) -> None:
        self.phase = snapshot.phase
        self.host_approval = snapshot.host_approval
        self.endpoint_approval = snapshot.endpoint_approval
        self.session_id = snapshot.session_id
        self.closed_session_id = snapshot.closed_session_id
        self.intake_open = snapshot.intake_open
        self.last_admitted_seq = snapshot.last_admitted_seq
        self.stale_after_seq = snapshot.stale_after_seq
        self.admitted_seqs = set(snapshot.admitted_seqs)
        self.stale_seqs = set(snapshot.stale_seqs)
        self.policy_revision = snapshot.policy_revision
        self.epoch = snapshot.epoch
        self.control_actions = ()

    def _maybe_start(self) -> None:
        if self.phase != "enrolled_not_monitoring":
            return
        if self.host_approval != "granted" or self.endpoint_approval != "granted":
            return
        session_id = self._session_ids()
        if type(session_id) is not str or not session_id:
            raise OrchestrationError("invalid_session")
        self.session_id = session_id
        self.phase = "monitoring"
        self.intake_open = True

    def _mark_stopped(self) -> None:
        if self.stale_after_seq is None:
            self.stale_after_seq = -1 if self.last_admitted_seq is None else self.last_admitted_seq

    def _close_session(self) -> None:
        self.closed_session_id = self.session_id or self.closed_session_id
        self.session_id = None
        self.intake_open = False

    def _on_grant(self, event: str) -> None:
        if event == "approve_host":
            self.host_approval = "granted"
        elif event == "approve_endpoint":
            self.endpoint_approval = "granted"
        else:
            raise OrchestrationError("illegal_transition")
        self._maybe_start()

    def _on_idempotent_grant(self, event: str) -> None:
        if event == "approve_host":
            self.host_approval = "granted"
        elif event == "approve_endpoint":
            self.endpoint_approval = "granted"
        else:
            raise OrchestrationError("illegal_transition")

    def _on_deny_idle(self, event: str) -> None:
        if event == "deny_host":
            self.host_approval = "denied"
        elif event == "deny_endpoint":
            self.endpoint_approval = "denied"
        else:
            raise OrchestrationError("illegal_transition")
        self.phase = "enrolled_not_monitoring"
        self._close_session()

    def _on_cancel_idle(self, event: str) -> None:
        del event
        self.host_approval = "absent"
        self.endpoint_approval = "absent"
        self.phase = "enrolled_not_monitoring"
        self._close_session()

    def _on_deny_active(self, event: str) -> None:
        if event == "deny_host":
            self.host_approval = "denied"
        elif event == "deny_endpoint":
            self.endpoint_approval = "denied"
        else:
            raise OrchestrationError("illegal_transition")
        self.phase = "enrolled_not_monitoring"
        self._close_session()

    def _on_cancel_active(self, event: str) -> None:
        del event
        self.host_approval = "absent"
        self.endpoint_approval = "absent"
        self.phase = "enrolled_not_monitoring"
        self._close_session()

    def _on_stop_paused(self, event: str) -> None:
        del event
        self._mark_stopped()
        self.phase = "paused"
        self.intake_open = False

    def _on_stop_unavailable(self, event: str) -> None:
        del event
        self._mark_stopped()
        self.phase = "unavailable"
        self.intake_open = False

    def _on_stop_revoked(self, event: str) -> None:
        del event
        self._mark_stopped()
        self.phase = "revoked"
        self.host_approval = "denied"
        self.endpoint_approval = "denied"
        self._close_session()
        self.epoch += 1

    def _on_stop_retired(self, event: str) -> None:
        del event
        self._mark_stopped()
        self.phase = "retired"
        self.host_approval = "denied"
        self.endpoint_approval = "denied"
        self._close_session()
        self.epoch += 1

    def _on_resume_grant(self, event: str) -> None:
        del event
        if self.host_approval != "granted" or self.endpoint_approval != "granted" or not self.session_id:
            raise OrchestrationError("grant_required")
        self.phase = "monitoring"
        self.intake_open = True

    def _on_boot_reset(self, event: str) -> None:
        del event
        if self.last_admitted_seq is not None and self.stale_after_seq is None:
            self.stale_after_seq = self.last_admitted_seq
        self.phase = "enrolled_not_monitoring"
        self.host_approval = "absent"
        self.endpoint_approval = "absent"
        self._close_session()

    def _on_boot_terminal(self, event: str) -> None:
        del event
        self.intake_open = False
        self.session_id = None
