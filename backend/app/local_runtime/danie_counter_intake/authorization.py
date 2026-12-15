"""
[INPUT]: Takes an explicit host approval, the caller's clock, and a v1 counter frame.
[OUTPUT]: Returns the verifier's report or a fixed refusal code. Listener retirement sticks.
[POS]: Pure post-enrollment gate in front of endpoint_counter_contract.verify. Enrollment is not access.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from ..endpoint_counter_contract import (
    MAX_ENDPOINT_COUNTER_REPORT_BYTES,
    EndpointCounterChallenge,
    EndpointCounterReport,
    InvalidEndpointCounterReport,
    verify_endpoint_counter_report,
)
from ..identity import LocalPrincipal

_MAX_TIMESTAMP_MS = (1 << 53) - 1
_SIDECAR_MARKERS = ("sidecar", "broker", "token")


class IntakeDenied(ValueError):
    """The session refused a counter frame before it could be stored."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class EnrollmentRecord:
    """Identity established by enrollment. This record cannot submit counters."""

    endpoint_id: str
    key_fingerprint: bytes

    def lan_binding(self) -> dict[str, str]:
        return {
            "endpoint_id": self.endpoint_id,
            "key_fingerprint": self.key_fingerprint.hex(),
        }


@dataclass(frozen=True, slots=True)
class HostApproval:
    """Explicit approval for one counter session. A sidecar token is not a field."""

    principal: LocalPrincipal
    endpoint_id: str
    public_key_der: bytes
    key_fingerprint: bytes
    challenge: EndpointCounterChallenge
    generation: int
    pin: bytes
    pin_expires_at_ms: int
    deadline_ms: int
    approved_address: str
    explicit_approval: bool = False

    def __post_init__(self) -> None:
        if type(self.approved_address) is not str or not self.approved_address:
            raise IntakeDenied("unapproved_address")
        lowered = self.approved_address.casefold()
        if any(marker in lowered for marker in _SIDECAR_MARKERS):
            raise IntakeDenied("sidecar_material")


class CounterIntakeSession:
    """One approved counter session.

    The caller supplies UTC Unix milliseconds. This object does not open a socket.
    `retire_generation` is the listener-close transition: later submit fails.
    Signature checks are delegated to `verify_endpoint_counter_report`.
    """

    def __init__(self, approval: HostApproval) -> None:
        if type(approval) is not HostApproval:
            raise IntakeDenied("unauthorized")
        _require_bound_approval(approval)
        self._approval = approval
        self._retired = False
        self._revoked = False
        self._last_sequence = 0

    @property
    def listener_open(self) -> bool:
        return not self._retired

    @property
    def revoked(self) -> bool:
        return self._revoked

    def lan_binding(self) -> dict[str, str | int]:
        """Address, endpoint, generation, and key fingerprint. No sidecar material."""
        approval = self._approval
        return {
            "approved_address": approval.approved_address,
            "endpoint_id": approval.endpoint_id,
            "generation": approval.generation,
            "key_fingerprint": approval.key_fingerprint.hex(),
        }

    def revoke(self) -> None:
        self._revoked = True

    def retire_generation(self) -> None:
        """Close the listener for this generation. The transition survives later submit."""
        self._retired = True

    def check_admission(
        self,
        *,
        now_ms: int,
        generation: int,
        workspace_id: str,
        pin: bytes,
        key_fingerprint: bytes,
        source_address: str,
    ) -> None:
        """Refuse the session before a collector reads counters."""
        if self._retired:
            raise IntakeDenied("listener_closed")
        if self._approval.explicit_approval is not True:
            raise IntakeDenied("unauthorized")
        if type(workspace_id) is not str or workspace_id != self._approval.principal.workspace_id:
            raise IntakeDenied("foreign_workspace")
        if type(source_address) is not str or source_address != self._approval.approved_address:
            raise IntakeDenied("unapproved_address")
        if self._revoked:
            raise IntakeDenied("revoked")
        if type(generation) is not int or generation != self._approval.generation:
            raise IntakeDenied("stale_generation")
        clock = _clock(now_ms)
        if clock >= self._approval.pin_expires_at_ms:
            raise IntakeDenied("expired_pin")
        _exact_bytes(pin, self._approval.pin, "pin_mismatch")
        _exact_bytes(key_fingerprint, self._approval.key_fingerprint, "wrong_key_fingerprint")
        if clock >= self._approval.deadline_ms:
            raise IntakeDenied("deadline_exceeded")
        challenge = self._approval.challenge
        if not challenge.issued_at_ms <= clock < challenge.expires_at_ms:
            raise IntakeDenied("expired_challenge")

    def submit(
        self,
        raw: bytes,
        *,
        now_ms: int,
        generation: int,
        workspace_id: str,
        pin: bytes,
        key_fingerprint: bytes,
        source_address: str,
    ) -> EndpointCounterReport:
        """Admit one frame. The returned object is the verifier's report."""
        self.check_admission(
            now_ms=now_ms,
            generation=generation,
            workspace_id=workspace_id,
            pin=pin,
            key_fingerprint=key_fingerprint,
            source_address=source_address,
        )
        if type(raw) is not bytes:
            raise IntakeDenied("malformed_frame")
        if len(raw) > MAX_ENDPOINT_COUNTER_REPORT_BYTES:
            raise IntakeDenied("oversized_frame")
        approval = self._approval
        try:
            report = verify_endpoint_counter_report(
                raw,
                principal=approval.principal,
                endpoint_id=approval.endpoint_id,
                public_key_der=approval.public_key_der,
                challenge=approval.challenge,
                now_ms=now_ms,
                last_sequence=self._last_sequence,
            )
        except InvalidEndpointCounterReport as exc:
            raise IntakeDenied(str(exc)) from None
        self._last_sequence = report.sequence
        return report


class CounterListener:
    """Binds one session. Close retires that session's generation."""

    def __init__(self, session: CounterIntakeSession) -> None:
        if type(session) is not CounterIntakeSession:
            raise IntakeDenied("unauthorized")
        self._session = session

    def close(self) -> None:
        self._session.retire_generation()

    def receive(
        self,
        raw: bytes,
        *,
        now_ms: int,
        generation: int,
        workspace_id: str,
        pin: bytes,
        key_fingerprint: bytes,
        source_address: str,
    ) -> EndpointCounterReport:
        return self._session.submit(
            raw,
            now_ms=now_ms,
            generation=generation,
            workspace_id=workspace_id,
            pin=pin,
            key_fingerprint=key_fingerprint,
            source_address=source_address,
        )


def _require_bound_approval(approval: HostApproval) -> None:
    if type(approval.principal) is not LocalPrincipal:
        raise IntakeDenied("foreign_workspace")
    if type(approval.explicit_approval) is not bool:
        raise IntakeDenied("unauthorized")
    if (
        type(approval.public_key_der) is not bytes
        or type(approval.key_fingerprint) is not bytes
        or len(approval.key_fingerprint) != 32
        or hashlib.sha256(approval.public_key_der).digest() != approval.key_fingerprint
    ):
        raise IntakeDenied("wrong_key_fingerprint")
    challenge = approval.challenge
    if type(challenge) is not EndpointCounterChallenge:
        raise IntakeDenied("expired_challenge")
    if challenge.principal != approval.principal or challenge.endpoint_id != approval.endpoint_id:
        raise IntakeDenied("foreign_workspace")
    if challenge.key_fingerprint != approval.key_fingerprint:
        raise IntakeDenied("wrong_key_fingerprint")
    if type(approval.generation) is not int or approval.generation < 0:
        raise IntakeDenied("stale_generation")
    if type(approval.pin) is not bytes or not approval.pin:
        raise IntakeDenied("pin_mismatch")
    if type(approval.pin_expires_at_ms) is not int or type(approval.deadline_ms) is not int:
        raise IntakeDenied("invalid_approval")
    if type(approval.endpoint_id) is not str:
        raise IntakeDenied("foreign_workspace")


def _clock(now_ms: object) -> int:
    if type(now_ms) is not int or not 0 <= now_ms <= _MAX_TIMESTAMP_MS:
        raise IntakeDenied("invalid_server_time")
    return now_ms


def _exact_bytes(presented: object, expected: bytes, code: str) -> None:
    if type(presented) is not bytes or len(presented) != len(expected) or not hmac.compare_digest(presented, expected):
        raise IntakeDenied(code)
