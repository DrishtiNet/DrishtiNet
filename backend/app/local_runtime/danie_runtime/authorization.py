"""
[INPUT]: The leased workspace principal, credential registry and trusted monitoring events.
[OUTPUT]: Active counter authorization periods and bounded signing challenge rollover.
[POS]: Preserves approval and retirement history beside the mutable monitoring status.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from secrets import token_bytes
from threading import Lock
from uuid import uuid4

from ..endpoint_counter_contract import EndpointCounterChallenge
from .errors import DanieRuntimeError

_CHALLENGE_LIFETIME_MS = 60_000
_MAX_COUNTER_SESSIONS = 256
COUNTER_CLOCK_PROOF_LIFETIME_MS = 500


@dataclass(frozen=True, slots=True)
class BoundCounterChallenge:
    """Server-side state for one counter session. Keep this context on the broker."""

    authorization_id: str
    source_session_id: str
    challenge: EndpointCounterChallenge
    lease_id: str | None = None
    protocol_version: int = 1


class CounterChallenges:
    """One current challenge and one still-valid predecessor per active authorization."""

    def __init__(self):
        self._lock = Lock()
        self._by_period: dict[str, BoundCounterChallenge] = {}
        self._previous: dict[str, BoundCounterChallenge] = {}

    def issue(self, principal, endpoint_id, fingerprint, authorization_id, now_ms, *,
              lease_id=None, lease_expiry=None, with_clock=False, protocol_version=1):
        with self._lock:
            self._by_period, self._previous = (
                {
                    key: context for key, context in challenges.items()
                    if context.challenge.expires_at_ms > now_ms
                    and (context.challenge.endpoint_id != endpoint_id or key == authorization_id)
                }
                for challenges in (self._by_period, self._previous)
            )
            current = self._by_period.get(authorization_id)
            if current is not None and current.protocol_version != protocol_version:
                raise DanieRuntimeError("counter_protocol_mismatch")
            if current is not None and current.lease_id == lease_id:
                expiry = current.challenge.expires_at_ms
                if (not with_clock or expiry - now_ms > COUNTER_CLOCK_PROOF_LIFETIME_MS
                        or (lease_expiry is not None and lease_expiry <= expiry)):
                    return current
                self._previous[authorization_id] = current
            else:
                self._previous.pop(authorization_id, None)
            if current is None and len(self._by_period) >= _MAX_COUNTER_SESSIONS:
                return None
            context = counter_challenge(principal, endpoint_id, fingerprint, authorization_id, now_ms,
                                        lease_id=lease_id, lease_expiry=lease_expiry, protocol_version=protocol_version)
            self._by_period[authorization_id] = context
            return context

    def get(self, source_session_id: str, now_ms: int) -> BoundCounterChallenge | None:
        with self._lock:
            return next((
                context for challenges in (self._by_period, self._previous) for context in challenges.values()
                if context.source_session_id == source_session_id
                and context.challenge.issued_at_ms <= now_ms < context.challenge.expires_at_ms
            ), None)

    def retire_expired(self, authorization_id: str, source_session_id: str, now_ms: int) -> bool:
        """Fence an expired signing session before a negative durable receipt permits resampling."""
        with self._lock:
            for challenges in (self._by_period, self._previous):
                context = challenges.get(authorization_id)
                if context is None or context.source_session_id != source_session_id:
                    continue
                if now_ms < context.challenge.expires_at_ms:
                    return False
                del challenges[authorization_id]
            return True


def counter_challenge(principal, endpoint_id, fingerprint, authorization_id, now_ms, *,
                      lease_id=None, lease_expiry=None, protocol_version=1):
    expires = now_ms + _CHALLENGE_LIFETIME_MS
    if lease_expiry is not None:
        expires = min(expires, lease_expiry)
    return BoundCounterChallenge(
        authorization_id,
        str(uuid4()),
        EndpointCounterChallenge(
            principal, endpoint_id, fingerprint, token_bytes(32), now_ms, expires,
        ),
        lease_id, protocol_version,
    )


def active_counter_period(connection, principal, endpoint_id, generation, writer_generation):
    return connection.execute(
        """SELECT a.authorization_id, a.fingerprint, a.started_at_ms
           FROM danie_authorization_period AS a
           JOIN endpoint_peers AS p USING (organization_id, endpoint_id)
           JOIN danie_monitoring_session AS s USING (workspace_id, endpoint_id, runtime_generation)
           JOIN danie_policy AS d ON d.workspace_id = a.workspace_id AND d.endpoint_id = a.endpoint_id
               AND d.revision = a.policy_revision AND d.storage_permitted = 1 AND d.revoked = 0
           WHERE a.workspace_id = ? AND a.organization_id = ? AND a.endpoint_id = ?
             AND a.runtime_generation = ? AND a.writer_generation = ?
             AND a.retired_at_ms IS NULL AND p.revoked_at_ms IS NULL AND p.fingerprint = a.fingerprint
             AND a.counter_permitted = 1 AND a.storage_permitted = 1
             AND s.host_authorized = 1 AND s.endpoint_authorized = 1
             AND s.os_permission = 'granted' AND s.source_state IN ('counter_only', 'available')
             AND s.state IN ('warming', 'monitoring')""",
        (principal.workspace_id, principal.organization_id, endpoint_id, generation, writer_generation),
    ).fetchone()


def record_approval(connection, workspace_id, endpoint_id, fingerprint, writer_generation, action, now_ms):
    connection.execute(
        """INSERT INTO danie_pending_approval (
               workspace_id, endpoint_id, fingerprint, writer_generation, host_approved_at_ms, endpoint_approved_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT (workspace_id, endpoint_id) DO UPDATE SET
               host_approved_at_ms = COALESCE(danie_pending_approval.host_approved_at_ms, excluded.host_approved_at_ms),
               endpoint_approved_at_ms = COALESCE(danie_pending_approval.endpoint_approved_at_ms,
                                                  excluded.endpoint_approved_at_ms)
           WHERE danie_pending_approval.fingerprint = excluded.fingerprint
             AND danie_pending_approval.writer_generation = excluded.writer_generation""",
        (
            workspace_id, endpoint_id, fingerprint, writer_generation,
            now_ms if action == "authorize_host" else None,
            now_ms if action == "authorize_endpoint" else None,
        ),
    )


def sync_period(
    connection, principal, endpoint_id, generation, writer_generation, policy_revision, collecting, now_ms,
):
    if not collecting:
        connection.execute(
            """UPDATE danie_authorization_period SET retired_at_ms = MAX(started_at_ms, ?)
               WHERE workspace_id = ? AND endpoint_id = ? AND retired_at_ms IS NULL""",
            (now_ms, principal.workspace_id, endpoint_id),
        )
        return
    connection.execute(
        """INSERT INTO danie_authorization_period (
               authorization_id, workspace_id, organization_id, endpoint_id, fingerprint, runtime_generation,
               writer_generation, host_approved_at_ms, endpoint_approved_at_ms, counter_permitted, flow_permitted,
               storage_permitted, policy_revision, started_at_ms
           )
           SELECT ?, a.workspace_id, ?, a.endpoint_id, a.fingerprint, ?, a.writer_generation,
                  a.host_approved_at_ms, a.endpoint_approved_at_ms, 1, 0, 1, ?,
                  MAX(?, a.host_approved_at_ms, a.endpoint_approved_at_ms)
           FROM danie_pending_approval AS a
           WHERE a.workspace_id = ? AND a.endpoint_id = ? AND a.writer_generation = ?
             AND a.host_approved_at_ms IS NOT NULL AND a.endpoint_approved_at_ms IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM danie_authorization_period AS p
                 WHERE p.workspace_id = a.workspace_id AND p.endpoint_id = a.endpoint_id
                   AND p.retired_at_ms IS NULL)""",
        (
            str(uuid4()), principal.organization_id, generation, policy_revision, now_ms,
            principal.workspace_id, endpoint_id, writer_generation,
        ),
    )


def retire_monitoring(connection, workspace_id, now_ms):
    connection.execute(
        """UPDATE danie_authorization_period SET retired_at_ms = MAX(started_at_ms, ?)
           WHERE workspace_id = ? AND retired_at_ms IS NULL""",
        (now_ms, workspace_id),
    )
    connection.execute("DELETE FROM danie_pending_approval WHERE workspace_id = ?", (workspace_id,))
    connection.execute(
        """UPDATE danie_monitoring_session
           SET state = 'runtime_retired', host_authorized = 0, endpoint_authorized = 0,
               os_permission = 'unknown', source_state = 'unknown'
           WHERE workspace_id = ? AND state != 'runtime_retired'""",
        (workspace_id,),
    )
