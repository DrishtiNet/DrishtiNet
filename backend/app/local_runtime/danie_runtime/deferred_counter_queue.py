"""
[INPUT]: A leased workspace transaction, retained authorized counters, and exact D input digests.
[OUTPUT]: Grant-bound counter protocol, bounded pending jobs and exact terminal receipts.
[POS]: Stores deferred D work next to its retained evidence without persisting another counter payload.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import astuple, dataclass
from re import fullmatch
import sqlite3

from ml_engine.adaptive_network.contract import contract_sha256

from ..danie_deferred_counter_schema import DEFERRED_COUNTER_UNAVAILABLE_REASONS
from ..danie_evidence.schema import MAX_SEQUENCE, MAX_TIMESTAMP_MS, WriterLease, _require_lease
from ..endpoint_peer_registry import _require_scope
from ..identity import LocalPrincipal, _canonical_uuid
from .authorization import active_counter_period
from .errors import DanieRuntimeError
from .model_activation import model_pointer
from .monitoring_renewal import Lease

_MAX_PENDING = 32
_MAX_PENDING_PER_ENDPOINT = 8
_MAX_CONSENT_MS = 30 * 60 * 1_000

_BINDING = """
    evidence_id, authorization_id, source_session_id, runtime_generation, writer_generation, lease_id,
    replay_digest, frame_digest, model_digest, model_revision, reference_digest, configuration_digest
"""
_JOB_FIELDS = "endpoint_id, fingerprint, sequence, queued_at_ms, outcome, finished_at_ms, decision_id, unavailable_reason"


@dataclass(frozen=True, slots=True)
class DeferredCounterBinding:
    """Pin the admission grant, exact model lineage, ordered references, and detector config and policy."""

    evidence_id: str
    authorization_id: str
    source_session_id: str
    runtime_generation: int
    writer_generation: int
    lease_id: str | None
    replay_digest: bytes
    frame_digest: bytes
    model_digest: str
    model_revision: int
    reference_digest: str
    configuration_digest: str


@dataclass(frozen=True, slots=True)
class DeferredCounterJob:
    binding: DeferredCounterBinding
    endpoint_id: str
    fingerprint: bytes
    sequence: int
    queued_at_ms: int
    outcome: str
    finished_at_ms: int | None
    decision_id: str | None
    unavailable_reason: str | None


def require_counter_protocol(connection: sqlite3.Connection, authorization_id: str, *, version: int) -> bool:
    """Verify protocol continuity in the caller's active authorization snapshot."""
    if not connection.in_transaction or type(version) is not int or version not in (1, 2):
        raise DanieRuntimeError("invalid_deferred_counter")
    current = connection.execute(
        "SELECT version FROM main.danie_counter_grant_protocol WHERE authorization_id = ?", (authorization_id,),
    ).fetchone()
    if current is not None:
        if current[0] != version:
            raise DanieRuntimeError("counter_protocol_mismatch")
        return True
    if version == 2 and connection.execute(
        "SELECT 1 FROM main.danie_authorized_counter WHERE authorization_id = ? LIMIT 1", (authorization_id,),
    ).fetchone() is not None:
        raise DanieRuntimeError("counter_protocol_mismatch")
    return False


def claim_counter_protocol(connection: sqlite3.Connection, authorization_id: str, *, version: int, sequence: int) -> None:
    """Fence one active grant to its negotiated protocol before committing counter evidence."""
    if not _integer(sequence, 1, MAX_SEQUENCE):
        raise DanieRuntimeError("invalid_deferred_counter")
    if require_counter_protocol(connection, authorization_id, version=version):
        if version == 2:
            connection.execute(
                "UPDATE main.danie_counter_grant_protocol SET first_sequence = ?"
                " WHERE authorization_id = ? AND first_sequence IS NULL",
                (sequence, authorization_id),
            )
        return
    if version != 1:
        raise DanieRuntimeError("deferred_counter_authority_stale")
    connection.execute(
        "INSERT INTO main.danie_counter_grant_protocol (authorization_id, version, first_sequence) VALUES (?, ?, ?)",
        (authorization_id, version, sequence),
    )


def bind_deferred_consent(connection, authorization_id: str, *, expires_at_ms: int, now_ms: int) -> int:
    """Pin the native listener's absolute deadline to the active grant before issuing any v2 challenge."""
    if not _integer(expires_at_ms, now_ms + 1, min(MAX_TIMESTAMP_MS, now_ms + _MAX_CONSENT_MS)):
        raise DanieRuntimeError("invalid_deferred_counter_consent")
    if require_counter_protocol(connection, authorization_id, version=2):
        if deferred_consent_deadline(connection, authorization_id, now_ms=now_ms) != expires_at_ms:
            raise DanieRuntimeError("counter_protocol_mismatch")
    else:
        connection.execute(
            "INSERT INTO main.danie_counter_grant_protocol (authorization_id, version, consent_expires_at_ms)"
            " VALUES (?, 2, ?)", (authorization_id, expires_at_ms),
        )
    return expires_at_ms


def deferred_consent_deadline(connection, authorization_id: str, *, now_ms: int) -> int:
    row = connection.execute(
        "SELECT consent_expires_at_ms FROM main.danie_counter_grant_protocol WHERE authorization_id = ? AND version = 2",
        (authorization_id,),
    ).fetchone()
    if row is None or not now_ms < row[0]:
        raise DanieRuntimeError("deferred_counter_authority_stale")
    return row[0]


def deferred_grant_start(connection: sqlite3.Connection, authorization_id: str) -> int | None:
    row = connection.execute(
        "SELECT first_sequence FROM main.danie_counter_grant_protocol WHERE authorization_id = ? AND version = 2",
        (authorization_id,),
    ).fetchone()
    return None if row is None else row[0]


def persist_deferred_counter(
    connection: sqlite3.Connection, principal: LocalPrincipal, writer_lease: WriterLease,
    binding: DeferredCounterBinding, *, now_ms: int,
) -> DeferredCounterJob:
    """Queue one job in the transaction that stores its counter, or return its exact prior receipt."""
    _require_transaction(connection, principal, writer_lease)
    _validate_binding(binding, now_ms)
    existing = _read_job(connection, principal.workspace_id, binding.evidence_id)
    if existing is not None:
        _require_exact_binding(existing, binding)
        return existing

    row = _retained_counter(connection, principal, binding, now_ms)
    endpoint, fingerprint, sequence, queued_at, start_ms, policy = row
    _require_active_inputs(connection, principal, writer_lease, binding, endpoint, fingerprint, start_ms, policy, now_ms)
    if _decision(connection, principal.workspace_id, endpoint, fingerprint, sequence) is not None:
        raise DanieRuntimeError("deferred_counter_already_decided")
    total, peer = connection.execute(
        """SELECT COUNT(*), COUNT(CASE WHEN endpoint_id = ? THEN 1 END)
           FROM main.danie_deferred_counter_job WHERE workspace_id = ? AND outcome = 'pending'""",
        (endpoint, principal.workspace_id),
    ).fetchone()
    if total >= _MAX_PENDING or peer >= _MAX_PENDING_PER_ENDPOINT:
        raise DanieRuntimeError("counter_admission_timeout")
    values = (*astuple(binding), principal.workspace_id, principal.organization_id, endpoint, fingerprint, sequence, queued_at)
    parameters = ", ".join("?" for _ in values)
    connection.execute(
        f"""INSERT INTO main.danie_deferred_counter_job (
                {_BINDING}, workspace_id, organization_id, endpoint_id, fingerprint, sequence, queued_at_ms
            ) VALUES ({parameters})""",
        values,
    )
    return DeferredCounterJob(binding, endpoint, fingerprint, sequence, queued_at, "pending", None, None, None)


def read_deferred_counter(
    connection: sqlite3.Connection, principal: LocalPrincipal, writer_lease: WriterLease, evidence_id: str,
) -> DeferredCounterJob | None:
    """Read one exact retained receipt from a caller-pinned active workspace snapshot."""
    _require_transaction(connection, principal, writer_lease)
    if not _digest(evidence_id):
        raise DanieRuntimeError("invalid_deferred_counter")
    return _read_job(connection, principal.workspace_id, evidence_id)


def select_deferred_counter(
    connection: sqlite3.Connection, principal: LocalPrincipal, writer_lease: WriterLease,
    *, endpoint_id: str, fingerprint: bytes, authorization_id: str, source_session_id: str,
    sequence: int, frame_digest: bytes,
) -> DeferredCounterJob | None:
    """Read a receipt by the original signed frame within the freshly authenticated peer scope."""
    _require_transaction(connection, principal, writer_lease)
    if not (all(_canonical_uuid(item) for item in (endpoint_id, authorization_id, source_session_id))
            and _integer(sequence, 1, MAX_SEQUENCE) and _bytes32(fingerprint) and _bytes32(frame_digest)):
        raise DanieRuntimeError("invalid_deferred_counter")
    row = connection.execute(
        f"""SELECT {_BINDING}, {_JOB_FIELDS} FROM main.danie_deferred_counter_job
            WHERE workspace_id = ? AND organization_id = ? AND endpoint_id = ? AND fingerprint = ?
              AND authorization_id = ? AND source_session_id = ? AND sequence = ? AND frame_digest = ?""",
        (principal.workspace_id, principal.organization_id, endpoint_id, fingerprint,
         authorization_id, source_session_id, sequence, frame_digest),
    ).fetchone()
    return None if row is None else _job(row)


def pending_deferred_counter_heads(
    connection: sqlite3.Connection, principal: LocalPrincipal, writer_lease: WriterLease,
) -> tuple[DeferredCounterJob, ...]:
    """Read one lowest pending sequence per credential in deterministic endpoint and fingerprint order."""
    _require_transaction(connection, principal, writer_lease)
    rows = connection.execute(
        f"""SELECT {_BINDING}, {_JOB_FIELDS} FROM main.danie_deferred_counter_job AS j
            WHERE j.workspace_id = ? AND j.outcome = 'pending'
              AND NOT EXISTS (
                  SELECT 1 FROM main.danie_deferred_counter_job AS older
                  WHERE older.workspace_id = j.workspace_id AND older.endpoint_id = j.endpoint_id
                    AND older.fingerprint = j.fingerprint AND older.sequence < j.sequence AND older.outcome = 'pending'
              )
            ORDER BY j.endpoint_id, j.fingerprint, j.sequence LIMIT ?""",
        (principal.workspace_id, _MAX_PENDING),
    )
    return tuple(map(_job, rows))


def finish_deferred_counter(
    connection: sqlite3.Connection, principal: LocalPrincipal, writer_lease: WriterLease,
    binding: DeferredCounterBinding, *, now_ms: int, decision_id: str | None = None,
    unavailable_reason: str | None = None,
) -> DeferredCounterJob:
    """Finish the exact pending credential head inside the decision or retirement transaction.

    A scoring caller rechecks its configuration, references, and predecessor under
    this writer before inserting the D decision. This store verifies that decision
    and the active authority. The current writer can retire work from an old epoch.
    """
    _require_transaction(connection, principal, writer_lease)
    _validate_binding(binding, now_ms)
    if decision_id is None:
        if type(unavailable_reason) is not str or unavailable_reason not in DEFERRED_COUNTER_UNAVAILABLE_REASONS:
            raise DanieRuntimeError("invalid_deferred_counter")
    elif not _digest(decision_id) or unavailable_reason is not None:
        raise DanieRuntimeError("invalid_deferred_counter")

    workspace = principal.workspace_id
    job = _read_job(connection, workspace, binding.evidence_id)
    if job is None:
        raise DanieRuntimeError("deferred_counter_evidence_missing")
    _require_exact_binding(job, binding)
    if job.outcome != "pending":
        if (job.decision_id, job.unavailable_reason) != (decision_id, unavailable_reason):
            raise DanieRuntimeError("deferred_counter_conflict")
        return job
    if now_ms < job.queued_at_ms:
        raise DanieRuntimeError("invalid_deferred_counter")
    is_blocked = connection.execute(
        """SELECT 1 FROM main.danie_deferred_counter_job
           WHERE workspace_id = ? AND endpoint_id = ? AND fingerprint = ?
             AND outcome = 'pending' AND sequence < ? LIMIT 1""",
        (workspace, job.endpoint_id, job.fingerprint, job.sequence),
    ).fetchone() is not None
    if is_blocked:
        raise DanieRuntimeError("deferred_counter_not_head")

    stored = _decision(connection, workspace, job.endpoint_id, job.fingerprint, job.sequence)
    if decision_id is None:
        if stored is not None:
            raise DanieRuntimeError("deferred_counter_already_decided")
    else:
        if stored is None or tuple(stored) != (decision_id, binding.evidence_id, binding.model_digest):
            raise DanieRuntimeError("deferred_counter_decision_mismatch")
        retained = _retained_counter(connection, principal, binding, now_ms)
        if tuple(retained[:4]) != (job.endpoint_id, job.fingerprint, job.sequence, job.queued_at_ms):
            raise DanieRuntimeError("deferred_counter_conflict")
        _require_active_inputs(connection, principal, writer_lease, binding, job.endpoint_id, job.fingerprint,
                               *retained[4:], now_ms)

    outcome = "decided" if decision_id is not None else "unavailable"
    updated = connection.execute(
        """UPDATE main.danie_deferred_counter_job
           SET outcome = ?, finished_at_ms = ?, decision_id = ?, unavailable_reason = ?
           WHERE workspace_id = ? AND evidence_id = ? AND outcome = 'pending'""",
        (outcome, now_ms, decision_id, unavailable_reason, workspace, binding.evidence_id),
    )
    if updated.rowcount != 1:
        raise DanieRuntimeError("deferred_counter_conflict")
    return DeferredCounterJob(binding, job.endpoint_id, job.fingerprint, job.sequence, job.queued_at_ms, outcome,
                              now_ms, decision_id, unavailable_reason)


def _require_transaction(connection, principal, lease):
    if not connection.in_transaction or connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        raise DanieRuntimeError("workspace_transaction_required")
    if type(principal) is not LocalPrincipal or type(lease) is not WriterLease or principal.workspace_id != lease.workspace_id:
        raise DanieRuntimeError("deferred_counter_scope_mismatch")
    _require_scope(connection, principal)
    _require_lease(connection, lease, allow_retired=False)


def _validate_binding(binding, now_ms):
    if (
        type(binding) is not DeferredCounterBinding
        or not all(_digest(item) for item in (
            binding.evidence_id, binding.model_digest, binding.reference_digest, binding.configuration_digest,
        ))
        or not _canonical_uuid(binding.authorization_id) or not _canonical_uuid(binding.source_session_id)
        or (binding.lease_id is not None and not _canonical_uuid(binding.lease_id))
        or not _bytes32(binding.replay_digest) or not _bytes32(binding.frame_digest)
        or not _integer(binding.runtime_generation, 1, MAX_SEQUENCE)
        or not _integer(binding.writer_generation, 1, MAX_SEQUENCE)
        or not _integer(binding.model_revision, 0, MAX_SEQUENCE)
        or not _integer(now_ms, 0, MAX_TIMESTAMP_MS)
    ):
        raise DanieRuntimeError("invalid_deferred_counter")


def _retained_counter(connection, principal, binding, now_ms):
    row = connection.execute(
        """SELECT e.endpoint_id, i.fingerprint, c.sequence, e.available_at_ms, e.interval_start_ms, e.policy_revision
           FROM main.danie_authorized_counter AS c
           JOIN main.danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           JOIN main.danie_authorization_period AS a ON a.authorization_id = c.authorization_id
               AND a.workspace_id = e.workspace_id AND a.endpoint_id = e.endpoint_id AND a.policy_revision = e.policy_revision
           JOIN main.endpoint_counter_intervals AS i ON i.organization_id = a.organization_id AND i.endpoint_id = e.endpoint_id
               AND i.fingerprint = a.fingerprint AND i.seq = c.sequence
               AND i.start_ms = e.interval_start_ms AND i.end_ms = e.interval_end_ms
           WHERE c.evidence_id = ? AND c.authorization_id = ? AND c.source_session_id = ?
             AND a.runtime_generation = ? AND a.writer_generation = ?
             AND a.organization_id = ? AND e.workspace_id = ?
             AND e.source_session_id = c.source_session_id AND e.source_kind = 'endpoint_counter_v1'
             AND e.credential_revision = lower(hex(i.fingerprint)) AND e.sequence = CAST(i.seq AS TEXT)
             AND e.source_digest = lower(hex(i.replay_digest)) AND i.replay_digest = ?
             AND e.available_at_ms BETWEEN e.interval_end_ms AND ?""",
        (binding.evidence_id, binding.authorization_id, binding.source_session_id, binding.runtime_generation,
         binding.writer_generation, principal.organization_id, principal.workspace_id, binding.replay_digest, now_ms),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("deferred_counter_evidence_missing")
    return row


def _require_active_inputs(connection, principal, writer_lease, binding, endpoint, fingerprint, start_ms, policy, now_ms):
    period = active_counter_period(connection, principal, endpoint, binding.runtime_generation, writer_lease.generation)
    if (
        writer_lease.generation != binding.writer_generation or period is None
        or tuple(period[:2]) != (binding.authorization_id, fingerprint) or not period[2] <= start_ms <= now_ms
    ):
        raise DanieRuntimeError("deferred_counter_authority_stale")
    deferred_consent_deadline(connection, binding.authorization_id, now_ms=now_ms)
    renewal = connection.execute(
        """SELECT source, workspace_id, endpoint_id, fingerprint, runtime_generation, writer_generation, policy_revision
           FROM main.danie_monitor_renewal WHERE authorization_id = ?""",
        (binding.authorization_id,),
    ).fetchone()
    if renewal is None:
        if binding.lease_id is not None:
            raise DanieRuntimeError("deferred_counter_authority_stale")
    else:
        expected = ("counter", principal.workspace_id, endpoint, fingerprint, binding.runtime_generation,
                    binding.writer_generation, policy)
        active = Lease.current(connection, binding.authorization_id)
        if (
            tuple(renewal) != expected or active is None or active.lease_id != binding.lease_id
            or not active.active_at(now_ms) or start_ms < active.valid_from_ms
        ):
            raise DanieRuntimeError("deferred_counter_authority_stale")
    digest, revision = model_pointer(connection, principal.workspace_id)
    if (contract_sha256() if digest is None else digest, revision) != (binding.model_digest, binding.model_revision):
        raise DanieRuntimeError("deferred_counter_model_stale")


def _decision(connection, workspace, endpoint, fingerprint, sequence):
    return connection.execute(
        """SELECT decision_id, evidence_id, model_digest FROM main.danie_ecrnd_decision
           WHERE workspace_id = ? AND endpoint_id = ? AND credential_revision = ? AND sequence = ?""",
        (workspace, endpoint, fingerprint.hex(), sequence),
    ).fetchone()


def _read_job(connection, workspace, evidence_id):
    row = connection.execute(
        f"""SELECT {_BINDING}, {_JOB_FIELDS} FROM main.danie_deferred_counter_job
            WHERE workspace_id = ? AND evidence_id = ?""",
        (workspace, evidence_id),
    ).fetchone()
    return None if row is None else _job(row)


def _job(row):
    return DeferredCounterJob(DeferredCounterBinding(*row[:12]), *row[12:])


def _require_exact_binding(job, binding):
    if job.binding != binding:
        raise DanieRuntimeError("deferred_counter_conflict")


def _digest(value):
    return type(value) is str and fullmatch(r"[0-9a-f]{64}", value) is not None


def _bytes32(value):
    return type(value) is bytes and len(value) == 32


def _integer(value, lower, upper):
    return type(value) is int and lower <= value <= upper
