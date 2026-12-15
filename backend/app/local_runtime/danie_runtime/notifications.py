"""
[INPUT]: The authenticated native broker, leased workspace and persisted advisory outbox.
[OUTPUT]: One dispatch claim, durable platform receipts, and scoped incident navigation.
[POS]: Records platform acceptance independently of delivery and human review.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from uuid import uuid4

from ..danie_alerts.inbox import MAX_DELIVERY_ATTEMPTS, InboxError
from ..danie_evidence.schema import _require_lease, immediate
from ..identity import _canonical_uuid

_CLAIM_MS = 30_000
_RECONCILE_MS = 120_000
_RESULTS = frozenset({"accepted", "delivered", "denied", "unavailable", "unknown"})


def claim_notifications(connection, runtime, now_ms):
    runtime._live()
    runtime._clock(now_ms)
    with immediate(connection, runtime.lease):
        scope = runtime.principal.workspace_id
        writer = runtime.lease.generation
        row = connection.execute(
            """SELECT o.notification_id, d.outcome, o.last_attempt_at_ms
               FROM notification_outbox AS o
               LEFT JOIN danie_notification_dispatch AS d USING (notification_id)
               WHERE o.scope_id = ? AND (
                   (o.state = 'pending' AND o.delivery_attempts < ? AND
                       (d.outcome IS NULL OR (d.outcome = 'unavailable' AND d.expires_at_ms <= ?)))
                   OR (o.state = 'attempted' AND d.outcome IN ('claimed', 'reconciling', 'accepted') AND
                       (d.writer_generation != ? OR d.expires_at_ms <= ?))
               )
               ORDER BY o.enqueued_at_ms, o.notification_id LIMIT 1""",
            (scope, MAX_DELIVERY_ATTEMPTS, now_ms, writer, now_ms),
        ).fetchone()
        claims = []
        if row is not None:
            notification_id, prior, last_attempt = row
            reconcile = prior in {"claimed", "reconciling", "accepted"}
            if reconcile and now_ms >= last_attempt + _RECONCILE_MS:
                connection.execute(
                    "UPDATE danie_notification_dispatch SET outcome = 'unknown' WHERE notification_id = ?",
                    (notification_id,),
                )
                connection.execute(
                    "UPDATE notification_outbox SET state = 'unknown' WHERE notification_id = ?", (notification_id,),
                )
            else:
                token = str(uuid4())
                expires_at_ms = now_ms + _CLAIM_MS
                outcome = "reconciling" if reconcile else "claimed"
                connection.execute(
                    """INSERT INTO danie_notification_dispatch (
                           notification_id, token, runtime_generation, writer_generation, expires_at_ms, outcome
                       ) VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT (notification_id) DO UPDATE SET token = excluded.token,
                           runtime_generation = excluded.runtime_generation, writer_generation = excluded.writer_generation,
                           expires_at_ms = excluded.expires_at_ms, outcome = excluded.outcome""",
                    (notification_id, token, runtime.generation, writer, expires_at_ms, outcome),
                )
                if not reconcile:
                    connection.execute(
                        """UPDATE notification_outbox
                           SET state = 'attempted', delivery_attempts = delivery_attempts + 1, last_attempt_at_ms = ?
                           WHERE notification_id = ?""",
                        (now_ms, notification_id),
                    )
                claims.append({
                    "notification_id": notification_id, "token": token,
                    "reconcile_only": reconcile, "expires_at_ms": expires_at_ms,
                })
    return {"runtime_generation": runtime.generation, "claims": claims}


def record_notification_receipt(connection, runtime, notification_id, token, outcome, now_ms):
    runtime._live()
    runtime._clock(now_ms)
    if (
        not _notification_uuid(notification_id) or not _canonical_uuid(token)
        or type(outcome) is not str or outcome not in _RESULTS
    ):
        raise InboxError("invalid_outcome")
    with immediate(connection, runtime.lease):
        receipt = {"notification_id": notification_id, "outcome": outcome}
        attempt = f"native:{runtime.generation}:{runtime.lease.generation}:{token}"
        db_outcome = "attempted" if outcome == "accepted" else outcome
        prior = connection.execute(
            """SELECT a.outcome FROM notification_attempts AS a JOIN notification_outbox AS o USING (notification_id)
               WHERE a.notification_id = ? AND a.attempt_token = ? AND o.scope_id = ?""",
            (notification_id, attempt, runtime.principal.workspace_id),
        ).fetchone()
        if prior is not None:
            if prior[0] != db_outcome:
                raise InboxError("stale_notification_claim")
            return receipt
        row = connection.execute(
            """SELECT d.outcome, d.expires_at_ms, o.delivery_attempts
               FROM danie_notification_dispatch AS d JOIN notification_outbox AS o USING (notification_id)
               WHERE d.notification_id = ? AND o.scope_id = ? AND d.token = ?
                 AND d.runtime_generation = ? AND d.writer_generation = ?""",
            (notification_id, runtime.principal.workspace_id, token, runtime.generation, runtime.lease.generation),
        ).fetchone()
        if row is None:
            raise InboxError("missing_notification_claim")
        if row[0] == outcome:
            return receipt
        if row[0] not in {"claimed", "reconciling"} or now_ms >= row[1]:
            raise InboxError("stale_notification_claim")
        if row[0] == "reconciling" and outcome not in {"accepted", "delivered", "unknown"}:
            raise InboxError("invalid_outcome")
        if row[0] == "claimed" and outcome in {"delivered", "unknown"}:
            raise InboxError("invalid_outcome")
        state = "pending" if outcome == "unavailable" and row[2] < MAX_DELIVERY_ATTEMPTS else db_outcome
        connection.execute(
            """UPDATE danie_notification_dispatch SET outcome = ?, expires_at_ms = ? WHERE notification_id = ?""",
            (outcome, now_ms + _CLAIM_MS, notification_id),
        )
        connection.execute(
            "UPDATE notification_outbox SET state = ? WHERE notification_id = ?", (state, notification_id),
        )
        connection.execute(
            """INSERT INTO notification_attempts (notification_id, attempt_token, attempted_at_ms, outcome)
               VALUES (?, ?, ?, ?)""",
            (notification_id, attempt, now_ms, db_outcome),
        )
    return receipt


def resolve_notification(connection, runtime, notification_id):
    runtime._live()
    if not _notification_uuid(notification_id):
        raise InboxError("invalid_notification_id")
    _require_lease(connection, runtime.lease, allow_retired=False)
    row = connection.execute(
        """SELECT i.incident_id FROM notification_outbox AS o
           JOIN incidents AS i ON o.incident_id = i.incident_id AND o.scope_id = i.scope_id
           WHERE o.scope_id = ? AND o.notification_id = ?""",
        (runtime.principal.workspace_id, notification_id),
    ).fetchone()
    if row is None or not _notification_uuid(row[0]):
        raise InboxError("missing_notification")
    return {"notification_id": notification_id, "incident_id": row[0], "runtime_generation": runtime.generation}


def _notification_uuid(value):
    return _canonical_uuid(value) and value[14] == "5"
