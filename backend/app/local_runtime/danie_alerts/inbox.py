"""
[INPUT]: Advisory decisions and a local notification permit. No sockets and no model trainer.
[OUTPUT]: Durable incident rows, credential-scoped counter alert decisions, feedback, and an outbox.
[POS]: Disposable incident inbox. Review feedback is stored and is not applied to a model.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path

from .explanation import Explanation, StoredWindow, project_stored
from .policy import INCIDENT_NAMESPACE, Decision

SECURITY_NOTIFICATION_INTERVAL_MS = 60_000
MAX_DELIVERY_ATTEMPTS = 3
OS_NOTIFICATION_SEMANTICS = (
    "An uncertain crash can let the operating system display a duplicate notification. "
    "The inbox keeps one incident row. Delivery is not exactly-once."
)
_SEVERITY = {"info": 0, "elevated": 1, "high": 2}
_REVIEW = {
    "acknowledge": "acknowledged",
    "dismiss": "dismissed",
    "legitimate": "legitimate",
    "resolve": "resolved",
}
_EXPORT_FIELDS = (
    "calibration_claim",
    "device_id",
    "incident_id",
    "kind",
    "model_profile",
    "opened_at_ms",
    "policy_revision",
    "reason",
    "scope_id",
    "severity",
    "stale",
    "status",
    "updated_at_ms",
)

DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        session_id TEXT,
        scope_epoch INTEGER NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('security_anomaly', 'coverage_warning')),
        reason TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('info', 'elevated', 'high')),
        status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'dismissed', 'legitimate', 'resolved')),
        severity_rationale TEXT NOT NULL,
        first_evidence_ref TEXT NOT NULL,
        last_evidence_ref TEXT NOT NULL,
        first_window_seq INTEGER NOT NULL,
        last_window_seq INTEGER NOT NULL,
        opened_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        policy_revision TEXT NOT NULL,
        model_profile TEXT NOT NULL,
        calibration_claim TEXT NOT NULL,
        threshold_tau TEXT NOT NULL,
        threshold_clear TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        baseline_label TEXT NOT NULL,
        coverage TEXT NOT NULL,
        reference_count INTEGER NOT NULL,
        verified_indicator INTEGER NOT NULL CHECK (verified_indicator IN (0, 1)),
        stale INTEGER NOT NULL CHECK (stale IN (0, 1)),
        proves_fixed INTEGER NOT NULL CHECK (proves_fixed = 0)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS alert_decisions (
        scope_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        policy_revision TEXT NOT NULL,
        window_seq INTEGER NOT NULL,
        incident_id TEXT,
        kind TEXT NOT NULL,
        reason TEXT NOT NULL,
        score TEXT,
        evidence_ref TEXT NOT NULL,
        contributions_json TEXT NOT NULL,
        baseline_label TEXT NOT NULL,
        coverage TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        reference_count INTEGER NOT NULL,
        observed_at_ms INTEGER NOT NULL,
        stale INTEGER NOT NULL CHECK (stale IN (0, 1)),
        security_anomaly INTEGER NOT NULL CHECK (security_anomaly IN (0, 1)),
        verified_indicator INTEGER NOT NULL CHECK (verified_indicator IN (0, 1)),
        model_profile TEXT NOT NULL,
        calibration_claim TEXT NOT NULL,
        PRIMARY KEY (scope_id, device_id, policy_revision, window_seq)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_feedback (
        feedback_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
        scope_id TEXT NOT NULL,
        action TEXT NOT NULL CHECK (action IN ('acknowledge', 'dismiss', 'legitimate', 'resolve')),
        provenance TEXT NOT NULL,
        actor TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        applied_to_model INTEGER NOT NULL CHECK (applied_to_model = 0)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notification_outbox (
        notification_id TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
        scope_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('security', 'coverage')),
        state TEXT NOT NULL CHECK (state IN (
            'pending', 'attempted', 'delivered', 'denied', 'unavailable', 'suppressed', 'unknown'
        )),
        delivery_attempts INTEGER NOT NULL CHECK (delivery_attempts BETWEEN 0 AND 3),
        suppressed_attempts INTEGER NOT NULL CHECK (suppressed_attempts >= 0),
        enqueued_at_ms INTEGER NOT NULL,
        last_attempt_at_ms INTEGER,
        lock_screen_text TEXT NOT NULL,
        detail_local_only INTEGER NOT NULL CHECK (detail_local_only = 1),
        crash_semantics TEXT NOT NULL,
        UNIQUE (incident_id, category)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notification_attempts (
        notification_id TEXT NOT NULL REFERENCES notification_outbox(notification_id),
        attempt_token TEXT NOT NULL,
        attempted_at_ms INTEGER NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN (
            'attempted', 'delivered', 'denied', 'unavailable', 'suppressed', 'unknown'
        )),
        PRIMARY KEY (notification_id, attempt_token)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS deletion_audit (
        deletion_id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        deleted_incidents INTEGER NOT NULL,
        deleted_at_ms INTEGER NOT NULL
    )
    """,
)


class InboxError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class NotificationPermit:
    permission: str
    quiet_hours: bool = False
    min_severity: str = "info"
    alias_allowed: bool = False
    device_alias: str | None = None


@dataclass(frozen=True, slots=True)
class CommitReceipt:
    incident_id: str | None
    notification_id: str | None
    notification_state: str | None
    duplicated: bool


@dataclass(frozen=True, slots=True)
class OutboxView:
    notification_id: str
    incident_id: str
    device_id: str
    category: str
    state: str
    delivery_attempts: int
    suppressed_attempts: int
    enqueued_at_ms: int
    lock_screen_text: str
    crash_semantics: str


def connect(path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA trusted_schema = OFF")
    initialize(connection)
    return connection


def initialize(connection: sqlite3.Connection) -> None:
    for statement in DDL:
        connection.execute(statement)


def lock_screen_text(device_alias: str | None, alias_allowed: bool) -> str:
    """Minimal lock-screen copy. Details stay in the local incident row."""
    generic = "Advisory notice"
    if not alias_allowed or type(device_alias) is not str:
        return generic
    text = f"{device_alias}: advisory notice"
    if len(text) > 80 or any(token in text.lower() for token in ("http", "://", "/")):
        return generic
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:_-")
    if any(character not in allowed for character in text):
        return generic
    return text


def commit_decision(
    connection: sqlite3.Connection,
    decision: Decision,
    permit: NotificationPermit,
    *,
    now_ms: int,
    abort_before_commit: bool = False,
) -> CommitReceipt:
    if connection.in_transaction:
        raise InboxError("nested_transaction")
    try:
        connection.execute("BEGIN IMMEDIATE")
        receipt = persist_alert_decision(connection, decision, permit, now_ms=now_ms)
        if abort_before_commit:
            raise InboxError("aborted_before_commit")
        connection.execute("COMMIT")
        return receipt
    except sqlite3.Error as exc:
        raise InboxError("storage_failed") from exc
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")


def persist_alert_decision(
    connection: sqlite3.Connection,
    decision: Decision,
    permit: NotificationPermit,
    *,
    now_ms: int,
    credential_revision: str | None = None,
) -> CommitReceipt:
    """Write the alert decision, incident and outbox in the caller's transaction.

    The signed counter coordinator supplies the verified credential revision.
    Standalone inbox fixtures use the legacy unscoped key.
    """
    if not connection.in_transaction:
        raise InboxError("workspace_transaction_required")
    if type(decision) is not Decision or decision.control_actions:
        raise InboxError("advisory_only")
    if decision.native_c05 != "not_available":
        raise InboxError("native_c05_not_available")
    if type(now_ms) is not int or now_ms < 0:
        raise InboxError("invalid_clock")
    _validate_permit(permit)
    query = """
        SELECT * FROM alert_decisions
        WHERE scope_id = ? AND device_id = ? AND policy_revision = ? AND window_seq = ?
    """
    key = (decision.scope_id, decision.device_id, decision.policy_revision, decision.window_seq)
    if credential_revision is None:
        existing = next((
            row for row in connection.execute(query, key)
            if "credential_revision" not in row.keys() or row["credential_revision"] == ""
        ), None)
    else:
        existing = connection.execute(
            query + " AND credential_revision = ?", (*key, credential_revision),
        ).fetchone()
    if existing is not None:
        if not _same_decision(existing, decision):
            raise InboxError("duplicate_conflict")
        return _receipt_for(connection, decision.incident_id, duplicated=True)
    _apply_incident(connection, decision, permit, now_ms)
    _insert_decision(connection, decision, credential_revision)
    return _receipt_for(connection, decision.incident_id, duplicated=False)


def review_incident(
    connection: sqlite3.Connection,
    *,
    scope_id: str,
    incident_id: str,
    action: str,
    actor: str,
    provenance: str,
    feedback_id: str,
    now_ms: int,
    reader_epoch: int,
) -> str:
    if connection.in_transaction:
        raise InboxError("nested_transaction")
    try:
        connection.execute("BEGIN IMMEDIATE")
        result = persist_incident_review(
            connection, scope_id=scope_id, incident_id=incident_id, action=action, actor=actor,
            provenance=provenance, feedback_id=feedback_id, now_ms=now_ms, reader_epoch=reader_epoch,
        )
        connection.execute("COMMIT")
        return result
    except sqlite3.Error as exc:
        raise InboxError("storage_failed") from exc
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")


def persist_incident_review(
    connection: sqlite3.Connection,
    *,
    scope_id: str,
    incident_id: str,
    action: str,
    actor: str,
    provenance: str,
    feedback_id: str,
    now_ms: int,
    reader_epoch: int,
) -> str:
    """Write the review and update the advisory incident inside one caller-owned transaction."""
    if not connection.in_transaction:
        raise InboxError("workspace_transaction_required")
    if action not in _REVIEW:
        raise InboxError("invalid_review")
    if type(actor) is not str or not actor or len(actor) > 80:
        raise InboxError("invalid_review")
    if type(provenance) is not str or not provenance or len(provenance) > 200:
        raise InboxError("invalid_review")
    if type(feedback_id) is not str or not feedback_id or type(now_ms) is not int or type(reader_epoch) is not int:
        raise InboxError("invalid_review")
    row = connection.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if row is None:
        raise InboxError("missing_incident")
    if row["scope_id"] != scope_id:
        raise InboxError("cross_scope")
    if row["stale"] or row["scope_epoch"] != reader_epoch:
        raise InboxError("stale_scope")
    previous_tau = row["threshold_tau"]
    connection.execute(
        """
        INSERT INTO incident_feedback (
            feedback_id, incident_id, scope_id, action, provenance, actor, created_at_ms, applied_to_model
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (feedback_id, incident_id, scope_id, action, provenance, actor, now_ms),
    )
    connection.execute(
        """
        UPDATE incidents
        SET status = ?, updated_at_ms = ?, proves_fixed = 0
        WHERE incident_id = ?
        """,
        (_REVIEW[action], now_ms, incident_id),
    )
    current = connection.execute(
        "SELECT threshold_tau, proves_fixed, status FROM incidents WHERE incident_id = ?",
        (incident_id,),
    ).fetchone()
    if current["threshold_tau"] != previous_tau or current["proves_fixed"] != 0:
        raise InboxError("advisory_only")
    return current["status"]


def mark_incidents_stale(connection: sqlite3.Connection, scope_id: str, device_id: str) -> int:
    if connection.in_transaction:
        raise InboxError("nested_transaction")
    connection.execute("BEGIN IMMEDIATE")
    try:
        cursor = connection.execute(
            """
            UPDATE incidents SET stale = 1
            WHERE scope_id = ? AND device_id = ? AND stale = 0
            """,
            (scope_id, device_id),
        )
        connection.execute("COMMIT")
        return cursor.rowcount
    except sqlite3.Error as exc:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise InboxError("storage_failed") from exc


def attempt_delivery(
    connection: sqlite3.Connection,
    *,
    notification_id: str,
    attempt_token: str,
    outcome: str,
    now_ms: int,
) -> OutboxView:
    if outcome not in {"delivered", "unconfirmed"}:
        raise InboxError("invalid_outcome")
    if type(attempt_token) is not str or not attempt_token or type(now_ms) is not int:
        raise InboxError("invalid_outcome")
    if connection.in_transaction:
        raise InboxError("nested_transaction")
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute(
            "SELECT * FROM notification_outbox WHERE notification_id = ?",
            (notification_id,),
        ).fetchone()
        if row is None:
            raise InboxError("missing_notification")
        existing = connection.execute(
            """
            SELECT 1 FROM notification_attempts
            WHERE notification_id = ? AND attempt_token = ?
            """,
            (notification_id, attempt_token),
        ).fetchone()
        if existing is not None or row["state"] in {"denied", "unavailable", "suppressed", "delivered"}:
            connection.execute("COMMIT")
            return _outbox(row if existing is None else _reload(connection, notification_id))
        if row["delivery_attempts"] >= MAX_DELIVERY_ATTEMPTS:
            connection.execute("COMMIT")
            return _outbox(row)
        attempts = row["delivery_attempts"] + 1
        if outcome == "delivered":
            state = "delivered"
            recorded = "delivered"
        elif attempts >= MAX_DELIVERY_ATTEMPTS:
            state = "unknown"
            recorded = "unknown"
        else:
            state = "attempted"
            recorded = "attempted"
        connection.execute(
            """
            INSERT INTO notification_attempts (notification_id, attempt_token, attempted_at_ms, outcome)
            VALUES (?, ?, ?, ?)
            """,
            (notification_id, attempt_token, now_ms, recorded),
        )
        connection.execute(
            """
            UPDATE notification_outbox
            SET state = ?, delivery_attempts = ?, last_attempt_at_ms = ?
            WHERE notification_id = ?
            """,
            (state, attempts, now_ms, notification_id),
        )
        connection.execute("COMMIT")
        return _outbox(_reload(connection, notification_id))
    except InboxError:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    except sqlite3.Error as exc:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise InboxError("storage_failed") from exc


def record_platform_outcome(
    connection: sqlite3.Connection,
    *,
    notification_id: str,
    attempt_token: str,
    outcome: str,
    now_ms: int,
) -> OutboxView:
    """Record a platform result. Pending stays pending until this function runs.

    ``delivered`` is stored only when the caller reports that outcome. An outbox
    insert is not delivery.
    """
    if outcome not in {"delivered", "denied", "unavailable", "unknown"}:
        raise InboxError("invalid_outcome")
    if type(attempt_token) is not str or not 1 <= len(attempt_token) <= 80 or type(now_ms) is not int or now_ms < 0:
        raise InboxError("invalid_outcome")
    if connection.row_factory is not sqlite3.Row:
        connection.row_factory = sqlite3.Row
    if connection.in_transaction:
        raise InboxError("nested_transaction")
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute(
            "SELECT * FROM notification_outbox WHERE notification_id = ?",
            (notification_id,),
        ).fetchone()
        if row is None:
            raise InboxError("missing_notification")
        if row["state"] in {"denied", "unavailable", "suppressed"} and outcome == "delivered":
            raise InboxError("invalid_outcome")
        existing = connection.execute(
            "SELECT 1 FROM notification_attempts WHERE notification_id = ? AND attempt_token = ?",
            (notification_id, attempt_token),
        ).fetchone()
        if existing is not None:
            connection.execute("COMMIT")
            return _outbox(_reload(connection, notification_id))
        attempts = row["delivery_attempts"] + 1
        if attempts > MAX_DELIVERY_ATTEMPTS:
            raise InboxError("attempt_limit")
        connection.execute(
            """INSERT INTO notification_attempts (notification_id, attempt_token, attempted_at_ms, outcome)
               VALUES (?, ?, ?, ?)""",
            (notification_id, attempt_token, now_ms, outcome),
        )
        connection.execute(
            """UPDATE notification_outbox
               SET state = ?, delivery_attempts = ?, last_attempt_at_ms = ?
               WHERE notification_id = ?""",
            (outcome, attempts, now_ms, notification_id),
        )
        connection.execute("COMMIT")
        return _outbox(_reload(connection, notification_id))
    except InboxError:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    except sqlite3.Error as exc:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise InboxError("storage_failed") from exc


def apply_retention(
    connection: sqlite3.Connection,
    scope_id: str,
    *,
    older_than_ms: int,
    deletion_id: str,
    now_ms: int,
) -> int:
    return _delete_matching(
        connection,
        scope_id,
        "SELECT incident_id FROM incidents WHERE scope_id = ? AND updated_at_ms < ?",
        (scope_id, older_than_ms),
        deletion_id,
        now_ms,
        older_than_ms=older_than_ms,
    )


def delete_incident(
    connection: sqlite3.Connection,
    *,
    scope_id: str,
    incident_id: str,
    deletion_id: str,
    now_ms: int,
) -> None:
    row = connection.execute("SELECT scope_id FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if row is None:
        raise InboxError("missing_incident")
    if row["scope_id"] != scope_id:
        raise InboxError("cross_scope")
    deleted = _delete_matching(
        connection,
        scope_id,
        "SELECT incident_id FROM incidents WHERE incident_id = ? AND scope_id = ?",
        (incident_id, scope_id),
        deletion_id,
        now_ms,
        older_than_ms=None,
    )
    if deleted != 1:
        raise InboxError("missing_incident")


def export_scope(connection: sqlite3.Connection, scope_id: str) -> str:
    rows = connection.execute(
        """
        SELECT incident_id, scope_id, device_id, kind, reason, severity, status,
               opened_at_ms, updated_at_ms, policy_revision, model_profile, calibration_claim, stale
        FROM incidents
        WHERE scope_id = ?
        ORDER BY opened_at_ms, incident_id
        """,
        (scope_id,),
    ).fetchall()
    incidents = [{field: row[field] for field in _EXPORT_FIELDS} for row in rows]
    return json.dumps(
        {
            "calibration_claim_note": "lab_only thresholds are not a production calibration",
            "notification_semantics": OS_NOTIFICATION_SEMANTICS,
            "incidents": incidents,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def read_incidents(connection: sqlite3.Connection, scope_id: str) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT * FROM incidents
        WHERE scope_id = ?
        ORDER BY opened_at_ms, incident_id
        """,
        (scope_id,),
    ).fetchall()


def list_attempts(connection: sqlite3.Connection, notification_id: str) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT * FROM notification_attempts
        WHERE notification_id = ?
        ORDER BY attempted_at_ms, attempt_token
        """,
        (notification_id,),
    ).fetchall()


def read_outbox_for_incident(connection: sqlite3.Connection, incident_id: str) -> list[OutboxView]:
    rows = connection.execute(
        """
        SELECT * FROM notification_outbox
        WHERE incident_id = ?
        ORDER BY category
        """,
        (incident_id,),
    ).fetchall()
    return [_outbox(row) for row in rows]


def explain_incident(connection: sqlite3.Connection, scope_id: str, incident_id: str) -> Explanation:
    """Project stored rows. Human confirmation is not inferred from the score."""
    incident = connection.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if incident is None:
        raise InboxError("missing_incident")
    if incident["scope_id"] != scope_id:
        raise InboxError("cross_scope")
    rows = connection.execute(
        """
        SELECT * FROM alert_decisions
        WHERE incident_id = ? AND scope_id = ?
        ORDER BY window_seq
        """,
        (incident_id, scope_id),
    ).fetchall()
    def window(row: sqlite3.Row) -> StoredWindow:
        return StoredWindow(
            window_seq=row["window_seq"],
            observed_at_ms=row["observed_at_ms"],
            contributions=tuple((name, float(value)) for name, value in json.loads(row["contributions_json"])),
            reference_count=row["reference_count"],
            baseline_label=row["baseline_label"],
            coverage=row["coverage"],
            source_kind=row["source_kind"],
        )

    evidence_rows = [row for row in rows if row["kind"] == "security_anomaly"] or list(rows)
    return project_stored(
        kind=incident["kind"],
        verified_indicator=bool(evidence_rows[-1]["verified_indicator"]),
        human_confirmed=False,
        decisions=tuple(window(row) for row in rows),
        evidence=tuple(window(row) for row in evidence_rows),
    )


def proves_fixed(_status: str) -> bool:
    """Local review never proves that a device, route, or process was repaired."""
    return False


def _validate_permit(permit: NotificationPermit) -> None:
    if type(permit) is not NotificationPermit or permit.permission not in {"granted", "denied", "unavailable"}:
        raise InboxError("invalid_permit")
    if permit.min_severity not in _SEVERITY or type(permit.quiet_hours) is not bool or type(permit.alias_allowed) is not bool:
        raise InboxError("invalid_permit")


def _contributions_json(contributions: tuple[tuple[str, float], ...]) -> str:
    return json.dumps(list(contributions), separators=(",", ":"))


def _same_decision(row: sqlite3.Row, decision: Decision) -> bool:
    return (
        row["kind"] == decision.kind
        and row["reason"] == decision.reason
        and row["score"] == decision.score
        and row["evidence_ref"] == decision.evidence_ref
        and row["incident_id"] == decision.incident_id
        and row["security_anomaly"] == int(decision.security_anomaly)
        and row["stale"] == int(decision.stale)
        and row["contributions_json"] == _contributions_json(decision.contributions)
        and row["reference_count"] == decision.reference_count
    )


def _apply_incident(
    connection: sqlite3.Connection,
    decision: Decision,
    permit: NotificationPermit,
    now_ms: int,
) -> None:
    action = decision.incident_action
    if action == "none":
        return
    if decision.incident_id is None:
        raise InboxError("invalid_action")
    if action == "resolve":
        current = connection.execute(
            "SELECT incident_id FROM incidents WHERE incident_id = ?",
            (decision.incident_id,),
        ).fetchone()
        if current is None:
            raise InboxError("missing_incident")
        connection.execute(
            """
            UPDATE incidents
            SET status = 'resolved', updated_at_ms = ?, last_evidence_ref = ?, last_window_seq = ?,
                proves_fixed = 0
            WHERE incident_id = ?
            """,
            (now_ms, decision.evidence_ref, decision.window_seq, decision.incident_id),
        )
        return
    if action in {"open", "update"} and decision.kind != "security_anomaly":
        raise InboxError("invalid_action")
    if action in {"open_coverage", "update_coverage"} and decision.kind != "coverage_warning":
        raise InboxError("invalid_action")
    if action in {"open", "open_coverage"}:
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id, scope_id, device_id, session_id, scope_epoch, kind, reason, severity, status,
                severity_rationale, first_evidence_ref, last_evidence_ref, first_window_seq, last_window_seq,
                opened_at_ms, updated_at_ms, policy_revision, model_profile, calibration_claim, threshold_tau,
                threshold_clear, source_kind, baseline_label, coverage, reference_count, verified_indicator,
                stale, proves_fixed
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, 'open',
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?,
                0, 0
            )
            """,
            (
                decision.incident_id,
                decision.scope_id,
                decision.device_id,
                decision.session_id,
                decision.scope_epoch,
                decision.kind,
                decision.reason,
                decision.severity,
                decision.severity_rationale,
                decision.evidence_ref,
                decision.evidence_ref,
                decision.window_seq,
                decision.window_seq,
                now_ms,
                now_ms,
                decision.policy_revision,
                decision.model_profile,
                decision.calibration_claim,
                decision.threshold_tau,
                decision.threshold_clear,
                decision.source_kind,
                decision.baseline_label,
                decision.coverage,
                decision.reference_count,
                int(decision.verified_indicator),
            ),
        )
        _enqueue(connection, decision, permit, now_ms)
        return
    current = connection.execute(
        "SELECT incident_id, threshold_tau FROM incidents WHERE incident_id = ?",
        (decision.incident_id,),
    ).fetchone()
    if current is None:
        raise InboxError("missing_incident")
    if action in {"update", "update_coverage"}:
        connection.execute(
            """
            UPDATE incidents
            SET last_evidence_ref = ?, last_window_seq = ?, updated_at_ms = ?, severity = ?,
                severity_rationale = ?, reference_count = ?, verified_indicator = ?, coverage = ?,
                proves_fixed = 0
            WHERE incident_id = ? AND threshold_tau = ?
            """,
            (
                decision.evidence_ref,
                decision.window_seq,
                now_ms,
                decision.severity,
                decision.severity_rationale,
                decision.reference_count,
                int(decision.verified_indicator),
                decision.coverage,
                decision.incident_id,
                current["threshold_tau"],
            ),
        )
        return
    raise InboxError("invalid_action")


def _enqueue(
    connection: sqlite3.Connection,
    decision: Decision,
    permit: NotificationPermit,
    now_ms: int,
) -> None:
    category = "security" if decision.kind == "security_anomaly" else "coverage"
    notification_id = str(uuid.uuid5(INCIDENT_NAMESPACE, f"notify|{decision.incident_id}|{category}"))
    state = "pending"
    suppressed = 0
    if permit.permission == "denied":
        state = "denied"
    elif permit.permission == "unavailable":
        state = "unavailable"
    elif permit.quiet_hours:
        state = "suppressed"
        suppressed = 1
    elif _SEVERITY[decision.severity] < _SEVERITY[permit.min_severity]:
        state = "suppressed"
        suppressed = 1
    elif category == "security" and _inside_security_limit(connection, decision.scope_id, decision.device_id, now_ms):
        state = "suppressed"
        suppressed = 1
    text = lock_screen_text(permit.device_alias, permit.alias_allowed)
    connection.execute(
        """
        INSERT INTO notification_outbox (
            notification_id, incident_id, scope_id, device_id, category, state, delivery_attempts,
            suppressed_attempts, enqueued_at_ms, last_attempt_at_ms, lock_screen_text, detail_local_only,
            crash_semantics
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, ?, 1, ?)
        """,
        (
            notification_id,
            decision.incident_id,
            decision.scope_id,
            decision.device_id,
            category,
            state,
            suppressed,
            now_ms,
            text,
            OS_NOTIFICATION_SEMANTICS,
        ),
    )
    if state in {"suppressed", "denied", "unavailable"}:
        connection.execute(
            """
            INSERT INTO notification_attempts (notification_id, attempt_token, attempted_at_ms, outcome)
            VALUES (?, ?, ?, ?)
            """,
            (notification_id, f"{state}:{notification_id}", now_ms, state),
        )


def _inside_security_limit(connection: sqlite3.Connection, scope_id: str, device_id: str, now_ms: int) -> bool:
    row = connection.execute(
        """
        SELECT enqueued_at_ms FROM notification_outbox
        WHERE scope_id = ? AND device_id = ? AND category = 'security'
          AND state IN ('pending', 'attempted', 'delivered')
        ORDER BY enqueued_at_ms DESC
        LIMIT 1
        """,
        (scope_id, device_id),
    ).fetchone()
    return row is not None and now_ms - row["enqueued_at_ms"] < SECURITY_NOTIFICATION_INTERVAL_MS


def _insert_decision(connection: sqlite3.Connection, decision: Decision, credential_revision: str | None) -> None:
    scoped_column = "" if credential_revision is None else ", credential_revision"
    scoped_parameter = "" if credential_revision is None else ", ?"
    scoped_value = () if credential_revision is None else (credential_revision,)
    connection.execute(
        f"""
        INSERT INTO alert_decisions (
            scope_id, device_id, policy_revision, window_seq, incident_id, kind, reason, score, evidence_ref,
            contributions_json, baseline_label, coverage, source_kind, reference_count, observed_at_ms, stale,
            security_anomaly, verified_indicator, model_profile, calibration_claim{scoped_column}
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?{scoped_parameter})
        """,
        (
            decision.scope_id,
            decision.device_id,
            decision.policy_revision,
            decision.window_seq,
            decision.incident_id,
            decision.kind,
            decision.reason,
            decision.score,
            decision.evidence_ref,
            _contributions_json(decision.contributions),
            decision.baseline_label,
            decision.coverage,
            decision.source_kind,
            decision.reference_count,
            decision.observed_at_ms,
            int(decision.stale),
            int(decision.security_anomaly),
            int(decision.verified_indicator),
            decision.model_profile,
            decision.calibration_claim,
            *scoped_value,
        ),
    )


def _receipt_for(connection: sqlite3.Connection, incident_id: str | None, *, duplicated: bool) -> CommitReceipt:
    if incident_id is None:
        return CommitReceipt(None, None, None, duplicated)
    row = connection.execute(
        """
        SELECT notification_id, state FROM notification_outbox
        WHERE incident_id = ?
        ORDER BY category
        LIMIT 1
        """,
        (incident_id,),
    ).fetchone()
    if row is None:
        return CommitReceipt(incident_id, None, None, duplicated)
    return CommitReceipt(incident_id, row["notification_id"], row["state"], duplicated)


def _reload(connection: sqlite3.Connection, notification_id: str) -> sqlite3.Row:
    row = connection.execute(
        "SELECT * FROM notification_outbox WHERE notification_id = ?",
        (notification_id,),
    ).fetchone()
    if row is None:
        raise InboxError("missing_notification")
    return row


def _outbox(row: sqlite3.Row) -> OutboxView:
    return OutboxView(
        notification_id=row["notification_id"],
        incident_id=row["incident_id"],
        device_id=row["device_id"],
        category=row["category"],
        state=row["state"],
        delivery_attempts=row["delivery_attempts"],
        suppressed_attempts=row["suppressed_attempts"],
        enqueued_at_ms=row["enqueued_at_ms"],
        lock_screen_text=row["lock_screen_text"],
        crash_semantics=row["crash_semantics"],
    )


def _delete_matching(
    connection: sqlite3.Connection,
    scope_id: str,
    query: str,
    parameters: tuple[object, ...],
    deletion_id: str,
    now_ms: int,
    *,
    older_than_ms: int | None,
) -> int:
    if connection.in_transaction:
        raise InboxError("nested_transaction")
    connection.execute("BEGIN IMMEDIATE")
    try:
        ids = [row["incident_id"] for row in connection.execute(query, parameters).fetchall()]
        for incident_id in ids:
            _delete_one(connection, incident_id)
        if older_than_ms is not None:
            connection.execute(
                """
                DELETE FROM alert_decisions
                WHERE scope_id = ? AND incident_id IS NULL AND observed_at_ms < ?
                """,
                (scope_id, older_than_ms),
            )
        if ids:
            connection.execute(
                """
                INSERT INTO deletion_audit (deletion_id, scope_id, deleted_incidents, deleted_at_ms)
                VALUES (?, ?, ?, ?)
                """,
                (deletion_id, scope_id, len(ids), now_ms),
            )
        connection.execute("COMMIT")
        return len(ids)
    except InboxError:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    except sqlite3.Error as exc:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise InboxError("storage_failed") from exc


def _delete_one(connection: sqlite3.Connection, incident_id: str) -> None:
    notes = connection.execute(
        "SELECT notification_id FROM notification_outbox WHERE incident_id = ?",
        (incident_id,),
    ).fetchall()
    for note in notes:
        connection.execute(
            "DELETE FROM notification_attempts WHERE notification_id = ?",
            (note["notification_id"],),
        )
    connection.execute("DELETE FROM notification_outbox WHERE incident_id = ?", (incident_id,))
    connection.execute("DELETE FROM incident_feedback WHERE incident_id = ?", (incident_id,))
    connection.execute("DELETE FROM alert_decisions WHERE incident_id = ?", (incident_id,))
    connection.execute("DELETE FROM incidents WHERE incident_id = ?", (incident_id,))
