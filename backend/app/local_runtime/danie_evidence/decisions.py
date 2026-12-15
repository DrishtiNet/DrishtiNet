"""
[INPUT]: Mapped evidence, an active writer lease, and one immutable model bundle.
[OUTPUT]: Feature windows, detector cursors, and DetectionDecision rows committed in one transaction.
[POS]: Infers outside the writer lock, then rechecks the lease, model digest, and policy before commit.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from ..identity import _canonical_uuid

from .mapping import COUNTER_FIELDS, FLOW_FIELDS, json_loads, load_evidence, persist_records
from .schema import (
    MAX_MODEL_REFERENCE_VALUES,
    MAX_TIMESTAMP_MS,
    PROFILE,
    SCHEMA_ID,
    DanieEvidenceError,
    WriterLease,
    canonical_json,
    digest_hex,
    immediate,
    next_save_order,
    quota_limits,
    require_active_policy,
    require_reader,
    used_bytes,
    _require_lease,
)

_TOKEN = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_DECISION_IDENTITY = (
    "evidence_id", "endpoint_id", "model_digest", "policy_revision", "profile", "schema",
    "transform_version", "workspace_id",
)
_SCORE_CAP = 1000


@dataclass(frozen=True, slots=True)
class ModelBundle:
    """Immutable reference metadata. The bundle stores no weights, payloads, or pickle bytes."""

    model_id: str
    transform_version: str
    policy_revision: str
    threshold: int | None
    warming_windows: int
    reference_value_count: int
    approved: bool = True


def enroll_endpoint(connection: sqlite3.Connection, lease: WriterLease, endpoint_id: str) -> None:
    with immediate(connection, lease):
        persist_enrolled_endpoint(connection, lease, endpoint_id)


def persist_enrolled_endpoint(connection: sqlite3.Connection, lease: WriterLease, endpoint_id: str) -> None:
    if not _canonical_uuid(endpoint_id):
        raise DanieEvidenceError("foreign_endpoint")
    connection.execute(
        """INSERT INTO danie_enrolled_endpoint (workspace_id, endpoint_id) VALUES (?, ?)
           ON CONFLICT DO NOTHING""",
        (lease.workspace_id, endpoint_id),
    )


def approve_policy(
    connection: sqlite3.Connection,
    lease: WriterLease,
    *,
    endpoint_id: str,
    revision: str,
    storage_permitted: bool,
    export_permitted: bool,
    delete_permitted: bool,
    retention_days: int,
) -> None:
    with immediate(connection, lease):
        persist_policy(
            connection, lease, endpoint_id=endpoint_id, revision=revision,
            storage_permitted=storage_permitted, export_permitted=export_permitted,
            delete_permitted=delete_permitted, retention_days=retention_days,
        )


def persist_policy(
    connection: sqlite3.Connection,
    lease: WriterLease,
    *,
    endpoint_id: str,
    revision: str,
    storage_permitted: bool,
    export_permitted: bool,
    delete_permitted: bool,
    retention_days: int,
) -> None:
    if not _canonical_uuid(endpoint_id) or _TOKEN.fullmatch(revision) is None:
        raise DanieEvidenceError("invalid_policy")
    if any(type(flag) is not bool for flag in (storage_permitted, export_permitted, delete_permitted)):
        raise DanieEvidenceError("invalid_policy")
    if type(retention_days) is not int or not 1 <= retention_days <= 365:
        raise DanieEvidenceError("invalid_policy")
    flags = (int(storage_permitted), int(export_permitted), int(delete_permitted), retention_days)
    _require_enrolled(connection, lease.workspace_id, endpoint_id)
    current = connection.execute(
        """SELECT storage_permitted, export_permitted, delete_permitted, retention_days, revoked
           FROM danie_policy WHERE workspace_id = ? AND endpoint_id = ? AND revision = ?""",
        (lease.workspace_id, endpoint_id, revision),
    ).fetchone()
    if current is not None:
        if current[4]:
            raise DanieEvidenceError("revoked_policy")
        if current[:4] != flags:
            raise DanieEvidenceError("policy_conflict")
        return
    connection.execute(
        """INSERT INTO danie_policy (
               workspace_id, endpoint_id, revision, storage_permitted, export_permitted,
               delete_permitted, retention_days, revoked
           ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)""",
        (lease.workspace_id, endpoint_id, revision, *flags),
    )


def revoke_policy(
    connection: sqlite3.Connection, lease: WriterLease, *, endpoint_id: str, revision: str,
) -> None:
    if not _canonical_uuid(endpoint_id) or _TOKEN.fullmatch(revision) is None:
        raise DanieEvidenceError("invalid_policy")
    with immediate(connection, lease):
        current = connection.execute(
            "SELECT revoked FROM danie_policy WHERE workspace_id = ? AND endpoint_id = ? AND revision = ?",
            (lease.workspace_id, endpoint_id, revision),
        ).fetchone()
        if current is None:
            raise DanieEvidenceError("unknown_policy")
        if current[0]:
            return
        connection.execute(
            """UPDATE danie_policy SET revoked = 1
               WHERE workspace_id = ? AND endpoint_id = ? AND revision = ? AND revoked = 0""",
            (lease.workspace_id, endpoint_id, revision),
        )


def set_storage_quota(
    connection: sqlite3.Connection, lease: WriterLease, *, max_decisions: int, max_evidence: int, max_bytes: int,
) -> None:
    if any(type(value) is not int or value < 0 for value in (max_decisions, max_evidence, max_bytes)):
        raise DanieEvidenceError("invalid_quota")
    with immediate(connection, lease):
        updated = connection.execute(
            "UPDATE danie_storage_quota SET max_decisions = ?, max_evidence = ?, max_bytes = ? WHERE singleton = 1",
            (max_decisions, max_evidence, max_bytes),
        )
        if updated.rowcount != 1:
            raise DanieEvidenceError("storage_failed")


def publish_model_bundle(connection: sqlite3.Connection, lease: WriterLease, bundle: ModelBundle) -> str:
    document = _bundle_document(bundle)
    digest = digest_hex(document)
    payload = canonical_json(document)
    with immediate(connection, lease):
        current = connection.execute(
            "SELECT canonical_json FROM danie_model_bundle WHERE digest = ?",
            (digest,),
        ).fetchone()
        if current is not None:
            if current[0] != payload:
                raise DanieEvidenceError("model_conflict")
            return digest
        connection.execute(
            "INSERT INTO danie_model_bundle (digest, canonical_json) VALUES (?, ?)",
            (digest, payload),
        )
    return digest


def activate_model(connection: sqlite3.Connection, lease: WriterLease, digest: str) -> None:
    if _HEX64.fullmatch(digest) is None:
        raise DanieEvidenceError("stale_model_digest")
    with immediate(connection, lease):
        row = connection.execute(
            "SELECT canonical_json FROM danie_model_bundle WHERE digest = ?",
            (digest,),
        ).fetchone()
        if row is None or not json_approved(row[0]):
            raise DanieEvidenceError("model_unavailable")
        connection.execute(
            """INSERT INTO danie_active_model (workspace_id, digest) VALUES (?, ?)
               ON CONFLICT (workspace_id) DO UPDATE SET digest = excluded.digest""",
            (lease.workspace_id, digest),
        )


def commit_detection(
    connection: sqlite3.Connection,
    lease: WriterLease,
    *,
    evidence_id: str,
    expected_model_digest: str,
    now_ms: int,
    before_lock: Callable[[], None] | None = None,
) -> dict:
    """Commit one decision for evidence that is already projected."""
    _require_lease(connection, lease, allow_retired=False)
    evidence = _load_scoped(connection, lease.workspace_id, evidence_id)
    return _commit(
        connection, lease, evidence, expected_model_digest=expected_model_digest, now_ms=now_ms,
        before_lock=before_lock, insert_evidence=False,
    )


def commit_observation(
    connection: sqlite3.Connection,
    lease: WriterLease,
    record: dict,
    *,
    expected_model_digest: str,
    now_ms: int,
    before_lock: Callable[[], None] | None = None,
) -> dict:
    """Project one observation and its decision in the same transaction."""
    _require_lease(connection, lease, allow_retired=False)
    if type(record) is not dict or record.get("workspace_id") != lease.workspace_id:
        raise DanieEvidenceError("foreign_workspace")
    return _commit(
        connection, lease, record, expected_model_digest=expected_model_digest, now_ms=now_ms,
        before_lock=before_lock, insert_evidence=True,
    )


def read_decision(connection: sqlite3.Connection, lease: WriterLease, decision_id: str) -> dict:
    if _HEX64.fullmatch(decision_id) is None:
        raise DanieEvidenceError("invalid_evidence")
    require_reader(connection, lease)
    row = connection.execute(
        "SELECT canonical_json FROM danie_detection_decision WHERE workspace_id = ? AND decision_id = ?",
        (lease.workspace_id, decision_id),
    ).fetchone()
    if row is None:
        raise DanieEvidenceError("unknown_evidence")
    return _load_decision(row[0])


def record_source_loss(connection: sqlite3.Connection, lease: WriterLease, endpoint_id: str) -> dict:
    """Persist source unavailability with a null score. There is no numeric argument to set."""
    if not _canonical_uuid(endpoint_id):
        raise DanieEvidenceError("foreign_endpoint")
    with immediate(connection, lease):
        _require_enrolled(connection, lease.workspace_id, endpoint_id)
        connection.execute(
            """INSERT INTO danie_source_loss (workspace_id, endpoint_id, profile, status, score, reason)
               VALUES (?, ?, ?, 'unavailable', NULL, 'source_unavailable')
               ON CONFLICT (workspace_id, endpoint_id, profile) DO UPDATE SET
                   status = 'unavailable', score = NULL, reason = 'source_unavailable'""",
            (lease.workspace_id, endpoint_id, PROFILE),
        )
    return {"endpoint_id": endpoint_id, "status": "unavailable", "score": None, "reason": "source_unavailable"}


def _commit(
    connection: sqlite3.Connection,
    lease: WriterLease,
    evidence: dict,
    *,
    expected_model_digest: str,
    now_ms: int,
    before_lock: Callable[[], None] | None,
    insert_evidence: bool,
) -> dict:
    if _HEX64.fullmatch(expected_model_digest) is None or type(now_ms) is not int or not 0 <= now_ms <= MAX_TIMESTAMP_MS:
        raise DanieEvidenceError("invalid_evidence")
    _require_lease(connection, lease, allow_retired=False)
    _require_enrolled(connection, lease.workspace_id, evidence["endpoint_id"])
    model = _load_model(connection, expected_model_digest)
    if _active_digest(connection, lease.workspace_id) != expected_model_digest:
        raise DanieEvidenceError("stale_model_digest")
    if model["policy_revision"] != evidence["policy_revision"]:
        raise DanieEvidenceError("policy_mismatch")
    require_active_policy(
        connection, lease.workspace_id, evidence["endpoint_id"], evidence["policy_revision"], permission="storage",
    )
    prior = _prior_count(connection, lease.workspace_id, evidence["endpoint_id"], evidence["commit_evidence_id"])
    draft = _infer(evidence, model, prior=prior, now_ms=now_ms)
    if before_lock is not None:
        before_lock()
    with immediate(connection, lease):
        if _active_digest(connection, lease.workspace_id) != expected_model_digest:
            raise DanieEvidenceError("stale_model_digest")
        if _prior_count(
            connection, lease.workspace_id, evidence["endpoint_id"], evidence["commit_evidence_id"],
        ) != prior:
            raise DanieEvidenceError("stale_cursor")
        _require_enrolled(connection, lease.workspace_id, evidence["endpoint_id"])
        require_active_policy(
            connection, lease.workspace_id, evidence["endpoint_id"], evidence["policy_revision"], permission="storage",
        )
        if model["policy_revision"] != evidence["policy_revision"]:
            raise DanieEvidenceError("policy_mismatch")
        if insert_evidence:
            persist_records(connection, (evidence,))
        stored = load_evidence(connection, lease.workspace_id, evidence["commit_evidence_id"])
        if stored is None:
            raise DanieEvidenceError("unknown_evidence")
        if canonical_json(stored) != canonical_json(evidence):
            raise DanieEvidenceError("stale_evidence")
        existing = connection.execute(
            """SELECT canonical_json FROM danie_detection_decision
               WHERE workspace_id = ? AND endpoint_id = ? AND evidence_id = ?
                 AND model_digest = ? AND policy_revision = ?""",
            (
                lease.workspace_id, evidence["endpoint_id"], evidence["commit_evidence_id"],
                expected_model_digest, evidence["policy_revision"],
            ),
        ).fetchone()
        if existing is not None:
            if existing[0] != canonical_json(draft):
                raise DanieEvidenceError("decision_conflict")
            return _load_decision(existing[0])
        _reserve_decision(connection)
        _store_window(connection, evidence, model, now_ms)
        _store_decision(connection, draft)
        _advance_cursor(connection, evidence, draft)
        connection.execute(
            "DELETE FROM danie_source_loss WHERE workspace_id = ? AND endpoint_id = ? AND profile = ?",
            (lease.workspace_id, evidence["endpoint_id"], PROFILE),
        )
    return draft


def _infer(evidence: dict, model: dict, *, prior: int, now_ms: int) -> dict:
    end_ms = evidence["interval_end_ms"]
    available = evidence["available_at_ms"]
    if end_ms > now_ms or (available is not None and available > now_ms):
        raise DanieEvidenceError("evidence_not_available")
    status, score, reasons, components = _status(evidence, model, prior)
    document = {
        "schema": SCHEMA_ID,
        "workspace_id": evidence["workspace_id"],
        "endpoint_id": evidence["endpoint_id"],
        "evidence_id": evidence["commit_evidence_id"],
        "model_digest": model["digest"],
        "policy_revision": evidence["policy_revision"],
        "transform_version": model["transform_version"],
        "profile": PROFILE,
        "status": status,
        "score": score,
        "threshold": model["threshold"] if status in {"normal_score", "anomaly_candidate"} else None,
        "coverage": evidence["coverage"],
        "reasons": reasons,
        "components": components,
        "decided_at_ms": now_ms,
    }
    document["decision_id"] = digest_hex({name: document[name] for name in _DECISION_IDENTITY})
    canonical_json(document)
    return document


def _status(evidence: dict, model: dict, prior: int) -> tuple[str, int | None, list[str], list[str]]:
    if evidence["available_at_ms"] is None:
        return "abstain", None, ["availability_unknown"], []
    if evidence["coverage"] == "unavailable":
        return "unavailable", None, ["source_unavailable"], []
    required = COUNTER_FIELDS if evidence["source_kind"] == "endpoint_counter_v1" else FLOW_FIELDS
    mask = evidence["availability_mask"]
    fields = evidence["fields"]
    if evidence["coverage"] != "observed_complete" or any(mask.get(name) is not True or name not in fields for name in required):
        return "abstain", None, ["partial_coverage", *evidence["coverage_reasons"]], []
    if prior < model["warming_windows"]:
        return "warming", None, ["warming"], []
    if model["threshold"] is None:
        return "abstain", None, ["threshold_unavailable"], []
    measured = ("rx_bytes", "tx_bytes") if evidence["source_kind"] == "endpoint_counter_v1" else ("captured_bytes", "packets")
    score = min(_SCORE_CAP, sum(int(fields[name]) for name in measured))
    if score >= model["threshold"]:
        return "anomaly_candidate", score, ["threshold_crossed"], list(measured)
    return "normal_score", score, ["model_no_anomaly_not_safety"], list(measured)


def _store_window(connection: sqlite3.Connection, evidence: dict, model: dict, now_ms: int) -> None:
    identity = {
        "schema": SCHEMA_ID,
        "evidence_id": evidence["commit_evidence_id"],
        "profile": PROFILE,
        "transform_version": model["transform_version"],
    }
    document = {
        **identity,
        "window_id": digest_hex(identity),
        "cutoff_ms": now_ms,
        "values": evidence["fields"],
        "availability_mask": evidence["availability_mask"],
    }
    payload = canonical_json(document)
    current = connection.execute(
        "SELECT canonical_json FROM danie_feature_window WHERE window_id = ?",
        (document["window_id"],),
    ).fetchone()
    if current is not None:
        if current[0] != payload:
            raise DanieEvidenceError("decision_conflict")
        return
    connection.execute(
        """INSERT INTO danie_feature_window (window_id, evidence_id, profile, transform_version, canonical_json)
           VALUES (?, ?, ?, ?, ?)""",
        (document["window_id"], evidence["commit_evidence_id"], PROFILE, model["transform_version"], payload),
    )


def _store_decision(connection: sqlite3.Connection, decision: dict) -> None:
    connection.execute(
        """INSERT INTO danie_detection_decision (
               save_order, decision_id, workspace_id, endpoint_id, evidence_id, model_digest,
               policy_revision, status, score, threshold, decided_at_ms, canonical_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            next_save_order(connection, "danie_detection_decision"),
            decision["decision_id"],
            decision["workspace_id"],
            decision["endpoint_id"],
            decision["evidence_id"],
            decision["model_digest"],
            decision["policy_revision"],
            decision["status"],
            decision["score"],
            decision["threshold"],
            decision["decided_at_ms"],
            canonical_json(decision),
        ),
    )


def _advance_cursor(connection: sqlite3.Connection, evidence: dict, decision: dict) -> None:
    row = connection.execute(
        """SELECT stream_cursors_json, detection_count FROM danie_detector_cursor
           WHERE workspace_id = ? AND endpoint_id = ? AND profile = ?""",
        (evidence["workspace_id"], evidence["endpoint_id"], PROFILE),
    ).fetchone()
    cursors = {} if row is None else _load_json_object(row[0])
    count = 0 if row is None else row[1]
    stream = f"{evidence['source_kind']}|{evidence['source_session_id']}|{evidence['credential_revision']}"
    previous = cursors.get(stream)
    if previous is None or int(evidence["sequence"]) >= int(previous):
        cursors[stream] = evidence["sequence"]
    payload = canonical_json(cursors)
    if row is None:
        connection.execute(
            """INSERT INTO danie_detector_cursor (
                   workspace_id, endpoint_id, profile, last_evidence_id, last_decision_id,
                   stream_cursors_json, detection_count
               ) VALUES (?, ?, ?, ?, ?, ?, 1)""",
            (
                evidence["workspace_id"], evidence["endpoint_id"], PROFILE, evidence["commit_evidence_id"],
                decision["decision_id"], payload,
            ),
        )
        return
    connection.execute(
        """UPDATE danie_detector_cursor
           SET last_evidence_id = ?, last_decision_id = ?, stream_cursors_json = ?, detection_count = ?
           WHERE workspace_id = ? AND endpoint_id = ? AND profile = ?""",
        (
            evidence["commit_evidence_id"], decision["decision_id"], payload, count + 1,
            evidence["workspace_id"], evidence["endpoint_id"], PROFILE,
        ),
    )


def _reserve_decision(connection: sqlite3.Connection) -> None:
    max_decisions, _max_evidence, max_bytes = quota_limits(connection)
    count = connection.execute("SELECT COUNT(*) FROM danie_detection_decision").fetchone()[0]
    if count >= max_decisions or used_bytes(connection) > max_bytes:
        raise DanieEvidenceError("storage_full")


def _bundle_document(bundle: ModelBundle) -> dict:
    if type(bundle) is not ModelBundle or type(bundle.approved) is not bool:
        raise DanieEvidenceError("invalid_model")
    if any(_TOKEN.fullmatch(value) is None for value in (
        bundle.model_id, bundle.transform_version, bundle.policy_revision,
    )):
        raise DanieEvidenceError("invalid_model")
    if type(bundle.warming_windows) is not int or not 0 <= bundle.warming_windows <= 64:
        raise DanieEvidenceError("invalid_model")
    if (
        type(bundle.reference_value_count) is not int
        or not 0 <= bundle.reference_value_count <= MAX_MODEL_REFERENCE_VALUES
    ):
        raise DanieEvidenceError("invalid_model")
    if bundle.threshold is not None and (type(bundle.threshold) is not int or not 0 <= bundle.threshold <= _SCORE_CAP):
        raise DanieEvidenceError("invalid_model")
    return {
        "schema": SCHEMA_ID,
        "kind": "model-bundle",
        "profile": PROFILE,
        "model_id": bundle.model_id,
        "transform_version": bundle.transform_version,
        "policy_revision": bundle.policy_revision,
        "threshold": bundle.threshold,
        "warming_windows": bundle.warming_windows,
        "reference_value_count": bundle.reference_value_count,
        "approved": bundle.approved,
    }


def _load_model(connection: sqlite3.Connection, digest: str) -> dict:
    row = connection.execute(
        "SELECT canonical_json FROM danie_model_bundle WHERE digest = ?",
        (digest,),
    ).fetchone()
    if row is None:
        raise DanieEvidenceError("model_unavailable")
    document = _load_json_object(row[0])
    if document.get("approved") is not True or digest_hex(document) != digest:
        raise DanieEvidenceError("model_unavailable")
    document["digest"] = digest
    return document


def json_approved(payload: str) -> bool:
    return _load_json_object(payload).get("approved") is True


def _active_digest(connection: sqlite3.Connection, workspace_id: str) -> str | None:
    row = connection.execute(
        "SELECT digest FROM danie_active_model WHERE workspace_id = ?",
        (workspace_id,),
    ).fetchone()
    return None if row is None else row[0]


def _prior_count(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str, evidence_id: str) -> int:
    count = connection.execute(
        """SELECT COUNT(*) FROM danie_detection_decision
           WHERE workspace_id = ? AND endpoint_id = ? AND evidence_id != ?
             AND status IN ('warming', 'normal_score', 'anomaly_candidate')""",
        (workspace_id, endpoint_id, evidence_id),
    ).fetchone()[0]
    return count


def _load_scoped(connection: sqlite3.Connection, workspace_id: str, evidence_id: str) -> dict:
    evidence = load_evidence(connection, workspace_id, evidence_id)
    if evidence is None:
        raise DanieEvidenceError("unknown_evidence")
    return evidence


def _load_decision(payload: str) -> dict:
    document = _load_json_object(payload)
    identity = {name: document[name] for name in _DECISION_IDENTITY}
    if document.get("decision_id") != digest_hex(identity) or canonical_json(document) != payload:
        raise DanieEvidenceError("corrupt_evidence")
    return document


def active_model_digest(connection: sqlite3.Connection, workspace_id: str) -> str:
    digest = _active_digest(connection, workspace_id)
    if digest is None:
        raise DanieEvidenceError("model_unavailable")
    return digest


def detector_high_water(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str) -> int:
    row = connection.execute(
        """SELECT stream_cursors_json FROM danie_detector_cursor
           WHERE workspace_id = ? AND endpoint_id = ? AND profile = ?""",
        (workspace_id, endpoint_id, PROFILE),
    ).fetchone()
    if row is None:
        return 0
    cursors = _load_json_object(row[0])
    if not cursors:
        return 0
    return max(int(value) for value in cursors.values())


def _load_json_object(payload: str) -> dict:
    loaded = json_loads(payload)
    if type(loaded) is not dict:
        raise DanieEvidenceError("corrupt_evidence")
    return loaded


def _require_enrolled(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str) -> None:
    if connection.execute(
        "SELECT 1 FROM danie_enrolled_endpoint WHERE workspace_id = ? AND endpoint_id = ?",
        (workspace_id, endpoint_id),
    ).fetchone() is None:
        raise DanieEvidenceError("foreign_endpoint")
