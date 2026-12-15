"""
[INPUT]: Committed counter intervals, local flow windows, and signed endpoint flow admitted under the leased workspace.
[OUTPUT]: danie-evidence-v1 records with source digests, coverage, and explicit limitations.
[POS]: Distinguishes signed endpoint flow from local capture and preserves the numeric evidence boundary.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

from ..identity import _canonical_uuid
from ..live_flow_history import LIVE_FLOW_SCHEMA_VERSION, LiveFlowStoreError, _canonical, _digest, _validate_window

from .schema import (
    DAY_MS,
    MAX_COUNTER,
    MAX_EVIDENCE_ROWS,
    MAX_FLOW_SESSIONS,
    MAX_SEQUENCE,
    MAX_TIMESTAMP_MS,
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
)

COUNTER_SOURCE = "endpoint_counter_v1"
FLOW_SOURCE = "native_local_flow_v1"
IMPORTED_SOURCE = "imported_capture"
GATEWAY_SOURCE = "authorized_gateway"
ENDPOINT_FLOW_SOURCE = "endpoint_flow_v1"
COUNTER_CONTRACT = "endpoint-counter-report/v1"
FLOW_CONTRACT = f"live-flow-history/v{LIVE_FLOW_SCHEMA_VERSION}"
NOT_APPLICABLE = "not-applicable"
COUNTER_FIELDS = ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets")
FLOW_FIELDS = ("captured_bytes", "observed_flow_count", "packets")
COUNTER_LIMITATIONS = ("counter_only", "no_flow_tuples", "no_payload", "no_remote_addresses")
FLOW_LIMITATIONS = ("local_interface_only", "no_arbitrary_peer", "no_payload")
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}")
_TOKEN = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_FORBIDDEN_FIELD = re.compile(r"address|payload|secret|private|password|url|username|path")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_GAP_FIELDS = ("capacity_loss", "counter_overflow", "source_drops", "source_unconfirmed", "truncated")
_IDENTITY_FIELDS = (
    "credential_revision",
    "endpoint_id",
    "schema",
    "sequence",
    "source_contract",
    "source_digest",
    "source_kind",
    "source_session_id",
    "workspace_id",
)


@dataclass(frozen=True, slots=True)
class CounterIntervalFixture:
    """One committed endpoint counter interval. Counts are exact decimal strings, as stored."""

    workspace_id: str
    endpoint_id: str
    fingerprint: bytes
    sequence: int
    start_ms: int
    end_ms: int
    rx_packets: str
    tx_packets: str
    rx_bytes: str
    tx_bytes: str
    replay_digest: bytes
    policy_revision: str
    available_at_ms: int | None
    acquired_at_ms: int | None = None
    source_session_id: str = NOT_APPLICABLE


@dataclass(frozen=True, slots=True)
class FlowWindowFixture:
    """One committed live-flow window. Tuple addresses are validated and then dropped."""

    workspace_id: str
    endpoint_id: str
    policy_revision: str
    window: dict
    available_at_ms: int | None
    acquired_at_ms: int | None = None


@dataclass(frozen=True, slots=True)
class ImportedCaptureFixture:
    """Historical numeric capture. It is never marked as live enrolled telemetry."""

    workspace_id: str
    endpoint_id: str
    policy_revision: str
    sequence: int
    start_ms: int
    end_ms: int
    available_at_ms: int | None
    fields: dict[str, str]
    source_label: str
    acquired_at_ms: int | None = None


@dataclass(frozen=True, slots=True)
class GatewayObservationFixture:
    """A gateway claim. Missing trust, segment, time, or identity stays unresolved."""

    workspace_id: str
    endpoint_id: str
    policy_revision: str
    sequence: int
    start_ms: int
    end_ms: int
    available_at_ms: int | None
    trusted_source: str | None
    segment: str | None
    identity_mapping: str | None
    fields: dict[str, str] | None = None
    acquired_at_ms: int | None = None


def project_counter_intervals(
    connection: sqlite3.Connection, lease: WriterLease, records: Sequence[CounterIntervalFixture],
) -> tuple[dict, ...]:
    """Map committed counter intervals. A foreign or conflicting batch writes nothing."""
    mapped = tuple(map_counter_interval(record) for record in records)
    _persist(connection, lease, mapped)
    return mapped


def project_flow_windows(
    connection: sqlite3.Connection, lease: WriterLease, records: Sequence[FlowWindowFixture],
) -> tuple[dict, ...]:
    """Map committed local flow windows without retaining addresses or payloads."""
    mapped = tuple(map_flow_window(record) for record in records)
    _persist(connection, lease, mapped)
    return mapped


def project_imported_captures(
    connection: sqlite3.Connection, lease: WriterLease, records: Sequence[ImportedCaptureFixture],
) -> tuple[dict, ...]:
    mapped = tuple(map_imported_capture(record) for record in records)
    _persist(connection, lease, mapped)
    return mapped


def project_gateway_observations(
    connection: sqlite3.Connection, lease: WriterLease, records: Sequence[GatewayObservationFixture],
) -> tuple[dict, ...]:
    mapped = tuple(map_gateway_observation(record) for record in records)
    _persist(connection, lease, mapped)
    return mapped


def project_source(
    connection: sqlite3.Connection, lease: WriterLease, source_kind: str, records: Sequence[object],
) -> tuple[dict, ...]:
    """Dispatch a known source. endpoint_flow_v1 stays unsupported until its own contract exists."""
    if source_kind == COUNTER_SOURCE:
        return project_counter_intervals(connection, lease, _typed(records, CounterIntervalFixture))
    if source_kind == FLOW_SOURCE:
        return project_flow_windows(connection, lease, _typed(records, FlowWindowFixture))
    if source_kind == IMPORTED_SOURCE:
        return project_imported_captures(connection, lease, _typed(records, ImportedCaptureFixture))
    if source_kind == GATEWAY_SOURCE:
        return project_gateway_observations(connection, lease, _typed(records, GatewayObservationFixture))
    if source_kind == ENDPOINT_FLOW_SOURCE:
        raise DanieEvidenceError("unsupported_source_contract")
    raise DanieEvidenceError("unsupported_source_contract")


def map_counter_interval(record: CounterIntervalFixture) -> dict:
    """Project four counters and the half-open millisecond interval. No flow fields are added."""
    if type(record) is not CounterIntervalFixture:
        raise DanieEvidenceError("invalid_counter")
    _scope(record.workspace_id, record.endpoint_id)
    _revision(record.policy_revision)
    if type(record.fingerprint) is not bytes or len(record.fingerprint) != 32:
        raise DanieEvidenceError("invalid_counter")
    if type(record.replay_digest) is not bytes or len(record.replay_digest) != 32:
        raise DanieEvidenceError("invalid_counter")
    if record.source_session_id != NOT_APPLICABLE and not _canonical_uuid(record.source_session_id):
        raise DanieEvidenceError("invalid_counter")
    start_ms, end_ms = _interval(record.start_ms, record.end_ms)
    available, acquired, clock = _times(end_ms, record.available_at_ms, record.acquired_at_ms)
    fields = {
        "rx_bytes": _decimal(record.rx_bytes),
        "rx_packets": _decimal(record.rx_packets),
        "tx_bytes": _decimal(record.tx_bytes),
        "tx_packets": _decimal(record.tx_packets),
    }
    return _record(
        workspace_id=record.workspace_id,
        endpoint_id=record.endpoint_id,
        source_kind=COUNTER_SOURCE,
        source_contract=COUNTER_CONTRACT,
        source_session_id=record.source_session_id,
        credential_revision=record.fingerprint.hex(),
        policy_revision=record.policy_revision,
        sequence=_sequence(record.sequence),
        start_ms=start_ms,
        end_ms=end_ms,
        available_at_ms=available,
        acquired_at_ms=acquired,
        clock_quality=clock,
        coverage="observed_complete",
        coverage_reasons=[],
        fields=fields,
        mask={name: True for name in COUNTER_FIELDS},
        source_digest=record.replay_digest.hex(),
        limitations=COUNTER_LIMITATIONS,
    )


def map_flow_window(record: FlowWindowFixture) -> dict:
    """Validate a v10 window and keep numeric totals, coverage, and the local interface index."""
    if type(record) is not FlowWindowFixture or type(record.window) is not dict:
        raise DanieEvidenceError("invalid_live_flow_window")
    _scope(record.workspace_id, record.endpoint_id)
    _revision(record.policy_revision)
    try:
        validated = _validate_window(record.window, None)
    except LiveFlowStoreError as error:
        raise DanieEvidenceError(str(error)) from None
    start_ms, end_ms = _interval(validated["start_ms"], validated["end_ms"])
    if end_ms - start_ms != 5_000:
        raise DanieEvidenceError("invalid_live_flow_window")
    available, acquired, clock = _times(end_ms, record.available_at_ms, record.acquired_at_ms)
    coverage, reasons, fields, mask = _flow_measurement(validated)
    limitations = tuple(sorted((*FLOW_LIMITATIONS, *reasons)))
    projected = _record(
        workspace_id=record.workspace_id,
        endpoint_id=record.endpoint_id,
        source_kind=FLOW_SOURCE,
        source_contract=FLOW_CONTRACT,
        source_session_id=validated["session_id"],
        credential_revision=NOT_APPLICABLE,
        policy_revision=record.policy_revision,
        sequence=_sequence(validated["seq"]),
        start_ms=start_ms,
        end_ms=end_ms,
        available_at_ms=available,
        acquired_at_ms=acquired,
        clock_quality=clock,
        coverage=coverage,
        coverage_reasons=reasons,
        fields=fields,
        mask=mask,
        source_digest=_digest(_canonical(validated)).hex(),
        limitations=limitations,
    )
    projected["interface_index"] = validated["interface_index"]
    projected["source_generation"] = validated["generation"]
    return _seal(projected)



def map_admitted_endpoint_flow(
    *, workspace_id: str, endpoint_id: str, fingerprint: bytes, policy_revision: str,
    window: dict, source_digest: bytes, authorization_id: str, writer_generation: int, now_ms: int,
) -> dict:
    """Map an already signed and scope-validated window in the admission transaction."""
    coverage, reasons, fields, mask = _flow_measurement(window)
    mapped = _record(
        workspace_id=workspace_id,
        endpoint_id=endpoint_id,
        source_kind=ENDPOINT_FLOW_SOURCE,
        source_contract="endpoint-flow-report/v1",
        source_session_id=window["session_id"],
        credential_revision=fingerprint.hex(),
        policy_revision=policy_revision,
        sequence=_sequence(window["seq"]),
        start_ms=window["start_ms"],
        end_ms=window["end_ms"],
        available_at_ms=now_ms,
        acquired_at_ms=None,
        clock_quality="bounded_uncertainty",
        coverage=coverage,
        coverage_reasons=reasons,
        fields=fields,
        mask=mask,
        source_digest=source_digest.hex(),
        limitations=("endpoint_reported_scope", "no_payload", "remote_identity_unverified"),
    )
    mapped.update(
        authorization_id=authorization_id, interface_index=window["interface_index"],
        source_generation=window["generation"], writer_generation=writer_generation,
    )
    return _seal(mapped)


def map_imported_capture(record: ImportedCaptureFixture) -> dict:
    if type(record) is not ImportedCaptureFixture:
        raise DanieEvidenceError("invalid_evidence")
    _scope(record.workspace_id, record.endpoint_id)
    _revision(record.policy_revision)
    _token(record.source_label, "invalid_evidence")
    start_ms, end_ms = _interval(record.start_ms, record.end_ms)
    available, acquired, clock = _times(end_ms, record.available_at_ms, record.acquired_at_ms)
    fields = _numeric_fields(record.fields)
    if fields:
        coverage, reasons, mask = "observed_complete", [], {name: True for name in fields}
    else:
        coverage, reasons, mask = "unavailable", ["source_unavailable"], {}
    body = {
        "fields": fields,
        "sequence": _sequence(record.sequence),
        "source_label": record.source_label,
        "interval_start_ms": start_ms,
        "interval_end_ms": end_ms,
    }
    return _record(
        workspace_id=record.workspace_id,
        endpoint_id=record.endpoint_id,
        source_kind=IMPORTED_SOURCE,
        source_contract="imported-capture/v1",
        source_session_id=NOT_APPLICABLE,
        credential_revision=NOT_APPLICABLE,
        policy_revision=record.policy_revision,
        sequence=body["sequence"],
        start_ms=start_ms,
        end_ms=end_ms,
        available_at_ms=available,
        acquired_at_ms=acquired,
        clock_quality=clock,
        coverage=coverage,
        coverage_reasons=reasons,
        fields=fields,
        mask=mask,
        source_digest=digest_hex(body),
        limitations=("historical_not_live", "no_payload"),
    )


def map_gateway_observation(record: GatewayObservationFixture) -> dict:
    if type(record) is not GatewayObservationFixture:
        raise DanieEvidenceError("invalid_evidence")
    _scope(record.workspace_id, record.endpoint_id)
    _revision(record.policy_revision)
    start_ms, end_ms = _interval(record.start_ms, record.end_ms)
    available, acquired, clock = _times(end_ms, record.available_at_ms, record.acquired_at_ms)
    trusted = _optional_token(record.trusted_source)
    segment = _optional_token(record.segment)
    identity = _optional_token(record.identity_mapping)
    resolved = trusted is not None and segment is not None and identity is not None and available is not None
    if resolved:
        fields = _numeric_fields({} if record.fields is None else record.fields)
        coverage = "observed_complete" if fields else "unavailable"
        reasons = [] if fields else ["source_unavailable"]
        mask = {name: True for name in fields}
        limitations = ("authorized_gateway",)
    else:
        fields, mask = {}, {}
        coverage, reasons = "unavailable", ["unresolved_gateway"]
        limitations = ("unresolved_neighbor", "untrusted_gateway_claim")
    body = {
        "resolved": resolved,
        "sequence": _sequence(record.sequence),
        "interval_start_ms": start_ms,
        "interval_end_ms": end_ms,
        "available_at_ms": available,
    }
    return _record(
        workspace_id=record.workspace_id,
        endpoint_id=record.endpoint_id,
        source_kind=GATEWAY_SOURCE,
        source_contract="authorized-gateway/v1",
        source_session_id=NOT_APPLICABLE,
        credential_revision=NOT_APPLICABLE,
        policy_revision=record.policy_revision,
        sequence=body["sequence"],
        start_ms=start_ms,
        end_ms=end_ms,
        available_at_ms=available,
        acquired_at_ms=acquired,
        clock_quality=clock,
        coverage=coverage,
        coverage_reasons=reasons,
        fields=fields,
        mask=mask,
        source_digest=digest_hex(body),
        limitations=limitations,
    )


def read_evidence(
    connection: sqlite3.Connection,
    lease: WriterLease,
    *,
    endpoint_id: str,
    cutoff_ms: int,
    limit: int = MAX_EVIDENCE_ROWS,
    before: int | None = None,
) -> dict:
    """Return cutoff-visible records and gap omissions. Both end and availability must be known."""
    if not _canonical_uuid(endpoint_id) or type(cutoff_ms) is not int or not 0 <= cutoff_ms <= MAX_TIMESTAMP_MS:
        raise DanieEvidenceError("invalid_page")
    if type(limit) is not int or not 1 <= limit <= MAX_EVIDENCE_ROWS:
        raise DanieEvidenceError("invalid_page")
    if before is not None and (type(before) is not int or before < 1):
        raise DanieEvidenceError("invalid_page")
    require_reader(connection, lease)
    try:
        rows = connection.execute(
            """SELECT save_order, projection_json FROM danie_evidence
               WHERE workspace_id = ? AND endpoint_id = ?
               ORDER BY save_order""",
            (lease.workspace_id, endpoint_id),
        ).fetchall()
        tombstones = connection.execute(
            """SELECT evidence_id, source_kind, source_session_id, credential_revision, sequence, reason
               FROM danie_tombstone WHERE workspace_id = ? AND endpoint_id = ?""",
            (lease.workspace_id, endpoint_id),
        ).fetchall()
    except sqlite3.Error as error:
        raise DanieEvidenceError("storage_failed") from error
    stored = []
    for save_order, payload in rows:
        record = _load_projection(payload)
        record["_save_order"] = save_order
        stored.append(record)
    visible = [
        record for record in stored
        if record["interval_end_ms"] <= cutoff_ms
        and record["available_at_ms"] is not None
        and record["available_at_ms"] <= cutoff_ms
        and (before is None or record["_save_order"] < before)
    ]
    page = visible[:limit]
    omissions = _omissions(stored, tombstones)
    return {
        "schema": SCHEMA_ID,
        "workspace_id": lease.workspace_id,
        "endpoint_id": endpoint_id,
        "cutoff_ms": cutoff_ms,
        "records": [_public(record) for record in page],
        "omissions": omissions,
        "next_cursor": page[-1]["_save_order"] if len(visible) > limit else None,
    }


def load_evidence(connection: sqlite3.Connection, workspace_id: str, evidence_id: str) -> dict | None:
    if _HEX64.fullmatch(evidence_id) is None:
        raise DanieEvidenceError("invalid_evidence")
    row = connection.execute(
        "SELECT projection_json FROM danie_evidence WHERE workspace_id = ? AND commit_evidence_id = ?",
        (workspace_id, evidence_id),
    ).fetchone()
    if row is None:
        return None
    return _load_projection(row[0])


def persist_records(connection: sqlite3.Connection, records: Sequence[dict]) -> None:
    """Insert mapped records inside a transaction the caller already opened."""
    if not records:
        return
    _reserve_evidence(connection, sum(1 for record in records if not _existing(connection, record)))
    _reserve_sessions(connection, records)
    watermarks: dict[tuple, int] = {}
    for record in records:
        sealed = _seal(dict(record))
        key = _scope_key(sealed)
        if key not in watermarks:
            watermarks[key] = _watermark(connection, key)
        existing = _existing(connection, sealed)
        if existing is not None:
            if existing != canonical_json(sealed):
                raise DanieEvidenceError("evidence_conflict")
            continue
        if _tombstone(connection, sealed["commit_evidence_id"]) is not None:
            raise DanieEvidenceError("evidence_deleted")
        if int(sealed["sequence"]) <= watermarks[key]:
            raise DanieEvidenceError("sequence_replay_rejected")
        _insert_evidence(connection, sealed)
        watermarks[key] = max(watermarks[key], int(sealed["sequence"]))
    for key, sequence in watermarks.items():
        if sequence > 0:
            _store_watermark(connection, key, sequence)


def _persist(connection: sqlite3.Connection, lease: WriterLease, records: Sequence[dict]) -> None:
    with immediate(connection, lease):
        for record in records:
            if record["workspace_id"] != lease.workspace_id:
                raise DanieEvidenceError("foreign_workspace")
            _require_enrolled(connection, lease.workspace_id, record["endpoint_id"])
            require_active_policy(
                connection, lease.workspace_id, record["endpoint_id"], record["policy_revision"], permission="storage",
            )
        persist_records(connection, records)


def _record(**parts: object) -> dict:
    document = {
        "schema": SCHEMA_ID,
        "workspace_id": parts["workspace_id"],
        "endpoint_id": parts["endpoint_id"],
        "source_kind": parts["source_kind"],
        "source_contract": parts["source_contract"],
        "source_session_id": parts["source_session_id"],
        "credential_revision": parts["credential_revision"],
        "policy_revision": parts["policy_revision"],
        "sequence": parts["sequence"],
        "interval_start_ms": parts["start_ms"],
        "interval_end_ms": parts["end_ms"],
        "available_at_ms": parts["available_at_ms"],
        "acquired_at_ms": parts["acquired_at_ms"],
        "clock_quality": parts["clock_quality"],
        "coverage": parts["coverage"],
        "coverage_reasons": list(parts["coverage_reasons"]),
        "fields": parts["fields"],
        "availability_mask": parts["mask"],
        "source_digest": parts["source_digest"],
        "source_limitations": list(parts["limitations"]),
    }
    document["commit_evidence_id"] = digest_hex({name: document[name] for name in _IDENTITY_FIELDS})
    return _seal(document)


def _seal(record: dict) -> dict:
    identity = {name: record[name] for name in _IDENTITY_FIELDS}
    if record["commit_evidence_id"] != digest_hex(identity):
        raise DanieEvidenceError("invalid_evidence")
    if record["source_kind"] == COUNTER_SOURCE:
        if set(record["fields"]) != set(COUNTER_FIELDS) or any(name in record for name in (
            "interface_index", "source_generation", "source_address", "flows",
        )):
            raise DanieEvidenceError("invalid_counter")
    canonical_json(record)
    return record


def _flow_measurement(validated: dict) -> tuple[str, list[str], dict, dict]:
    coverage = validated["coverage"]
    if coverage == "unavailable":
        return "unavailable", ["source_unavailable"], {}, {name: False for name in FLOW_FIELDS}
    reasons = []
    if coverage == "partial":
        reasons = sorted(name for name in _GAP_FIELDS if validated["gaps"][name] is True)
        if not reasons:
            raise DanieEvidenceError("invalid_live_flow_coverage")
    elif coverage != "complete":
        raise DanieEvidenceError("invalid_live_flow_coverage")
    packets = _sum(flow["packets"] for flow in validated["flows"])
    captured = _sum(flow["captured_bytes"] for flow in validated["flows"])
    fields = {
        "captured_bytes": captured,
        "observed_flow_count": str(len(validated["flows"])),
        "packets": packets,
    }
    mapped = "observed_partial" if coverage == "partial" else "observed_complete"
    return mapped, reasons, fields, {name: True for name in FLOW_FIELDS}


def _omissions(stored: list[dict], tombstones: list[tuple]) -> list[dict]:
    grouped: dict[tuple, set[int]] = {}
    reasons: dict[tuple, dict[int, str]] = {}
    for record in stored:
        key = _stream(record)
        grouped.setdefault(key, set()).add(int(record["sequence"]))
    for evidence_id, source_kind, session_id, credential, sequence, reason in tombstones:
        del evidence_id
        key = (source_kind, session_id, credential)
        grouped.setdefault(key, set())
        reasons.setdefault(key, {})[int(sequence)] = reason
    omissions = []
    for key, sequences in grouped.items():
        tombstone_reasons = reasons.get(key, {})
        known = set(sequences) | set(tombstone_reasons)
        if len(known) < 2:
            continue
        for sequence in range(min(known), max(known) + 1):
            if sequence in sequences:
                continue
            omissions.append({
                "source_kind": key[0],
                "source_session_id": key[1],
                "credential_revision": key[2],
                "sequence": str(sequence),
                "reason": tombstone_reasons.get(sequence, "sequence_gap"),
                "fields": None,
                "coverage": "unavailable",
            })
    omissions.sort(key=lambda item: (item["source_kind"], item["source_session_id"], int(item["sequence"])))
    return omissions


def _insert_evidence(connection: sqlite3.Connection, record: dict) -> None:
    payload = canonical_json(record)
    connection.execute(
        """INSERT INTO danie_evidence (
               save_order, commit_evidence_id, workspace_id, endpoint_id, source_kind, source_contract,
               source_session_id, credential_revision, policy_revision, sequence, interval_start_ms,
               interval_end_ms, available_at_ms, acquired_at_ms, clock_quality, coverage, source_digest,
               projection_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            next_save_order(connection, "danie_evidence"),
            record["commit_evidence_id"],
            record["workspace_id"],
            record["endpoint_id"],
            record["source_kind"],
            record["source_contract"],
            record["source_session_id"],
            record["credential_revision"],
            record["policy_revision"],
            record["sequence"],
            record["interval_start_ms"],
            record["interval_end_ms"],
            record["available_at_ms"],
            record["acquired_at_ms"],
            record["clock_quality"],
            record["coverage"],
            record["source_digest"],
            payload,
        ),
    )


def _existing(connection: sqlite3.Connection, record: dict) -> str | None:
    row = connection.execute(
        "SELECT projection_json FROM danie_evidence WHERE commit_evidence_id = ?",
        (record["commit_evidence_id"],),
    ).fetchone()
    return None if row is None else row[0]


def _tombstone(connection: sqlite3.Connection, evidence_id: str) -> str | None:
    row = connection.execute(
        "SELECT reason FROM danie_tombstone WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchone()
    return None if row is None else row[0]


def _stream(record: dict) -> tuple[str, str, str]:
    return (record["source_kind"], record["source_session_id"], record["credential_revision"])


def _scope_key(record: dict) -> tuple[str, str, str, str, str]:
    return (
        record["workspace_id"], record["endpoint_id"], record["source_kind"],
        record["source_session_id"], record["credential_revision"],
    )


def _watermark(connection: sqlite3.Connection, key: tuple[str, str, str, str, str]) -> int:
    row = connection.execute(
        """SELECT committed_through_sequence FROM danie_security_replay
           WHERE workspace_id = ? AND endpoint_id = ? AND source_kind = ?
             AND source_session_id = ? AND credential_revision = ?""",
        key,
    ).fetchone()
    return 0 if row is None else int(row[0])


def _store_watermark(connection: sqlite3.Connection, key: tuple[str, str, str, str, str], sequence: int) -> None:
    connection.execute(
        """INSERT INTO danie_security_replay (
               workspace_id, endpoint_id, source_kind, source_session_id, credential_revision,
               committed_through_sequence
           ) VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT (
               workspace_id, endpoint_id, source_kind, source_session_id, credential_revision
           ) DO UPDATE SET committed_through_sequence = excluded.committed_through_sequence
           WHERE CAST(excluded.committed_through_sequence AS INTEGER)
               >= CAST(danie_security_replay.committed_through_sequence AS INTEGER)""",
        (*key, str(sequence)),
    )


def _reserve_evidence(connection: sqlite3.Connection, inserting: int) -> None:
    if inserting <= 0:
        return
    _max_decisions, max_evidence, max_bytes = quota_limits(connection)
    count = connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0]
    if count + inserting > max_evidence or used_bytes(connection) > max_bytes:
        raise DanieEvidenceError("storage_full")


def _reserve_sessions(connection: sqlite3.Connection, records: Sequence[dict]) -> None:
    existing = {
        row[0]
        for row in connection.execute(
            """SELECT DISTINCT source_session_id FROM danie_evidence
               WHERE workspace_id = ? AND source_kind = ?""",
            (records[0]["workspace_id"], FLOW_SOURCE),
        ).fetchall()
    }
    incoming = {
        record["source_session_id"]
        for record in records
        if record["source_kind"] == FLOW_SOURCE and record["source_session_id"] not in existing
    }
    if len(existing) + len(incoming) > MAX_FLOW_SESSIONS:
        raise DanieEvidenceError("storage_full")


def _require_enrolled(connection: sqlite3.Connection, workspace_id: str, endpoint_id: str) -> None:
    row = connection.execute(
        "SELECT 1 FROM danie_enrolled_endpoint WHERE workspace_id = ? AND endpoint_id = ?",
        (workspace_id, endpoint_id),
    ).fetchone()
    if row is None:
        raise DanieEvidenceError("foreign_endpoint")


def _load_projection(payload: str) -> dict:
    try:
        record = json_loads(payload)
    except DanieEvidenceError:
        raise
    except (TypeError, ValueError):
        raise DanieEvidenceError("corrupt_evidence") from None
    if type(record) is not dict:
        raise DanieEvidenceError("corrupt_evidence")
    try:
        sealed = _seal(record)
    except DanieEvidenceError:
        raise DanieEvidenceError("corrupt_evidence") from None
    if canonical_json(sealed) != payload:
        raise DanieEvidenceError("corrupt_evidence")
    return sealed


def json_loads(payload: str) -> object:
    if type(payload) is not str or len(payload) > 8192:
        raise DanieEvidenceError("corrupt_evidence")
    try:
        return json.loads(payload)
    except ValueError:
        raise DanieEvidenceError("corrupt_evidence") from None


def _public(record: dict) -> dict:
    return {key: value for key, value in record.items() if key != "_save_order"}


def _scope(workspace_id: object, endpoint_id: object) -> None:
    if not _canonical_uuid(workspace_id) or not _canonical_uuid(endpoint_id):
        raise DanieEvidenceError("invalid_scope")


def _revision(value: object) -> None:
    _token(value, "invalid_policy")


def _token(value: object, code: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise DanieEvidenceError(code)
    return value


def _optional_token(value: object) -> str | None:
    if value is None:
        return None
    return _token(value, "invalid_evidence")


def _sequence(value: object) -> str:
    if type(value) is not int or not 1 <= value <= MAX_SEQUENCE:
        raise DanieEvidenceError("invalid_counter")
    return str(value)


def _interval(start_ms: object, end_ms: object) -> tuple[int, int]:
    if (
        type(start_ms) is not int or type(end_ms) is not int
        or not 0 <= start_ms <= MAX_TIMESTAMP_MS
        or not start_ms < end_ms <= MAX_TIMESTAMP_MS
    ):
        raise DanieEvidenceError("invalid_interval")
    return start_ms, end_ms


def _times(end_ms: int, available_at_ms: object, acquired_at_ms: object) -> tuple[int | None, int | None, str]:
    available = _optional_time(available_at_ms)
    acquired = _optional_time(acquired_at_ms)
    if available is not None and available < end_ms:
        raise DanieEvidenceError("invalid_availability")
    if acquired is not None and available is not None and acquired > available:
        raise DanieEvidenceError("invalid_availability")
    return available, acquired, "known"


def _optional_time(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= MAX_TIMESTAMP_MS:
        raise DanieEvidenceError("invalid_availability")
    return value


def _decimal(value: object) -> str:
    if type(value) is not str or _DECIMAL.fullmatch(value) is None or int(value) > MAX_COUNTER:
        raise DanieEvidenceError("invalid_counter")
    return value


def _sum(values) -> str:
    total = 0
    for value in values:
        total += int(_decimal(value))
    return str(total)


def _numeric_fields(fields: object) -> dict[str, str]:
    if type(fields) is not dict or len(fields) > 8:
        raise DanieEvidenceError("invalid_evidence")
    cleaned = {}
    for name, value in fields.items():
        if type(name) is not str or _FIELD_NAME.fullmatch(name) is None or _FORBIDDEN_FIELD.search(name):
            raise DanieEvidenceError("invalid_evidence")
        cleaned[name] = _decimal(value)
    return cleaned


def _typed(records: Sequence[object], kind: type) -> tuple:
    if type(records) not in {list, tuple} or len(records) > MAX_EVIDENCE_ROWS:
        raise DanieEvidenceError("invalid_evidence")
    typed = tuple(records)
    if any(type(record) is not kind for record in typed):
        raise DanieEvidenceError("invalid_evidence")
    return typed


def age_cutoff(now_ms: int, retention_days: int) -> int:
    if type(now_ms) is not int or type(retention_days) is not int:
        raise DanieEvidenceError("invalid_policy")
    if not 0 <= now_ms <= MAX_TIMESTAMP_MS or not 1 <= retention_days <= 365:
        raise DanieEvidenceError("invalid_policy")
    return max(0, now_ms - retention_days * DAY_MS)
