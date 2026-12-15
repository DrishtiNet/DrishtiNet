"""
[INPUT]: Takes native aggregate summaries and leased SQLite connections scoped by workspace organization.
[OUTPUT]: Provides capture history migration DDL, transactional insertion, and bounded page reads.
[POS]: Stores the aggregate record after native capture parsing and supplies history to the desktop broker.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import re
import sqlite3
from time import time_ns
from uuid import uuid4

CAPTURE_HISTORY_SCHEMA_V5: tuple[str, ...] = (
    """
    CREATE TABLE capture_history (
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        record_id TEXT NOT NULL,
        imported_at_ms INTEGER NOT NULL CHECK (typeof(imported_at_ms) = 'integer' AND imported_at_ms >= 0),
        format TEXT NOT NULL CHECK (format IN ('pcap', 'pcapng')),
        packet_count INTEGER NOT NULL CHECK (typeof(packet_count) = 'integer' AND packet_count >= 0),
        captured_bytes INTEGER NOT NULL CHECK (typeof(captured_bytes) = 'integer' AND captured_bytes >= 0),
        original_bytes INTEGER NOT NULL CHECK (typeof(original_bytes) = 'integer' AND original_bytes >= captured_bytes),
        truncated_packets INTEGER NOT NULL CHECK (
            typeof(truncated_packets) = 'integer' AND truncated_packets BETWEEN 0 AND packet_count
        ),
        first_timestamp_ms TEXT,
        last_timestamp_ms TEXT,
        protocols TEXT NOT NULL,
        PRIMARY KEY (organization_id, record_id),
        CHECK (
            (packet_count = 0 AND first_timestamp_ms IS NULL AND last_timestamp_ms IS NULL)
            OR (packet_count > 0 AND first_timestamp_ms IS NOT NULL AND last_timestamp_ms IS NOT NULL)
        )
    )
    """,
    """
    CREATE INDEX ix_capture_history_scope_imported_at
        ON capture_history (organization_id, imported_at_ms DESC, record_id DESC)
    """,
)

CAPTURE_HISTORY_VERSION = 5
CAPTURE_HISTORY_PAGE_SIZE = 50
_MAX_PACKETS = 250_000
_MAX_CAPTURE_BYTES = 32 * 1024 * 1024
_MAX_PACKET_BYTES = (1 << 32) - 1
_MAX_PCAP_TIMESTAMP_MS = _MAX_PACKET_BYTES * 1_000 + 999
_MAX_PCAPNG_TIMESTAMP_MS = (1 << 64) - 1
_PROTOCOLS = ("TCP", "UDP", "ICMP", "ICMPv6", "ARP", "IPv4", "IPv6", "Other")
_SUMMARY_FIELDS = (
    "format", "packet_count", "captured_bytes", "original_bytes", "truncated_packets",
    "first_timestamp_ms", "last_timestamp_ms", "protocols",
)
_SUMMARY_KEYS = frozenset(_SUMMARY_FIELDS)
_RECORD_FIELDS = ("record_id", "imported_at_ms", *_SUMMARY_FIELDS)
_RECORD_COLUMNS = ", ".join(_RECORD_FIELDS)
_RECORD_ID = re.compile(r"[0-9a-f]{32}")


class InvalidCaptureSummary(ValueError):
    """A capture summary has an unsupported field or inconsistent aggregates."""


class InvalidCaptureHistoryPage(ValueError):
    """The page size or workspace cursor is invalid."""


def _bounded_integer(value: object, maximum: int) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _validate_summary(summary: object) -> dict:
    if (
        type(summary) is not dict
        or not _SUMMARY_KEYS <= summary.keys() <= _SUMMARY_KEYS | {"source"}
        or summary.get("source", "imported_pcap") != "imported_pcap"
    ):
        raise InvalidCaptureSummary("invalid capture summary fields")

    capture_format = summary["format"]
    if capture_format not in ("pcap", "pcapng"):
        raise InvalidCaptureSummary("invalid capture format")

    packets = summary["packet_count"]
    captured = summary["captured_bytes"]
    original = summary["original_bytes"]
    truncated = summary["truncated_packets"]
    if (
        not _bounded_integer(packets, _MAX_PACKETS)
        or not _bounded_integer(captured, _MAX_CAPTURE_BYTES)
        or not _bounded_integer(original, packets * _MAX_PACKET_BYTES)
        or not _bounded_integer(truncated, packets)
        or not truncated <= original - captured <= truncated * _MAX_PACKET_BYTES
    ):
        raise InvalidCaptureSummary("inconsistent capture counts")

    first = summary["first_timestamp_ms"]
    last = summary["last_timestamp_ms"]
    timestamp_limit = _MAX_PCAP_TIMESTAMP_MS if capture_format == "pcap" else _MAX_PCAPNG_TIMESTAMP_MS
    if packets == 0:
        if first is not None or last is not None:
            raise InvalidCaptureSummary("empty capture has timestamps")
    elif (
        not _bounded_integer(first, timestamp_limit)
        or not _bounded_integer(last, timestamp_limit)
        or first > last
        or (packets == 1 and first != last)
    ):
        raise InvalidCaptureSummary("invalid capture timestamp bounds")

    protocols = summary["protocols"]
    if type(protocols) is not list or len(protocols) > len(_PROTOCOLS):
        raise InvalidCaptureSummary("invalid capture protocol totals")
    counts: dict[str, int] = {}
    for protocol in protocols:
        if type(protocol) is not dict or protocol.keys() != {"name", "packet_count"}:
            raise InvalidCaptureSummary("invalid capture protocol fields")
        name, count = protocol["name"], protocol["packet_count"]
        if name not in _PROTOCOLS or name in counts or not _bounded_integer(count, packets) or count == 0:
            raise InvalidCaptureSummary("invalid capture protocol count")
        counts[name] = count
    if sum(counts.values()) != packets:
        raise InvalidCaptureSummary("inconsistent capture protocol totals")

    return {
        "format": capture_format,
        "packet_count": packets,
        "captured_bytes": captured,
        "original_bytes": original,
        "truncated_packets": truncated,
        "first_timestamp_ms": first,
        "last_timestamp_ms": last,
        "protocols": [{"name": name, "packet_count": counts[name]} for name in _PROTOCOLS if name in counts],
    }


def insert_capture_summary(
    connection: sqlite3.Connection, organization_id: str, summary: object, *, record_id: str | None = None,
) -> dict:
    """Commit one native summary using a connection from write_workspace."""
    record = _validate_summary(summary)
    if record_id is not None and (type(record_id) is not str or not _RECORD_ID.fullmatch(record_id)):
        raise InvalidCaptureSummary("invalid capture record ID")
    if connection.in_transaction:
        raise sqlite3.OperationalError("capture history requires an idle workspace writer")

    connection.execute("BEGIN IMMEDIATE")
    try:
        if record_id is not None:
            existing = connection.execute(
                f"SELECT {_RECORD_COLUMNS} FROM main.capture_history WHERE organization_id = ? AND record_id = ?",
                (organization_id, record_id),
            ).fetchone()
            if existing is not None:
                saved = _record(existing)
                if any(saved[field] != record[field] for field in _SUMMARY_FIELDS):
                    raise InvalidCaptureSummary("capture record ID is already in use")
                connection.execute("COMMIT")
                return saved
        record.update(record_id=record_id or uuid4().hex, imported_at_ms=time_ns() // 1_000_000)
        stored = record.copy()
        # PCAPNG timestamps can exceed SQLite's signed INTEGER range.
        for field in ("first_timestamp_ms", "last_timestamp_ms"):
            if stored[field] is not None:
                stored[field] = str(stored[field])
        stored["protocols"] = json.dumps(record["protocols"], separators=(",", ":"))
        connection.execute(
            f"INSERT INTO main.capture_history (organization_id, {_RECORD_COLUMNS}) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (organization_id, *(stored[field] for field in _RECORD_FIELDS)),
        )
        connection.execute("COMMIT")
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
    return record


def _record(row: tuple) -> dict:
    record = dict(zip(_RECORD_FIELDS, row))
    for field in ("first_timestamp_ms", "last_timestamp_ms"):
        if record[field] is not None:
            record[field] = int(record[field])
    record["protocols"] = json.loads(record["protocols"])
    return record


def read_capture_history_page(
    connection: sqlite3.Connection,
    organization_id: str,
    *,
    limit: int = CAPTURE_HISTORY_PAGE_SIZE,
    after: str | None = None,
) -> dict:
    """Read the next page from a snapshot opened with read_workspace."""
    if type(limit) is not int or not 1 <= limit <= CAPTURE_HISTORY_PAGE_SIZE:
        raise InvalidCaptureHistoryPage("capture history page size out of range")

    query = f"SELECT {_RECORD_COLUMNS} FROM main.capture_history WHERE organization_id = ?"
    parameters: tuple[str | int, ...] = (organization_id,)
    if after is not None:
        if type(after) is not str or not _RECORD_ID.fullmatch(after):
            raise InvalidCaptureHistoryPage("invalid capture history cursor")
        anchor = connection.execute(
            "SELECT imported_at_ms, record_id FROM main.capture_history WHERE organization_id = ? AND record_id = ?",
            (organization_id, after),
        ).fetchone()
        if anchor is None:
            raise InvalidCaptureHistoryPage("invalid capture history cursor")
        query += " AND (imported_at_ms, record_id) < (?, ?)"
        parameters += tuple(anchor)

    query += " ORDER BY imported_at_ms DESC, record_id DESC LIMIT ?"
    rows = connection.execute(query, (*parameters, limit + 1)).fetchall()
    records = [_record(row) for row in rows[:limit]]
    return {"records": records, "next_cursor": records[-1]["record_id"] if len(rows) > limit else None}
