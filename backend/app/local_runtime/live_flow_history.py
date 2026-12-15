"""
[INPUT]: Uses the leased workspace principal, storage policy, and a native-approved monitor scope.
[OUTPUT]: Defines schema v10 and commits, retires, and reads scoped v1 live-flow windows.
[POS]: Stores directional metadata and fences replay before the broker acknowledges delivery.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address
from uuid import uuid4

from .identity import LocalPrincipal, _canonical_uuid
from .storage_quota import read_storage_policy

LIVE_FLOW_SCHEMA_VERSION = 10
MAX_LIVE_FLOW_WINDOW_BYTES = 128 * 1024
MAX_LIVE_FLOW_HISTORY_PAGE = 16
MAX_RETAINED_LIVE_FLOW_WINDOWS = 512
MAX_RETAINED_LIVE_FLOW_SESSIONS = 32
_MAX_SQLITE_INTEGER = (1 << 63) - 1
_MAX_TIMESTAMP_MS = (1 << 53) - 1
_MAX_U64 = (1 << 64) - 1
_MAX_INTERFACE_INDEX = (1 << 32) - 1
_WINDOW_MS = 5_000
_DAY_MS = 86_400_000
_SOURCE = "macos_pcap_bpf"
_COUNTER = re.compile(r"0|[1-9][0-9]{0,19}")
_WINDOW_FIELDS = {
    "version", "source", "session_id", "generation", "interface_index", "seq",
    "start_ms", "end_ms", "coverage", "gaps", "flows",
}
_GAP_FIELDS = {"source_unconfirmed", "source_drops", "truncated", "capacity_loss", "counter_overflow"}
_FLOW_KEY = ("source_address", "source_port", "destination_address", "destination_port", "protocol")
_FLOW_FIELDS = set(_FLOW_KEY) | {
    "direction", "packets", "captured_bytes", "first_timestamp_ms", "last_timestamp_ms",
}

LIVE_FLOW_HISTORY_SCHEMA_V10: tuple[str, ...] = (
    f"""
    CREATE TABLE live_flow_checkpoint (
        organization_id TEXT PRIMARY KEY NOT NULL REFERENCES workspace_meta(organization_id),
        session_id TEXT NOT NULL,
        scope_digest BLOB NOT NULL CHECK (typeof(scope_digest) = 'blob' AND length(scope_digest) = 32),
        committed_through_seq INTEGER NOT NULL DEFAULT 0 CHECK (
            typeof(committed_through_seq) = 'integer' AND committed_through_seq >= 0
        ),
        last_end_ms INTEGER CHECK (
            last_end_ms IS NULL OR (typeof(last_end_ms) = 'integer' AND last_end_ms BETWEEN 0 AND {_MAX_TIMESTAMP_MS})
        ),
        last_digest BLOB CHECK (
            last_digest IS NULL OR (typeof(last_digest) = 'blob' AND length(last_digest) = 32)
        ),
        CHECK (
            (committed_through_seq = 0 AND last_end_ms IS NULL AND last_digest IS NULL) OR
            (committed_through_seq > 0 AND last_end_ms IS NOT NULL AND last_digest IS NOT NULL)
        )
    )
    """,
    f"""
    CREATE TABLE live_flow_windows (
        save_order INTEGER PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq > 0),
        end_ms INTEGER NOT NULL CHECK (typeof(end_ms) = 'integer' AND end_ms BETWEEN {_WINDOW_MS} AND {_MAX_TIMESTAMP_MS}),
        window_json TEXT NOT NULL CHECK (
            typeof(window_json) = 'text' AND length(CAST(window_json AS BLOB)) BETWEEN 1 AND {MAX_LIVE_FLOW_WINDOW_BYTES}
        ),
        UNIQUE (organization_id, session_id, seq)
    )
    """,
    """
    CREATE INDEX ix_live_flow_windows_scope_order ON live_flow_windows (organization_id, save_order)
    """,
)


class LiveFlowStoreError(ValueError):
    """Safe failure code for validation, admission, and SQLite operations."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class LiveFlowApproval:
    """Trusted broker state returned only after approval is committed."""

    session_id: str
    generation: int
    interface_index: int
    local_addresses: frozenset[str] = field(repr=False)


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _digest(content: str) -> bytes:
    return hashlib.sha256(content.encode("ascii")).digest()


def _scope_digest(approval: LiveFlowApproval) -> bytes:
    return _digest(_canonical([approval.generation, approval.interface_index, sorted(approval.local_addresses)]))


def _integer(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _unicast(value: object) -> IPv4Address | IPv6Address:
    if type(value) is str and 2 <= len(value) <= 39 and "%" not in value:
        try:
            address = ip_address(value)
        except ValueError:
            pass
        else:
            if str(address) == value and not address.is_loopback:
                if isinstance(address, IPv4Address) and 1 <= address.packed[0] < 224:
                    return address
                if isinstance(address, IPv6Address) and not (
                    address.is_unspecified or address.is_multicast or address.ipv4_mapped is not None
                ):
                    return address
    raise LiveFlowStoreError("invalid_live_flow_address")


def _valid_counter(value: object, *, positive: bool = False) -> bool:
    return (
        type(value) is str and len(value) <= 20 and _COUNTER.fullmatch(value) is not None
        and int(value) <= _MAX_U64 and (not positive or value != "0")
    )


def _validate_flow(flow: object, start_ms: int, end_ms: int, local_addresses: frozenset[str] | None) -> tuple:
    if type(flow) is not dict or flow.keys() != _FLOW_FIELDS:
        raise LiveFlowStoreError("invalid_live_flow_tuple")
    source = _unicast(flow["source_address"])
    destination = _unicast(flow["destination_address"])
    direction = flow["direction"]
    first = flow["first_timestamp_ms"]
    if (
        source.version != destination.version or source == destination
        or flow["protocol"] not in ("TCP", "UDP") or direction not in ("inbound", "outbound")
        or not _integer(flow["source_port"], 0, 65535) or not _integer(flow["destination_port"], 0, 65535)
        or not _integer(first, start_ms, end_ms - 1)
        or not _integer(flow["last_timestamp_ms"], first, end_ms - 1)
        or not _valid_counter(flow["packets"], positive=True) or not _valid_counter(flow["captured_bytes"])
    ):
        raise LiveFlowStoreError("invalid_live_flow_tuple")
    if local_addresses is not None:
        source_local = flow["source_address"] in local_addresses
        destination_local = flow["destination_address"] in local_addresses
        if source_local == destination_local or direction != ("outbound" if source_local else "inbound"):
            raise LiveFlowStoreError("live_flow_tuple_out_of_scope")
    return tuple(flow[key] for key in _FLOW_KEY)


def _validate_window(payload: object, approval: LiveFlowApproval | None) -> dict:
    if type(payload) is not dict or payload.keys() != _WINDOW_FIELDS:
        raise LiveFlowStoreError("invalid_live_flow_window")
    start_ms, end_ms = payload["start_ms"], payload["end_ms"]
    if (
        not _integer(payload["version"], 1, 1) or payload["source"] != _SOURCE
        or not _canonical_uuid(payload["session_id"]) or not _integer(payload["generation"], 1, _MAX_U64)
        or not _integer(payload["interface_index"], 1, _MAX_INTERFACE_INDEX)
        or not _integer(payload["seq"], 1, _MAX_SQLITE_INTEGER)
        or not _integer(start_ms, 0, _MAX_TIMESTAMP_MS) or not _integer(end_ms, 0, _MAX_TIMESTAMP_MS)
        or end_ms - start_ms != _WINDOW_MS
    ):
        raise LiveFlowStoreError("invalid_live_flow_window")
    if approval is not None and (payload["session_id"], payload["generation"], payload["interface_index"]) != (
        approval.session_id, approval.generation, approval.interface_index,
    ):
        raise LiveFlowStoreError("stale_live_flow_scope")

    flows, coverage, gaps = payload["flows"], payload["coverage"], payload["gaps"]
    if type(flows) is not list or len(flows) > 256:
        raise LiveFlowStoreError("invalid_live_flow_window")
    if coverage == "partial":
        if type(gaps) is not dict or gaps.keys() != _GAP_FIELDS or (
            any(type(flag) is not bool for flag in gaps.values()) or not any(gaps.values())
        ):
            raise LiveFlowStoreError("invalid_live_flow_coverage")
    elif coverage not in ("complete", "unavailable") or gaps is not None or (coverage == "unavailable" and flows):
        raise LiveFlowStoreError("invalid_live_flow_coverage")

    local_addresses = approval.local_addresses if approval is not None else None
    tuples = {}
    for flow in flows:
        key = _validate_flow(flow, start_ms, end_ms, local_addresses)
        if key in tuples:
            raise LiveFlowStoreError("duplicate_live_flow_tuple")
        tuples[key] = flow
    return {**payload, "flows": [tuples[key] for key in sorted(tuples)]}


def _require_scope(connection: sqlite3.Connection, principal: LocalPrincipal) -> None:
    if connection.execute(
        """SELECT 1 FROM main.workspace_meta
           WHERE singleton = 1 AND installation_id = ? AND workspace_id = ? AND organization_id = ?""",
        (principal.installation_id, principal.workspace_id, principal.organization_id),
    ).fetchone() is None:
        raise LiveFlowStoreError("invalid_scope")


@contextmanager
def _write(connection: sqlite3.Connection, principal: LocalPrincipal) -> Iterator[None]:
    if connection.in_transaction:
        raise LiveFlowStoreError("live_flow_storage_failed")
    try:
        connection.execute("BEGIN IMMEDIATE")
        try:
            _require_scope(connection, principal)
            yield
            connection.execute("COMMIT")
        finally:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            raise LiveFlowStoreError("workspace_storage_pressure") from None
        raise LiveFlowStoreError("live_flow_storage_failed") from None


def approve_live_flow_session(
    connection: sqlite3.Connection, principal: LocalPrincipal, *, generation: int, interface_index: int,
    approved_local_addresses: list[str],
) -> LiveFlowApproval:
    """Bind fresh native storage consent to a new session UUID on an idle leased writer."""
    if (
        not _integer(generation, 1, _MAX_U64) or not _integer(interface_index, 1, _MAX_INTERFACE_INDEX)
        or type(approved_local_addresses) is not list or not 1 <= len(approved_local_addresses) <= 64
    ):
        raise LiveFlowStoreError("invalid_live_flow_scope")
    addresses = frozenset(str(_unicast(address)) for address in approved_local_addresses)
    approval = LiveFlowApproval(str(uuid4()), generation, interface_index, addresses)
    with _write(connection, principal):
        connection.execute(
            """
            INSERT INTO main.live_flow_checkpoint (organization_id, session_id, scope_digest) VALUES (?, ?, ?)
            ON CONFLICT (organization_id) DO UPDATE SET
                session_id = excluded.session_id, scope_digest = excluded.scope_digest,
                committed_through_seq = 0, last_end_ms = NULL, last_digest = NULL
            """,
            (principal.organization_id, approval.session_id, _scope_digest(approval)),
        )
    return approval


def retire_live_flow_session(
    connection: sqlite3.Connection, principal: LocalPrincipal, approval: LiveFlowApproval,
) -> bool:
    """Fence writes for this approval while preserving its retained history."""
    with _write(connection, principal):
        deleted = connection.execute(
            """DELETE FROM main.live_flow_checkpoint
               WHERE organization_id = ? AND session_id = ? AND scope_digest = ?""",
            (principal.organization_id, approval.session_id, _scope_digest(approval)),
        ).rowcount
    return deleted == 1


def _cutoff_ms(connection: sqlite3.Connection, now_ms: int) -> int:
    days, _ = read_storage_policy(connection)
    return max(0, now_ms - days * _DAY_MS)


def _prune_windows(connection: sqlite3.Connection, organization_id: str, cutoff_ms: int, seq: int) -> None:
    connection.execute(
        "DELETE FROM main.live_flow_windows WHERE organization_id = ? AND end_ms < ?",
        (organization_id, cutoff_ms),
    )
    connection.execute(
        """DELETE FROM main.live_flow_windows WHERE save_order IN (
               SELECT save_order FROM main.live_flow_windows WHERE organization_id = ?
               ORDER BY save_order DESC LIMIT -1 OFFSET ?
           )""",
        (organization_id, MAX_RETAINED_LIVE_FLOW_WINDOWS - 1),
    )
    if seq == 1:
        connection.execute(
            """DELETE FROM main.live_flow_windows WHERE organization_id = ? AND session_id IN (
                   SELECT session_id FROM main.live_flow_windows WHERE organization_id = ?
                   GROUP BY session_id ORDER BY max(save_order) DESC LIMIT -1 OFFSET ?
               )""",
            (organization_id, organization_id, MAX_RETAINED_LIVE_FLOW_SESSIONS - 1),
        )


def _require_retry(
    connection: sqlite3.Connection, key: tuple[str, str], seq: int, content: str, last_digest: bytes | None,
) -> None:
    if last_digest is not None:
        identical = last_digest == _digest(content)
    else:
        window = connection.execute(
            """SELECT window_json FROM main.live_flow_windows
               WHERE organization_id = ? AND session_id = ? AND seq = ?""",
            (*key, seq),
        ).fetchone()
        if window is None:
            raise LiveFlowStoreError("live_flow_retry_expired")
        identical = window[0] == content
    if not identical:
        raise LiveFlowStoreError("live_flow_conflict")


def commit_live_flow_window(
    connection: sqlite3.Connection, principal: LocalPrincipal, approval: LiveFlowApproval, payload: object,
    *, now_ms: int,
) -> dict:
    """Commit one window before ACK on a full-sync, quota-limited workspace writer.

    The broker supplies its current approval and trusted UTC milliseconds. Keep the
    approval pinned through commit. Coverage is complete, partial with gap flags,
    or unavailable with an empty flow list. Counters are decimal u64 strings.
    """
    if not _integer(now_ms, 0, _MAX_TIMESTAMP_MS):
        raise LiveFlowStoreError("invalid_live_flow_clock")
    window = _validate_window(payload, approval)
    content = _canonical(window)
    if len(content) > MAX_LIVE_FLOW_WINDOW_BYTES:
        raise LiveFlowStoreError("invalid_live_flow_window")
    seq, end_ms = window["seq"], window["end_ms"]
    key = (principal.organization_id, approval.session_id)

    with _write(connection, principal):
        checkpoint = connection.execute(
            """SELECT committed_through_seq, last_end_ms, last_digest FROM main.live_flow_checkpoint
               WHERE organization_id = ? AND session_id = ? AND scope_digest = ?""",
            (*key, _scope_digest(approval)),
        ).fetchone()
        if checkpoint is None:
            raise LiveFlowStoreError("stale_live_flow_scope")
        committed, last_end_ms, last_digest = checkpoint
        if seq <= committed:
            _require_retry(connection, key, seq, content, last_digest if seq == committed else None)
        else:
            if seq != committed + 1 or (last_end_ms is not None and window["start_ms"] < last_end_ms):
                raise LiveFlowStoreError("live_flow_conflict")
            if end_ms > now_ms:
                raise LiveFlowStoreError("invalid_live_flow_window")
            cutoff_ms = _cutoff_ms(connection, now_ms)
            if end_ms < cutoff_ms:
                raise LiveFlowStoreError("live_flow_window_expired")
            # Reserve the next cursor before pruning, even when every previous row expires.
            save_order, = connection.execute("SELECT coalesce(max(save_order), 0) FROM main.live_flow_windows").fetchone()
            _prune_windows(connection, principal.organization_id, cutoff_ms, seq)
            connection.execute(
                """INSERT INTO main.live_flow_windows (save_order, organization_id, session_id, seq, end_ms, window_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (save_order + 1, *key, seq, end_ms, content),
            )
            connection.execute(
                """UPDATE main.live_flow_checkpoint SET committed_through_seq = ?, last_end_ms = ?, last_digest = ?
                   WHERE organization_id = ? AND session_id = ?""",
                (seq, end_ms, _digest(content), *key),
            )
    return {"session_id": approval.session_id, "committed_through_seq": seq}


def read_live_flow_history(
    connection: sqlite3.Connection, principal: LocalPrincipal, *, now_ms: int, session_id: str | None = None,
    before: int | None = None, limit: int = MAX_LIVE_FLOW_HISTORY_PAGE,
) -> dict:
    """Page retained workspace windows newest first on a leased read snapshot."""
    if (
        not _integer(now_ms, 0, _MAX_TIMESTAMP_MS) or not _integer(limit, 1, MAX_LIVE_FLOW_HISTORY_PAGE)
        or (session_id is not None and not _canonical_uuid(session_id))
        or (before is not None and not _integer(before, 1, _MAX_SQLITE_INTEGER))
    ):
        raise LiveFlowStoreError("invalid_live_flow_page")
    _require_scope(connection, principal)
    query = """
        SELECT save_order, session_id, seq, end_ms,
               CASE WHEN length(CAST(window_json AS BLOB)) <= ? THEN window_json END
        FROM main.live_flow_windows WHERE organization_id = ? AND end_ms >= ?
    """
    args = [MAX_LIVE_FLOW_WINDOW_BYTES, principal.organization_id, _cutoff_ms(connection, now_ms)]
    if session_id is not None:
        query += " AND session_id = ?"
        args.append(session_id)
    if before is not None:
        query += " AND save_order < ?"
        args.append(before)
    rows = connection.execute(query + " ORDER BY save_order DESC LIMIT ?", (*args, limit + 1)).fetchall()
    windows = []
    for _, stored_session, seq, end_ms, content in rows[:limit]:
        try:
            window = _validate_window(json.loads(content), None)
        except (TypeError, ValueError, RecursionError):
            raise LiveFlowStoreError("corrupt_live_flow_window") from None
        if (window["session_id"], window["seq"], window["end_ms"]) != (stored_session, seq, end_ms):
            raise LiveFlowStoreError("corrupt_live_flow_window")
        windows.append(window)
    return {"windows": windows, "next_cursor": rows[limit - 1][0] if len(rows) > limit else None}
