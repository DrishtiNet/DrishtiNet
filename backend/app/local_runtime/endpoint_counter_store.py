"""
[INPUT]: Uses the endpoint registry's leased writer, the workspace storage policy, and verified aggregate intervals.
[OUTPUT]: Reads replay eligibility and writes counter intervals and checkpoints in the caller’s transaction.
[POS]: Rechecks credential admission and preserves replay state independently of retained counter history.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import sqlite3
from dataclasses import dataclass
from struct import pack

from .endpoint_peer_registry import EndpointPeerStoreError, _peer_write, _require_scope
from .identity import LocalPrincipal, _canonical_uuid
from .storage_quota import StorageQuotaError, read_storage_policy

MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS = 512
_MAX_SEQUENCE = (1 << 63) - 1
_MAX_TIMESTAMP_MS = (1 << 53) - 1
_MAX_COUNTER = (1 << 64) - 1
_DIGEST_BYTES = 32
_DAY_MS = 86_400_000

ENDPOINT_COUNTER_SCHEMA: tuple[str, ...] = (
    f"""
    CREATE TABLE endpoint_counter_checkpoint (
        organization_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = {_DIGEST_BYTES}),
        committed_through_seq INTEGER NOT NULL CHECK (
            typeof(committed_through_seq) = 'integer' AND committed_through_seq > 0
        ),
        last_end_ms INTEGER NOT NULL CHECK (
            typeof(last_end_ms) = 'integer' AND last_end_ms BETWEEN 1 AND {_MAX_TIMESTAMP_MS}
        ),
        last_replay_digest BLOB NOT NULL CHECK (
            typeof(last_replay_digest) = 'blob' AND length(last_replay_digest) = {_DIGEST_BYTES}
        ),
        PRIMARY KEY (organization_id, endpoint_id, fingerprint),
        FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoint_peers (organization_id, endpoint_id)
    )
    """,
    f"""
    CREATE TABLE endpoint_counter_intervals (
        save_order INTEGER PRIMARY KEY,
        organization_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL,
        seq INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq > 0),
        start_ms INTEGER NOT NULL CHECK (typeof(start_ms) = 'integer' AND start_ms >= 0),
        end_ms INTEGER NOT NULL CHECK (typeof(end_ms) = 'integer' AND end_ms BETWEEN start_ms + 1 AND {_MAX_TIMESTAMP_MS}),
        rx_packets TEXT NOT NULL CHECK (length(rx_packets) BETWEEN 1 AND 20),
        tx_packets TEXT NOT NULL CHECK (length(tx_packets) BETWEEN 1 AND 20),
        rx_bytes TEXT NOT NULL CHECK (length(rx_bytes) BETWEEN 1 AND 20),
        tx_bytes TEXT NOT NULL CHECK (length(tx_bytes) BETWEEN 1 AND 20),
        replay_digest BLOB NOT NULL CHECK (typeof(replay_digest) = 'blob' AND length(replay_digest) = {_DIGEST_BYTES}),
        UNIQUE (organization_id, endpoint_id, fingerprint, seq),
        FOREIGN KEY (organization_id, endpoint_id, fingerprint)
            REFERENCES endpoint_counter_checkpoint (organization_id, endpoint_id, fingerprint)
    )
    """,
    """
    CREATE INDEX ix_endpoint_counter_intervals_scope_order ON endpoint_counter_intervals (organization_id, save_order)
    """,
)


class EndpointCounterStoreError(ValueError):
    """Safe failure code for endpoint counter admission and SQLite writes."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class EndpointCounterReport:
    endpoint_id: str
    fingerprint: bytes
    seq: int
    start_ms: int
    end_ms: int
    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int


@dataclass(frozen=True, slots=True)
class EndpointCounterReceipt:
    endpoint_id: str
    fingerprint: bytes
    committed_through_seq: int


def _integer(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _validate_report(report: EndpointCounterReport, digest: bytes, now_ms: int) -> tuple[int, int, int, int]:
    counters = (report.rx_packets, report.tx_packets, report.rx_bytes, report.tx_bytes)
    if (
        not _canonical_uuid(report.endpoint_id)
        or type(report.fingerprint) is not bytes or len(report.fingerprint) != _DIGEST_BYTES
        or type(digest) is not bytes or len(digest) != _DIGEST_BYTES
        or not _integer(report.seq, 1, _MAX_SEQUENCE)
        or not _integer(now_ms, 0, _MAX_TIMESTAMP_MS)
        or not _integer(report.start_ms, 0, _MAX_TIMESTAMP_MS)
        or not _integer(report.end_ms, report.start_ms + 1, _MAX_TIMESTAMP_MS)
        or any(not _integer(value, 0, _MAX_COUNTER) for value in counters)
    ):
        raise EndpointCounterStoreError("invalid_endpoint_counter_report")
    return counters


def commit_endpoint_counter_report(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    report: EndpointCounterReport,
    *,
    digest: bytes,
    now_ms: int,
) -> EndpointCounterReceipt:
    """Commit a verified report on the idle, quota-limited leased workspace writer.

    The caller supplies the verified frame digest and trusted UTC milliseconds.
    The latest receipt survives history pruning. Earlier receipts require a retained interval.
    """
    try:
        with _peer_write(connection, principal):
            persist_endpoint_counter_report(connection, principal, report, digest=digest, now_ms=now_ms)
    except (EndpointPeerStoreError, StorageQuotaError) as error:
        raise EndpointCounterStoreError(str(error)) from None
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            raise EndpointCounterStoreError("workspace_storage_pressure") from None
        raise EndpointCounterStoreError("endpoint_counter_storage_failed") from None
    return EndpointCounterReceipt(report.endpoint_id, report.fingerprint, report.seq)


def persist_endpoint_counter_report(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    report: EndpointCounterReport,
    *,
    digest: bytes,
    now_ms: int,
) -> tuple[bytes, bool]:
    """Return the replay digest and whether this transaction inserted the interval."""
    if not connection.in_transaction:
        raise EndpointCounterStoreError("workspace_transaction_required")
    replay_digest, inserted, counters = _check_endpoint_counter_report(connection, principal, report, digest, now_ms)
    if inserted:
        key = (principal.organization_id, report.endpoint_id, report.fingerprint)
        _insert_interval(connection, key, report, counters, replay_digest, now_ms)
    return replay_digest, inserted


def _check_endpoint_counter_report(connection, principal, report, digest, now_ms):
    """Validate ordering and replay identity within the caller's workspace snapshot."""
    _require_scope(connection, principal)
    counters = _validate_report(report, digest, now_ms)
    # Bind the typed values to the transport digest so retries verify both inputs.
    replay_digest = hashlib.sha256(digest + pack(">7Q", report.seq, report.start_ms, report.end_ms, *counters)).digest()
    key = (principal.organization_id, report.endpoint_id, report.fingerprint)

    if connection.execute(
        """SELECT 1 FROM main.endpoint_peers
           WHERE organization_id = ? AND endpoint_id = ? AND fingerprint = ? AND revoked_at_ms IS NULL""",
        key,
    ).fetchone() is None:
        raise EndpointCounterStoreError("inactive_endpoint_counter_credential")

    checkpoint = connection.execute(
        """SELECT committed_through_seq, last_end_ms, last_replay_digest FROM main.endpoint_counter_checkpoint
           WHERE organization_id = ? AND endpoint_id = ? AND fingerprint = ?""",
        key,
    ).fetchone()
    committed, last_end_ms, last_digest = checkpoint if checkpoint is not None else (0, 0, None)
    if report.seq == committed:
        if replay_digest != last_digest:
            raise EndpointCounterStoreError("endpoint_counter_conflict")
    elif report.seq < committed:
        prior = connection.execute(
            """SELECT replay_digest FROM main.endpoint_counter_intervals
               WHERE organization_id = ? AND endpoint_id = ? AND fingerprint = ? AND seq = ?""",
            (*key, report.seq),
        ).fetchone()
        if prior is None:
            raise EndpointCounterStoreError("endpoint_counter_retry_expired")
        if replay_digest != prior[0]:
            raise EndpointCounterStoreError("endpoint_counter_conflict")
    else:
        if report.seq != committed + 1:
            raise EndpointCounterStoreError("endpoint_counter_sequence_gap")
        if report.start_ms < last_end_ms:
            raise EndpointCounterStoreError("endpoint_counter_conflict")
        if report.end_ms > now_ms:
            raise EndpointCounterStoreError("invalid_endpoint_counter_report")
    return replay_digest, report.seq > committed, counters


def _insert_interval(
    connection: sqlite3.Connection,
    key: tuple[str, str, bytes],
    report: EndpointCounterReport,
    counters: tuple[int, int, int, int],
    replay_digest: bytes,
    now_ms: int,
) -> None:
    days, _ = read_storage_policy(connection)
    cutoff_ms = max(0, now_ms - days * _DAY_MS)
    if report.end_ms < cutoff_ms:
        raise EndpointCounterStoreError("endpoint_counter_interval_expired")

    connection.execute(
        """INSERT INTO main.endpoint_counter_checkpoint
           (organization_id, endpoint_id, fingerprint, committed_through_seq, last_end_ms, last_replay_digest)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT (organization_id, endpoint_id, fingerprint) DO UPDATE SET
               committed_through_seq = excluded.committed_through_seq,
               last_end_ms = excluded.last_end_ms,
               last_replay_digest = excluded.last_replay_digest""",
        (*key, report.seq, report.end_ms, replay_digest),
    )
    connection.execute(
        """INSERT INTO main.endpoint_counter_intervals
           (organization_id, endpoint_id, fingerprint, seq, start_ms, end_ms,
            rx_packets, tx_packets, rx_bytes, tx_bytes, replay_digest)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (*key, report.seq, report.start_ms, report.end_ms, *map(str, counters), replay_digest),
    )
    connection.execute(
        "DELETE FROM main.endpoint_counter_intervals WHERE organization_id = ? AND end_ms < ?",
        (key[0], cutoff_ms),
    )
    connection.execute(
        """DELETE FROM main.endpoint_counter_intervals WHERE save_order IN (
               SELECT save_order FROM main.endpoint_counter_intervals WHERE organization_id = ?
               ORDER BY save_order DESC LIMIT -1 OFFSET ?
           )""",
        (key[0], MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS),
    )
