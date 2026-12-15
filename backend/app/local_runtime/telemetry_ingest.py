"""
[INPUT]: Receives validated interval records and a leased SQLite writer scoped by the desktop principal.
[OUTPUT]: Canonicalizes receipt digests and commits telemetry, returning a bounded acknowledgement.
[POS]: Owns the deduplication transaction between the native spool and the workspace.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3

from .telemetry_contract import TelemetryAck, TelemetryBatch, TelemetryRecord
from .workspace import WorkspaceError


class TelemetryConflict(Exception):
    """The batch cannot extend the previously committed session."""


_TERMINAL_STATUS = {"pause": "paused", "revoke": "revoked", "unavailable": "unavailable", "quit": "quit"}


def telemetry_record_digest(record: TelemetryRecord) -> str:
    return hashlib.sha256(record.model_dump_json().encode("utf-8")).hexdigest()


def ingest_batch(
    connection: sqlite3.Connection,
    organization_id: str,
    sensor_id: str,
    batch: TelemetryBatch,
) -> TelemetryAck:
    if connection.in_transaction:
        raise WorkspaceError("telemetry_storage_failed")

    key = (organization_id, sensor_id, batch.session_id)
    where = "organization_id = ? AND sensor_id = ? AND session_id = ?"
    try:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute(
            f"SELECT committed_through_seq, status, started_at_ms FROM telemetry_sessions WHERE {where}", key
        ).fetchone()
        committed, status, last_observed = current or (0, None, 0)
        if status == "active":
            last_sample = connection.execute(
                f"SELECT observed_at_ms FROM telemetry_windows WHERE {where} ORDER BY seq DESC LIMIT 1", key
            ).fetchone()
            if last_sample:
                last_observed = last_sample[0]

        for record in batch.records:
            digest = telemetry_record_digest(record)
            if record.seq <= committed:
                known = connection.execute(
                    f"SELECT record_digest FROM telemetry_receipts WHERE {where} AND seq = ?",
                    (*key, record.seq),
                ).fetchone()
                if known != (digest,):
                    raise TelemetryConflict
                continue

            if record.seq != committed + 1 or record.observed_at_ms < last_observed:
                raise TelemetryConflict
            if record.kind == "start" and status is None:
                connection.execute(
                    "INSERT INTO telemetry_sessions "
                    "(organization_id, sensor_id, session_id, started_at_ms, status) "
                    "VALUES (?, ?, ?, ?, 'active')",
                    (*key, record.observed_at_ms),
                )
                status = "active"
            elif status != "active" or record.kind == "start":
                raise TelemetryConflict
            elif record.kind == "sample":
                connection.execute(
                    "INSERT INTO telemetry_windows "
                    "(organization_id, sensor_id, session_id, seq, observed_at_ms, rx_bytes, tx_bytes, "
                    "rx_packets, tx_packets) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (*key, record.seq, record.observed_at_ms, record.rx_bytes, record.tx_bytes,
                     record.rx_packets, record.tx_packets),
                )
            else:
                status = _TERMINAL_STATUS[record.kind]
                connection.execute(
                    f"UPDATE telemetry_sessions SET status = ?, ended_at_ms = ? WHERE {where}",
                    (status, record.observed_at_ms, *key),
                )

            connection.execute(
                "INSERT INTO telemetry_receipts "
                "(organization_id, sensor_id, session_id, seq, record_digest) VALUES (?, ?, ?, ?, ?)",
                (*key, record.seq, digest),
            )
            committed = record.seq
            last_observed = record.observed_at_ms

        if current is None or committed > current[0]:
            connection.execute(f"UPDATE telemetry_sessions SET committed_through_seq = ? WHERE {where}",
                               (committed, *key))
        connection.execute("COMMIT")
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            raise WorkspaceError("workspace_storage_pressure") from None
        raise WorkspaceError("telemetry_storage_failed") from None
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")

    # A replay can cover only part of the durable prefix. Bound its ACK to this submission.
    return TelemetryAck(session_id=batch.session_id, committed_through_seq=batch.records[-1].seq)
