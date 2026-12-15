"""
[INPUT]: Uses ordered one-record TelemetryBatch entries and a SQLite read snapshot scoped by LocalPrincipal.
[OUTPUT]: Provides validate_paired_replay_admission and redacted PairedReplayAdmissionError codes.
[POS]: Checks the queued telemetry suffix after the paired rollback caller verifies committed receipts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from itertools import groupby

from ..identity import LocalPrincipal
from ..telemetry_contract import TelemetryBatch


_SCOPE = "organization_id = ? AND sensor_id = ? AND session_id = ?"
_CONFLICT = "paired_rollback_replay_conflict"
_UNAVAILABLE = "paired_rollback_replay_unavailable"


class PairedReplayAdmissionError(ValueError):
    """A redacted replay admission failure."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _observation_floor(
    connection: sqlite3.Connection, key: tuple[str, str, str], committed: int, started_at_ms: int,
) -> int:
    last_sample = connection.execute(
        f"SELECT seq, observed_at_ms FROM main.telemetry_windows WHERE {_SCOPE} ORDER BY seq DESC LIMIT 1",
        key,
    ).fetchone()
    # An active session advances beyond start by committing samples.
    if last_sample is None:
        if committed > 1:
            raise PairedReplayAdmissionError(_CONFLICT)
        observed_at_ms = started_at_ms
    else:
        seq, observed_at_ms = last_sample
        if seq < 2 or seq != committed or observed_at_ms < started_at_ms:
            raise PairedReplayAdmissionError(_CONFLICT)

    if connection.execute(
        f"SELECT 1 FROM main.telemetry_receipts WHERE {_SCOPE} AND seq > ? LIMIT 1",
        (*key, committed),
    ).fetchone() is not None:
        raise PairedReplayAdmissionError(_CONFLICT)
    return observed_at_ms


def validate_paired_replay_admission(
    connection: sqlite3.Connection, principal: LocalPrincipal, batches: Sequence[TelemetryBatch],
) -> None:
    """Check queued transitions in the caller's read transaction after committed receipt checks."""
    if not batches:
        return

    try:
        if not connection.in_transaction:
            raise PairedReplayAdmissionError(_UNAVAILABLE)

        scope = (principal.organization_id, principal.installation_id)
        previous: tuple[str, int] | None = None
        for session_id, entries in groupby(batches, key=lambda batch: batch.session_id):
            key = (*scope, session_id)
            session = connection.execute(
                f"SELECT committed_through_seq, status, started_at_ms, ended_at_ms "
                f"FROM main.telemetry_sessions WHERE {_SCOPE}",
                key,
            ).fetchone()
            committed, status, started_at_ms, ended_at_ms = (0, None, 0, None) if session is None else session
            if session is not None and committed == 0:
                raise PairedReplayAdmissionError(_CONFLICT)

            active = status == "active"
            last_observed = None
            for batch in entries:
                if len(batch.records) != 1:
                    raise PairedReplayAdmissionError(_CONFLICT)
                record = batch.records[0]
                position = (session_id, record.seq)
                if previous is not None and position <= previous:
                    raise PairedReplayAdmissionError(_CONFLICT)
                previous = position
                if record.seq <= committed:
                    continue

                if last_observed is None:
                    if session is not None and (not active or ended_at_ms is not None):
                        raise PairedReplayAdmissionError(_CONFLICT)
                    last_observed = _observation_floor(connection, key, committed, started_at_ms)

                if record.seq != committed + 1 or record.observed_at_ms < last_observed:
                    raise PairedReplayAdmissionError(_CONFLICT)
                if record.kind == "start":
                    if committed != 0:
                        raise PairedReplayAdmissionError(_CONFLICT)
                elif not active:
                    raise PairedReplayAdmissionError(_CONFLICT)

                active = record.kind in ("start", "sample")
                committed = record.seq
                last_observed = record.observed_at_ms
    except sqlite3.Error:
        raise PairedReplayAdmissionError(_UNAVAILABLE) from None
