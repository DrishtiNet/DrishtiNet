"""
[INPUT]: Reads a leased SQLite snapshot using the verified workspace and installation identity.
[OUTPUT]: Projects bounded coverage summaries and cursor-paginated committed counter windows.
[POS]: Reads workspace- and sensor-scoped telemetry with persisted session state.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import base64
import json
import sqlite3
from uuid import UUID


_MAX_PAGE_SIZE = 50
_MAX_CURSOR_LENGTH = 128
_SQLITE_MAX_INTEGER = (1 << 63) - 1


class InvalidCoverageCursor(ValueError):
    """The history cursor is malformed or noncanonical."""


def _encode_cursor(key: tuple[int, str, int]) -> str:
    payload = json.dumps(key, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> tuple[int, str, int]:
    try:
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= _MAX_CURSOR_LENGTH:
            raise ValueError
        padded = cursor + "=" * (-len(cursor) % 4)
        fields = json.loads(base64.b64decode(padded, altchars=b"-_", validate=True))
        if not isinstance(fields, list) or len(fields) != 3:
            raise ValueError
        observed_at_ms, session_id, seq = fields
        if (
            type(observed_at_ms) is not int
            or not 0 <= observed_at_ms <= _SQLITE_MAX_INTEGER
            or not isinstance(session_id, str)
            or str(UUID(session_id)) != session_id
            or type(seq) is not int
            or not 1 <= seq <= _SQLITE_MAX_INTEGER
        ):
            raise ValueError
        key = (observed_at_ms, session_id, seq)
        if _encode_cursor(key) != cursor:
            raise ValueError
    except ValueError:
        raise InvalidCoverageCursor("invalid telemetry cursor") from None
    return key


def read_coverage(connection: sqlite3.Connection, organization_id: str, sensor_id: str) -> dict:
    key = (organization_id, sensor_id)
    sessions = connection.execute(
        """
        SELECT session_id, started_at_ms, ended_at_ms, status, committed_through_seq
        FROM telemetry_sessions WHERE organization_id = ? AND sensor_id = ?
        ORDER BY started_at_ms DESC, session_id DESC LIMIT 21
        """,
        key,
    ).fetchall()
    windows = connection.execute(
        """
        SELECT session_id, seq, observed_at_ms, rx_bytes, tx_bytes, rx_packets, tx_packets
        FROM telemetry_windows WHERE organization_id = ? AND sensor_id = ?
        ORDER BY observed_at_ms DESC, session_id DESC, seq DESC LIMIT 201
        """,
        key,
    ).fetchall()
    return {
        "source": "interface_counters",
        "coverage": "observed_intervals" if windows else "unknown" if sessions else "empty",
        "sessions": [dict(row) for row in sessions[:20]],
        "windows": [dict(row) for row in windows[:200]],
        "sessions_truncated": len(sessions) > 20,
        "windows_truncated": len(windows) > 200,
    }


def read_coverage_page(
    connection: sqlite3.Connection,
    organization_id: str,
    sensor_id: str,
    *,
    limit: int = _MAX_PAGE_SIZE,
    after: str | None = None,
) -> dict:
    if type(limit) is not int or not 1 <= limit <= _MAX_PAGE_SIZE:
        raise ValueError("telemetry page limit must be between 1 and 50")

    query = """
        SELECT w.observed_at_ms, w.session_id, w.seq,
               w.rx_bytes, w.tx_bytes, w.rx_packets, w.tx_packets, s.status
        FROM telemetry_windows AS w INDEXED BY ix_telemetry_windows_scope_observed_at
        JOIN telemetry_sessions AS s
          ON s.organization_id = w.organization_id
         AND s.sensor_id = w.sensor_id
         AND s.session_id = w.session_id
        WHERE w.organization_id = ? AND w.sensor_id = ?
          AND w.seq <= s.committed_through_seq
    """
    parameters: tuple[str | int, ...] = (organization_id, sensor_id)
    if after is not None:
        query += " AND (w.observed_at_ms, w.session_id, w.seq) < (?, ?, ?)"
        parameters += _decode_cursor(after)
    query += " ORDER BY w.observed_at_ms DESC, w.session_id DESC, w.seq DESC LIMIT ?"
    rows = connection.execute(query, (*parameters, limit + 1)).fetchall()
    page = rows[:limit]
    return {
        "source": "interface_counters",
        "windows": [
            {
                "session_id": session_id,
                "seq": str(seq),
                "observed_at_ms": observed_at_ms,
                "rx_bytes": str(rx_bytes),
                "tx_bytes": str(tx_bytes),
                "rx_packets": str(rx_packets),
                "tx_packets": str(tx_packets),
                "session_status": status,
            }
            for observed_at_ms, session_id, seq, rx_bytes, tx_bytes, rx_packets, tx_packets, status in page
        ],
        "next_cursor": _encode_cursor(page[-1][:3]) if len(rows) > limit else None,
    }
