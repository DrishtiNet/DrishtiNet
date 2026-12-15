"""
[INPUT]: Takes admitted danie-flow-v1 frames for one leased workspace, endpoint, and generation.
[OUTPUT]: Stores immutable frame bytes in a package-local SQLite file and reports pending, committed, conflict, or loss.
[POS]: Durable intake for DN-F03. It is not the desktop migration chain and it accepts no command channel.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .codec import (
    MAC_LEN,
    AdmitContext,
    FlowRejection,
    decode,
    frame_sha256,
)

MAX_PENDING = 4
_MAX_I64 = (1 << 63) - 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS flow_frame (
    workspace_id BLOB NOT NULL,
    endpoint_id BLOB NOT NULL,
    sequence INTEGER NOT NULL,
    frame BLOB NOT NULL,
    frame_digest BLOB NOT NULL,
    coverage INTEGER NOT NULL,
    reasons INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'committed', 'retired')),
    available_at_ms INTEGER,
    PRIMARY KEY (workspace_id, endpoint_id, sequence)
);
CREATE TABLE IF NOT EXISTS flow_session (
    workspace_id BLOB NOT NULL,
    endpoint_id BLOB NOT NULL,
    revoked INTEGER NOT NULL,
    queue_overflow_count INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, endpoint_id)
);
"""


@dataclass(frozen=True, slots=True)
class StoredFrame:
    """One stored window. `frame` is the original admitted bytes."""

    sequence: int
    frame: bytes
    frame_digest: bytes
    coverage: int
    reasons: int
    status: str
    available_at_ms: int | None


@dataclass(frozen=True, slots=True)
class IntakeReceipt:
    """Result of an accepted submit or acknowledge."""

    sequence: int
    status: str
    frame_digest: bytes
    coverage: int
    queue_overflow_count: int


class FlowIntake:
    """Bounded outbox for one endpoint. Pending work is durable before acknowledgement."""

    def __init__(
        self,
        path: str | Path,
        *,
        workspace_id: bytes,
        endpoint_id: bytes,
        engine_generation: int,
        keys: tuple[tuple[bytes, bytes], ...],
    ) -> None:
        self.path = str(path)
        self._workspace_id = workspace_id
        self._endpoint_id = endpoint_id
        self._generation = engine_generation
        self._keys = keys
        self._conn = sqlite3.connect(self.path, isolation_level=None)
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(_SCHEMA)
        self._conn.execute(
            """
            INSERT INTO flow_session (workspace_id, endpoint_id, revoked, queue_overflow_count)
            VALUES (?, ?, 0, 0)
            ON CONFLICT (workspace_id, endpoint_id) DO NOTHING
            """,
            (workspace_id, endpoint_id),
        )

    def close(self) -> None:
        self._conn.close()

    def submit(self, frame: bytes) -> IntakeReceipt:
        """Validate and queue a frame. Exact bytes retry; conflicting bytes are rejected."""
        self._require_open()
        if self._is_revoked():
            raise FlowRejection("revoked")
        decoded = decode(frame, self._context())
        if decoded.envelope.endpoint_id != self._endpoint_id:
            raise FlowRejection("malformed")
        sequence = decoded.envelope.sequence
        if sequence > _MAX_I64:
            raise FlowRejection("malformed")
        digest = frame_sha256(frame)
        if digest != decoded.frame_sha256 or len(digest) != MAC_LEN:
            raise FlowRejection("malformed")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if self._is_revoked():
                self._conn.rollback()
                raise FlowRejection("revoked")
            row = self._row(sequence)
            if row is not None:
                if row.frame != frame:
                    self._conn.rollback()
                    raise FlowRejection("conflict")
                overflow = self._overflow_count()
                self._conn.commit()
                return IntakeReceipt(sequence, row.status, row.frame_digest, row.coverage, overflow)
            pending = self._pending_count()
            if pending >= MAX_PENDING:
                self._conn.execute(
                    """
                    UPDATE flow_session
                    SET queue_overflow_count = queue_overflow_count + 1
                    WHERE workspace_id = ? AND endpoint_id = ?
                    """,
                    (self._workspace_id, self._endpoint_id),
                )
                overflow = self._overflow_count()
                self._conn.commit()
                raise FlowRejection("queue_overflow", loss=overflow)
            self._conn.execute(
                """
                INSERT INTO flow_frame (
                    workspace_id, endpoint_id, sequence, frame, frame_digest,
                    coverage, reasons, status, available_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL)
                """,
                (
                    self._workspace_id,
                    self._endpoint_id,
                    sequence,
                    frame,
                    digest,
                    decoded.envelope.coverage,
                    decoded.envelope.reasons,
                ),
            )
            overflow = self._overflow_count()
            self._conn.commit()
        except FlowRejection:
            raise
        except Exception:
            self._conn.rollback()
            raise
        return IntakeReceipt(sequence, "pending", digest, decoded.envelope.coverage, overflow)

    def acknowledge(self, sequence: int, frame_digest: bytes, *, available_at_ms: int) -> IntakeReceipt:
        """Commit one pending frame. A dropped call leaves the row pending. A wrong digest conflicts."""
        self._require_open()
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0 or sequence > _MAX_I64:
            raise FlowRejection("malformed")
        if isinstance(available_at_ms, bool) or not isinstance(available_at_ms, int) or available_at_ms < 0 or available_at_ms > _MAX_I64:
            raise FlowRejection("malformed")
        if not isinstance(frame_digest, (bytes, bytearray)) or len(frame_digest) != MAC_LEN:
            raise FlowRejection("malformed")
        if self._is_revoked():
            raise FlowRejection("revoked")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if self._is_revoked():
                self._conn.rollback()
                raise FlowRejection("revoked")
            row = self._row(sequence)
            if row is None:
                self._conn.rollback()
                raise FlowRejection("unknown_receipt")
            if row.status == "retired":
                self._conn.rollback()
                raise FlowRejection("revoked")
            if row.frame_digest != bytes(frame_digest) or frame_sha256(row.frame) != bytes(frame_digest):
                self._conn.rollback()
                raise FlowRejection("conflict")
            if row.status == "pending":
                self._conn.execute(
                    """
                    UPDATE flow_frame
                    SET status = 'committed', available_at_ms = ?
                    WHERE workspace_id = ? AND endpoint_id = ? AND sequence = ? AND status = 'pending'
                    """,
                    (available_at_ms, self._workspace_id, self._endpoint_id, sequence),
                )
                row = self._row(sequence)
            overflow = self._overflow_count()
            self._conn.commit()
        except FlowRejection:
            raise
        except Exception:
            self._conn.rollback()
            raise
        if row is None:
            raise FlowRejection("unknown_receipt")
        return IntakeReceipt(sequence, row.status, row.frame_digest, row.coverage, overflow)

    def revoke(self) -> None:
        """Stop intake and retire queued frames so they cannot be committed later."""
        self._require_open()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "UPDATE flow_session SET revoked = 1 WHERE workspace_id = ? AND endpoint_id = ?",
                (self._workspace_id, self._endpoint_id),
            )
            self._conn.execute(
                """
                UPDATE flow_frame
                SET status = 'retired'
                WHERE workspace_id = ? AND endpoint_id = ? AND status = 'pending'
                """,
                (self._workspace_id, self._endpoint_id),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def get(self, sequence: int) -> StoredFrame | None:
        self._require_open()
        return self._row(sequence)

    def overflow_count(self) -> int:
        self._require_open()
        return self._overflow_count()

    def pending_count(self) -> int:
        self._require_open()
        return self._pending_count()

    def _context(self) -> AdmitContext:
        return AdmitContext(
            workspace_id=self._workspace_id,
            engine_generation=self._generation,
            keys=self._keys,
        )

    def _require_open(self) -> None:
        if self._conn is None:
            raise FlowRejection("malformed")

    def _is_revoked(self) -> bool:
        row = self._conn.execute(
            "SELECT revoked FROM flow_session WHERE workspace_id = ? AND endpoint_id = ?",
            (self._workspace_id, self._endpoint_id),
        ).fetchone()
        return row is not None and row[0] == 1

    def _overflow_count(self) -> int:
        row = self._conn.execute(
            "SELECT queue_overflow_count FROM flow_session WHERE workspace_id = ? AND endpoint_id = ?",
            (self._workspace_id, self._endpoint_id),
        ).fetchone()
        return int(row[0]) if row is not None else 0

    def _pending_count(self) -> int:
        row = self._conn.execute(
            """
            SELECT COUNT(*) FROM flow_frame
            WHERE workspace_id = ? AND endpoint_id = ? AND status = 'pending'
            """,
            (self._workspace_id, self._endpoint_id),
        ).fetchone()
        return int(row[0])

    def _row(self, sequence: int) -> StoredFrame | None:
        row = self._conn.execute(
            """
            SELECT sequence, frame, frame_digest, coverage, reasons, status, available_at_ms
            FROM flow_frame
            WHERE workspace_id = ? AND endpoint_id = ? AND sequence = ?
            """,
            (self._workspace_id, self._endpoint_id, sequence),
        ).fetchone()
        if row is None:
            return None
        return StoredFrame(
            sequence=int(row[0]),
            frame=bytes(row[1]),
            frame_digest=bytes(row[2]),
            coverage=int(row[3]),
            reasons=int(row[4]),
            status=str(row[5]),
            available_at_ms=None if row[6] is None else int(row[6]),
        )
