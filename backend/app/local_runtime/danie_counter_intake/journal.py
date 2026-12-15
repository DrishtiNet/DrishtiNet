"""
[INPUT]: Takes frame bytes, the current principal, the enrolled key, and a server challenge.
[OUTPUT]: Stores one evidence row per frame digest and returns the same receipt for identical bytes.
[POS]: Narrow receipt journal. The leased counter store needs the full workspace schema, which this package does not open.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
from uuid import RFC_4122, UUID

from ..endpoint_counter_contract import verify_endpoint_counter_report
from ..identity import LocalPrincipal

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS journal_scope (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        installation_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        organization_id TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS retired_key (
        workspace_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL,
        PRIMARY KEY (workspace_id, fingerprint)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS counter_checkpoint (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL,
        committed_through_seq INTEGER NOT NULL,
        last_end_ms INTEGER NOT NULL,
        PRIMARY KEY (workspace_id, endpoint_id, fingerprint)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS counter_evidence (
        evidence_digest BLOB PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL,
        sequence INTEGER NOT NULL,
        interval_start_ms INTEGER NOT NULL,
        interval_end_ms INTEGER NOT NULL,
        rx_packets INTEGER NOT NULL,
        tx_packets INTEGER NOT NULL,
        rx_bytes INTEGER NOT NULL,
        tx_bytes INTEGER NOT NULL,
        nonce BLOB NOT NULL,
        receipt_state TEXT NOT NULL CHECK (receipt_state IN ('committed', 'unknown')),
        observed_address TEXT,
        UNIQUE (workspace_id, endpoint_id, fingerprint, sequence)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS consumed_nonce (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        nonce BLOB NOT NULL,
        evidence_digest BLOB NOT NULL,
        PRIMARY KEY (workspace_id, endpoint_id, nonce)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS disconnect_receipt (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        generation INTEGER NOT NULL,
        PRIMARY KEY (workspace_id, endpoint_id, generation)
    )
    """,
)


class CounterJournalError(ValueError):
    """The journal refused a frame or a scope change."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class EvidenceReceipt:
    endpoint_id: str
    sequence: int
    evidence_digest: bytes
    state: str


@dataclass(frozen=True, slots=True)
class CounterRecord:
    endpoint_id: str
    fingerprint: bytes
    sequence: int
    interval_start_ms: int
    interval_end_ms: int
    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int
    evidence_digest: bytes
    state: str
    observed_address: str | None


@dataclass(frozen=True, slots=True)
class CoverageGap:
    """A window with no stored interval. It has no packet or byte counts."""

    endpoint_id: str
    interval_start_ms: int
    interval_end_ms: int
    reason: str


@dataclass(frozen=True, slots=True)
class DisconnectReceipt:
    endpoint_id: str
    generation: int


class ReceiptJournal:
    """Disposable SQLite journal keyed by the SHA-256 of verifier-accepted frames.

    `verify_endpoint_counter_report` is called with `last_sequence=0`, matching
    `admit_endpoint_counter_report`. Sequence, digest, and nonce rules live here so an
    exact retry can return the stored receipt. The observed address is metadata and is
    not an endpoint identity.
    """

    def __init__(self, path: Path | str, principal: LocalPrincipal) -> None:
        if type(principal) is not LocalPrincipal:
            raise CounterJournalError("stale_workspace")
        self._path = Path(path)
        self._principal = principal
        self._conn: sqlite3.Connection | None = sqlite3.connect(self._path, isolation_level=None)
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA trusted_schema = OFF")
            self._conn.execute("PRAGMA synchronous = FULL")
            for statement in _SCHEMA:
                self._conn.execute(statement)
            self._bind_scope()
        except Exception:
            self.close()
            raise

    @property
    def path(self) -> Path:
        return self._path

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> ReceiptJournal:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def accept(
        self,
        raw: bytes,
        *,
        endpoint_id: str,
        public_key_der: bytes,
        challenge: object,
        now_ms: int,
        workspace_id: str,
        observed_address: str | None = None,
    ) -> EvidenceReceipt:
        """Store a verified frame once. Identical bytes return the stored receipt."""
        report, fingerprint, digest, address = self._verified(
            raw,
            endpoint_id=endpoint_id,
            public_key_der=public_key_der,
            challenge=challenge,
            now_ms=now_ms,
            workspace_id=workspace_id,
            observed_address=observed_address,
        )
        with self._transaction():
            self._reject_retired(fingerprint)
            existing = self._digest_row(digest)
            if existing is not None:
                if existing["receipt_state"] == "unknown":
                    self._advance(endpoint_id, fingerprint, report.sequence, report.interval_end_ms)
                    self._conn.execute(
                        """UPDATE counter_evidence SET receipt_state = 'committed'
                           WHERE evidence_digest = ? AND receipt_state = 'unknown'""",
                        (digest,),
                    )
                return EvidenceReceipt(report.endpoint_id, report.sequence, digest, "committed")
            self._ensure_slot(report, fingerprint, challenge.nonce, digest)
            self._insert_evidence(report, fingerprint, digest, challenge.nonce, "committed", address)
            self._insert_nonce(endpoint_id, challenge.nonce, digest)
            self._advance(endpoint_id, fingerprint, report.sequence, report.interval_end_ms)
        return EvidenceReceipt(report.endpoint_id, report.sequence, digest, "committed")

    def note_unknown(
        self,
        raw: bytes,
        *,
        endpoint_id: str,
        public_key_der: bytes,
        challenge: object,
        now_ms: int,
        workspace_id: str,
        observed_address: str | None = None,
    ) -> EvidenceReceipt:
        """Retain one uncertain receipt for a verified frame. A second call keeps that row."""
        report, fingerprint, digest, address = self._verified(
            raw,
            endpoint_id=endpoint_id,
            public_key_der=public_key_der,
            challenge=challenge,
            now_ms=now_ms,
            workspace_id=workspace_id,
            observed_address=observed_address,
        )
        with self._transaction():
            self._reject_retired(fingerprint)
            existing = self._digest_row(digest)
            if existing is not None:
                return _receipt(existing)
            self._ensure_slot(report, fingerprint, challenge.nonce, digest)
            self._insert_evidence(report, fingerprint, digest, challenge.nonce, "unknown", address)
            self._insert_nonce(endpoint_id, challenge.nonce, digest)
            return EvidenceReceipt(report.endpoint_id, report.sequence, digest, "unknown")

    def note_disconnect(self, endpoint_id: str, generation: int, *, workspace_id: str) -> DisconnectReceipt:
        """Record one disconnect for this generation. Repeating it does not add a row."""
        self._ensure_open()
        self._scope(workspace_id)
        endpoint_id = _canonical_endpoint(endpoint_id)
        if type(generation) is not int or generation < 0:
            raise CounterJournalError("invalid_generation")
        with self._transaction():
            self._conn.execute(
                """INSERT INTO disconnect_receipt (workspace_id, endpoint_id, generation)
                   VALUES (?, ?, ?)
                   ON CONFLICT (workspace_id, endpoint_id, generation) DO NOTHING""",
                (self._principal.workspace_id, endpoint_id, generation),
            )
            row = self._conn.execute(
                """SELECT endpoint_id, generation FROM disconnect_receipt
                   WHERE workspace_id = ? AND endpoint_id = ? AND generation = ?""",
                (self._principal.workspace_id, endpoint_id, generation),
            ).fetchone()
        if row is None:
            raise CounterJournalError("disconnect_not_recorded")
        return DisconnectReceipt(row["endpoint_id"], row["generation"])

    def retire_key(self, fingerprint: bytes, *, workspace_id: str) -> None:
        self._ensure_open()
        self._scope(workspace_id)
        if type(fingerprint) is not bytes or len(fingerprint) != 32:
            raise CounterJournalError("invalid_fingerprint")
        with self._transaction():
            self._conn.execute(
                """INSERT INTO retired_key (workspace_id, fingerprint) VALUES (?, ?)
                   ON CONFLICT (workspace_id, fingerprint) DO NOTHING""",
                (self._principal.workspace_id, fingerprint),
            )

    def records(self, endpoint_id: str, *, workspace_id: str) -> tuple[CounterRecord, ...]:
        self._ensure_open()
        self._scope(workspace_id)
        endpoint_id = _canonical_endpoint(endpoint_id)
        rows = self._conn.execute(
            """SELECT evidence_digest, endpoint_id, fingerprint, sequence, interval_start_ms, interval_end_ms,
                      rx_packets, tx_packets, rx_bytes, tx_bytes, receipt_state, observed_address
               FROM counter_evidence
               WHERE workspace_id = ? AND endpoint_id = ?
               ORDER BY sequence""",
            (self._principal.workspace_id, endpoint_id),
        ).fetchall()
        return tuple(_record(row) for row in rows)

    def project_interval(
        self,
        endpoint_id: str,
        *,
        workspace_id: str,
        start_ms: int,
        end_ms: int,
    ) -> CounterRecord | CoverageGap:
        """Return the stored interval, or a gap when that window has no row."""
        self._ensure_open()
        self._scope(workspace_id)
        endpoint_id = _canonical_endpoint(endpoint_id)
        if type(start_ms) is not int or type(end_ms) is not int or start_ms < 0 or end_ms <= start_ms:
            raise CounterJournalError("invalid_interval")
        row = self._conn.execute(
            """SELECT evidence_digest, endpoint_id, fingerprint, sequence, interval_start_ms, interval_end_ms,
                      rx_packets, tx_packets, rx_bytes, tx_bytes, receipt_state, observed_address
               FROM counter_evidence
               WHERE workspace_id = ? AND endpoint_id = ? AND interval_start_ms = ? AND interval_end_ms = ?
               ORDER BY sequence LIMIT 1""",
            (self._principal.workspace_id, endpoint_id, start_ms, end_ms),
        ).fetchone()
        if row is not None:
            return _record(row)
        present = self._conn.execute(
            "SELECT 1 FROM counter_evidence WHERE workspace_id = ? AND endpoint_id = ? LIMIT 1",
            (self._principal.workspace_id, endpoint_id),
        ).fetchone()
        reason = "missing" if present is not None else "no_data"
        return CoverageGap(endpoint_id, start_ms, end_ms, reason)

    def distinct_endpoints_at_address(self, observed_address: str, *, workspace_id: str) -> tuple[str, ...]:
        """Endpoint UUIDs that reported this address. Counts stay on each UUID."""
        self._ensure_open()
        self._scope(workspace_id)
        if type(observed_address) is not str or not observed_address:
            raise CounterJournalError("invalid_observed_address")
        rows = self._conn.execute(
            """SELECT DISTINCT endpoint_id FROM counter_evidence
               WHERE workspace_id = ? AND observed_address = ?
               ORDER BY endpoint_id""",
            (self._principal.workspace_id, observed_address),
        ).fetchall()
        return tuple(row["endpoint_id"] for row in rows)

    def disconnects(self, endpoint_id: str, *, workspace_id: str) -> tuple[DisconnectReceipt, ...]:
        self._ensure_open()
        self._scope(workspace_id)
        endpoint_id = _canonical_endpoint(endpoint_id)
        rows = self._conn.execute(
            """SELECT endpoint_id, generation FROM disconnect_receipt
               WHERE workspace_id = ? AND endpoint_id = ?
               ORDER BY generation""",
            (self._principal.workspace_id, endpoint_id),
        ).fetchall()
        return tuple(DisconnectReceipt(row["endpoint_id"], row["generation"]) for row in rows)

    def evidence_count(self, *, workspace_id: str) -> int:
        self._ensure_open()
        self._scope(workspace_id)
        return int(self._conn.execute(
            "SELECT count(*) FROM counter_evidence WHERE workspace_id = ?",
            (self._principal.workspace_id,),
        ).fetchone()[0])

    def disconnect_count(self, *, workspace_id: str) -> int:
        self._ensure_open()
        self._scope(workspace_id)
        return int(self._conn.execute(
            "SELECT count(*) FROM disconnect_receipt WHERE workspace_id = ?",
            (self._principal.workspace_id,),
        ).fetchone()[0])

    def _verified(
        self,
        raw: bytes,
        *,
        endpoint_id: str,
        public_key_der: bytes,
        challenge: object,
        now_ms: int,
        workspace_id: str,
        observed_address: str | None,
    ) -> tuple[object, bytes, bytes, str | None]:
        self._ensure_open()
        self._scope(workspace_id)
        if getattr(challenge, "principal", None) != self._principal:
            raise CounterJournalError("stale_workspace")
        if endpoint_id != getattr(challenge, "endpoint_id", None):
            raise CounterJournalError("endpoint_mismatch")
        address = _address(observed_address)
        report = verify_endpoint_counter_report(
            raw,
            principal=self._principal,
            endpoint_id=endpoint_id,
            public_key_der=public_key_der,
            challenge=challenge,
            now_ms=now_ms,
            last_sequence=0,
        )
        fingerprint = hashlib.sha256(public_key_der).digest()
        return report, fingerprint, hashlib.sha256(raw).digest(), address

    def _bind_scope(self) -> None:
        assert self._conn is not None
        row = self._conn.execute(
            "SELECT installation_id, workspace_id, organization_id FROM journal_scope WHERE singleton = 1",
        ).fetchone()
        ident = (
            self._principal.installation_id,
            self._principal.workspace_id,
            self._principal.organization_id,
        )
        if row is None:
            self._conn.execute(
                """INSERT INTO journal_scope (singleton, installation_id, workspace_id, organization_id)
                   VALUES (1, ?, ?, ?)""",
                ident,
            )
            return
        stored = (row["installation_id"], row["workspace_id"], row["organization_id"])
        if stored != ident:
            raise CounterJournalError("stale_workspace")

    def _scope(self, workspace_id: str) -> None:
        if type(workspace_id) is not str or workspace_id != self._principal.workspace_id:
            raise CounterJournalError("stale_workspace")

    def _ensure_open(self) -> None:
        if self._conn is None:
            raise CounterJournalError("journal_closed")

    def _reject_retired(self, fingerprint: bytes) -> None:
        assert self._conn is not None
        row = self._conn.execute(
            "SELECT 1 FROM retired_key WHERE workspace_id = ? AND fingerprint = ?",
            (self._principal.workspace_id, fingerprint),
        ).fetchone()
        if row is not None:
            raise CounterJournalError("retired_key")

    def _digest_row(self, digest: bytes) -> sqlite3.Row | None:
        assert self._conn is not None
        return self._conn.execute(
            "SELECT evidence_digest, endpoint_id, sequence, receipt_state FROM counter_evidence WHERE evidence_digest = ?",
            (digest,),
        ).fetchone()

    def _ensure_slot(self, report: object, fingerprint: bytes, nonce: bytes, digest: bytes) -> None:
        assert self._conn is not None
        workspace_id = self._principal.workspace_id
        sequence_row = self._conn.execute(
            """SELECT evidence_digest FROM counter_evidence
               WHERE workspace_id = ? AND endpoint_id = ? AND fingerprint = ? AND sequence = ?""",
            (workspace_id, report.endpoint_id, fingerprint, report.sequence),
        ).fetchone()
        if sequence_row is not None and bytes(sequence_row["evidence_digest"]) != digest:
            raise CounterJournalError("sequence_conflict")
        nonce_row = self._conn.execute(
            """SELECT evidence_digest FROM consumed_nonce
               WHERE workspace_id = ? AND endpoint_id = ? AND nonce = ?""",
            (workspace_id, report.endpoint_id, nonce),
        ).fetchone()
        if nonce_row is not None and bytes(nonce_row["evidence_digest"]) != digest:
            raise CounterJournalError("replayed_nonce")
        checkpoint = self._checkpoint(report.endpoint_id, fingerprint)
        expected = 1 if checkpoint is None else int(checkpoint["committed_through_seq"]) + 1
        if report.sequence != expected:
            raise CounterJournalError("sequence_gap")
        if checkpoint is not None and report.interval_start_ms < int(checkpoint["last_end_ms"]):
            raise CounterJournalError("interval_conflict")

    def _checkpoint(self, endpoint_id: str, fingerprint: bytes) -> sqlite3.Row | None:
        assert self._conn is not None
        return self._conn.execute(
            """SELECT committed_through_seq, last_end_ms FROM counter_checkpoint
               WHERE workspace_id = ? AND endpoint_id = ? AND fingerprint = ?""",
            (self._principal.workspace_id, endpoint_id, fingerprint),
        ).fetchone()

    def _insert_evidence(
        self,
        report: object,
        fingerprint: bytes,
        digest: bytes,
        nonce: bytes,
        state: str,
        address: str | None,
    ) -> None:
        assert self._conn is not None
        self._conn.execute(
            """INSERT INTO counter_evidence (
                   evidence_digest, workspace_id, endpoint_id, fingerprint, sequence,
                   interval_start_ms, interval_end_ms, rx_packets, tx_packets, rx_bytes, tx_bytes,
                   nonce, receipt_state, observed_address
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                digest, self._principal.workspace_id, report.endpoint_id, fingerprint, report.sequence,
                report.interval_start_ms, report.interval_end_ms, report.rx_packets, report.tx_packets,
                report.rx_bytes, report.tx_bytes, nonce, state, address,
            ),
        )

    def _insert_nonce(self, endpoint_id: str, nonce: bytes, digest: bytes) -> None:
        assert self._conn is not None
        self._conn.execute(
            """INSERT INTO consumed_nonce (workspace_id, endpoint_id, nonce, evidence_digest)
               VALUES (?, ?, ?, ?)""",
            (self._principal.workspace_id, endpoint_id, nonce, digest),
        )

    def _advance(self, endpoint_id: str, fingerprint: bytes, sequence: int, end_ms: int) -> None:
        assert self._conn is not None
        checkpoint = self._checkpoint(endpoint_id, fingerprint)
        if checkpoint is None:
            if sequence != 1:
                raise CounterJournalError("sequence_gap")
            self._conn.execute(
                """INSERT INTO counter_checkpoint
                   (workspace_id, endpoint_id, fingerprint, committed_through_seq, last_end_ms)
                   VALUES (?, ?, ?, ?, ?)""",
                (self._principal.workspace_id, endpoint_id, fingerprint, sequence, end_ms),
            )
            return
        if sequence != int(checkpoint["committed_through_seq"]) + 1:
            raise CounterJournalError("sequence_gap")
        self._conn.execute(
            """UPDATE counter_checkpoint SET committed_through_seq = ?, last_end_ms = ?
               WHERE workspace_id = ? AND endpoint_id = ? AND fingerprint = ?""",
            (sequence, end_ms, self._principal.workspace_id, endpoint_id, fingerprint),
        )

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self._ensure_open()
        assert self._conn is not None
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._conn.execute("COMMIT")


def _receipt(row: sqlite3.Row) -> EvidenceReceipt:
    return EvidenceReceipt(
        row["endpoint_id"],
        int(row["sequence"]),
        bytes(row["evidence_digest"]),
        row["receipt_state"],
    )


def _record(row: sqlite3.Row) -> CounterRecord:
    return CounterRecord(
        endpoint_id=row["endpoint_id"],
        fingerprint=bytes(row["fingerprint"]),
        sequence=int(row["sequence"]),
        interval_start_ms=int(row["interval_start_ms"]),
        interval_end_ms=int(row["interval_end_ms"]),
        rx_packets=int(row["rx_packets"]),
        tx_packets=int(row["tx_packets"]),
        rx_bytes=int(row["rx_bytes"]),
        tx_bytes=int(row["tx_bytes"]),
        evidence_digest=bytes(row["evidence_digest"]),
        state=row["receipt_state"],
        observed_address=row["observed_address"],
    )


def _canonical_endpoint(value: object) -> str:
    if type(value) is not str or len(value) != 36:
        raise CounterJournalError("invalid_endpoint_id")
    try:
        parsed = UUID(value)
    except ValueError:
        raise CounterJournalError("invalid_endpoint_id") from None
    if str(parsed) != value or parsed.variant != RFC_4122:
        raise CounterJournalError("invalid_endpoint_id")
    return value


def _address(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str or not 1 <= len(value) <= 64:
        raise CounterJournalError("invalid_observed_address")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise CounterJournalError("invalid_observed_address")
    return value
