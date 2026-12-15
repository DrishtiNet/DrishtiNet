"""
[INPUT]: A caller-owned SQLite connection and a writer-lease token for every mutation.
[OUTPUT]: Applies the disposable danie-evidence-v1 tables and the lease, digest, and quota primitives.
[POS]: Defines the danie-evidence-v1 tables. Workspace revision 12 applies the same CREATE statements. apply_danie_tables remains the disposable-database entry and does not set PRAGMA user_version.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from ..endpoint_counter_store import MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS
from ..identity import _canonical_uuid
from ..live_flow_history import MAX_LIVE_FLOW_HISTORY_PAGE, MAX_RETAINED_LIVE_FLOW_SESSIONS, MAX_RETAINED_LIVE_FLOW_WINDOWS

SCHEMA_ID = "danie-evidence-v1"
PROPOSED_SCHEMA_VERSION = 12
PROFILE = "reference-v0.1"
MAX_TIMESTAMP_MS = (1 << 53) - 1
MAX_SEQUENCE = (1 << 63) - 1
MAX_COUNTER = (1 << 64) - 1
DAY_MS = 86_400_000
RETENTION_DAYS_MIN = 1
RETENTION_DAYS_MAX = 365
MAX_RETAINED_DECISIONS = MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS
MAX_EVIDENCE_ROWS = MAX_RETAINED_ENDPOINT_COUNTER_INTERVALS
MAX_FLOW_SESSIONS = MAX_RETAINED_LIVE_FLOW_SESSIONS
MAX_FLOW_WINDOWS = MAX_RETAINED_LIVE_FLOW_WINDOWS
MAX_HISTORY_PAGE = MAX_LIVE_FLOW_HISTORY_PAGE
MAX_MODEL_REFERENCE_VALUES = 2048
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
_LEASE_BYTES = 32
_SAFE_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")

DANIE_EVIDENCE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE danie_schema (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        schema_id TEXT NOT NULL CHECK (schema_id = 'danie-evidence-v1'),
        proposed_schema_version INTEGER NOT NULL CHECK (proposed_schema_version = 12)
    )
    """,
    """
    CREATE TABLE danie_storage_quota (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        max_decisions INTEGER NOT NULL CHECK (typeof(max_decisions) = 'integer' AND max_decisions >= 0),
        max_evidence INTEGER NOT NULL CHECK (typeof(max_evidence) = 'integer' AND max_evidence >= 0),
        max_bytes INTEGER NOT NULL CHECK (typeof(max_bytes) = 'integer' AND max_bytes >= 0)
    )
    """,
    """
    CREATE TABLE danie_writer_lease (
        workspace_id TEXT PRIMARY KEY,
        token BLOB NOT NULL CHECK (typeof(token) = 'blob' AND length(token) = 32),
        generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
        retired INTEGER NOT NULL CHECK (retired IN (0, 1))
    )
    """,
    """
    CREATE TABLE danie_enrolled_endpoint (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        PRIMARY KEY (workspace_id, endpoint_id)
    )
    """,
    """
    CREATE TABLE danie_policy (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        revision TEXT NOT NULL,
        storage_permitted INTEGER NOT NULL CHECK (storage_permitted IN (0, 1)),
        export_permitted INTEGER NOT NULL CHECK (export_permitted IN (0, 1)),
        delete_permitted INTEGER NOT NULL CHECK (delete_permitted IN (0, 1)),
        retention_days INTEGER NOT NULL CHECK (
            typeof(retention_days) = 'integer' AND retention_days BETWEEN 1 AND 365
        ),
        revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
        PRIMARY KEY (workspace_id, endpoint_id, revision)
    )
    """,
    f"""
    CREATE TABLE danie_evidence (
        save_order INTEGER PRIMARY KEY,
        commit_evidence_id TEXT NOT NULL UNIQUE CHECK (length(commit_evidence_id) = 64),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        source_kind TEXT NOT NULL CHECK (source_kind IN (
            'endpoint_counter_v1', 'native_local_flow_v1', 'endpoint_flow_v1',
            'imported_capture', 'authorized_gateway'
        )),
        source_contract TEXT NOT NULL,
        source_session_id TEXT NOT NULL,
        credential_revision TEXT NOT NULL,
        policy_revision TEXT NOT NULL,
        sequence TEXT NOT NULL CHECK (typeof(sequence) = 'text' AND length(sequence) BETWEEN 1 AND 32),
        interval_start_ms INTEGER NOT NULL CHECK (
            typeof(interval_start_ms) = 'integer' AND interval_start_ms BETWEEN 0 AND {MAX_TIMESTAMP_MS}
        ),
        interval_end_ms INTEGER NOT NULL CHECK (
            typeof(interval_end_ms) = 'integer'
            AND interval_end_ms BETWEEN interval_start_ms + 1 AND {MAX_TIMESTAMP_MS}
        ),
        available_at_ms INTEGER CHECK (
            available_at_ms IS NULL OR (
                typeof(available_at_ms) = 'integer' AND available_at_ms BETWEEN 0 AND {MAX_TIMESTAMP_MS}
            )
        ),
        acquired_at_ms INTEGER CHECK (
            acquired_at_ms IS NULL OR (
                typeof(acquired_at_ms) = 'integer' AND acquired_at_ms BETWEEN 0 AND {MAX_TIMESTAMP_MS}
            )
        ),
        clock_quality TEXT NOT NULL CHECK (clock_quality IN ('known', 'bounded_uncertainty', 'unknown')),
        coverage TEXT NOT NULL CHECK (coverage IN ('observed_complete', 'observed_partial', 'unavailable')),
        source_digest TEXT NOT NULL CHECK (length(source_digest) = 64),
        projection_json TEXT NOT NULL CHECK (length(projection_json) BETWEEN 2 AND 8192),
        UNIQUE (
            workspace_id, endpoint_id, source_kind, source_session_id, credential_revision, sequence
        )
    )
    """,
    """
    CREATE INDEX ix_danie_evidence_scope ON danie_evidence (workspace_id, endpoint_id, save_order)
    """,
    """
    CREATE TABLE danie_security_replay (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        source_session_id TEXT NOT NULL,
        credential_revision TEXT NOT NULL,
        committed_through_sequence TEXT NOT NULL,
        PRIMARY KEY (
            workspace_id, endpoint_id, source_kind, source_session_id, credential_revision
        )
    )
    """,
    """
    CREATE TABLE danie_tombstone (
        evidence_id TEXT PRIMARY KEY CHECK (length(evidence_id) = 64),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        source_session_id TEXT NOT NULL,
        credential_revision TEXT NOT NULL,
        sequence TEXT NOT NULL,
        source_digest TEXT NOT NULL CHECK (length(source_digest) = 64),
        reason TEXT NOT NULL CHECK (reason IN ('expired', 'deleted'))
    )
    """,
    """
    CREATE TABLE danie_model_bundle (
        digest TEXT PRIMARY KEY CHECK (length(digest) = 64),
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) BETWEEN 2 AND 4096)
    )
    """,
    """
    CREATE TABLE danie_active_model (
        workspace_id TEXT PRIMARY KEY,
        digest TEXT NOT NULL REFERENCES danie_model_bundle (digest)
    )
    """,
    """
    CREATE TABLE danie_feature_window (
        window_id TEXT PRIMARY KEY CHECK (length(window_id) = 64),
        evidence_id TEXT NOT NULL REFERENCES danie_evidence (commit_evidence_id),
        profile TEXT NOT NULL,
        transform_version TEXT NOT NULL,
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) BETWEEN 2 AND 8192),
        UNIQUE (evidence_id, profile, transform_version)
    )
    """,
    """
    CREATE TABLE danie_detector_cursor (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        profile TEXT NOT NULL,
        last_evidence_id TEXT,
        last_decision_id TEXT,
        stream_cursors_json TEXT NOT NULL,
        detection_count INTEGER NOT NULL CHECK (typeof(detection_count) = 'integer' AND detection_count >= 0),
        PRIMARY KEY (workspace_id, endpoint_id, profile)
    )
    """,
    f"""
    CREATE TABLE danie_detection_decision (
        save_order INTEGER PRIMARY KEY,
        decision_id TEXT NOT NULL UNIQUE CHECK (length(decision_id) = 64),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        evidence_id TEXT NOT NULL CHECK (length(evidence_id) = 64),
        model_digest TEXT NOT NULL CHECK (length(model_digest) = 64),
        policy_revision TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
            'warming', 'normal_score', 'anomaly_candidate', 'abstain', 'unavailable'
        )),
        score INTEGER,
        threshold INTEGER,
        decided_at_ms INTEGER NOT NULL CHECK (
            typeof(decided_at_ms) = 'integer' AND decided_at_ms BETWEEN 0 AND {MAX_TIMESTAMP_MS}
        ),
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) BETWEEN 2 AND 8192),
        UNIQUE (workspace_id, endpoint_id, evidence_id, model_digest, policy_revision),
        CHECK (
            (status IN ('warming', 'abstain', 'unavailable') AND score IS NULL)
            OR (status IN ('normal_score', 'anomaly_candidate') AND typeof(score) = 'integer'
                AND score BETWEEN 0 AND 1000)
        ),
        CHECK (threshold IS NULL OR (typeof(threshold) = 'integer' AND threshold BETWEEN 0 AND 1000))
    )
    """,
    """
    CREATE INDEX ix_danie_decision_scope ON danie_detection_decision (workspace_id, endpoint_id, save_order)
    """,
    """
    CREATE TABLE danie_source_loss (
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        profile TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status = 'unavailable'),
        score INTEGER CHECK (score IS NULL),
        reason TEXT NOT NULL CHECK (reason = 'source_unavailable'),
        PRIMARY KEY (workspace_id, endpoint_id, profile)
    )
    """,
)


class DanieEvidenceError(ValueError):
    """Fail-closed evidence error. The message is a stable code with no record data."""

    def __init__(self, code: str):
        if _SAFE_CODE.fullmatch(code) is None:
            code = "invalid_evidence"
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class WriterLease:
    """Capability for one disposable workspace. Writes require the active token."""

    workspace_id: str
    token: bytes
    generation: int


def canonical_json(value: object) -> str:
    """Encode one ASCII JSON document with stable key order."""
    _assert_plain(value)
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError):
        raise DanieEvidenceError("invalid_evidence") from None
    if not encoded.isascii() or len(encoded.encode("ascii")) > 8192:
        raise DanieEvidenceError("invalid_evidence")
    return encoded


def digest_hex(value: object) -> str:
    """Return the SHA-256 hex digest of a canonical document."""
    return hashlib.sha256(canonical_json(value).encode("ascii")).hexdigest()


def apply_danie_tables(connection: sqlite3.Connection) -> None:
    """Create the disposable projection tables. Does not set PRAGMA user_version.

    Tests and other explicit callers use this on a connection they own. It is not a
    workspace migration and must not be applied by recovery startup.
    """
    if connection.in_transaction:
        raise DanieEvidenceError("storage_failed")
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        try:
            for statement in DANIE_EVIDENCE_STATEMENTS:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO danie_schema (singleton, schema_id, proposed_schema_version) VALUES (1, ?, ?)",
                (SCHEMA_ID, PROPOSED_SCHEMA_VERSION),
            )
            connection.execute(
                """INSERT INTO danie_storage_quota (singleton, max_decisions, max_evidence, max_bytes)
                   VALUES (1, ?, ?, ?)""",
                (MAX_RETAINED_DECISIONS, MAX_EVIDENCE_ROWS, DEFAULT_MAX_BYTES),
            )
            connection.execute("COMMIT")
        finally:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
    except DanieEvidenceError:
        raise
    except sqlite3.Error as error:
        raise _translate(error) from None


def open_writer_lease(connection: sqlite3.Connection, workspace_id: str) -> WriterLease:
    """Issue a new token. An active lease must be retired before another token is issued."""
    if not _canonical_uuid(workspace_id):
        raise DanieEvidenceError("invalid_scope")
    token = secrets.token_bytes(_LEASE_BYTES)
    with immediate(connection, None):
        current = connection.execute(
            "SELECT generation, retired FROM danie_writer_lease WHERE workspace_id = ?",
            (workspace_id,),
        ).fetchone()
        if current is not None and current[1] == 0:
            raise DanieEvidenceError("lease_already_held")
        generation = 1 if current is None else current[0] + 1
        connection.execute(
            """INSERT INTO danie_writer_lease (workspace_id, token, generation, retired)
               VALUES (?, ?, ?, 0)
               ON CONFLICT (workspace_id) DO UPDATE SET
                   token = excluded.token, generation = excluded.generation, retired = 0""",
            (workspace_id, token, generation),
        )
    return WriterLease(workspace_id, token, generation)


def rebind_writer_lease(connection: sqlite3.Connection, workspace_id: str) -> WriterLease:
    """Replace the active token while the caller holds the workspace file lease.

    A crashed engine can leave ``retired = 0``. The operating-system writer lock is
    the authorization for this replacement. The previous token stops matching.
    """
    if not _canonical_uuid(workspace_id):
        raise DanieEvidenceError("invalid_scope")
    token = secrets.token_bytes(_LEASE_BYTES)
    with immediate(connection, None):
        current = connection.execute(
            "SELECT generation FROM danie_writer_lease WHERE workspace_id = ?",
            (workspace_id,),
        ).fetchone()
        generation = 1 if current is None else current[0] + 1
        connection.execute(
            """INSERT INTO danie_writer_lease (workspace_id, token, generation, retired)
               VALUES (?, ?, ?, 0)
               ON CONFLICT (workspace_id) DO UPDATE SET
                   token = excluded.token, generation = excluded.generation, retired = 0""",
            (workspace_id, token, generation),
        )
    return WriterLease(workspace_id, token, generation)


def retire_writer_lease(connection: sqlite3.Connection, lease: WriterLease) -> None:
    """Reject later writes while keeping the token available for historical reads."""
    with immediate(connection, lease):
        updated = connection.execute(
            """UPDATE danie_writer_lease SET retired = 1
               WHERE workspace_id = ? AND generation = ? AND retired = 0""",
            (lease.workspace_id, lease.generation),
        )
        if updated.rowcount != 1:
            raise DanieEvidenceError("lease_rejected")


@contextmanager
def immediate(connection: sqlite3.Connection, lease: WriterLease | None) -> Iterator[None]:
    """Hold one immediate transaction. A lease is required except while issuing the first token."""
    if connection.in_transaction:
        raise DanieEvidenceError("storage_failed")
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")
        try:
            _require_schema(connection)
            if lease is not None:
                _require_lease(connection, lease, allow_retired=False)
            yield
            connection.execute("COMMIT")
        finally:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
    except DanieEvidenceError:
        raise
    except sqlite3.Error as error:
        raise _translate(error) from None


def require_reader(connection: sqlite3.Connection, lease: WriterLease) -> None:
    """Authorize a read with the current token. Retirement does not hide committed history."""
    if connection.in_transaction:
        raise DanieEvidenceError("storage_failed")
    try:
        _require_schema(connection)
        _require_lease(connection, lease, allow_retired=True)
    except sqlite3.Error as error:
        raise _translate(error) from None


def require_active_policy(
    connection: sqlite3.Connection, workspace_id: str, endpoint_id: str, revision: str, *, permission: str,
) -> int:
    """Return retention days when the named permission is granted and the revision is live."""
    row = connection.execute(
        """SELECT storage_permitted, export_permitted, delete_permitted, retention_days, revoked
           FROM danie_policy
           WHERE workspace_id = ? AND endpoint_id = ? AND revision = ?""",
        (workspace_id, endpoint_id, revision),
    ).fetchone()
    if row is None:
        raise DanieEvidenceError("unknown_policy")
    storage, export, delete, days, revoked = row
    if revoked:
        raise DanieEvidenceError("revoked_policy")
    granted = {"storage": storage, "export": export, "delete": delete}.get(permission)
    if granted != 1:
        raise DanieEvidenceError("permission_denied")
    return days


def quota_limits(connection: sqlite3.Connection) -> tuple[int, int, int]:
    row = connection.execute(
        "SELECT max_decisions, max_evidence, max_bytes FROM danie_storage_quota WHERE singleton = 1"
    ).fetchone()
    if row is None or any(type(value) is not int for value in row):
        raise DanieEvidenceError("invalid_quota")
    return row[0], row[1], row[2]


def used_bytes(connection: sqlite3.Connection) -> int:
    page_size = connection.execute("PRAGMA page_size").fetchone()[0]
    page_count = connection.execute("PRAGMA page_count").fetchone()[0]
    if type(page_size) is not int or type(page_count) is not int:
        raise DanieEvidenceError("storage_failed")
    return page_size * page_count


def next_save_order(connection: sqlite3.Connection, table: str) -> int:
    if table not in {"danie_evidence", "danie_detection_decision"}:
        raise DanieEvidenceError("storage_failed")
    current = connection.execute(f"SELECT COALESCE(MAX(save_order), 0) FROM {table}").fetchone()[0]
    if type(current) is not int:
        raise DanieEvidenceError("storage_failed")
    return current + 1


def _require_schema(connection: sqlite3.Connection) -> None:
    row = connection.execute(
        "SELECT schema_id, proposed_schema_version FROM danie_schema WHERE singleton = 1"
    ).fetchone()
    if row is None or row[0] != SCHEMA_ID or row[1] != PROPOSED_SCHEMA_VERSION:
        raise DanieEvidenceError("unsupported_schema")


def _require_lease(connection: sqlite3.Connection, lease: WriterLease, *, allow_retired: bool) -> None:
    if (
        type(lease) is not WriterLease
        or not _canonical_uuid(lease.workspace_id)
        or type(lease.token) is not bytes
        or len(lease.token) != _LEASE_BYTES
        or type(lease.generation) is not int
        or lease.generation < 1
    ):
        raise DanieEvidenceError("lease_required")
    row = connection.execute(
        "SELECT token, generation, retired FROM danie_writer_lease WHERE workspace_id = ?",
        (lease.workspace_id,),
    ).fetchone()
    if row is None or type(row[0]) is not bytes or len(row[0]) != _LEASE_BYTES:
        raise DanieEvidenceError("lease_rejected")
    if row[2] and not allow_retired:
        raise DanieEvidenceError("lease_retired")
    if row[1] != lease.generation or not hmac.compare_digest(row[0], lease.token):
        raise DanieEvidenceError("lease_rejected")


def _translate(error: sqlite3.Error) -> DanieEvidenceError:
    code = getattr(error, "sqlite_errorcode", None)
    message = str(error).lower()
    if code == sqlite3.SQLITE_FULL or "disk is full" in message or "database or disk is full" in message:
        return DanieEvidenceError("storage_full")
    return DanieEvidenceError("storage_failed")


def _assert_plain(value: object) -> None:
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not -(1 << 63) <= value <= (1 << 80):
            raise DanieEvidenceError("invalid_evidence")
        return
    if type(value) is str:
        if not value.isascii() or len(value) > 4096:
            raise DanieEvidenceError("invalid_evidence")
        return
    if type(value) is list:
        if len(value) > 64:
            raise DanieEvidenceError("invalid_evidence")
        for item in value:
            _assert_plain(item)
        return
    if type(value) is dict:
        if len(value) > 64:
            raise DanieEvidenceError("invalid_evidence")
        for key, item in value.items():
            if type(key) is not str:
                raise DanieEvidenceError("invalid_evidence")
            _assert_plain(key)
            _assert_plain(item)
        return
    raise DanieEvidenceError("invalid_evidence")
