"""
[INPUT]: Frozen SQLite revisions and a caller-owned workspace connection.
[OUTPUT]: Validates schema identity and applies checksummed revisions atomically.
[POS]: Owns desktop schema history through revision 22. Earlier evidence keeps its established provenance.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Callable
from functools import lru_cache

from app.local_runtime import schema_v1, schema_v2
from .ai_proposal_review import AI_PROPOSAL_REVIEW_DDL
from .asset_package_observations import ASSET_PACKAGE_OBSERVATIONS_SCHEMA
from .capture_history import CAPTURE_HISTORY_SCHEMA_V5
from .device_observations import DEVICE_OBSERVATION_SCHEMA_V8
from .endpoint_counter_store import ENDPOINT_COUNTER_SCHEMA
from .endpoint_peer_registry import ENDPOINT_PEER_ROTATION_SCHEMA_V11, ENDPOINT_PEER_SCHEMA_V9
from .live_flow_history import LIVE_FLOW_HISTORY_SCHEMA_V10
from .monitor_pause_audit import MONITOR_PAUSE_AUDIT_DDL
from .storage_schema import STORAGE_SCHEMA_V4
from .telemetry_schema import TELEMETRY_SCHEMA_V3
from .danie_alert_identity_schema import DANIE_ALERT_IDENTITY_SCHEMA_V20
from .danie_deferred_counter_schema import DANIE_DEFERRED_COUNTER_QUEUE_SCHEMA_V22
from .danie_flow_clock_schema import DANIE_FLOW_CLOCK_SCHEMA_V17
from .danie_flow_schema import DANIE_FLOW_SCHEMA_V14
from .danie_model_receipts import DANIE_MODEL_RECEIPT_SCHEMA_V14
from .danie_reference_schema import DANIE_REFERENCE_SCHEMA_V15
from .danie_forecast_schema import DANIE_FORECAST_SCHEMA_V16
from .danie_workspace import DANIE_WORKSPACE_SCHEMA_V12, DANIE_WORKSPACE_SCHEMA_V13
from .danie_renewal_schema import DANIE_RENEWAL_SCHEMA_V19
from .danie_training_schema import DANIE_TRAINING_SCHEMA_V18
from .topology_checkpoint import TOPOLOGY_CHECKPOINT_SCHEMA_V7

_REVISIONS = (
    schema_v1.STATEMENTS, schema_v2.STATEMENTS, TELEMETRY_SCHEMA_V3, STORAGE_SCHEMA_V4, CAPTURE_HISTORY_SCHEMA_V5,
    AI_PROPOSAL_REVIEW_DDL, TOPOLOGY_CHECKPOINT_SCHEMA_V7, DEVICE_OBSERVATION_SCHEMA_V8,
    ENDPOINT_PEER_SCHEMA_V9, LIVE_FLOW_HISTORY_SCHEMA_V10,
    (*ENDPOINT_PEER_ROTATION_SCHEMA_V11, *ENDPOINT_COUNTER_SCHEMA, *MONITOR_PAUSE_AUDIT_DDL),
    DANIE_WORKSPACE_SCHEMA_V12,
    DANIE_WORKSPACE_SCHEMA_V13,
    (*DANIE_FLOW_SCHEMA_V14, *DANIE_MODEL_RECEIPT_SCHEMA_V14),
    DANIE_REFERENCE_SCHEMA_V15,
    DANIE_FORECAST_SCHEMA_V16,
    DANIE_FLOW_CLOCK_SCHEMA_V17,
    DANIE_TRAINING_SCHEMA_V18,
    DANIE_RENEWAL_SCHEMA_V19,
    DANIE_ALERT_IDENTITY_SCHEMA_V20,
    ASSET_PACKAGE_OBSERVATIONS_SCHEMA,
    DANIE_DEFERRED_COUNTER_QUEUE_SCHEMA_V22,
)
CURRENT_SCHEMA_VERSION = len(_REVISIONS)
MINIMUM_READABLE_DESKTOP_SCHEMA = 4
_HISTORY_DDL = """
CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    checksum TEXT NOT NULL
)
"""
_CHECKSUMS = tuple(
    hashlib.sha256("\0".join(statements).encode()).hexdigest()
    for statements in _REVISIONS
)
# Retain literal content and token boundaries when comparing formatted DDL.
_SQL_TOKEN = re.compile(r"""'(?:[^']|'')*'|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^\]]*\]|\w+|\S""")
_SchemaObject = tuple[str, str, str, tuple[str, ...] | None]


class MigrationError(RuntimeError):
    """The database could not be validated or migrated safely."""

    code = "workspace_schema_invalid"


def _signature(connection: sqlite3.Connection) -> tuple[_SchemaObject, ...]:
    rows = connection.execute(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name"
    )
    return tuple(
        (kind, name, table, tuple(_SQL_TOKEN.findall(sql)) if sql is not None else None)
        for kind, name, table, sql in rows
    )


@lru_cache(maxsize=CURRENT_SCHEMA_VERSION + 1)
def _known_schema(version: int, *, history: bool) -> tuple[_SchemaObject, ...]:
    connection = sqlite3.connect(":memory:")
    try:
        if history:
            connection.execute(_HISTORY_DDL)
        for statements in _REVISIONS[:version]:
            for statement in statements:
                connection.execute(statement)
        return _signature(connection)
    finally:
        connection.close()


def _inspect(connection: sqlite3.Connection, *, allow_legacy: bool) -> tuple[int, bool]:
    """Return the validated revision and whether the history needs adoption."""
    user_version, = connection.execute("PRAGMA main.user_version").fetchone()
    signature = _signature(connection)
    if not signature and user_version == 0:
        return 0, False
    if allow_legacy and user_version == 0 and signature == _known_schema(1, history=False):
        return 1, True
    if not 1 <= user_version <= CURRENT_SCHEMA_VERSION:
        raise MigrationError("Workspace schema revision is unsupported")
    if signature != _known_schema(user_version, history=True):
        raise MigrationError("Workspace schema does not match its recorded revision")

    history = connection.execute(
        "SELECT version, checksum FROM main.schema_migrations ORDER BY version LIMIT ?",
        (CURRENT_SCHEMA_VERSION + 1,),
    )
    actual = tuple((version, checksum) for version, checksum in history)
    expected = tuple(enumerate(_CHECKSUMS[:user_version], start=1))
    if actual != expected:
        raise MigrationError("Workspace migration history is invalid")
    return user_version, False


def _check_integrity(connection: sqlite3.Connection) -> None:
    result, = connection.execute("PRAGMA main.integrity_check(1)").fetchone()
    if result != "ok" or connection.execute("PRAGMA main.foreign_key_check").fetchone():
        raise MigrationError("Workspace database integrity check failed")


def schema_version(connection: sqlite3.Connection, *, allow_legacy: bool = False) -> int:
    """Validate a consistent SQLite snapshot and return its supported revision.

    Empty databases are revision 0. Explicit legacy import accepts only the
    exact frozen, unversioned revision-1 schema.
    """
    started = False
    try:
        if not connection.in_transaction:
            connection.execute("BEGIN")
            started = True
        version, _ = _inspect(connection, allow_legacy=allow_legacy)
        _check_integrity(connection)
        return version
    except sqlite3.Error as exc:
        raise MigrationError("Workspace schema could not be read") from exc
    finally:
        if started and connection.in_transaction:
            connection.execute("ROLLBACK")


def _record_revision(connection: sqlite3.Connection, version: int) -> None:
    connection.execute(
        "INSERT INTO main.schema_migrations (version, checksum) VALUES (?, ?)",
        (version, _CHECKSUMS[version - 1]),
    )
    connection.execute(f"PRAGMA main.user_version = {version}")


def migrate(
    connection: sqlite3.Connection,
    *,
    allow_legacy: bool = False,
    finalize: Callable[[sqlite3.Connection], None] | None = None,
) -> int:
    """Validate and upgrade in one transaction, including on-upgrade data setup.

    The caller authorizes adoption only for a staged copy of a known legacy
    revision. The finalize callback runs only when revisions are added and
    must leave transaction control to the migration runner.
    """
    if connection.in_transaction:
        raise MigrationError("Workspace migration requires an idle database connection")

    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        version, legacy = _inspect(connection, allow_legacy=allow_legacy)
        _check_integrity(connection)

        if version == 0 or legacy:
            connection.execute(_HISTORY_DDL)
        if legacy:
            _record_revision(connection, 1)
        for revision in range(version + 1, CURRENT_SCHEMA_VERSION + 1):
            for statement in _REVISIONS[revision - 1]:
                connection.execute(statement)
            _record_revision(connection, revision)
        if version < CURRENT_SCHEMA_VERSION:
            if finalize is not None:
                finalize(connection)
            _inspect(connection, allow_legacy=False)
            _check_integrity(connection)

        connection.execute("COMMIT")
        return CURRENT_SCHEMA_VERSION
    except sqlite3.Error as exc:
        raise MigrationError("Workspace schema migration failed") from exc
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
