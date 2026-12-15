"""
[INPUT]: Uses validated native cache evidence and the leased workspace's SQLite connection.
[OUTPUT]: Saves idempotent snapshots and returns ordered, bounded workspace history.
[POS]: Attaches local save time and scope in the same transaction as retention.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sqlite3

from .device_observation_contract import validate_device_observation

DEVICE_OBSERVATION_SCHEMA_VERSION = 8
MAX_DEVICE_OBSERVATION_BYTES = 24 * 1024
_RETENTION = 32
_MAX_TIME = 2**53 - 1
DEVICE_OBSERVATION_SCHEMA_V8 = (
    f"""
    CREATE TABLE device_observations (
        save_order INTEGER PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        snapshot_id TEXT NOT NULL CHECK (length(snapshot_id) = 32 AND snapshot_id NOT GLOB '*[^0-9a-f]*'),
        saved_at_ms INTEGER NOT NULL CHECK (typeof(saved_at_ms) = 'integer' AND saved_at_ms BETWEEN 0 AND {_MAX_TIME}),
        snapshot_json TEXT NOT NULL CHECK (
            typeof(snapshot_json) = 'text' AND length(CAST(snapshot_json AS BLOB)) BETWEEN 1 AND {MAX_DEVICE_OBSERVATION_BYTES}
        ),
        UNIQUE (organization_id, snapshot_id)
    )
    """,
)


class DeviceObservationStoreError(ValueError):
    """The workspace or stored snapshot cannot be used."""


def _require_scope(connection: sqlite3.Connection, organization_id: str) -> None:
    if connection.execute(
        "SELECT 1 FROM main.workspace_meta WHERE singleton = 1 AND organization_id = ?",
        (organization_id,),
    ).fetchone() is None:
        raise DeviceObservationStoreError("invalid_scope")


def save_device_observation(
    connection: sqlite3.Connection, organization_id: str, payload: object, *, saved_at_ms: int,
) -> dict:
    snapshot = validate_device_observation(payload)
    if type(saved_at_ms) is not int or not 0 <= saved_at_ms <= _MAX_TIME:
        raise DeviceObservationStoreError("invalid_save_time")
    snapshot_id = snapshot["snapshot_id"]
    # Reconstruct the native contract using canonical pairs. Derived fields are read-time facts.
    canonical = json.dumps({key: snapshot[key] for key in payload}, sort_keys=True, separators=(",", ":"))

    connection.execute("BEGIN IMMEDIATE")
    try:
        _require_scope(connection, organization_id)
        existing = connection.execute(
            """SELECT saved_at_ms, snapshot_json FROM main.device_observations
               WHERE organization_id = ? AND snapshot_id = ?""",
            (organization_id, snapshot_id),
        ).fetchone()
        if existing is None:
            connection.execute(
                """INSERT INTO main.device_observations (organization_id, snapshot_id, saved_at_ms, snapshot_json)
                   VALUES (?, ?, ?, ?)""",
                (organization_id, snapshot_id, saved_at_ms, canonical),
            )
            connection.execute(
                """DELETE FROM main.device_observations WHERE save_order IN (
                       SELECT save_order FROM main.device_observations WHERE organization_id = ?
                       ORDER BY save_order DESC LIMIT -1 OFFSET ?
                   )""",
                (organization_id, _RETENTION),
            )
        else:
            saved_at_ms, content = existing
            if content != canonical:
                raise DeviceObservationStoreError("snapshot_conflict")
        connection.execute("COMMIT")
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
    return {"snapshot_id": snapshot_id, "saved_at_ms": saved_at_ms}


def list_device_observations(connection: sqlite3.Connection, organization_id: str) -> list[dict]:
    _require_scope(connection, organization_id)
    rows = connection.execute(
        """SELECT snapshot_id, saved_at_ms,
                  CASE WHEN length(CAST(snapshot_json AS BLOB)) <= ? THEN snapshot_json END
           FROM main.device_observations
           WHERE organization_id = ? ORDER BY save_order DESC LIMIT ?""",
        (MAX_DEVICE_OBSERVATION_BYTES, organization_id, _RETENTION),
    )
    records = []
    for snapshot_id, saved_at_ms, content in rows:
        try:
            snapshot = validate_device_observation(json.loads(content))
        except (TypeError, ValueError, RecursionError):
            raise DeviceObservationStoreError("corrupt_snapshot") from None
        if snapshot["snapshot_id"] != snapshot_id or type(saved_at_ms) is not int or not 0 <= saved_at_ms <= _MAX_TIME:
            raise DeviceObservationStoreError("corrupt_snapshot")
        records.append({**snapshot, "saved_at_ms": saved_at_ms})
    return records
