"""Deterministic inputs for the L19 performance and release profiles.

[INPUT]: Uses a caller-owned, disposable SQLite database with the current migration schema.
[OUTPUT]: Seeds stored inventory and topology. Supplies bounded telemetry batches and profile counts.
[POS]: Prepares L19 capacity data before the testing team runs the measured workloads.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Profile A still requires one authorized local endpoint, native monitor consent,
and a timed 30-minute run on reference hardware. The native monitor samples
interface counters once per second. The batches below model synthetic metadata
load at the specified event rates.

Profile B requires a paced synthetic ingestion run and observation of graph
degradation. Profile C requires a paced overload burst and authorized import
inputs for the 100 MiB boundary, malformed, empty, and oversized cases. C has
no specified inventory or topology size, so its workspace starts with neither.

The testing team owns pacing, measurements, visible overload evidence, and
the native offline, recovery, and shutdown runs required by the release gates.
Use the fixed UTC clock for fixture-relative observations and retention reads.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import islice
from sqlite3 import Connection
from typing import Literal, TypeVar


ORGANIZATION_ID = "00000000-0000-4000-8000-000000019001"
WORKSPACE_ID = "00000000-0000-4000-8000-000000019002"
INSTALLATION_ID = "00000000-0000-4000-8000-000000019003"
FIXTURE_START = datetime(2099, 1, 1, tzinfo=timezone.utc)
FIXTURE_START_MS = int(FIXTURE_START.timestamp() * 1000)
IMPORT_LIMIT_BYTES = 100 * 1024**2

ProfileName = Literal["A", "B", "C"]
_SQL_BATCH_ROWS = 256
_TELEMETRY_BATCH_RECORDS = 60  # TelemetryBatch v1 record limit.
_TIMESTAMP = FIXTURE_START.strftime("%Y-%m-%d %H:%M:%S")
_Row = TypeVar("_Row")


@dataclass(frozen=True)
class CapacityProfile:
    asset_count: int
    edge_count: int
    events_per_second: int
    duration_seconds: int
    session_id: str

    @property
    def event_count(self) -> int:
        return self.events_per_second * self.duration_seconds

    @property
    def batch_count(self) -> int:
        batches_per_second = (self.events_per_second + _TELEMETRY_BATCH_RECORDS - 1) // _TELEMETRY_BATCH_RECORDS
        return 2 + self.duration_seconds * batches_per_second


PROFILES: dict[ProfileName, CapacityProfile] = {
    "A": CapacityProfile(100, 500, 10, 30 * 60, "00000000-0000-4000-8000-00000001900a"),
    "B": CapacityProfile(1_000, 5_000, 100, 30 * 60, "00000000-0000-4000-8000-00000001900b"),
    "C": CapacityProfile(0, 0, 1_000, 10, "00000000-0000-4000-8000-00000001900c"),
}


def _batches(rows: Iterable[_Row], size: int) -> Iterator[tuple[_Row, ...]]:
    iterator = iter(rows)
    while batch := tuple(islice(iterator, size)):
        yield batch


def _asset_id(index: int) -> str:
    return f"l19-asset-{index + 1:04d}"


def _connection_rows(profile: CapacityProfile) -> Iterator[tuple[str, str, str, str]]:
    # Each asset points to its next five neighbors around a ring of assets.
    for index in range(profile.edge_count):
        offset, source = divmod(index, profile.asset_count)
        target = (source + offset + 1) % profile.asset_count
        yield f"l19-connection-{index + 1:04d}", ORGANIZATION_ID, _asset_id(source), _asset_id(target)


def seed_capacity_workspace(connection: Connection, profile: ProfileName, *, disposable: Literal[True]) -> None:
    """Seed a fresh database after migrate(connection), before principal initialization.

    The caller creates the database, retains the connection, and applies telemetry
    separately. The seed commits only to the caller's empty main database.
    """
    if disposable is not True or connection.in_transaction:
        raise ValueError("Capacity fixtures require an idle, explicitly disposable connection")
    fixture = PROFILES[profile]
    connection.execute("BEGIN IMMEDIATE")
    try:
        for table in ("organizations", "workspace_meta", "assets", "connections", "telemetry_sessions"):
            if connection.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone() is not None:
                raise ValueError("Capacity fixtures require a fresh migrated database")

        connection.execute(
            "INSERT INTO main.organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (ORGANIZATION_ID, "L19 Capacity Fixture", "l19-capacity-fixture", _TIMESTAMP, _TIMESTAMP),
        )
        connection.execute(
            "INSERT INTO main.workspace_meta (singleton, installation_id, workspace_id, organization_id) "
            "VALUES (1, ?, ?, ?)",
            (INSTALLATION_ID, WORKSPACE_ID, ORGANIZATION_ID),
        )
        assets = (
            (_asset_id(index), ORGANIZATION_ID, index == 0, _TIMESTAMP, _TIMESTAMP)
            for index in range(fixture.asset_count)
        )
        for batch in _batches(assets, _SQL_BATCH_ROWS):
            connection.executemany(
                """INSERT INTO main.assets (
                    id, org_id, kind, cvss, criticality, dollar_value, business_value,
                    status, is_crown_jewel, is_internet_exposed, internet_facing,
                    asset_type, risk_score, blast_radius_count, created_at, updated_at
                ) VALUES (?, ?, 'server', 0, 2, 0, 0, 'online', 0, ?, 0, 'server', 0, 0, ?, ?)""",
                batch,
            )
        for batch in _batches(_connection_rows(fixture), _SQL_BATCH_ROWS):
            connection.executemany(
                """INSERT INTO main.connections (id, org_id, from_asset_id, to_asset_id, weight)
                VALUES (?, ?, ?, ?, 1)""",
                batch,
            )
        connection.execute("COMMIT")
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")


def iter_counter_batches(profile: ProfileName) -> Iterator[dict]:
    """Yield v1 payloads for the fixture organization and installation sensor.

    Ingest on the disposable connection to store one session, event_count counter
    windows, and event_count + 2 receipts. Replay at the recorded offsets for
    load measurements. The start and quit batches sit outside the event count.
    """
    fixture = PROFILES[profile]
    envelope = {"version": 1, "session_id": fixture.session_id}
    yield {**envelope, "records": [{"seq": 1, "kind": "start", "observed_at_ms": FIXTURE_START_MS}]}
    for second in range(fixture.duration_seconds):
        first_event = second * fixture.events_per_second + 1
        events = range(first_event, first_event + fixture.events_per_second)
        for batch in _batches(events, _TELEMETRY_BATCH_RECORDS):
            yield {**envelope, "records": [
                {
                    "seq": event + 1,
                    "kind": "sample",
                    "observed_at_ms": FIXTURE_START_MS + event * 1000 // fixture.events_per_second,
                    "rx_bytes": 128 + event % 32,
                    "tx_bytes": 64 + event % 16,
                    "rx_packets": 2,
                    "tx_packets": 1,
                }
                for event in batch
            ]}
    yield {**envelope, "records": [{
        "seq": fixture.event_count + 2,
        "kind": "quit",
        "observed_at_ms": FIXTURE_START_MS + fixture.duration_seconds * 1000,
    }]}
