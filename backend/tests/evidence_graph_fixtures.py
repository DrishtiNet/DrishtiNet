"""Synthetic workspace records and expected results for L17 tests.

[INPUT]: Uses a disposable, migrated SQLite database and a fixed UTC clock.
[OUTPUT]: Seeds scoped topology and unverified inventory evidence. Supplies graph, path, valuation, and pack expectations.
[POS]: Gives backend tests a shared dataset for graph projection and reachability.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path


LOCAL_ORG = "00000000-0000-4000-8000-000000017001"
FOREIGN_ORG = "00000000-0000-4000-8000-000000017002"
ENTRY_A = "l17-asset-01"
ENTRY_B = "l17-asset-02"
VIA_A = "l17-asset-03"
VIA_B = "l17-asset-04"
VALUED_TARGET = "l17-asset-05"
UNVALUED_TARGET = "l17-asset-06"
CHAIN = tuple(f"l17-asset-{index:02}" for index in range(7, 14))
OVER_HOP_LIMIT = CHAIN[-1]
FOREIGN_ENTRY = "l17-asset-90"
FOREIGN_TARGET = "l17-asset-91"
DUPLICATE_CONNECTION = "l17-connection-80"
RETAINED_CONNECTION = "l17-connection-01"

FIXED_NOW = datetime(2099, 1, 15, tzinfo=timezone.utc)
PRODUCT_ID = "synthetic-vendor:l17-appliance"
UNVERIFIED_VERSION = "1.0.0"
CVE_ID = "CVE-2099-900017"
LOSS_FRACTION = 0.4
EXPECTED_TOTAL_LOSS_CENTS = 50_020  # 40% of USD 1,250.50 counted once.
EXPECTED_MISSING_VALUE_TARGETS = (VIA_A, VIA_B, UNVALUED_TARGET, *CHAIN[:-1])
EXPECTED_PATHS_TRUNCATED = True
EXPECTED_PACK_STATUS = "stale"
EXPECTED_ASSET_ADVISORIES = ()
EXPECTED_INTERFACE_INTERVALS = ()

EXPECTED_NODE_IDS = (ENTRY_A, ENTRY_B, VIA_A, VIA_B, VALUED_TARGET, UNVALUED_TARGET, *CHAIN)
EXPECTED_CONNECTIONS = (
    (RETAINED_CONNECTION, ENTRY_A, VIA_A),
    ("l17-connection-02", VIA_A, VALUED_TARGET),
    ("l17-connection-03", ENTRY_A, VIA_B),
    ("l17-connection-04", VIA_B, VALUED_TARGET),
    ("l17-connection-05", ENTRY_B, VALUED_TARGET),
    ("l17-connection-06", VIA_A, ENTRY_A),
    ("l17-connection-07", VALUED_TARGET, UNVALUED_TARGET),
    ("l17-connection-08", ENTRY_A, CHAIN[0]),
    ("l17-connection-09", CHAIN[0], CHAIN[1]),
    ("l17-connection-10", CHAIN[1], CHAIN[2]),
    ("l17-connection-11", CHAIN[2], CHAIN[3]),
    ("l17-connection-12", CHAIN[3], CHAIN[4]),
    ("l17-connection-13", CHAIN[4], CHAIN[5]),
    ("l17-connection-14", CHAIN[5], OVER_HOP_LIMIT),
)
EXPECTED_CONNECTION_IDS = tuple(connection_id for connection_id, _, _ in EXPECTED_CONNECTIONS)

# The path through VIA_B has the same length. VIA_A sorts first by asset ID.
EXPECTED_PATHS = (
    (ENTRY_A, VIA_A),
    (ENTRY_A, VIA_B),
    (ENTRY_A, VIA_A, VALUED_TARGET),
    (ENTRY_A, VIA_A, VALUED_TARGET, UNVALUED_TARGET),
    *((ENTRY_A, *CHAIN[:length]) for length in range(1, 7)),
    (ENTRY_B, VALUED_TARGET),
    (ENTRY_B, VALUED_TARGET, UNVALUED_TARGET),
)


def seed_evidence_graph(database: Path, local_org: str = LOCAL_ORG) -> None:
    """Seed a fresh test DB. For desktop tests, call after readiness with its principal ID."""
    timestamp = "2099-01-01 00:00:00"
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executemany(
            """INSERT INTO organizations (id, name, slug, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING""",
            (
                (local_org, "L17 Local Fixture", "l17-local-fixture", timestamp, timestamp),
                (FOREIGN_ORG, "L17 Foreign Fixture", "l17-foreign-fixture", timestamp, timestamp),
            ),
        )
        local_values = {VALUED_TARGET: 1250.50, OVER_HOP_LIMIT: 900.0}
        connection.executemany(
            """INSERT INTO assets (
                id, org_id, kind, cvss, criticality, dollar_value, business_value,
                status, is_crown_jewel, is_internet_exposed, internet_facing,
                asset_type, risk_score, blast_radius_count, created_at, updated_at
            ) VALUES (?, ?, 'server', 0, 2, ?, 0, 'online', 0, ?, 0, 'server', 0, 0, ?, ?)""",
            (
                (FOREIGN_ENTRY, FOREIGN_ORG, 0, True, timestamp, timestamp),
                (FOREIGN_TARGET, FOREIGN_ORG, 2400, False, timestamp, timestamp),
                *(
                    (asset_id, local_org, local_values.get(asset_id, 0), asset_id in (ENTRY_A, ENTRY_B),
                     timestamp, timestamp)
                    for asset_id in reversed(EXPECTED_NODE_IDS)
                ),
            ),
        )
        connection.executemany(
            """INSERT INTO connections (id, org_id, from_asset_id, to_asset_id, weight)
            VALUES (?, ?, ?, ?, 1)""",
            (
                (DUPLICATE_CONNECTION, local_org, ENTRY_A, VIA_A),
                ("l17-connection-90", FOREIGN_ORG, FOREIGN_ENTRY, FOREIGN_TARGET),
                ("l17-connection-91", FOREIGN_ORG, ENTRY_A, VALUED_TARGET),
                ("l17-connection-92", local_org, ENTRY_A, FOREIGN_ENTRY),
                ("l17-connection-93", local_org, FOREIGN_ENTRY, UNVALUED_TARGET),
                *((edge_id, local_org, source, target) for edge_id, source, target in reversed(EXPECTED_CONNECTIONS)),
            ),
        )
        # These stored service names and version strings carry no verified product or version provenance.
        connection.executemany(
            """INSERT INTO services (id, org_id, asset_id, name, protocol, version)
            VALUES (?, ?, ?, ?, 'tcp', ?)""",
            (
                ("l17-service-01", local_org, VALUED_TARGET, PRODUCT_ID, UNVERIFIED_VERSION),
                ("l17-service-02", local_org, UNVALUED_TARGET, PRODUCT_ID, None),
                ("l17-service-90", FOREIGN_ORG, VALUED_TARGET, PRODUCT_ID, UNVERIFIED_VERSION),
            ),
        )
        # Leave telemetry tables empty so recorded connections carry no counter evidence.


def expected_snapshot() -> dict:
    """Return the canonical v1 graph and its content ID for the local organization."""
    values = {VALUED_TARGET: "125050", OVER_HOP_LIMIT: "90000"}
    graph = {
        "schema_version": 1,
        "nodes": [
            {
                "asset_id": asset_id,
                "label": asset_id,
                "kind": "server",
                "recorded_exposed": asset_id in (ENTRY_A, ENTRY_B),
                "asset_value_cents": values.get(asset_id),
            }
            for asset_id in EXPECTED_NODE_IDS
        ],
        "edges": [
            {"connection_id": edge_id, "source_id": source, "target_id": target, "evidence": "stored_connection"}
            for edge_id, source, target in EXPECTED_CONNECTIONS
        ],
        "nodes_truncated": False,
        "edges_truncated": False,
    }
    encoded = json.dumps(graph, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {**graph, "snapshot_id": sha256(encoded.encode("utf-8")).hexdigest()}


def stale_pack_metadata() -> dict:
    """Return caller-verified metadata whose expiration precedes FIXED_NOW."""
    return {
        "pack_id": "synthetic-l17-pack",
        "revision": 1,
        "created_at": "2099-01-01T00:00:00Z",
        "expires_at": "2099-01-08T00:00:00Z",
        "signing_key_id": "synthetic-l17-test-only",
        "advisory_count": 1,
    }


def pack_advisories() -> list[dict]:
    """Return the fictional pack's normalized advisory for matching fixtures."""
    return [{
        "cve_id": CVE_ID,
        "affected_products": [{"product_id": PRODUCT_ID, "exact_versions": [UNVERIFIED_VERSION]}],
    }]
