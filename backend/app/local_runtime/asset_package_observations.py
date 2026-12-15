"""
[INPUT]: A leased workspace, an exact stored topology selection, and a native-approved npm attestation.
[OUTPUT]: An immutable approval binding, durable receipt, and bounded package observation history.
[POS]: Stores operator statements separately from service inventory and signed advisory ranges.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from time import monotonic_ns
from uuid import uuid4

from pydantic import ValidationError

from .evidence_graph_contract import build_stored_evidence_graph
from .evidence_graph_snapshot import project_evidence_graph
from .identity import LocalPrincipal
from .software_advisory_projection import is_supported_npm_observation

_MAX_TIME_MS = 8_640_000_000_000_000
_MAX_GENERATION = (1 << 53) - 1
_MAX_SAVE_ORDER = (1 << 63) - 1
_MAX_PAGE = 50
_HISTORY_LIMIT = 512
_SOURCE = "operator_attested"
_ECOSYSTEM = "npm"
_OFFER_MS = 120_000
_DIGEST = re.compile(r"[a-f0-9]{64}")
_APPROVAL_ID = re.compile(r"[a-f0-9]{32}")

ASSET_PACKAGE_OBSERVATIONS_SCHEMA: tuple[str, ...] = (
    "CREATE UNIQUE INDEX ux_asset_package_parent_org_id_asset_id ON assets (org_id, id)",
    f"""
    CREATE TABLE asset_package_observation_sequence (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        last_save_order INTEGER NOT NULL CHECK (
            typeof(last_save_order) = 'integer' AND last_save_order BETWEEN 0 AND {_MAX_SAVE_ORDER}
        )
    )
    """,
    "INSERT INTO asset_package_observation_sequence (singleton, last_save_order) VALUES (1, 0)",
    f"""
    CREATE TABLE asset_package_observations (
        save_order INTEGER PRIMARY KEY CHECK (save_order BETWEEN 1 AND {_MAX_SAVE_ORDER}),
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        workspace_id TEXT NOT NULL CHECK (length(workspace_id) = 36),
        installation_id TEXT NOT NULL CHECK (length(installation_id) = 36),
        approval_id TEXT NOT NULL CHECK (
            length(approval_id) = 32 AND approval_id NOT GLOB '*[^0-9a-f]*'
        ),
        proposal_digest TEXT NOT NULL CHECK (
            length(proposal_digest) = 64 AND proposal_digest NOT GLOB '*[^0-9a-f]*'
        ),
        asset_id TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 128),
        snapshot_id TEXT NOT NULL CHECK (length(snapshot_id) = 64 AND snapshot_id NOT GLOB '*[^0-9a-f]*'),
        source TEXT NOT NULL CHECK (source = '{_SOURCE}'),
        ecosystem TEXT NOT NULL CHECK (ecosystem = '{_ECOSYSTEM}'),
        package_name TEXT NOT NULL CHECK (length(package_name) BETWEEN 1 AND 214),
        version TEXT CHECK (version IS NULL OR length(version) BETWEEN 5 AND 29),
        observed_at_ms INTEGER CHECK (observed_at_ms IS NULL OR (
            typeof(observed_at_ms) = 'integer' AND observed_at_ms BETWEEN 0 AND reviewed_at_ms
        )),
        reviewed_at_ms INTEGER NOT NULL CHECK (
            typeof(reviewed_at_ms) = 'integer' AND reviewed_at_ms BETWEEN 0 AND {_MAX_TIME_MS}
        ),
        expires_at_ms INTEGER NOT NULL CHECK (
            typeof(expires_at_ms) = 'integer' AND expires_at_ms > reviewed_at_ms AND expires_at_ms <= {_MAX_TIME_MS}
        ),
        saved_at_ms INTEGER NOT NULL CHECK (
            typeof(saved_at_ms) = 'integer' AND saved_at_ms BETWEEN reviewed_at_ms AND expires_at_ms - 1
        ),
        committed_runtime_generation INTEGER NOT NULL CHECK (
            typeof(committed_runtime_generation) = 'integer' AND committed_runtime_generation BETWEEN 1 AND {_MAX_GENERATION}
        ),
        UNIQUE (organization_id, workspace_id, installation_id, approval_id),
        FOREIGN KEY (organization_id, asset_id) REFERENCES assets(org_id, id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX ix_asset_package_observations_history
        ON asset_package_observations (organization_id, workspace_id, installation_id, asset_id, save_order DESC)
    """,
)

_SCOPE = "organization_id = ? AND workspace_id = ? AND installation_id = ?"
_FIELDS = (
    "approval_id", "proposal_digest", "asset_id", "snapshot_id", "source", "ecosystem", "package_name", "version",
    "observed_at_ms", "reviewed_at_ms", "expires_at_ms", "saved_at_ms", "committed_runtime_generation",
)
_COLUMNS = ", ".join(_FIELDS)


class AssetPackageObservationError(ValueError):
    """A stable observation failure code with no package or workspace details."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class AssetPackageObservationOffer:
    principal: LocalPrincipal
    generation: int
    approval_id: str
    asset_id: str
    snapshot_id: str
    package_name: str
    version: str | None
    observed_at_ms: int | None
    reviewed_at_ms: int
    expires_at_ms: int
    monotonic_deadline_ns: int

    @property
    def proposal_digest(self) -> str:
        return _proposal_digest(
            self.principal, self.generation, self.approval_id, self.asset_id, self.snapshot_id,
            self.package_name, self.version, self.observed_at_ms, self.reviewed_at_ms, self.expires_at_ms,
        )

    def public(self) -> dict:
        """Return the exact package observation for trusted native confirmation."""
        return {
            "approval_id": self.approval_id, "proposal_digest": self.proposal_digest, "runtime_generation": self.generation,
            "asset_id": self.asset_id, "snapshot_id": self.snapshot_id, "source": _SOURCE, "ecosystem": _ECOSYSTEM,
            "package_name": self.package_name, "version": self.version, "observed_at_ms": self.observed_at_ms,
            "reviewed_at_ms": self.reviewed_at_ms, "expires_at_ms": self.expires_at_ms,
        }


def prepare_asset_package_observation(
    connection: sqlite3.Connection, principal: LocalPrincipal, *, generation: int, asset_id: str, snapshot_id: str,
    package_name: str, version: str | None, observed_at_ms: int | None, reviewed_at_ms: int,
) -> AssetPackageObservationOffer:
    """Pin a scoped attestation for native confirmation without writing SQLite."""
    _validate_attestation(asset_id, snapshot_id, package_name, version, observed_at_ms, reviewed_at_ms)
    if not _valid_generation(generation) or reviewed_at_ms > _MAX_TIME_MS - _OFFER_MS:
        raise AssetPackageObservationError("invalid_package_observation")
    _scope(connection, principal)
    _require_selected_asset(connection, principal, asset_id, snapshot_id)
    return AssetPackageObservationOffer(
        principal, generation, uuid4().hex, asset_id, snapshot_id, package_name, version, observed_at_ms,
        reviewed_at_ms, reviewed_at_ms + _OFFER_MS, monotonic_ns() + _OFFER_MS * 1_000_000,
    )


def commit_asset_package_observation(
    connection: sqlite3.Connection, principal: LocalPrincipal, offer: AssetPackageObservationOffer, *,
    generation: int, proposal_digest: str, saved_at_ms: int | Callable[[], int], is_current: Callable[[], bool],
) -> dict:
    """Commit one exact native approval through an idle quota-limited workspace writer."""
    if (
        type(offer) is not AssetPackageObservationOffer or not _valid_generation(generation)
        or not _valid_digest(proposal_digest) or (not callable(saved_at_ms) and not _valid_time(saved_at_ms))
        or not callable(is_current)
    ):
        raise AssetPackageObservationError("invalid_package_observation")
    _validate_attestation(offer.asset_id, offer.snapshot_id, offer.package_name, offer.version,
                          offer.observed_at_ms, offer.reviewed_at_ms)
    if (
        not _valid_approval_id(offer.approval_id) or not _valid_generation(offer.generation)
        or not _valid_time(offer.expires_at_ms) or offer.expires_at_ms != offer.reviewed_at_ms + _OFFER_MS
        or type(offer.monotonic_deadline_ns) is not int
    ):
        raise AssetPackageObservationError("invalid_package_observation")
    if offer.principal != principal or not is_current():
        raise AssetPackageObservationError("package_observation_scope_changed")
    if proposal_digest != offer.proposal_digest:
        raise AssetPackageObservationError("conflicting_package_observation_approval")
    if connection.in_transaction:
        raise sqlite3.OperationalError("package observation requires an idle workspace writer")

    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("BEGIN IMMEDIATE")
    try:
        if not is_current():
            raise AssetPackageObservationError("package_observation_scope_changed")
        scope = _scope(connection, principal)
        existing = _read_receipt(connection, principal, scope, offer.approval_id, proposal_digest)
        if existing is not None:
            if not is_current():
                raise AssetPackageObservationError("package_observation_scope_changed")
            connection.commit()
            return existing
        if generation != offer.generation or monotonic_ns() >= offer.monotonic_deadline_ns:
            raise AssetPackageObservationError("stale_package_observation_approval")
        _require_selected_asset(connection, principal, offer.asset_id, offer.snapshot_id)
        if connection.execute(
            f"SELECT COUNT(*) FROM main.asset_package_observations WHERE {_SCOPE}", scope,
        ).fetchone()[0] >= _HISTORY_LIMIT:
            raise AssetPackageObservationError("package_observation_limit")
        saved = saved_at_ms() if callable(saved_at_ms) else saved_at_ms
        if not _valid_time(saved) or not offer.reviewed_at_ms <= saved < offer.expires_at_ms:
            raise AssetPackageObservationError("stale_package_observation_approval")
        record = offer.public()
        record["saved_at_ms"] = saved
        record["committed_runtime_generation"] = record.pop("runtime_generation")
        values = (_next_save_order(connection), *scope, *(record[key] for key in _FIELDS))
        parameters = ", ".join("?" for _ in values)
        connection.execute(
            f"""INSERT INTO main.asset_package_observations (
                    save_order, organization_id, workspace_id, installation_id, {_COLUMNS}
                ) VALUES ({parameters})""", values,
        )
        if not is_current():
            raise AssetPackageObservationError("package_observation_scope_changed")
        if monotonic_ns() >= offer.monotonic_deadline_ns:
            raise AssetPackageObservationError("stale_package_observation_approval")
        connection.commit()
    finally:
        if connection.in_transaction:
            connection.rollback()
    record.pop("expires_at_ms")
    return record


def read_asset_package_observation_receipt(
    connection: sqlite3.Connection, principal: LocalPrincipal, *, approval_id: str, proposal_digest: str,
) -> dict | None:
    """Read a scoped receipt after restart without reauthorizing or changing its save time."""
    if not _valid_approval_id(approval_id) or not _valid_digest(proposal_digest):
        raise AssetPackageObservationError("invalid_package_observation")
    return _read_receipt(connection, principal, _scope(connection, principal), approval_id, proposal_digest)


def list_asset_package_observations(
    connection: sqlite3.Connection, principal: LocalPrincipal, *, asset_id: str, cutoff_ms: int | None = None,
    before: int | None = None, limit: int = 25,
) -> dict:
    """Page this asset's retained statements, with optional observation and save-time cutoffs."""
    if (
        not _valid_asset(asset_id) or (cutoff_ms is not None and not _valid_time(cutoff_ms))
        or (before is not None and (type(before) is not int or not 1 <= before <= _MAX_SAVE_ORDER))
        or type(limit) is not int or not 1 <= limit <= _MAX_PAGE
    ):
        raise AssetPackageObservationError("invalid_package_observation")
    scope = _scope(connection, principal)
    _require_owned_asset(connection, principal, asset_id)
    query = f"SELECT save_order, {_COLUMNS} FROM main.asset_package_observations WHERE {_SCOPE} AND asset_id = ?"
    args = (*scope, asset_id)
    if before is not None:
        query += " AND save_order < ?"
        args += (before,)
    if cutoff_ms is not None:
        query += " AND observed_at_ms IS NOT NULL AND observed_at_ms <= ? AND saved_at_ms <= ?"
        args += (cutoff_ms, cutoff_ms)
    rows = connection.execute(query + " ORDER BY save_order DESC LIMIT ?", (*args, limit + 1)).fetchall()
    return {
        "asset_id": asset_id, "cutoff_ms": cutoff_ms, "items": [_decode(principal, row[1:]) for row in rows[:limit]],
        "next": rows[limit - 1][0] if len(rows) > limit else None,
    }


def _next_save_order(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT last_save_order FROM main.asset_package_observation_sequence WHERE singleton = 1",
    ).fetchone()
    if row is None or type(row[0]) is not int or not 0 <= row[0] <= _MAX_SAVE_ORDER:
        raise AssetPackageObservationError("package_observation_unavailable")
    if row[0] == _MAX_SAVE_ORDER:
        raise AssetPackageObservationError("package_observation_limit")
    next_order = row[0] + 1
    connection.execute(
        "UPDATE main.asset_package_observation_sequence SET last_save_order = ? WHERE singleton = 1", (next_order,),
    )
    return next_order


def _valid_time(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_TIME_MS


def _valid_generation(value: object) -> bool:
    return type(value) is int and 1 <= value <= _MAX_GENERATION


def _valid_asset(value: object) -> bool:
    return type(value) is str and 1 <= len(value) <= 128 and value.isprintable()


def _valid_digest(value: object) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _valid_approval_id(value: object) -> bool:
    return type(value) is str and _APPROVAL_ID.fullmatch(value) is not None


def _validate_attestation(asset_id, snapshot_id, package_name, version, observed_at_ms, reviewed_at_ms) -> None:
    if (
        not _valid_asset(asset_id) or not _valid_digest(snapshot_id) or not is_supported_npm_observation(package_name, version)
        or not _valid_time(reviewed_at_ms)
        or (observed_at_ms is not None and (not _valid_time(observed_at_ms) or observed_at_ms > reviewed_at_ms))
    ):
        raise AssetPackageObservationError("invalid_package_observation")


def _scope(connection, principal):
    if type(principal) is not LocalPrincipal:
        raise AssetPackageObservationError("package_observation_scope_changed")
    scope = (principal.organization_id, principal.workspace_id, principal.installation_id)
    if connection.execute(
        """SELECT 1 FROM main.workspace_meta WHERE singleton = 1
           AND organization_id = ? AND workspace_id = ? AND installation_id = ?""", scope,
    ).fetchone() is None:
        raise AssetPackageObservationError("package_observation_scope_changed")
    if connection.execute(
        "SELECT 1 FROM main.sqlite_schema WHERE type = 'table' AND name = 'asset_package_observations'",
    ).fetchone() is None:
        raise AssetPackageObservationError("package_observation_unavailable")
    return scope


def _require_owned_asset(connection, principal, asset_id):
    if connection.execute(
        "SELECT 1 FROM main.assets WHERE org_id = ? AND id = ?", (principal.organization_id, asset_id),
    ).fetchone() is None:
        raise AssetPackageObservationError("asset_not_in_snapshot")


def _require_selected_asset(connection, principal, asset_id, snapshot_id):
    try:
        current = build_stored_evidence_graph(**project_evidence_graph(connection, principal.organization_id))
    except ValidationError:
        raise AssetPackageObservationError("package_observation_unavailable") from None
    if current.snapshot_id != snapshot_id:
        raise AssetPackageObservationError("stale_snapshot")
    if not any(node.asset_id == asset_id for node in current.nodes):
        raise AssetPackageObservationError("asset_not_in_snapshot")


def _proposal_digest(principal, generation, approval_id, asset_id, snapshot_id, package_name, version,
                     observed_at_ms, reviewed_at_ms, expires_at_ms):
    fields = (
        "asset-package-observation-v1", principal.workspace_id, principal.organization_id, principal.installation_id,
        generation, approval_id, asset_id, snapshot_id, _SOURCE, _ECOSYSTEM, package_name, version, observed_at_ms,
        reviewed_at_ms, expires_at_ms,
    )
    return sha256(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _read_receipt(connection, principal, scope, approval_id, proposal_digest):
    row = connection.execute(
        f"SELECT {_COLUMNS} FROM main.asset_package_observations WHERE {_SCOPE} AND approval_id = ?",
        (*scope, approval_id),
    ).fetchone()
    if row is None:
        return None
    record = _decode(principal, row)
    if record["proposal_digest"] != proposal_digest:
        raise AssetPackageObservationError("conflicting_package_observation_approval")
    return record


def _decode(principal, row):
    record = dict(zip(_FIELDS, row, strict=True))
    try:
        _validate_attestation(record["asset_id"], record["snapshot_id"], record["package_name"], record["version"],
                              record["observed_at_ms"], record["reviewed_at_ms"])
    except AssetPackageObservationError:
        raise AssetPackageObservationError("package_observation_unavailable") from None
    generation = record["committed_runtime_generation"]
    expires_at_ms = record.pop("expires_at_ms")
    if (
        not _valid_approval_id(record["approval_id"]) or not _valid_generation(generation)
        or record["ecosystem"] != _ECOSYSTEM or record["source"] != _SOURCE
        or not _valid_time(expires_at_ms) or not _valid_time(record["saved_at_ms"])
        or not record["reviewed_at_ms"] <= record["saved_at_ms"] < expires_at_ms
        or record["proposal_digest"] != _proposal_digest(
            principal, generation, record["approval_id"], record["asset_id"], record["snapshot_id"],
            record["package_name"], record["version"], record["observed_at_ms"], record["reviewed_at_ms"], expires_at_ms,
        )
    ):
        raise AssetPackageObservationError("package_observation_unavailable")
    return record
