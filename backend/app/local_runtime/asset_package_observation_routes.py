"""
[INPUT]: Uses the authenticated native broker, primary workspace lease and scoped npm observation store.
[OUTPUT]: Prepares bounded confirmation offers and commits or reads exact operator attestation receipts.
[POS]: Requires the active primary workspace before admitting a save or exposing retained observations.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import re
import sqlite3
from threading import Lock
from time import monotonic, time_ns

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import DomainError, envelope

from .asset_package_observations import (
    AssetPackageObservationError, AssetPackageObservationOffer, commit_asset_package_observation,
    list_asset_package_observations, prepare_asset_package_observation, read_asset_package_observation_receipt,
)
from .desktop_intelligence_routes import _read_body, _unique_fields
from .desktop_routes import _response, _workspace_unavailable
from .storage_quota import StorageQuotaError
from .workspace import WorkspaceError, write_workspace

router = APIRouter(prefix="/desktop/v1")
_MAX_FRAME_BYTES = 2048
_MAX_PENDING = 16
_CURSOR = re.compile(r"[1-9][0-9]{0,18}")
_SAFE_TIME = 8_640_000_000_000_000
_MAX_SEQUENCE = 2**63 - 1
_APPROVAL = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FIELDS = {
    "prepare": {"asset_id", "snapshot_id", "package_name", "version", "observed_at_ms"},
    "commit": {"approval_id", "proposal_digest"},
    "receipt": {"approval_id", "proposal_digest"},
    "list": {"asset_id", "cutoff_ms", "before"},
}
_STATUS = {
    "invalid_package_observation": 400,
    "package_observation_scope_changed": 409,
    "stale_package_observation_approval": 409,
    "conflicting_package_observation_approval": 409,
    "asset_not_in_snapshot": 404,
    "stale_snapshot": 412,
    "package_observation_limit": 507,
    "package_observation_pending_limit": 429,
}


class PackageObservationOffers:
    def __init__(self):
        self._lock = Lock()
        self._offers: dict[str, tuple[AssetPackageObservationOffer, float]] = {}

    def _prune(self, now: float) -> None:
        for key, (_, expires) in list(self._offers.items()):
            if now >= expires:
                del self._offers[key]

    def add(self, offer: AssetPackageObservationOffer) -> None:
        fields = offer.public()
        now = monotonic()
        expires = now + max(0, (fields["expires_at_ms"] - _now_ms()) / 1000)
        with self._lock:
            self._prune(now)
            if len(self._offers) >= _MAX_PENDING:
                raise AssetPackageObservationError("package_observation_pending_limit")
            self._offers[fields["approval_id"]] = (offer, expires)

    def get(self, approval_id: str) -> AssetPackageObservationOffer | None:
        with self._lock:
            self._prune(monotonic())
            item = self._offers.get(approval_id)
            return item[0] if item else None

    def finish(self, approval_id: str) -> None:
        with self._lock:
            self._offers.pop(approval_id, None)


def _now_ms() -> int:
    return time_ns() // 1_000_000


def _matches(value, pattern) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _parse(raw: bytes) -> tuple[str, dict]:
    payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if type(payload) is not dict:
        raise ValueError("invalid package observation request")
    operation = payload.pop("operation", None)
    if type(operation) is not str or payload.keys() != _FIELDS.get(operation):
        raise ValueError("invalid package observation operation")
    if operation in ("commit", "receipt") and not (
        _matches(payload["approval_id"], _APPROVAL) and _matches(payload["proposal_digest"], _DIGEST)
    ):
        raise ValueError("invalid package observation receipt")
    if operation == "list":
        cutoff, before = payload["cutoff_ms"], payload["before"]
        if cutoff is not None and (type(cutoff) is not int or not 0 <= cutoff <= _SAFE_TIME):
            raise ValueError("invalid package observation cutoff")
        if before is not None:
            if not _matches(before, _CURSOR) or int(before) > _MAX_SEQUENCE:
                raise ValueError("invalid package observation cursor")
            payload["before"] = int(before)
    return operation, payload


def _error(code: str, status: int):
    return _response(envelope(code, "Local package observation operation failed"), status)


@router.post("/asset-package-observations")
async def asset_package_observations(request: Request):
    state = request.app.state
    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("package_observation_reauthorization_required", 403)
    workspace, database, writer = state.workspace, state.workspace_database, state.workspace_writer_lease
    reader, session, offers = state.workspace_reader, state.broker_session, state.package_observation_offers

    def current() -> bool:
        return (
            workspace is not None and workspace.schema_version >= 21 and state.workspace is workspace
            and database is not None and state.workspace_database == database
            and writer is not None and state.workspace_writer_lease is writer and not writer.closed
            and reader is not None and state.workspace_reader is reader
            and session is not None and state.broker_session is session and state.package_observation_offers is offers
            and not state.recovered_workspace and state.paired_recovery_activation is None
        )

    if not current():
        return _workspace_unavailable()
    try:
        operation, payload = _parse(await _read_body(request, "application/json", _MAX_FRAME_BYTES))
    except DomainError as error:
        return _error(error.code, error.status)
    except (ValueError, RecursionError):
        return _error("invalid_package_observation", 400)

    def run() -> dict:
        if not current():
            raise AssetPackageObservationError("package_observation_scope_changed")
        principal, generation = workspace.principal, session.generation
        with reader() as connection:
            if operation == "prepare":
                offer = prepare_asset_package_observation(connection, principal, generation=generation,
                                                          reviewed_at_ms=_now_ms(), **payload)
                if not current():
                    raise AssetPackageObservationError("package_observation_scope_changed")
                offers.add(offer)
                return offer.public()
            if operation == "list":
                history = list_asset_package_observations(connection, principal, **payload)
                cursor = history["next"]
                return {**history, "runtime_generation": generation, "next": str(cursor) if cursor is not None else None}
            record = read_asset_package_observation_receipt(connection, principal, **payload)
            if operation == "receipt":
                return {"runtime_generation": generation, "record": record}
            if record is not None:
                return record
        approval_id = payload["approval_id"]
        offer = offers.get(approval_id)
        if offer is None:
            # A concurrent exact commit can finish between the first receipt read and the offer lookup.
            with reader() as connection:
                record = read_asset_package_observation_receipt(connection, principal, **payload)
            if record is not None:
                return record
            raise AssetPackageObservationError("stale_package_observation_approval")
        with write_workspace(database) as connection:
            record = commit_asset_package_observation(connection, principal, offer, generation=generation,
                                                       proposal_digest=payload["proposal_digest"], saved_at_ms=_now_ms,
                                                       is_current=current)
        offers.finish(approval_id)
        return record

    try:
        result = await run_in_threadpool(run)
        return _response(result) if current() else _workspace_unavailable()
    except AssetPackageObservationError as error:
        if not current():
            return _workspace_unavailable()
        return _error(error.code, _STATUS.get(error.code, 503))
    except StorageQuotaError as error:
        return _error(error.code, 507)
    except (WorkspaceError, sqlite3.Error):
        return _workspace_unavailable()
