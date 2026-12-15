"""
[INPUT]: Uses the authenticated broker session, the leased workspace reader, the verified pack, and stored evidence projections.
[OUTPUT]: Registers pack, graph, simulation, local model advisory, and review preparation and commit.
[POS]: Keeps scope and file contents behind the native desktop broker.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64decode, b64encode
from datetime import datetime, timezone
import json
import re
import sqlite3
import sys
from threading import Lock

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from app.core.errors import DomainError, envelope

from .advisory_review_service import ADVISORY_REVIEW_SCHEMA_VERSION
from .ai_proposal_review import ProposalReviewError, read_proposal_review_page
from .ai_summary import project_local_summary
from .asset_detail_projection import project_asset_detail
from .counterfactual_budget import SimulationBudgetError, SimulationRegistry
from .counterfactual_compare import compare_counterfactual
from .counterfactual_contract import (
    MAX_COUNTERFACTUAL_REQUEST_BYTES, CounterfactualError,
    parse_counterfactual_cancel_request, parse_counterfactual_request,
)
from .counterfactual_recommendations import build_counterfactual_recommendation
from .counterfactual_scenario import derive_counterfactual_scenario
from .desktop_routes import _response, _workspace_unavailable
from .evidence_graph_advisories import project_graph_advisories
from .evidence_graph_contract import build_stored_evidence_graph
from .evidence_graph_coverage import project_evidence_graph_coverage
from .evidence_graph_financial import project_conditional_exposure
from .evidence_graph_paths import compute_reachability
from .evidence_graph_snapshot import project_evidence_graph
from .intel_pack_service import (
    MAX_SIGNED_PACK_BYTES, PRODUCT_ID, import_intel_pack, lookup_intel_product,
    read_intel_status, read_verified_intel_pack, rollback_intel_pack,
)
from .intel_pack_store import IntelPackStoreError
from .ollama_advisory import (
    MAX_MODEL_ADVISORY_FRAME_BYTES, ModelAdvisoryError, model_advisory, parse_model_advisory_request,
)
from .software_advisory_projection import (
    MAX_PACKAGE_RANGE_SOURCE_BYTES, SoftwareObservation, is_supported_npm_observation, project_software_advisories,
)
from .storage_quota import StorageQuotaError
from .telemetry_coverage import read_coverage_page
from .workspace import read_workspace, write_workspace

router = APIRouter(prefix="/desktop/v1")
_pack_write = Lock()
_LOSS_FRACTION_BPS = 10_000
_MAX_ASSET_DETAIL_REQUEST_BYTES = 2048
_MAX_PACKAGE_REVIEW_REQUEST_BYTES = 2048 + 4 * ((MAX_PACKAGE_RANGE_SOURCE_BYTES + 2) // 3)
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{64}")


def _error(code: str, status: int):
    return _response(envelope(code, "Local intelligence operation failed"), status)


def _leased(request: Request):
    state = request.app.state
    if state.workspace is None or state.workspace_paths is None:
        return None
    return state.workspace_paths, state.workspace.principal


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


async def _read_body(request: Request, content_type: str, max_bytes: int) -> bytes:
    lengths = request.headers.getlist("content-length")
    if request.headers.getlist("content-type") != [content_type]:
        raise DomainError("Invalid content type", code="invalid_content_type", status=415)
    if (
        len(lengths) != 1 or len(lengths[0]) > 10
        or not lengths[0].isascii() or not lengths[0].isdecimal()
        or request.headers.getlist("transfer-encoding")
    ):
        raise DomainError("Invalid frame", code="invalid_frame", status=400)
    length = int(lengths[0])
    if not 1 <= length <= max_bytes:
        raise DomainError("Invalid frame size", code="invalid_frame_size", status=413 if length else 400)
    data = bytearray()
    try:
        async for chunk in request.stream():
            if len(data) + len(chunk) > length:
                break
            data.extend(chunk)
        else:
            if len(data) == length:
                return bytes(data)
    except ClientDisconnect:
        pass
    raise DomainError("Invalid frame", code="invalid_frame", status=400)


@router.get("/intel/status")
def intel_status(request: Request):
    lease = _leased(request)
    return _response(read_intel_status(lease[0])) if lease else _workspace_unavailable()


@router.post("/intel/import")
async def intel_import(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    if not _pack_write.acquire(blocking=False):
        return _error("intel_pack_busy", 429)
    try:
        raw = await _read_body(request, "application/octet-stream", MAX_SIGNED_PACK_BYTES)
        await run_in_threadpool(import_intel_pack, lease[0], raw)
        return _response({"status": "imported"})
    except DomainError as error:
        return _error(error.code, error.status)
    except StorageQuotaError as error:
        return _error(error.code, 507)
    except IntelPackStoreError as error:
        return _error(error.code, 409)
    finally:
        _pack_write.release()


@router.post("/intel/rollback")
def intel_rollback(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    if not _pack_write.acquire(blocking=False):
        return _error("intel_pack_busy", 429)
    try:
        rollback_intel_pack(lease[0])
        return _response({"status": "rolled_back"})
    except StorageQuotaError as error:
        return _error(error.code, 507)
    except IntelPackStoreError as error:
        return _error(error.code, 409)
    finally:
        _pack_write.release()


@router.get("/intel/catalog")
def intel_catalog(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    products = request.query_params.getlist("product")
    if len(products) != 1 or len(products[0]) > 128 or not PRODUCT_ID.fullmatch(products[0]):
        return _error("intel_product_invalid", 400)
    try:
        return _response(lookup_intel_product(lease[0], products[0]))
    except IntelPackStoreError as error:
        return _error(error.code, 503)


def _read_graph(connection, org_id):
    return build_stored_evidence_graph(**project_evidence_graph(connection, org_id)).model_dump(mode="json")


def _projections(graph):
    paths = compute_reachability(graph["nodes"], graph["edges"])
    financial = project_conditional_exposure(graph["nodes"], paths["paths"], loss_fraction_bps=_LOSS_FRACTION_BPS)
    return paths, financial


def _truncated(graph):
    return graph["nodes_truncated"] or graph["edges_truncated"]


@router.get("/evidence-graph")
def evidence_graph(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    paths, principal = lease
    try:
        with read_workspace(paths.database) as connection:
            graph = _read_graph(connection, principal.organization_id)
            windows = read_coverage_page(
                connection, principal.organization_id, principal.installation_id, limit=1,
            )["windows"]
        interval = windows[0] if windows else None
        reachability, financial = _projections(graph)
        intel_status = read_intel_status(paths)["status"]
        coverage = project_evidence_graph_coverage(
            node_count=len(graph["nodes"]), edge_count=len(graph["edges"]),
            graph_truncated=_truncated(graph), paths_truncated=reachability["truncated"],
            intel_pack=intel_status, last_counter_interval_at_ms=interval["observed_at_ms"] if interval else None,
        )
        local_summary = project_local_summary({
            "node_count": len(graph["nodes"]),
            "edge_count": len(graph["edges"]),
            "path_count": len(reachability["paths"]),
            "nodes_truncated": graph["nodes_truncated"],
            "edges_truncated": graph["edges_truncated"],
            "coverage": coverage,
            "counter_interval_is_zero": interval is not None and all(
                interval[key] == "0" for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")
            ),
        })
        # Legacy inventory has no verified vendor/product association for these assets.
        advisories = project_graph_advisories(
            (node["asset_id"] for node in graph["nodes"]), (), pack_state=intel_status,
        )
        return _response({"graph": graph, "reachability": reachability, "financial": financial,
                          "coverage": coverage, "advisories": advisories, "local_summary": local_summary})
    except (sqlite3.Error, ValueError):
        return _error("evidence_graph_unavailable", 503)


@router.post("/evidence-graph/asset-detail")
async def evidence_graph_asset_detail(request: Request):
    state = request.app.state
    workspace = getattr(state, "workspace", None)
    lease = getattr(state, "workspace_writer_lease", None)
    reader = getattr(state, "workspace_reader", None)
    if workspace is None or lease is None or lease.closed or reader is None:
        return _workspace_unavailable()

    def workspace_is_current() -> bool:
        return (
            state.workspace is workspace
            and state.workspace_writer_lease is lease
            and state.workspace_reader is reader
            and not lease.closed
        )

    try:
        raw = await _read_body(request, "application/json", _MAX_ASSET_DETAIL_REQUEST_BYTES)
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        if type(payload) is not dict or payload.keys() != {"asset_id", "snapshot_id"}:
            raise ValueError("unexpected asset detail fields")
        asset_id = payload["asset_id"]
        snapshot_id = payload["snapshot_id"]
        if (
            type(asset_id) is not str or not 1 <= len(asset_id) <= 128
            or type(snapshot_id) is not str or not _SNAPSHOT_ID.fullmatch(snapshot_id)
        ):
            raise ValueError("invalid asset detail fields")
        asset_id.encode("utf-8")
    except DomainError as error:
        return _error(error.code, error.status)
    except (ValueError, RecursionError):
        return _error("invalid_asset_detail_request", 400)

    def read_detail():
        if not workspace_is_current():
            return _workspace_unavailable()
        principal = workspace.principal
        with reader() as connection:
            graph = _read_graph(connection, principal.organization_id)
        if graph["snapshot_id"] != snapshot_id:
            return _error("stale_snapshot", 412)
        return _response(project_asset_detail(
            workspace_id=principal.workspace_id,
            graph_workspace_id=principal.workspace_id,
            graph=graph,
            asset_id=asset_id,
        ))

    try:
        response = await run_in_threadpool(read_detail)
    except (sqlite3.Error, ValueError):
        response = _error("evidence_graph_unavailable", 503)
    return response if workspace_is_current() else _workspace_unavailable()


def _parse_asset_package_review(raw: bytes):
    payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if type(payload) is not dict or payload.keys() != {
        "asset_id", "snapshot_id", "package_name", "version", "range_source_b64",
    }:
        raise ValueError("invalid asset package fields")
    asset_id, snapshot_id = payload["asset_id"], payload["snapshot_id"]
    package_name, version = payload["package_name"], payload["version"]
    encoded_ranges = payload["range_source_b64"]
    if (
        not isinstance(asset_id, str) or not 1 <= len(asset_id) <= 128 or not asset_id.isprintable()
        or not isinstance(snapshot_id, str) or not _SNAPSHOT_ID.fullmatch(snapshot_id)
        or not is_supported_npm_observation(package_name, version)
        or not isinstance(encoded_ranges, str)
    ):
        raise ValueError("invalid asset package fields")
    ranges = b64decode(encoded_ranges, validate=True)
    if not 1 <= len(ranges) <= MAX_PACKAGE_RANGE_SOURCE_BYTES or b64encode(ranges).decode("ascii") != encoded_ranges:
        raise ValueError("invalid package range encoding")
    return asset_id, snapshot_id, package_name, version, ranges


async def evidence_graph_asset_package_review(request: Request):
    state = request.app.state
    workspace, paths = state.workspace, state.workspace_paths
    lease, reader, session = state.workspace_writer_lease, state.workspace_reader, state.broker_session

    def current() -> bool:
        return (
            workspace is not None and state.workspace is workspace
            and paths is not None and state.workspace_paths is paths
            and lease is not None and state.workspace_writer_lease is lease and not lease.closed
            and reader is not None and state.workspace_reader is reader
            and session is not None and state.broker_session is session
            and not state.recovered_workspace and state.paired_recovery_activation is None
        )

    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("asset_package_primary_workspace_required", 403)
    if not current():
        return _workspace_unavailable()
    if not _pack_write.acquire(blocking=False):
        return _error("intel_pack_busy", 429)

    def verify(asset_id, snapshot_id, package_name, version, ranges):
        if not current():
            return _workspace_unavailable()
        principal = workspace.principal
        with reader() as connection:
            graph = _read_graph(connection, principal.organization_id)
        if graph["snapshot_id"] != snapshot_id:
            return _error("stale_snapshot", 412)
        if not any(node["asset_id"] == asset_id for node in graph["nodes"]):
            return _error("asset_not_in_snapshot", 404)
        verified_pack = read_verified_intel_pack(paths)
        now = datetime.now(timezone.utc)
        reviewed_at_ms = int(now.timestamp() * 1000)
        observation = SoftwareObservation(
            workspace_id=principal.workspace_id, asset_id=asset_id, ecosystem="npm", package_name=package_name,
            version=version, source="operator_supplied", observed_at_ms=reviewed_at_ms,
        )
        result = project_software_advisories(
            workspace_id=principal.workspace_id, asset_ids=(asset_id,), observations=(observation,),
            observation_cutoff_ms=reviewed_at_ms, now=now, verified_pack=verified_pack, package_range_source=ranges,
        )
        pack = result["pack"]
        if pack["status"] not in ("fresh", "stale"):
            return _error("intel_pack_unavailable", 503)
        if not current():
            return _workspace_unavailable()
        with reader() as connection:
            if _read_graph(connection, principal.organization_id)["snapshot_id"] != snapshot_id:
                return _error("stale_snapshot", 412)
        group, = result["software"]
        return _response({
            "status": "reviewed", "runtime_generation": session.generation,
            "asset_id": asset_id, "snapshot_id": snapshot_id,
            "observation": {"source": "operator_supplied", "ecosystem": "npm", "package_name": package_name,
                            "version": version, "reviewed_at_ms": reviewed_at_ms},
            "pack": {**pack, "revision": str(pack["revision"])},
            "advisories": group["advisories"],
            "truncated": result["truncated"],
        })

    try:
        try:
            raw = await _read_body(request, "application/json", _MAX_PACKAGE_REVIEW_REQUEST_BYTES)
            details = _parse_asset_package_review(raw)
        except DomainError as error:
            return _error(error.code, error.status)
        except (ValueError, RecursionError):
            return _error("invalid_asset_package_review_request", 400)
        try:
            response = await run_in_threadpool(verify, *details)
        except IntelPackStoreError as error:
            response = _error(error.code if error.code in ("intel_pack_trust_unconfigured", "intel_pack_missing")
                              else "intel_pack_unavailable", 503)
        except sqlite3.Error:
            response = _error("evidence_graph_unavailable", 503)
        except ValueError as error:
            code = str(error)
            response = (_error(code, 422) if code in ("unbound_package_ranges", "invalid_package_ranges")
                        else _error("asset_package_review_unavailable", 503))
        return response if current() else _workspace_unavailable()
    finally:
        _pack_write.release()


async def advisory_model_proposal(request: Request):
    state = request.app.state
    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("model_advisory_reauthorization_required", 403)
    workspace, database, writer = state.workspace, state.workspace_database, state.workspace_writer_lease
    reader, session = state.workspace_reader, state.broker_session
    principal = workspace.principal if workspace is not None else None

    def current() -> bool:
        return (
            principal is not None and state.workspace is workspace and workspace.principal == principal
            and database is not None and state.workspace_database == database
            and writer is not None and state.workspace_writer_lease is writer and not writer.closed
            and reader is not None and state.workspace_reader is reader
            and session is not None and state.broker_session is session
            and not state.recovered_workspace and state.paired_recovery_activation is None
        )

    if not current():
        return _error("model_advisory_unavailable", 503)
    try:
        frame = await _read_body(request, "application/json", MAX_MODEL_ADVISORY_FRAME_BYTES)
        parsed = parse_model_advisory_request(json.loads(frame.decode("utf-8"), object_pairs_hook=_unique_fields))
    except (DomainError, ModelAdvisoryError) as error:
        return _error(error.code, error.status)
    except (ValueError, RecursionError):
        return _error("invalid_model_advisory_request", 400)

    def read() -> dict:
        if not current():
            raise ModelAdvisoryError("model_advisory_unavailable", 503)
        with reader() as connection:
            return model_advisory(connection, principal, session.generation, parsed)

    try:
        result = await run_in_threadpool(read)
    except ModelAdvisoryError as error:
        return _error(error.code, error.status) if current() else _error("model_advisory_unavailable", 503)
    except (sqlite3.Error, ValueError):
        return _error("model_advisory_unavailable", 503)
    return _response(result) if current() else _error("model_advisory_unavailable", 503)


if sys.platform == "darwin":
    router.add_api_route("/evidence-graph/asset-package-review", evidence_graph_asset_package_review, methods=["POST"])
    router.add_api_route("/advisory/model-proposal", advisory_model_proposal, methods=["POST"])


def _simulate(registry, parsed, paths, principal, reviews=None):
    try:
        with registry.admit(parsed.run_id) as run:
            if reviews is not None:
                reviews.clear()
            run.checkpoint()

            def interrupt_read():
                try:
                    run.checkpoint()
                    return 0
                except SimulationBudgetError:
                    return 1

            with read_workspace(paths.database) as connection:
                connection.set_progress_handler(interrupt_read, 1000)
                try:
                    baseline = _read_graph(connection, principal.organization_id)
                except sqlite3.OperationalError:
                    run.checkpoint()
                    raise
            run.checkpoint()
            scenario = derive_counterfactual_scenario(baseline, parsed.snapshot_id, parsed.operation, parsed.target_id)
            if "error" in scenario:
                code = scenario["error"]
                return _error(code, 412 if code == "stale_snapshot" else 404)
            old_paths, old_financial = _projections(baseline)
            run.checkpoint()
            new_paths, new_financial = _projections(scenario)
            comparison = compare_counterfactual(
                old_paths, new_paths, old_financial, new_financial,
                baseline_edges=baseline["edges"], scenario_edges=scenario["edges"],
                baseline_graph_truncated=_truncated(baseline), scenario_graph_truncated=_truncated(scenario),
            )
            recommendation = build_counterfactual_recommendation(
                parsed.snapshot_id, parsed.operation, parsed.target_id, comparison["status"], comparison["removed_pairs"],
            )
            run.checkpoint()
            result = {"schema_version": 1, "snapshot_id": parsed.snapshot_id, "operation": parsed.operation,
                      "target_id": parsed.target_id, "comparison": comparison, "recommendation": recommendation}
            if (
                recommendation is not None
                and reviews is not None
                and parsed.operation in ("remove_recorded_exposure", "block_recorded_connection")
            ):
                try:
                    with read_workspace(paths.database) as connection:
                        connection.set_progress_handler(interrupt_read, 1000)
                        offer = reviews.offer(
                            connection, principal, run_id=parsed.run_id, snapshot_id=parsed.snapshot_id,
                            operation=parsed.operation, target_id=parsed.target_id,
                        )
                    if offer is not None:
                        result["advisory_review"] = offer
                except (sqlite3.Error, ValueError):
                    reviews.clear()
            run.checkpoint()
            return _response(result)
    except SimulationBudgetError as error:
        return _error(error.code, {"simulation_cancelled": 408, "simulation_busy": 429}.get(error.code, 504))
    except (sqlite3.Error, ValueError):
        return _error("simulation_unavailable", 503)


@router.post("/counterfactual/preview")
async def counterfactual_preview(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    try:
        frame = await _read_body(request, "application/json", MAX_COUNTERFACTUAL_REQUEST_BYTES)
        parsed = parse_counterfactual_request(frame)
    except DomainError as error:
        return _error(error.code, error.status)
    except CounterfactualError as error:
        return _error(error.code, 400)
    state = request.app.state
    reviews = state.advisory_reviews if state.workspace.schema_version >= ADVISORY_REVIEW_SCHEMA_VERSION else None
    return await run_in_threadpool(_simulate, state.simulations, parsed, *lease, reviews)


@router.post("/counterfactual/cancel")
async def counterfactual_cancel(request: Request):
    if _leased(request) is None:
        return _workspace_unavailable()
    try:
        frame = await _read_body(request, "application/json", MAX_COUNTERFACTUAL_REQUEST_BYTES)
        parsed = parse_counterfactual_cancel_request(frame)
    except DomainError as error:
        return _error(error.code, error.status)
    except CounterfactualError as error:
        return _error(error.code, 400)
    return _response({"cancelled": request.app.state.simulations.cancel(parsed.run_id)})

_REVIEW_ID = re.compile(r"[0-9a-f]{32}")


async def _review_frame(request: Request) -> dict:
    frame = await _read_body(request, "application/json", 1024)
    try:
        payload = json.loads(frame, object_pairs_hook=_unique_fields)
        if type(payload) is not dict:
            raise ValueError("review frame is not an object")
        return payload
    except (ValueError, RecursionError) as exc:
        raise DomainError("Invalid advisory review request", code="invalid_review", status=400) from exc


@router.post("/advisory/review")
async def advisory_review(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    state = request.app.state
    if state.workspace.schema_version < ADVISORY_REVIEW_SCHEMA_VERSION:
        return _error("review_unavailable", 409)
    try:
        payload = await _review_frame(request)
        fields = payload.keys()
        prepare = fields == {"proposal_id", "decision", "operation"} and payload["operation"] == "prepare"
        receipt = fields == {"proposal_id", "decision"}
        commit = fields == {"proposal_id", "decision", "evidence_digest"}
        digest = payload.get("evidence_digest")
        if (
            not (prepare or receipt or commit)
            or type(payload["proposal_id"]) is not str
            or not _REVIEW_ID.fullmatch(payload["proposal_id"])
            or payload["decision"] not in ("reviewed", "dismissed")
            or ("evidence_digest" in fields and (type(digest) is not str or not _SNAPSHOT_ID.fullmatch(digest)))
        ):
            return _error("invalid_review", 400)
    except DomainError as error:
        return _error(error.code, error.status)

    paths, principal = lease

    def select_review():
        if prepare or receipt:
            with read_workspace(paths.database) as connection:
                read = state.advisory_reviews.prepare if prepare else state.advisory_reviews.receipt
                return read(connection, principal, payload["proposal_id"], payload["decision"])
        with write_workspace(paths.database) as connection:
            return state.advisory_reviews.save(
                connection, principal, payload["proposal_id"], payload["decision"], expected_evidence_digest=digest,
            )

    try:
        return _response(await run_in_threadpool(select_review))
    except ProposalReviewError as error:
        if prepare and error.code == "conflicting_review":
            return _response({"status": "conflict"})
        return _error(error.code, 412 if error.code == "stale_review" else 409)
    except (sqlite3.Error, StorageQuotaError):
        return _error("review_unavailable", 503)


@router.post("/advisory/history")
async def advisory_review_history(request: Request):
    lease = _leased(request)
    if lease is None:
        return _workspace_unavailable()
    state = request.app.state
    if state.workspace.schema_version < ADVISORY_REVIEW_SCHEMA_VERSION:
        return _error("review_unavailable", 409)
    try:
        payload = await _review_frame(request)
        if not payload.keys() <= {"after"}:
            return _error("invalid_page", 400)
    except DomainError as error:
        return _error(error.code, error.status)

    paths, principal = lease

    def read():
        with read_workspace(paths.database) as connection:
            return read_proposal_review_page(connection, principal, limit=20, after=payload.get("after"))

    try:
        return _response(await run_in_threadpool(read))
    except ProposalReviewError as error:
        return _error(error.code, 400)
    except sqlite3.Error:
        return _error("review_unavailable", 503)
