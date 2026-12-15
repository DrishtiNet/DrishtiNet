"""
[INPUT]: Depends on validated settings, FastAPI, the broker session, profile-specific workspace openers, and verified paired activation for paired startup.
[OUTPUT]: Provides the ASGI app and its profile-specific route inventory.
[POS]: Desktop authenticates the broker before dispatch. The primary workspace reconciles interrupted local pause admissions before accepting new ones. Windows uses its native primary lease. The legacy profile owns its database bootstrap.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import sys
import time
import uuid
from contextlib import ExitStack, asynccontextmanager
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.core.errors import envelope, register_error_handlers

if TYPE_CHECKING:
    from app.local_runtime.broker_session import BrokerSession
    from app.local_runtime.danie_runtime.evaluation_schedule import AuthorizedEvaluationPool
    from app.local_runtime.paired_rollback.startup_activation import PairedRecoveryActivation

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("drishtinet")

_VERSION = "1.0.0"
_WORKSPACE_STORAGE_UNAVAILABLE = "workspace_storage_unavailable"
_DESKTOP_HOST = re.compile(r"127\.0\.0\.1(?::([0-9]{1,5}))?")
_DESKTOP_REJECTED_HEADERS = {
    "origin",
    "sec-fetch-site",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
}


def _bootstrap() -> None:
    from sqlalchemy import select

    from app.db import Base, SessionLocal, engine
    from app.models import Organization

    Base.metadata.create_all(engine)
    settings = get_settings()
    if not settings.auto_seed:
        return
    db = SessionLocal()
    try:
        if db.scalar(select(Organization)) is None:
            from app.seed.acme import seed_acme, seed_network
            org = seed_acme(db)
            db.commit()
            # seed connections + recompute graph for demo
            from app.services.recompute import recompute_org
            seed_network(db, org)
            recompute_org(db, org.id)
            db.commit()
            logger.info(json.dumps({"event": "bootstrap_seeded", "org": org.slug}))
    except Exception:
        logger.exception("bootstrap seed failed")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    from app.core.egress import EgressCapability, egress_allowed

    try:
        _bootstrap()
    except Exception:
        logger.exception("bootstrap failed")

    if not egress_allowed(EgressCapability.EXTERNAL_ALERTS):
        yield
        return

    from app.services.telegram_alerts import start, stop

    start()
    try:
        yield
    finally:
        stop()


def _desktop_host_is_local(request: Request) -> bool:
    hosts = request.headers.getlist("host")
    match = _DESKTOP_HOST.fullmatch(hosts[0]) if len(hosts) == 1 else None
    if match is None:
        return False
    port = match.group(1)
    return port is None or 1 <= int(port) <= 65535


async def _guard_desktop_request(request: Request, call_next):
    if (
        request.client is None
        or request.client.host != "127.0.0.1"
        or not _desktop_host_is_local(request)
        or not _DESKTOP_REJECTED_HEADERS.isdisjoint(request.headers)
    ):
        return _desktop_rejection("forbidden", "Local runtime access required", 403)
    session = request.app.state.broker_session
    decision = (
        session.authorize(
            request.headers.getlist("authorization"),
            request.headers.getlist("x-drishti-generation"),
        )
        if session is not None
        else "unauthorized"
    )
    if decision == "stale":
        return _desktop_rejection("stale_generation", "Engine generation has changed", 409)
    if decision != "authorized":
        return _desktop_rejection("unauthorized", "Broker authentication required", 401)
    return await call_next(request)


def _desktop_rejection(code: str, message: str, status: int) -> JSONResponse:
    return JSONResponse(envelope(code, message), status_code=status, headers={"Cache-Control": "no-store"})


@asynccontextmanager
async def _desktop_lifespan(app: FastAPI):
    app.state.workspace = None
    app.state.workspace_database = None
    app.state.workspace_paths = None
    app.state.workspace_reader = None
    app.state.workspace_writer_lease = None
    app.state.workspace_error = None
    app.state.danie_runtime = None
    app.state.deferred_counter_worker = None
    app.state.evaluation_schedule_worker = None
    app.state.monitor_pause_audit_ready = False
    root = get_settings().desktop_data_root
    with ExitStack() as resources:
        if root is not None and app.state.broker_session is not None:
            from app.local_runtime.backup_command import recover_backup_staging
            from app.local_runtime.desktop_import_routes import recover_import_staging
            from app.local_runtime.paths import WorkspacePaths
            from app.local_runtime.recovery_open import RecoveryOpenError, _open_recovered_workspace_with_lease
            from app.local_runtime.workspace import WORKSPACE_FAILURES, _open_workspace_with_lease, read_workspace

            try:
                activation = app.state.paired_recovery_activation
                if activation is not None:
                    from app.local_runtime.paired_rollback.startup_activation import open_paired_recovery_workspace

                    paths, workspace, writer_lease = resources.enter_context(open_paired_recovery_workspace(root, activation))
                else:
                    paths = WorkspacePaths.from_root(root)
                    if not app.state.recovered_workspace:
                        try:
                            recover_backup_staging(root)
                        except WORKSPACE_FAILURES:
                            logger.warning("Desktop backup staging could not be reconciled")
                    opener = _open_recovered_workspace_with_lease if app.state.recovered_workspace else _open_workspace_with_lease
                    workspace, writer_lease = resources.enter_context(opener(root))
                    recover_import_staging(paths.workspace_dir)
                database = paths.database
                app.state.workspace = workspace
                app.state.workspace_database = database
                app.state.workspace_paths = paths
                app.state.workspace_reader = partial(read_workspace, database)
                app.state.workspace_writer_lease = writer_lease
                if (
                    not app.state.recovered_workspace
                    and activation is None
                    and app.state.broker_session is not None
                ):
                    from app.local_runtime.monitor_pause_audit import (
                        MonitorPauseAuditError, interrupt_requested_monitor_pauses,
                    )
                    from app.local_runtime.workspace import write_workspace

                    try:
                        with write_workspace(database) as connection:
                            interrupt_requested_monitor_pauses(connection, workspace.principal)
                        app.state.monitor_pause_audit_ready = True
                    except (MonitorPauseAuditError, *WORKSPACE_FAILURES):
                        logger.warning("Local monitor pause audit could not be reconciled")
                    try:
                        from app.local_runtime.danie_runtime.coordinator import DanieRuntime

                        runtime = DanieRuntime(workspace.principal, app.state.broker_session.generation,
                                               evaluation_pool=app.state.evaluation_pool)
                        with write_workspace(database) as connection:
                            runtime.attach(connection)
                        app.state.danie_runtime = runtime
                        if sys.platform == "darwin":
                            from app.local_runtime.danie_runtime.deferred_counter_worker import DeferredCounterWorker

                            app.state.deferred_counter_worker = DeferredCounterWorker(database, runtime)
                            if runtime.evaluation_pool is not None:
                                from app.local_runtime.danie_runtime.evaluation_schedule_worker import EvaluationScheduleWorker

                                app.state.evaluation_schedule_worker = EvaluationScheduleWorker(database, runtime)
                    except Exception as attach_error:
                        logger.warning("DANIE runtime did not attach (%s)", type(attach_error).__name__)
            except (RecoveryOpenError, *WORKSPACE_FAILURES) as exc:
                code = getattr(exc, "code", _WORKSPACE_STORAGE_UNAVAILABLE)
                app.state.workspace_error = code
                logger.warning("Desktop workspace unavailable (%s)", code)
        try:
            yield
        finally:
            app.state.monitor_pause_audit_ready = False
            scheduler = app.state.evaluation_schedule_worker
            if scheduler is not None:
                await scheduler.close()
            app.state.evaluation_schedule_worker = None
            worker = app.state.deferred_counter_worker
            if worker is not None:
                await worker.close()
            app.state.deferred_counter_worker = None
            runtime = getattr(app.state, "danie_runtime", None)
            database = getattr(app.state, "workspace_database", None)
            if runtime is not None and database is not None:
                try:
                    from app.local_runtime.workspace import write_workspace

                    with write_workspace(database) as connection:
                        runtime.retire(connection)
                except Exception as retire_error:
                    logger.warning("DANIE runtime did not retire (%s)", type(retire_error).__name__)
            app.state.danie_runtime = None
            app.state.workspace = None
            app.state.workspace_database = None
            app.state.workspace_paths = None
            app.state.workspace_reader = None
            app.state.workspace_writer_lease = None


@asynccontextmanager
async def _windows_primary_lifespan(app: FastAPI):
    from app.local_runtime.identity import PrincipalError, load_principal
    from app.local_runtime.migrations import CURRENT_SCHEMA_VERSION, MINIMUM_READABLE_DESKTOP_SCHEMA, MigrationError, schema_version
    from app.local_runtime.paths import WorkspacePathError
    from app.local_runtime.storage_quota import StorageQuotaError
    from app.local_runtime.windows_private_paths import acquire_primary_workspace
    from app.local_runtime.windows_workspace_bootstrap import create_primary_workspace
    from app.local_runtime.workspace import OpenWorkspace, WorkspaceError, read_workspace

    app.state.workspace = None
    app.state.workspace_reader = None
    app.state.workspace_error = _WORKSPACE_STORAGE_UNAVAILABLE
    configured_root = get_settings().desktop_data_root
    with ExitStack() as resources:
        if app.state.broker_session is not None and configured_root is not None and not app.state.recovered_workspace:
            try:
                lease = resources.enter_context(acquire_primary_workspace())
                database = lease.database
                if database.parent.parent != Path(configured_root):
                    raise WorkspacePathError("unsafe_workspace_path")
                if not lease.validate_database():
                    create_primary_workspace(lease)
                lease.require_clean_primary()
                with read_workspace(database) as connection:
                    version = schema_version(connection)
                    if not MINIMUM_READABLE_DESKTOP_SCHEMA <= version <= CURRENT_SCHEMA_VERSION:
                        raise WorkspacePathError(_WORKSPACE_STORAGE_UNAVAILABLE)
                    principal = load_principal(connection)
                app.state.workspace = OpenWorkspace(principal, version)
                app.state.workspace_reader = partial(read_workspace, database)
                app.state.workspace_error = None
            except (WorkspacePathError, WorkspaceError, StorageQuotaError, MigrationError, PrincipalError, sqlite3.Error, OSError) as error:
                app.state.workspace_error = getattr(error, "code", _WORKSPACE_STORAGE_UNAVAILABLE)
        try:
            yield
        finally:
            app.state.workspace = None
            app.state.workspace_reader = None


def _create_desktop_app(
    session: BrokerSession | None = None, *, recovered_workspace: bool = False,
    paired_recovery_activation: PairedRecoveryActivation | None = None,
    evaluation_pool: AuthorizedEvaluationPool | None = None,
) -> FastAPI:
    from app.local_runtime.desktop_routes import primary_router

    windows = sys.platform == "win32"
    app = FastAPI(
        title="DrishtiNet",
        version=_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
        lifespan=_windows_primary_lifespan if windows else _desktop_lifespan,
    )
    app.state.broker_session = session
    app.state.recovered_workspace = recovered_workspace
    app.state.paired_recovery_activation = paired_recovery_activation
    app.state.evaluation_pool = evaluation_pool
    register_error_handlers(app)
    app.middleware("http")(_guard_desktop_request)

    @app.get("/health")
    async def desktop_health():
        workspace = getattr(app.state, "workspace", None)
        error = getattr(app.state, "workspace_error", _WORKSPACE_STORAGE_UNAVAILABLE if windows else None)
        body = {
            "status": "unavailable" if error else "ok",
            "service": "drishtinet",
            "version": _VERSION,
            "profile": "desktop-release",
            "ready": workspace is not None,
            "egress": "offline",
            "generation": session.generation if session is not None else None,
            "capabilities": {"workspace": workspace is not None, "forecast": False, "monitoring": False},
        }
        if workspace is not None:
            body["schema_version"] = workspace.schema_version
        if error:
            body["error"] = {"code": error}
        return JSONResponse(body, status_code=503 if error else 200, headers={"Cache-Control": "no-store"})

    app.include_router(primary_router)
    if windows:
        return app

    from app.local_runtime.advisory_review_service import AdvisoryReviewSession
    from app.local_runtime.capture_history_routes import router as capture_history_router
    from app.local_runtime.counterfactual_budget import SimulationRegistry
    from app.local_runtime.desktop_import import import_forecast, preview_flow_csv
    from app.local_runtime.desktop_import_routes import create_import_router
    from app.local_runtime.desktop_intelligence_routes import router as intelligence_router
    from app.local_runtime.desktop_monitor_identity import router as monitor_identity_router
    from app.local_runtime.desktop_routes import create_forecast_router
    from app.local_runtime.device_observation_routes import router as device_observation_router
    from app.local_runtime.endpoint_peer_routes import router as endpoint_peer_router
    from app.local_runtime.live_flow_history_routes import LiveFlowDelivery, router as live_flow_history_router
    from app.local_runtime.offline_analysis_routes import router as offline_analysis_router
    from app.local_runtime.telemetry_recovery import RecoveryCursor
    from app.local_runtime.telemetry_routes import router as telemetry_router
    from app.local_runtime.topology_checkpoint_routes import router as topology_checkpoint_router

    app.state.simulations = SimulationRegistry()
    app.state.advisory_reviews = AdvisoryReviewSession()
    app.state.telemetry_recovery = RecoveryCursor()
    app.include_router(create_forecast_router())
    app.include_router(create_import_router(import_forecast, preview_flow_csv))
    app.include_router(monitor_identity_router)
    app.include_router(telemetry_router)
    app.include_router(intelligence_router)
    app.include_router(capture_history_router)
    app.include_router(topology_checkpoint_router)
    app.include_router(device_observation_router)
    app.include_router(endpoint_peer_router)
    app.include_router(offline_analysis_router)
    app.state.live_flow_delivery = LiveFlowDelivery()
    app.include_router(live_flow_history_router)
    from app.local_runtime.danie_runtime.routes import router as danie_router

    app.include_router(danie_router)
    if sys.platform == "darwin":
        from app.local_runtime.asset_package_observation_routes import (
            PackageObservationOffers, router as asset_package_observation_router,
        )
        from app.local_runtime.desktop_rollback_evidence import router as rollback_evidence_router
        from app.local_runtime.danie_runtime.routes import deferred_router
        from app.local_runtime.monitor_pause_routes import router as monitor_pause_router

        app.state.package_observation_offers = PackageObservationOffers()
        app.include_router(asset_package_observation_router)
        app.include_router(deferred_router)
        app.include_router(rollback_evidence_router)
        app.include_router(monitor_pause_router)
    return app


async def structured_log(request: Request, call_next):
    request_id = str(uuid.uuid4())[:8]
    request.state.request_id = request_id
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        logger.info(json.dumps({"request_id": request_id, "method": request.method, "path": request.url.path, "status": 500, "latency_ms": latency_ms}))
        raise
    latency_ms = round((time.perf_counter() - start) * 1000, 1)
    logger.info(json.dumps({"request_id": request_id, "method": request.method, "path": request.url.path, "status": response.status_code, "latency_ms": latency_ms}))
    return response


def _register_routers(app: FastAPI) -> None:
    from app.api import (
        auth, health, org, assets, findings, graph, paths,
        live, urltrust, scan, report, net, forecast,
        dashboard, ai, ingest, netconfig, tracking,
    )

    app.include_router(health.router, tags=["health"])
    app.include_router(auth.router, prefix="/api", tags=["auth"])
    app.include_router(org.router, prefix="/api", tags=["org"])
    app.include_router(assets.router, prefix="/api", tags=["assets"])
    app.include_router(findings.router, prefix="/api", tags=["findings"])
    app.include_router(graph.router, prefix="/api", tags=["graph"])
    app.include_router(paths.router, prefix="/api", tags=["paths"])
    app.include_router(live.router, prefix="/api", tags=["live"])
    app.include_router(tracking.router, prefix="/api", tags=["tracking"])
    app.include_router(urltrust.router, prefix="/api/url-analyzer", tags=["url-analyzer"])
    app.include_router(scan.router, prefix="/api", tags=["scan"])
    app.include_router(report.router, prefix="/api", tags=["report"])
    app.include_router(net.router, prefix="/api", tags=["net"])
    app.include_router(forecast.router, prefix="/api/v1", tags=["forecast"])
    app.include_router(dashboard.router, prefix="/api", tags=["dashboard"])
    app.include_router(ai.router, prefix="/api", tags=["ai"])
    app.include_router(ingest.router, prefix="/api", tags=["ingest"])
    app.include_router(netconfig.router, prefix="/api", tags=["netconfig"])


def _create_legacy_app() -> FastAPI:
    app = FastAPI(title="DrishtiNet", version=_VERSION, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_settings().cors_origin_list,
        allow_origin_regex=r"chrome-extension://.+",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    register_error_handlers(app)
    app.middleware("http")(structured_log)
    _register_routers(app)
    return app


app = _create_desktop_app() if get_settings().app_env == "desktop-release" else _create_legacy_app()
