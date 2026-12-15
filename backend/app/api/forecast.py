"""
[INPUT]: depends on bounded FastAPI uploads, the verified CPU forecast adapter, and workspace-scoped asset, path, and job models
[OUTPUT]: provides MAX_FORECAST_UPLOAD_BYTES and the forecast, benchmark, demo, and MITRE routes
[POS]: records forecasts from explicit uploads with exact workspace correlation. Benchmark and demo previews use bundled data.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import logging
import re
import uuid
from collections import defaultdict
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from app.core.deps import BoundedBodyRoute, get_current_org
from app.db import get_db
from app.models import Asset, AttackPath, AttackPathStep, Connection, ForecastJob, Organization
from app.schemas.forecast import ForecastPrediction, ForecastResponse, MatchedAsset, MatchedPath
from ml_engine.forecast_contract import FORECAST_INPUT_ERRORS
from ml_engine.production_forecast import ProductionForecastUnavailable, forecast_local

logger = logging.getLogger("drishtinet.forecast")

MAX_FORECAST_UPLOAD_BYTES = 100 * 1024 * 1024
_FORECAST_UPLOAD_CHUNK_BYTES = 1024 * 1024
_BENCHMARK_DATA_DIR = Path(__file__).resolve().parents[2] / "test_data"
_HOSTNAME_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class _ForecastBodyRoute(BoundedBodyRoute):
    max_body_bytes = MAX_FORECAST_UPLOAD_BYTES + 1024 * 1024


router = APIRouter(route_class=_ForecastBodyRoute)

def _has_workspace_topology(db: Session, org_id: str) -> bool:
    source = aliased(Asset)
    destination = aliased(Asset)
    return db.scalar(
        select(Connection.id)
        .join(source, source.id == Connection.from_asset_id)
        .join(destination, destination.id == Connection.to_asset_id)
        .where(Connection.org_id == org_id, source.org_id == org_id, destination.org_id == org_id)
        .limit(1)
    ) is not None


HostIdentity = tuple[Literal["ip", "hostname"], str]


def _normalize_host(value: str | None) -> HostIdentity | None:
    if value is None:
        return None
    host = value.strip()
    try:
        return ("ip", str(ip_address(host)))
    except ValueError:
        host = host.removesuffix(".").lower()
    # Numeric dotted inputs that failed IP parsing are not hostnames.
    if (
        len(host) <= 253
        and value.isascii()
        and not host.replace(".", "").isdecimal()
        and all(_HOSTNAME_LABEL.fullmatch(label) for label in host.split("."))
    ):
        return ("hostname", host)
    return None


def _stored_step_ids(steps_json: object) -> set[str] | None:
    """Read the legacy asset IDs only when each stored step identifies an asset."""
    if steps_json is None or steps_json == {}:
        return set()
    if not isinstance(steps_json, list):
        return None
    asset_ids = set()
    for step in steps_json:
        asset_id = step.get("asset_id") if isinstance(step, dict) else None
        if not isinstance(asset_id, str) or not asset_id:
            return None
        asset_ids.add(asset_id)
    return asset_ids


def _match_paths(
    db: Session, org_id: str, assets_by_id: dict[str, Asset], matched_ids: set[str]
) -> list[MatchedPath]:
    if not matched_ids:
        return []

    paths = db.scalars(
        select(AttackPath)
        .where(AttackPath.org_id == org_id)
        .order_by(AttackPath.path_risk.desc(), AttackPath.id)
    )
    stored_steps = db.execute(
        select(AttackPathStep.path_id, AttackPathStep.asset_id)
        .join(AttackPath, AttackPath.id == AttackPathStep.path_id)
        .where(AttackPath.org_id == org_id)
    )
    steps_by_path: dict[str, set[str | None]] = defaultdict(set)
    for path_id, asset_id in stored_steps:
        steps_by_path[path_id].add(asset_id)

    matches = []
    for path in paths:
        legacy_ids = _stored_step_ids(path.steps_json)
        if legacy_ids is None:
            continue
        step_ids = steps_by_path[path.id]
        if step_ids and legacy_ids and step_ids != legacy_ids:
            continue
        member_ids = (step_ids or legacy_ids) | {path.target_asset_id}
        if (
            (path.hop_count and len(member_ids) != path.hop_count)
            or not member_ids <= assets_by_id.keys()
            or member_ids.isdisjoint(matched_ids)
        ):
            continue

        target = assets_by_id[path.target_asset_id]
        impact = path.impact_usd
        matches.append(MatchedPath(
            path_id=path.id,
            entry_label=path.entry_label or "Unknown entry",
            target_asset_id=target.id,
            target_name=target.hostname or target.ip or target.id,
            path_risk=path.path_risk,
            impact_usd=impact if impact is not None and isfinite(impact) and impact >= 0 else None,
        ))
    return matches


def _graph_exposure(paths: list[MatchedPath]) -> float | None:
    best_per_target: dict[str, float] = {}
    for path in paths:
        if path.impact_usd is None:
            return None
        best_per_target[path.target_asset_id] = max(
            path.impact_usd, best_per_target.get(path.target_asset_id, 0.0)
        )
    total = sum(best_per_target.values())
    return round(total, 2) if best_per_target and isfinite(total) else None


def _correlate_threat_with_graph(
    org_id: str,
    affected_hosts: list[str],
    db: Session,
) -> tuple[list[MatchedAsset], list[MatchedPath], list[str]]:
    """Match exact normalized host identities uniquely within the caller's workspace."""
    if not affected_hosts:
        return [], [], []

    assets_by_id = {
        asset.id: asset for asset in db.scalars(select(Asset).where(Asset.org_id == org_id))
    }
    asset_ids_by_host: dict[HostIdentity, set[str]] = defaultdict(set)
    for asset in assets_by_id.values():
        ip = _normalize_host(asset.ip)
        hostname = _normalize_host(asset.hostname)
        if ip is not None and ip[0] == "ip":
            asset_ids_by_host[ip].add(asset.id)
        if hostname is not None and hostname[0] == "hostname":
            asset_ids_by_host[hostname].add(asset.id)

    matched_ids: set[str] = set()
    unresolved_hosts = []
    for host in dict.fromkeys(affected_hosts):
        identity = _normalize_host(host)
        candidates = asset_ids_by_host.get(identity, ()) if identity is not None else ()
        if len(candidates) == 1:
            matched_ids.add(next(iter(candidates)))
        else:
            unresolved_hosts.append(host)

    matched_assets = []
    for asset_id in sorted(matched_ids):
        asset = assets_by_id[asset_id]
        matched_assets.append(MatchedAsset(
            id=asset.id,
            name=asset.hostname or asset.ip or asset.id,
            ip=asset.ip,
            criticality=asset.criticality,
            risk_score=asset.risk_score,
        ))
    return matched_assets, _match_paths(db, org_id, assets_by_id, matched_ids), unresolved_hosts


BENCHMARK_DATASETS: dict[str, str] = {
    "ddos": "cicids2018_sample.csv",
    "portscan": "cicids2017_sample.csv",
    "port_scan": "cicids2017_sample.csv",
    "bruteforce": "darpa_sample.csv",
    "brute_force": "darpa_sample.csv",
    "lateral": "lanl_sample.csv",
    "lateral_movement": "lanl_sample.csv",
    "exfil": "unsw_nb15_sample.csv",
    "exfiltration": "unsw_nb15_sample.csv",
    "normal": "benign_traffic.csv",
    "benign": "benign_traffic.csv",
}


def _resolve_benchmark_path(scenario: str) -> Path:
    filename = BENCHMARK_DATASETS.get(scenario.lower())
    if filename is None:
        raise HTTPException(404, "Unknown benchmark scenario")
    path = _BENCHMARK_DATA_DIR / filename
    if not path.is_file():
        raise HTTPException(404, "Benchmark dataset unavailable")
    return path


def _run_forecast(
    csv_path: Path | None = None, pcap_path: Path | None = None, *, topology_available: bool = False,
) -> ForecastPrediction:
    try:
        result = forecast_local(csv_path=csv_path, pcap_path=pcap_path, topology_available=topology_available)
    except ProductionForecastUnavailable:
        raise HTTPException(503, "ML forecasting model is unavailable") from None
    except Exception as exc:
        logger.warning("ML forecasting failed (%s)", type(exc).__name__)
        raise HTTPException(500, "ML forecasting engine failed") from exc

    if isinstance(result, dict) and "error" in result:
        error = result["error"]
        if isinstance(error, str) and error in FORECAST_INPUT_ERRORS:
            raise HTTPException(400, error)
        raise HTTPException(500, "ML forecasting engine failed")
    try:
        return ForecastPrediction.model_validate(result, strict=True)
    except ValidationError as exc:
        logger.warning("ML forecasting returned an invalid result")
        raise HTTPException(500, "ML forecasting engine failed") from exc


def _store_upload_forecast(
    prediction: ForecastPrediction,
    org: Organization,
    db: Session,
    filename: str,
) -> ForecastResponse:
    job_id = uuid.uuid4().hex[:12]
    assets, paths, unresolved_hosts = _correlate_threat_with_graph(
        org.id, prediction.affected_hosts, db
    )
    exposure = _graph_exposure(paths)
    response = ForecastResponse(
        **prediction.model_dump(),
        job_id=job_id,
        matched_assets=assets,
        matched_paths=paths,
        unresolved_hosts=unresolved_hosts,
        graph_exposure_usd=exposure,
        recalculated_exposure_usd=exposure if exposure is not None else 0.0,
    )
    db.add(ForecastJob(
        id=job_id,
        org_id=org.id,
        scenario="custom_upload",
        filename=filename,
        risk_score=response.risk_score,
        risk_level=response.risk_level,
        predicted_tactic=response.predicted_tactic,
        recommended_action=response.recommended_action,
        result_json=response.model_dump(),
    ))
    db.commit()
    return response


@router.post("/forecast", response_model=ForecastResponse)
def forecast_upload(
    file: UploadFile | None = File(default=None),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Forecast an explicitly selected local capture and persist the upload result."""
    if file is None:
        raise HTTPException(400, "Forecast upload requires a file")

    filename = file.filename
    if not filename:
        raise HTTPException(400, "Forecast upload requires a filename")
    suffix = Path(filename).suffix.lower()
    if suffix not in (".pcap", ".pcapng", ".cap", ".csv"):
        raise HTTPException(400, f"Unsupported file type: {suffix}")

    with TemporaryDirectory(prefix="drishtinet-forecast-") as directory:
        dest = Path(directory) / f"{uuid.uuid4().hex}{suffix}"
        size = 0
        with dest.open("wb") as staged_file:
            while chunk := file.file.read(_FORECAST_UPLOAD_CHUNK_BYTES):
                size += len(chunk)
                if size > MAX_FORECAST_UPLOAD_BYTES:
                    raise HTTPException(413, "Forecast upload exceeds the 100 MiB limit")
                staged_file.write(chunk)

        if not size:
            raise HTTPException(400, "Forecast upload is empty")
        prediction = _run_forecast(
            csv_path=dest if suffix == ".csv" else None,
            pcap_path=dest if suffix != ".csv" else None,
            topology_available=_has_workspace_topology(db, org.id),
        )

    return _store_upload_forecast(prediction, org, db, filename)


@router.get(
    "/forecast/benchmark/{scenario}", response_model=ForecastResponse,
    dependencies=[Depends(get_current_org)],
)
def forecast_benchmark(scenario: str):
    """Preview a bundled scenario without workspace correlation or persistence."""
    csv_path = _resolve_benchmark_path(scenario)
    prediction = _run_forecast(csv_path=csv_path)
    return ForecastResponse(**prediction.model_dump())


@router.get(
    "/forecast/demo/{scenario}", response_model=ForecastResponse,
    dependencies=[Depends(get_current_org)],
)
def forecast_demo(scenario: str):
    """Preview a bundled scenario through the legacy demo URL."""
    return forecast_benchmark(scenario)


@router.get("/mitre")
def mitre_killchain(org: Organization = Depends(get_current_org)):
    """Full MITRE ATT&CK enterprise kill chain."""
    from ml_engine.mitre_mapper.mapper import MitreMapper
    return MitreMapper.full_killchain()
