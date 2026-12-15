# Drishti v0.1 — dashboard aggregation service | 11-Jul-2026
"""Dashboard + stats aggregation from assets and findings."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Asset, AssetVulnerability, RiskZone, Vulnerability
from app.schemas.dashboard import DashboardResponse, SeverityBreakdown, StatsResponse, ZoneSummary


def build_dashboard(db: Session, org_id: str) -> DashboardResponse:
    """Build dashboard response from real assets and findings data."""

    # Total financial exposure: sum of dollar values of assets with critical CVEs.
    # Join AssetVulnerability → Vulnerability to filter by severity, since AssetVulnerability
    # itself doesn't store severity (it's on the Vulnerability row).
    critical_findings_rows = db.execute(
        select(AssetVulnerability, Vulnerability)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(
            AssetVulnerability.org_id == org_id,
            Vulnerability.severity == "critical",
            AssetVulnerability.status == "open",
        )
    ).all()
    exposure = sum(
        float(a.dollar_value or 0)
        for _av, _v in critical_findings_rows
        for a in [db.get(Asset, _av.asset_id)]
        if a
    )

    # Open findings count (all open AssetVulnerability rows)
    open_findings = db.scalar(
        select(func.count()).select_from(AssetVulnerability)
        .where(AssetVulnerability.org_id == org_id, AssetVulnerability.status == "open")
    ) or 0

    # Critical assets (crown jewels with high CVSS)
    critical_assets = db.scalar(
        select(func.count()).select_from(Asset).where(
            Asset.org_id == org_id,
            Asset.is_crown_jewel.is_(True),
            Asset.cvss >= 7.0,
        )
    ) or 0

    # Zone summary from RiskZone (if any), else derive from asset zones
    zone_rows = db.scalars(select(RiskZone).where(RiskZone.org_id == org_id)).all()
    if zone_rows:
        zone_summary: list[ZoneSummary] = []
        for z in zone_rows:
            assets = db.scalars(select(Asset).where(Asset.org_id == org_id, Asset.zone == z.name)).all()
            worst = max((float(a.cvss or 0.0) for a in assets), default=0.0)
            zone_summary.append(
                ZoneSummary(name=z.name, kind=z.kind, asset_count=len(assets), worst_risk=round(worst, 1))
            )
    else:
        # Derive zones from asset data
        zone_data: dict = {}
        assets = db.scalars(select(Asset).where(Asset.org_id == org_id)).all()
        for a in assets:
            zone = a.zone or "unknown"
            if zone not in zone_data:
                zone_data[zone] = {"count": 0, "max_cvss": 0.0}
            zone_data[zone]["count"] += 1
            zone_data[zone]["max_cvss"] = max(zone_data[zone]["max_cvss"], float(a.cvss or 0.0))

        zone_summary = [
            ZoneSummary(name=zone, kind=zone, asset_count=data["count"], worst_risk=round(data["max_cvss"], 1))
            for zone, data in zone_data.items()
        ]

    # Severity breakdown — join AssetVulnerability to Vulnerability to get severity
    sev_rows = db.execute(
        select(Vulnerability.severity, func.count())
        .join(AssetVulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(AssetVulnerability.org_id == org_id)
        .group_by(Vulnerability.severity)
    ).all()
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for row in sev_rows:
        sev[row[0]] = (sev.get(row[0], 0) or 0) + row[1]

    # Attack paths from AttackPath table
    from app.models import AttackPath
    from app.schemas.graph import PathSummary

    top_paths_rows = db.scalars(
        select(AttackPath)
        .where(AttackPath.org_id == org_id)
        .order_by(AttackPath.path_risk.desc())
        .limit(5)
    ).all()

    top_paths: list[PathSummary] = []
    for p in top_paths_rows:
        target = db.get(Asset, p.target_asset_id)
        target_name = target.hostname if target else "crown jewel"
        top_paths.append(
            PathSummary(
                id=p.id,
                entry_label=p.entry_label or "INTERNET",
                target_asset_id=p.target_asset_id,
                target_hostname=target_name,
                hop_count=p.hop_count,
                path_risk=float(p.path_risk),
                likelihood=float(p.likelihood),
                impact_usd=float(p.impact_usd),
                narrative=f"Reachable attack route to {target_name} via {p.hop_count} hops with ${float(p.impact_usd):,.0f} exposure.",
            )
        )

    # Exposure deduplicated per target from attack paths, fallback to asset sum
    best_per_target: dict[str, float] = {}
    all_paths = db.scalars(select(AttackPath).where(AttackPath.org_id == org_id)).all()
    for p in all_paths:
        val = float(p.impact_usd)
        if val > best_per_target.get(p.target_asset_id, 0.0):
            best_per_target[p.target_asset_id] = val
    total_exposure = round(sum(best_per_target.values()), 2)
    if total_exposure == 0.0:
        total_exposure = round(exposure, 2)

    top_path_risk = top_paths[0].path_risk if top_paths else 0.0

    return DashboardResponse(
        total_exposure_usd=total_exposure,
        open_findings=open_findings,
        critical_assets=critical_assets,
        top_path_risk=top_path_risk,
        top_paths=top_paths,
        zone_summary=zone_summary,
        severity_breakdown=SeverityBreakdown(**sev),
    )


def build_stats(db: Session, org_id: str) -> StatsResponse:
    """Build stats response. Prefer cached values from recompute_org when available."""
    from app.services.recompute import last_stats

    cached = last_stats(org_id)
    assets = db.scalar(select(func.count()).select_from(Asset).where(Asset.org_id == org_id)) or 0
    open_findings = db.scalar(
        select(func.count()).select_from(AssetVulnerability)
        .where(AssetVulnerability.org_id == org_id, AssetVulnerability.status == "open")
    ) or 0

    if cached:
        return StatsResponse(
            nodes=cached.get("nodes", assets),
            edges=cached.get("edges", 0),
            paths=cached.get("paths", 0),
            recompute_ms=cached.get("recompute_ms", 0.0),
            top_path_risk=round(cached.get("top_path_risk", 0.0), 1),
            assets=assets,
            open_findings=open_findings,
            ai_calls=0,
        )

    # Fallback when no cached recompute data exists
    assets_in_db = db.scalars(select(Asset).where(Asset.org_id == org_id)).all()
    zones = set(a.zone for a in assets_in_db if a.zone)
    edges = sum(len([a for a in assets_in_db if a.zone == z]) for z in zones)
    vuln_rows = db.execute(
        select(Vulnerability.cvss)
        .join(AssetVulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(AssetVulnerability.org_id == org_id)
    ).all()
    top_risk = max((float(r[0] or 0.0) for r in vuln_rows), default=0.0)

    return StatsResponse(
        nodes=assets,
        edges=max(edges, 1),
        paths=open_findings,
        recompute_ms=0.0,
        top_path_risk=round(top_risk, 1),
        assets=assets,
        open_findings=open_findings,
        ai_calls=0,
    )
