"""
[INPUT]: Uses SQLAlchemy sessions and an authenticated caller's organization ID.
[OUTPUT]: Provides scoped summaries, ranked paths, path details, and blast-radius reads.
[POS]: Projects stored evidence for legacy graph and reporting routes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Asset, AssetVulnerability, AttackPath, AttackPathStep, Vulnerability


class ReadService:
    def __init__(self, db: Session):
        self.db = db

    def summary(self, org_id: str) -> dict:
        total_assets = self.db.scalar(
            select(func.count(Asset.id)).where(Asset.org_id == org_id)
        ) or 0
        open_findings = self.db.scalar(
            select(func.count())
            .select_from(AssetVulnerability)
            .where(AssetVulnerability.org_id == org_id, AssetVulnerability.status == "open")
        ) or 0
        critical_assets = self.db.scalar(
            select(func.count(Asset.id)).where(Asset.org_id == org_id, Asset.is_crown_jewel)
        ) or 0
        total_exposure = self.db.scalar(
            select(func.coalesce(func.sum(Asset.dollar_value), 0)).where(Asset.org_id == org_id)
        ) or 0

        severity = {}
        for sev, count in self.db.execute(
            select(Vulnerability.severity, func.count())
            .join(AssetVulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
            .where(AssetVulnerability.org_id == org_id)
            .group_by(Vulnerability.severity)
        ):
            severity[sev] = count

        return {
            "total_assets": total_assets,
            "open_findings": open_findings,
            "critical_assets": critical_assets,
            "total_exposure_usd": float(total_exposure),
            "severity_breakdown": {
                "critical": severity.get("critical", 0),
                "high": severity.get("high", 0),
                "medium": severity.get("medium", 0),
                "low": severity.get("low", 0),
            },
        }


def _path_summary(p: AttackPath, target_hostname: str | None) -> "PathSummary":
    from app.schemas.graph import PathSummary

    return PathSummary(
        id=p.id,
        entry_label=p.entry_label or "INTERNET",
        target_asset_id=p.target_asset_id,
        target_hostname=target_hostname,
        hop_count=p.hop_count,
        path_risk=float(p.path_risk or 0.0),
        likelihood=float(p.likelihood or 0.0),
        impact_usd=float(p.impact_usd or 0.0),
        narrative=getattr(p, "narrative", None) or f"{p.hop_count}-hop attack path to {target_hostname or p.target_asset_id}",
    )


def _owned_path_targets(org_id: str):
    return (
        select(AttackPath, Asset.hostname)
        .join(Asset, Asset.id == AttackPath.target_asset_id)
        .where(AttackPath.org_id == org_id, Asset.org_id == org_id)
    )


def list_paths(
    db: Session, org_id: str, limit: int = 25, *, target_asset_id: str | None = None,
) -> list["PathSummary"]:
    query = _owned_path_targets(org_id)
    if target_asset_id is not None:
        query = query.where(AttackPath.target_asset_id == target_asset_id)
    rows = db.execute(query.order_by(AttackPath.path_risk.desc()).limit(limit))
    return [_path_summary(path, hostname) for path, hostname in rows]


def get_path_detail(db: Session, org_id: str, path_id: str) -> "PathDetail | None":
    from app.schemas.graph import PathDetail, PathStepOut

    row = db.execute(_owned_path_targets(org_id).where(AttackPath.id == path_id)).one_or_none()
    if row is None:
        return None

    path, hostname = row
    summary = _path_summary(path, hostname)
    steps_rows = db.execute(
        select(AttackPathStep, Asset)
        .outerjoin(Asset, (Asset.id == AttackPathStep.asset_id) & (Asset.org_id == org_id))
        .where(AttackPathStep.path_id == path_id)
        .order_by(AttackPathStep.step_index)
    ).all()

    steps: list[PathStepOut] = []
    drivers: list[str] = []
    for step, asset in steps_rows:
        scoped_step = asset is not None or step.asset_id is None
        asset_type = "server" if scoped_step else "unknown"
        if asset is not None:
            asset_type = asset.kind or asset.asset_type or "server"
        vuln = (
            db.get(Vulnerability, step.via_vulnerability_id)
            if scoped_step and step.via_vulnerability_id else None
        )

        cve = vuln.cve_id if vuln else None
        title = vuln.title if vuln else None
        severity = vuln.severity if vuln else None
        cvss = float(vuln.cvss) if vuln else None

        steps.append(
            PathStepOut(
                step_index=step.step_index,
                asset_id=asset.id if asset else "",
                asset_hostname=asset.hostname if asset else None,
                asset_ip=(asset.ip or "") if asset else "",
                asset_type=asset_type,
                zone=getattr(asset, "zone", None) if asset else None,
                via_cve=cve,
                via_title=title,
                via_severity=severity,
                via_cvss=cvss,
                edge_weight=float(step.edge_weight) if scoped_step and step.edge_weight is not None else None,
            )
        )
        if title:
            drivers.append(title)

    return PathDetail(**summary.model_dump(), steps=steps, drivers=drivers[:3])


def blast_radius_response(db: Session, org_id: str, asset_id: str):
    from app.models import Asset
    from app.schemas.graph import BlastRadiusOut
    from app.services.engine_loader import load_engine
    from app.services.recompute import blast_radius_for_asset

    a = db.scalar(select(Asset).where(Asset.org_id == org_id, Asset.id == asset_id))
    if a is None:
        return None
    try:
        engine = load_engine(db, org_id)
        blast, value = blast_radius_for_asset(engine, asset_id)
        return BlastRadiusOut(
            asset_id=asset_id,
            count=len(blast),
            downstream_value=value,
            reachable_ids=sorted(blast),
        )
    except Exception:
        return BlastRadiusOut(
            asset_id=asset_id,
            count=1,
            downstream_value=float(a.dollar_value or 0.0),
            reachable_ids=[asset_id],
        )

