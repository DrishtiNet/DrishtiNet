"""Acme Retail demo bootstrap and sample inventory helpers.

[INPUT]: Runtime settings and SQLAlchemy organization, user, and inventory models.
[OUTPUT]: The reserved sandbox ID, demo bootstrap, and scoped network seed and reset helpers.
[POS]: Owns sandbox identity and initial demo data. Accounts authorizes sample refresh before calling the inventory helpers.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import bcrypt
import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, select

from app.config import get_settings
from app.core.errors import ConflictError, ForbiddenError
from app.models import Asset, AssetVulnerability, Organization, User, Vulnerability
from app.models.base import utcnow

SAMPLE_SANDBOX_ORG_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:drishtinet:legacy-demo-sandbox"))


def _hash(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _now() -> datetime:
    return datetime.now(UTC)


def seed_acme(db) -> Organization:
    """Create the sandbox on explicit developer bootstrap, or return it if present."""
    if get_settings().app_env != "development":
        raise ForbiddenError("Demo bootstrap is available only in development")

    org = db.get(Organization, SAMPLE_SANDBOX_ORG_ID)
    if org is not None:
        return org

    if db.scalar(select(Organization.id).where(Organization.slug == "acme-retail")) is not None:
        raise ConflictError("The demo sandbox slug is already in use")
    demo_users = (
        ("analyst@acme-retail.dev", "Acme SOC Analyst"),
        ("analyst@drishtinet.dev", "DrishtiNet Lead Analyst"),
    )
    for email, _ in demo_users:
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            raise ConflictError("A demo account email is already in use")

    org = Organization(id=SAMPLE_SANDBOX_ORG_ID, name="Acme Retail", slug="acme-retail")
    db.add(org)
    db.flush()

    enterprise_pwd_hash = _hash("DrishtiSOC#2026!")
    for email, name in demo_users:
        db.add(User(
            email=email,
            name=name,
            password_hash=enterprise_pwd_hash,
            org_id=org.id,
            role="admin",
        ))
    db.flush()

    assets_data = [
        ("web.acme-retail.dev", "192.168.1.10", "web_server", "dmz", 7.5, 45000, False, True),
        ("api.acme-retail.dev", "192.168.2.20", "app_server", "internal", 9.8, 180000, True, False),
        ("db.acme-retail.dev", "192.168.3.30", "database", "internal", 9.1, 500000, True, False),
        ("mail.acme-retail.dev", "192.168.2.40", "mail_server", "internal", 6.1, 15000, False, False),
        ("vpn.acme-retail.dev", "192.168.1.5", "vpn_gateway", "dmz", 7.8, 90000, False, True),
        ("monitor.acme-retail.dev", "192.168.4.10", "monitoring", "internal", 4.3, 8000, False, False),
    ]

    assets = []
    for hostname, ip, kind, zone, cvss, value, crown, exposed in assets_data:
        a = Asset(
            id=uuid.uuid4().hex[:12], org_id=org.id,
            hostname=hostname, ip=ip, kind=kind, zone=zone,
            cvss=cvss, criticality=max(1, int(cvss / 2)),
            dollar_value=float(value),
            is_crown_jewel=crown, is_internet_exposed=exposed,
            status="online",
        )
        db.add(a)
        assets.append(a)

    db.flush()

    findings_data = [
        ("web.acme-retail.dev", "Apache Log4j RCE", "CVE-2021-44228", 10.0, "critical",
         "Leverages JNDI lookups for remote code execution."),
        ("api.acme-retail.dev", "Spring4Shell RCE", "CVE-2022-22965", 9.8, "critical",
         "Data binding vulnerability in Spring Framework."),
        ("db.acme-retail.dev", "MySQL CVE", "CVE-2024-21096", 7.5, "high",
         "Server-side vulnerability in MySQL."),
        ("mail.acme-retail.dev", "SMTP Open Relay", None, 6.1, "medium",
         "Mail server allows open relay configuration."),
        ("vpn.acme-retail.dev", "OpenVPN CVE", "CVE-2022-2068", 8.1, "high",
         "Double authentication bypass in OpenVPN."),
    ]

    asset_map = {a.hostname: a for a in assets}

    # Catalog rows are global (no org_id), including findings with no CVE id.
    for hostname, title, cve, cvss, severity, desc in findings_data:
        asset = asset_map.get(hostname)
        if asset is None:
            continue
        if cve:
            vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
        else:
            vuln = db.scalar(
                select(Vulnerability).where(
                    Vulnerability.cve_id.is_(None),
                    Vulnerability.title == title,
                )
            )
        if vuln is None:
            vuln = Vulnerability(
                cve_id=cve,
                title=title,
                description=desc,
                cvss=cvss,
                severity=severity,
            )
            db.add(vuln)
            db.flush()
        db.add(
            AssetVulnerability(
                id=uuid.uuid4().hex[:12],
                org_id=org.id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                status="open",
            )
        )

    # Create connections between assets (idempotent check)
    if len(assets) >= 2:
        from app.models import Connection
        existing_conns = db.scalars(select(Connection).where(Connection.org_id == org.id)).all()
        if not existing_conns:
            conn_data = [
                (assets[0].id, assets[1].id, 0.9, "internet"),
                (assets[1].id, assets[2].id, 0.8, "internal"),
                (assets[4].id, assets[0].id, 0.7, "vpn"),
                (assets[5].id, assets[1].id, 0.5, "monitoring"),
            ]
            for from_id, to_id, weight, relation in conn_data:
                c = Connection(
                    org_id=org.id, from_asset_id=from_id, to_asset_id=to_id,
                    weight=weight, relation=relation,
                )
                db.add(c)

    return org


def seed_identity(db) -> Organization:
    org = Organization(name="Default", slug="default")
    db.add(org)
    db.flush()
    admin = User(email="admin@localhost", name="Admin",
                 password_hash="$2b$12$dummy.admin.hash", org_id=org.id, role="admin")
    db.add(admin)
    return org


def seed_network(db, org: Organization) -> None:
    """Seed the given org with the Acme Retail sample network (idempotent)."""
    from app.models import Connection, RiskZone

    # Check if already seeded for this org
    existing = db.scalar(select(Asset).where(Asset.org_id == org.id))
    if existing is not None:
        return

    assets_data = [
        ("web.acme-retail.dev", "192.168.1.10", "web_server", "dmz", 7.5, 45000, False, True),
        ("api.acme-retail.dev", "192.168.2.20", "app_server", "internal", 9.8, 180000, True, False),
        ("db.acme-retail.dev", "192.168.3.30", "database", "internal", 9.1, 500000, True, False),
        ("mail.acme-retail.dev", "192.168.2.40", "mail_server", "internal", 6.1, 15000, False, False),
        ("vpn.acme-retail.dev", "192.168.1.5", "vpn_gateway", "dmz", 7.8, 90000, False, True),
        ("monitor.acme-retail.dev", "192.168.4.10", "monitoring", "internal", 4.3, 8000, False, False),
    ]

    assets = []
    for hostname, ip, kind, zone_name, cvss, value, crown, exposed in assets_data:
        zone = db.scalar(select(RiskZone).where(RiskZone.org_id == org.id, RiskZone.name == zone_name))
        if zone is None:
            zone = RiskZone(org_id=org.id, name=zone_name, kind=zone_name, color="#cccccc")
            db.add(zone)
            db.flush()
        a = Asset(
            id=uuid.uuid4().hex[:12], org_id=org.id,
            hostname=hostname, ip=ip, kind=kind, zone=zone_name, zone_id=zone.id,
            cvss=cvss, criticality=max(1, int(cvss / 2)),
            dollar_value=float(value),
            is_crown_jewel=crown, is_internet_exposed=exposed,
            status="online",
        )
        db.add(a)
        assets.append(a)

    db.flush()

    findings_data = [
        ("web.acme-retail.dev", "Apache Log4j RCE", "CVE-2021-44228", 10.0, "critical",
         "Leverages JNDI lookups for remote code execution."),
        ("api.acme-retail.dev", "Spring4Shell RCE", "CVE-2022-22965", 9.8, "critical",
         "Data binding vulnerability in Spring Framework."),
        ("db.acme-retail.dev", "MySQL CVE", "CVE-2024-21096", 7.5, "high",
         "Server-side vulnerability in MySQL."),
        ("mail.acme-retail.dev", "SMTP Open Relay", None, 6.1, "medium",
         "Mail server allows open relay configuration."),
        ("vpn.acme-retail.dev", "OpenVPN CVE", "CVE-2022-2068", 8.1, "high",
         "Double authentication bypass in OpenVPN."),
    ]

    asset_map = {a.hostname: a for a in assets}
    for hostname, title, cve, cvss, severity, desc in findings_data:
        asset = asset_map.get(hostname)
        if asset is None:
            continue
        if cve:
            vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))
        else:
            vuln = db.scalar(
                select(Vulnerability).where(
                    Vulnerability.cve_id.is_(None),
                    Vulnerability.title == title,
                )
            )
        if vuln is None:
            vuln = Vulnerability(
                cve_id=cve,
                title=title,
                description=desc,
                cvss=cvss,
                severity=severity,
            )
            db.add(vuln)
            db.flush()
        db.add(
            AssetVulnerability(
                id=uuid.uuid4().hex[:12],
                org_id=org.id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                status="open",
            )
        )

    # Create connections between assets
    if len(assets) >= 2:
        conn_data = [
            (assets[0].id, assets[1].id, 0.9, "internet"),
            (assets[1].id, assets[2].id, 0.8, "internal"),
            (assets[4].id, assets[0].id, 0.7, "vpn"),
            (assets[5].id, assets[1].id, 0.5, "monitoring"),
        ]
        for from_id, to_id, weight, relation in conn_data:
            c = Connection(
                org_id=org.id, from_asset_id=from_id, to_asset_id=to_id,
                weight=weight, relation=relation,
            )
            db.add(c)


def reset_network(db, org: Organization) -> None:
    """Delete all network data for the given org. Keeps users/agents."""
    from app.models import (
        Asset, AssetVulnerability, AttackPath, AttackPathStep, Connection,
        Finding, Remediation, RemediationAction, RiskZone, Service,
    )
    path_ids = list(db.scalars(select(AttackPath.id).where(AttackPath.org_id == org.id)))
    if path_ids:
        db.execute(delete(AttackPathStep).where(AttackPathStep.path_id.in_(path_ids)))
    db.execute(delete(RemediationAction).where(RemediationAction.org_id == org.id))
    db.execute(delete(Remediation).where(Remediation.org_id == org.id))
    db.execute(delete(AttackPath).where(AttackPath.org_id == org.id))
    db.execute(delete(Connection).where(Connection.org_id == org.id))
    db.execute(delete(AssetVulnerability).where(AssetVulnerability.org_id == org.id))
    db.execute(delete(Service).where(Service.org_id == org.id))
    db.execute(delete(Finding).where(Finding.org_id == org.id))
    db.execute(delete(Asset).where(Asset.org_id == org.id))
    db.execute(delete(RiskZone).where(RiskZone.org_id == org.id))
