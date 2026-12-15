"""DrishtiNet v1.0 — net config router (VLAN, subnets, topology)."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.db import get_db
from app.models import Asset, Connection, NetworkCoverage, NetworkDevice

router = APIRouter()


@router.get("/net/subnets")
def get_subnets(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Subnets from coverage data + derived from asset IPs."""
    subnets: dict[str, dict] = {}

    # From NetworkCoverage table
    for nc in db.scalars(select(NetworkCoverage).where(NetworkCoverage.org_id == org.id)).all():
        if nc.cidr:
            subnets[nc.cidr] = {
                "cidr": nc.cidr,
                "source": "agent_observed",
                "coverage_pct": nc.coverage_pct,
                "discovered_hosts": nc.discovered_hosts,
                "total_hosts": nc.total_hosts,
            }

    # Derive subnets from asset IPs (e.g., 192.168.1.0/24)
    for a in db.scalars(select(Asset).where(Asset.org_id == org.id)).all():
        if a.ip and "." in a.ip:
            parts = a.ip.split(".")
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            if subnet not in subnets:
                subnets[subnet] = {"cidr": subnet, "source": "asset_inventory", "asset_count": 0}
            subnets[subnet]["asset_count"] += 1
    return list(subnets.values())


@router.get("/net/vlans")
def get_vlans(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """VLAN info derived from asset zones."""
    zone_map = {"external": 10, "dmz": 20, "internal": 30, "restricted": 40, "cloud": 50}
    vlans: dict[str, dict] = {}
    for a in db.scalars(select(Asset).where(Asset.org_id == org.id)).all():
        zone = a.zone or "internal"
        vlan_id = zone_map.get(zone, 30)
        key = f"vlan-{vlan_id}"
        if key not in vlans:
            vlans[key] = {"id": vlan_id, "name": f"VLAN {vlan_id} ({zone})", "zone": zone, "asset_count": 0}
        vlans[key]["asset_count"] += 1
    return list(vlans.values())


@router.get("/net/topology")
def get_topology(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Network topology from real asset inventory + devices."""
    assets = db.scalars(select(Asset).where(Asset.org_id == org.id)).all()
    nodes = [
        {"id": a.id, "label": a.hostname or a.ip, "type": "asset", "zone": a.zone or "internal", "ip": a.ip}
        for a in assets
    ]

    # Add network devices as nodes
    for d in db.scalars(select(NetworkDevice).where(NetworkDevice.org_id == org.id)).all():
        nodes.append({
            "id": d.id,
            "label": d.name or d.ip,
            "type": d.device_type or "device",
            "ip": d.ip,
            "vendor": d.vendor,
        })

    edges = [
        {
            "id": c.id,
            "source": c.from_asset_id,
            "target": c.to_asset_id,
            "relation": c.relation,
        }
        for c in db.scalars(select(Connection).where(Connection.org_id == org.id))
    ]
    return {"nodes": nodes, "edges": edges}
