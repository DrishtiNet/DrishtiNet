"""
[INPUT]: Workspace authorization, runtime egress policy, and the live services
[OUTPUT]: Legacy live inventory, telemetry, discovery, and simulation routes
[POS]: Reads inventory without discovery. Explicit operations delegate to policy-gated services.
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_current_org
from app.core.egress import EgressCapability, require_egress
from app.db import get_db
from app.schemas.live import DeviceBatch, ObserveRequest, SyncActiveRequest
from app.services.live import (
    block_fix, clear, clear_devices, discover_local_devices,
    list_coverage, list_devices, list_threats,
    observe, observe_devices, resolve_threat, sync_active,
)
from app.services.live_threats import (
    clear_demo, clear_simulated_intrusion,
    inject_demo, network_threats, simulate_intrusion,
)

router = APIRouter()


# ── Live Threat Feed ──────────────────────────────────────────────────────────

@router.get("/live/threats")
def live_threats(org=Depends(get_current_org), db: Session = Depends(get_db)):
    threats = list_threats(db, org.id)
    return [t.model_dump() for t in threats]


@router.post("/live/block/{threat_id}")
def block_threat(threat_id: str, org=Depends(get_current_org), db: Session = Depends(get_db)):
    result = block_fix(db, org.id, threat_id)
    return result.model_dump()


@router.delete("/live/threats")
def clear_threats(org=Depends(get_current_org), db: Session = Depends(get_db)):
    n = clear(db, org.id)
    return {"cleared": n}


@router.post("/live/threats/{threat_id}/resolve")
def resolve_threat_route(threat_id: str, org=Depends(get_current_org), db: Session = Depends(get_db)):
    ok = resolve_threat(db, org.id, threat_id)
    return {"resolved": ok, "threat_id": threat_id}


@router.post("/live/check")
def check_domain(body: dict, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Quick domain threat check — runs real URL Trust analysis."""
    from app.services.live import observe
    domain = body.get("domain", "")
    result = observe(db, org.id, domain, source_host="manual")
    return result.model_dump()


# ── Device Inventory ──────────────────────────────────────────────────────────

@router.get("/live/devices")
def live_devices(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Read inventory. Use the discovery POST for a developer-authorized refresh."""
    return [d.model_dump() for d in list_devices(db, org.id)]


@router.post("/live/devices")
def post_live_devices(batch: DeviceBatch, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Ingest a batch of discovered network devices from the watch agent."""
    result = observe_devices(db, org.id, batch)
    return result.model_dump()


@router.post("/live/discover")
def trigger_discover_devices(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Trigger active local network device discovery."""
    devs = discover_local_devices(db, org.id)
    return [d.model_dump() for d in devs]


@router.post("/live/observe")
def post_live_observe(req: ObserveRequest, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Observe a domain from edge telemetry and score it."""
    require_egress(EgressCapability.LEGACY_MONITORING)
    result = observe(db, org.id, req.domain, source_host=req.source_host)
    return result.model_dump()


@router.post("/live/sync-active")
def post_sync_active(req: SyncActiveRequest, org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Sync active domains and applications observed on host."""
    return sync_active(db, org.id, req.domains, req.source_host, req.active_apps)


@router.delete("/live/devices")
def clear_devices_endpoint(org=Depends(get_current_org), db: Session = Depends(get_db)):
    n = clear_devices(db, org.id)
    return {"cleared": n}


# ── Network Coverage ──────────────────────────────────────────────────────────

@router.get("/live/coverage")
def live_coverage(org=Depends(get_current_org), db: Session = Depends(get_db)):
    return [c.model_dump() for c in list_coverage(db, org.id)]


# ── Network Threat Detection ──────────────────────────────────────────────────

@router.get("/live/network-threats")
def api_network_threats(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Run real threat detection: ARP-spoof, rogue devices, risky services, malicious domains."""
    threats = network_threats(db, org.id)
    return [t.model_dump() for t in threats]


# ── Adversary Simulation & Intrusion Emulation ───────────────────────────────

@router.post("/live/simulate-intrusion")
def simulate_intrusion_endpoint(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Simulate an active intrusion / adversary tactics in network telemetry."""
    simulate_intrusion(db, org.id)
    threats = network_threats(db, org.id)
    return [t.model_dump() for t in threats]


@router.delete("/live/simulate-intrusion")
def clear_simulate_intrusion_endpoint(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Clear simulated intrusion artifacts."""
    n = clear_simulated_intrusion(db, org.id)
    return {"cleared": n}


@router.post("/live/demo-attack")
def demo_attack(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Simulate active adversary intrusion (backward-compatible alias)."""
    return simulate_intrusion_endpoint(org=org, db=db)


@router.delete("/live/demo-attack")
def clear_demo_attack(org=Depends(get_current_org), db: Session = Depends(get_db)):
    """Clear simulated intrusion artifacts (backward-compatible alias)."""
    return clear_simulate_intrusion_endpoint(org=org, db=db)


# ── Autonomous Scanner Config ─────────────────────────────────────────────────

@router.get("/live/autoscan")
def get_autoscan(org=Depends(get_current_org), db: Session = Depends(get_db)):
    from app.services.autoscan import get_config
    return get_config(db, org.id)


@router.put("/live/autoscan")
def set_autoscan(body: dict, org=Depends(get_current_org), db: Session = Depends(get_db)):
    from app.services.autoscan import update_config
    cfg = update_config(
        db, org.id,
        enabled=body.get("enabled"),
        interval_seconds=body.get("interval_seconds"),
        scan_subnet=body.get("scan_subnet"),
    )
    return {
        "enabled": cfg.enabled,
        "interval_seconds": cfg.interval_seconds,
        "scan_subnet": cfg.scan_subnet,
        "last_run_at": cfg.last_run_at.isoformat() if cfg.last_run_at else None,
    }
