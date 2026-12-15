"""
[INPUT]: Runtime egress policy, scan settings, and Nmap result parser
[OUTPUT]: Existing developer scan adapters and parsed results
[POS]: Applies the policy before invoking the external scanner or reading discovery state.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import logging
import shutil
import subprocess

from app.config import get_settings
from app.core.egress import EgressCapability, require_egress
from app.services.deepscan import parser

logger = logging.getLogger("drishti")

# `-sV` = service/version detection; `-T4` = faster timing; top-200 ports (covers
# effectively every real listening service far faster than the full 1000).
# `-Pn` skips host discovery — the device is already known-up from the ARP/ping
# sweep, so we don't waste time re-pinging. `--version-intensity 2` keeps version
# probes light. No `-O` (OS detection needs root / a sudo prompt); OS is only
# reported if nmap includes an <os> block. XML to stdout (`-oX -`) so we parse
# structured output, never scrape human text.
#
# Crucially we also pass nmap its OWN `--host-timeout`, set just under the
# subprocess timeout: nmap then bounds itself and EMITS the XML with whatever it
# already found (real partial results) instead of us hard-killing it with zero
# output. A slow host degrades to "fewer ports", never to a blank failure.
def _nmap_args(host_timeout_s: int) -> list[str]:
    return [
        "-sV", "--version-intensity", "2", "-T4", "-Pn",
        "--top-ports", "200", "--max-retries", "2",
        f"--host-timeout={host_timeout_s}s", "-oX", "-",
    ]


def run_nmap(ip: str, timeout: float) -> tuple[str | None, str | None]:
    """Invoke the nmap binary. Returns (xml, error).

    (xml, None)  → success, xml is nmap's -oX output (possibly partial).
    (None, msg)  → nmap missing / produced nothing / failed; msg is a short reason.
    The caller must authorize active scanning before this subprocess runs."""
    require_egress(EgressCapability.LEGACY_ACTIVE_SCAN)
    if shutil.which("nmap") is None:
        return None, "nmap is not installed on the server"
    # let nmap self-terminate ~15s before we would, so it flushes its XML
    host_timeout_s = max(30, int(timeout) - 15)
    try:
        proc = subprocess.run(
            ["nmap", *_nmap_args(host_timeout_s), ip],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"nmap scan timed out after {int(timeout)}s"
    except Exception as exc:  # pragma: no cover - defensive
        return None, f"nmap failed to run: {exc}"

    if proc.returncode != 0 and not proc.stdout.strip():
        err = (proc.stderr or "").strip().splitlines()
        detail = err[-1] if err else f"nmap exited {proc.returncode}"
        return None, detail[:200]
    if not proc.stdout.strip():
        return None, "nmap returned no output"
    return proc.stdout, None


def scan(ip: str, timeout: float | None = None) -> dict:
    """Scan `ip` and return a structured result.

    Success shape: {available: True, target, up, os, services:[...]}.
    Failure shape: {available: False, target, reason} — no fabricated data."""
    require_egress(EgressCapability.LEGACY_ACTIVE_SCAN)
    settings = get_settings()
    to = timeout if timeout is not None else settings.deepscan_timeout_seconds

    xml, err = run_nmap(ip, to)
    if err is not None:
        return {"available": False, "target": ip, "reason": err}

    try:
        parsed = parser.parse_nmap_xml(xml or "")
    except ValueError as exc:
        return {"available": False, "target": ip, "reason": f"could not parse nmap output: {exc}"}

    return {
        "available": True,
        "target": ip,
        "up": parsed["up"],
        "os": parsed["os"],
        "services": parsed["services"],
    }


# ── subnet / range scanning ──────────────────────────────────────────────────
# Range scanning is pure Nmap on the LOCAL subnet: it reaches each device
# directly by its IP on the same link. There is NO NAT, routing, port-forwarding
# or traffic interception — just service/version probes to hosts the user
# consents to and is authorized to test.


def run_nmap_discovery(cidr: str, timeout: float) -> tuple[str | None, str | None]:
    """Host discovery only (`nmap -sn`, no port scan). Returns (xml, error).

    This is the ping/ARP sweep that finds which hosts on the subnet are up so we
    only version-scan the responsive ones. Subprocess seam — mocked in tests."""
    require_egress(EgressCapability.LEGACY_ACTIVE_SCAN)
    if shutil.which("nmap") is None:
        return None, "nmap is not installed on the server"
    try:
        proc = subprocess.run(
            ["nmap", "-sn", "-T4", "-oX", "-", cidr],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"host discovery timed out after {int(timeout)}s"
    except Exception as exc:  # pragma: no cover - defensive
        return None, f"nmap failed to run: {exc}"
    if not proc.stdout.strip():
        err = (proc.stderr or "").strip().splitlines()
        return None, (err[-1] if err else "nmap returned no output")[:200]
    return proc.stdout, None


def run_nmap_multi(ips: list[str], timeout: float, host_timeout_s: int) -> tuple[str | None, str | None]:
    """Version-scan several explicit IPs in one nmap run. Returns (xml, error).

    `-Pn` (hosts already known-up from discovery) + a per-host `--host-timeout`
    so one slow host can't sink the batch and nmap still flushes what it found.
    Subprocess seam — mocked in tests."""
    require_egress(EgressCapability.LEGACY_ACTIVE_SCAN)
    if shutil.which("nmap") is None:
        return None, "nmap is not installed on the server"
    args = [
        "nmap", "-sV", "--version-intensity", "2", "-T4", "-Pn",
        "--top-ports", "100", "--max-retries", "1",
        f"--host-timeout={host_timeout_s}s", "-oX", "-", *ips,
    ]
    # give the subprocess a margin above nmap's own per-host budget so nmap
    # self-terminates and flushes partial XML instead of being hard-killed
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 20, check=False)
    except subprocess.TimeoutExpired:
        return None, f"subnet scan timed out after {int(timeout)}s"
    except Exception as exc:  # pragma: no cover - defensive
        return None, f"nmap failed to run: {exc}"
    if not proc.stdout.strip():
        err = (proc.stderr or "").strip().splitlines()
        return None, (err[-1] if err else "nmap returned no output")[:200]
    return proc.stdout, None


def discover_hosts(cidr: str, timeout: float | None = None) -> dict:
    """Find responsive hosts on the subnet. {available, hosts:[ip], reason?}."""
    import ipaddress
    import os
    import re

    require_egress(EgressCapability.LEGACY_ACTIVE_SCAN)
    settings = get_settings()
    to = timeout if timeout is not None else settings.deepscan_discovery_timeout_seconds
    xml, err = run_nmap_discovery(cidr, to)
    if err is not None:
        ips = []
    else:
        try:
            ips = parser.parse_live_ips(xml or "")
        except ValueError as exc:
            ips = []

    # Supplement with system ARP cache so all connected WiFi devices (e.g. mobile phones) are discovered
    discovered: set[str] = set(ips)
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if os.path.exists("/tmp/drishti_arp.cache"):
            try:
                with open("/tmp/drishti_arp.cache", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        m = re.search(r"\(([\d.]+)\)\s+at\s+([0-9a-fA-F:]+)", line)
                        if m:
                            cand_ip, cand_mac = m.group(1), m.group(2)
                            if "incomplete" not in cand_mac and not cand_ip.startswith(("224.", "239.", "255.")):
                                if ipaddress.ip_address(cand_ip) in net:
                                    discovered.add(cand_ip)
            except Exception:
                pass
    except Exception:
        pass

    def _sort_ip_key(ip_str: str):
        try:
            return [int(x) for x in ip_str.split(".")]
        except Exception:
            return [0, 0, 0, 0]

    final_ips = sorted(discovered, key=_sort_ip_key)
    if not final_ips and err is not None:
        return {"available": False, "hosts": [], "reason": err}

    return {"available": True, "hosts": final_ips, "reason": None}


def scan_range(cidr: str, max_hosts: int | None = None, timeout: float | None = None) -> dict:
    """Discover live hosts on `cidr`, then version-scan ALL of them in batches.

    Every live host is scanned (not just the first N): the batch size only bounds
    how many go into one nmap run so no single subprocess starves or times out;
    we iterate batch-by-batch until every discovered host is covered, up to a hard
    total ceiling. Returns {available, reason?, discovered, scanned, capped,
    hosts:[per-host scan dict {available, target, up, os, services}]}. No
    fabrication: a failed discovery/scan degrades to available:false with a
    truthful reason."""
    require_egress(EgressCapability.LEGACY_ACTIVE_SCAN)
    settings = get_settings()
    batch_size = max_hosts if max_hosts is not None else settings.deepscan_max_hosts
    total_cap = settings.deepscan_max_total_hosts
    batch_to = timeout if timeout is not None else settings.deepscan_range_timeout_seconds

    disc = discover_hosts(cidr)
    if not disc["available"]:
        return {"available": False, "reason": disc["reason"], "discovered": 0, "scanned": 0, "capped": False, "hosts": []}

    live = disc["hosts"]
    if not live:
        # discovery ran fine but nothing answered — truthful empty, not a failure
        return {"available": True, "reason": None, "discovered": 0, "scanned": 0, "capped": False, "hosts": []}

    capped = len(live) > total_cap
    targets = live[:total_cap]
    target_set = set(targets)

    hosts: list[dict] = []
    seen: set[str] = set()
    last_err: str | None = None
    # iterate every discovered host in fixed-size batches so all get scanned
    for start in range(0, len(targets), max(1, batch_size)):
        chunk = targets[start:start + max(1, batch_size)]
        # split each batch's own budget across its hosts, floored for a real shot
        per_host = max(25, int(batch_to / max(1, len(chunk))))
        xml, err = run_nmap_multi(chunk, batch_to, per_host)
        if err is not None:
            last_err = err  # a bad batch must not sink the others
            continue
        try:
            parsed_hosts = parser.parse_hosts(xml or "")
        except ValueError as exc:
            last_err = f"could not parse scan output: {exc}"
            continue
        for h in parsed_hosts:
            ip = h.get("ip")
            # keep only in-scope, first-seen hosts (guards duplicate/stray output)
            if not ip or ip in seen or ip not in target_set:
                continue
            seen.add(ip)
            hosts.append({
                "available": True,
                "target": ip,
                "up": h["up"],
                "os": h["os"],
                "services": h["services"],
            })

    if not hosts and last_err is not None:
        # every batch failed — surface the truth, don't pretend it scanned
        return {"available": False, "reason": last_err,
                "discovered": len(live), "scanned": 0, "capped": capped, "hosts": []}

    return {
        "available": True,
        "reason": None,
        "discovered": len(live),
        "scanned": len(hosts),
        "capped": capped,
        "hosts": hosts,
    }
