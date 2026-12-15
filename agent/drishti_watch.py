#!/usr/bin/env python3
"""
[INPUT]: depends on DRISHTI_EMAIL and DRISHTI_PASSWORD for backend login, the local ARP table for LAN inventory, and Scapy for optional DNS observation
[OUTPUT]: submits authenticated LAN metadata (/api/live/devices) and DNS domain checks (/api/live/check) and exits with failure if authentication fails
[POS]: standalone legacy developer collector for local endpoints or gateways
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import socket
import subprocess
import urllib.error
import urllib.request
from threading import Event, Thread

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("drishti-watch")

DEFAULT_SERVER = os.environ.get("DRISHTI_SERVER_URL", "http://127.0.0.1:8000")


class _AuthenticationError(Exception):
    """An authentication failure with a message safe to log."""


def _require_access_token(token: object) -> str:
    if not isinstance(token, str) or not token.strip():
        raise _AuthenticationError("Authentication failed: missing access token.")
    return token


def get_auth_token(server: str) -> str:
    email = os.environ.get("DRISHTI_EMAIL", "").strip()
    password = os.environ.get("DRISHTI_PASSWORD")
    if not email or not password:
        raise _AuthenticationError("Authentication requires DRISHTI_EMAIL and DRISHTI_PASSWORD.")

    try:
        url = f"{server.rstrip('/')}/api/auth/login"
        payload = json.dumps({"email": email, "password": password}).encode()
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as error:
        raise _AuthenticationError(f"Authentication failed: login returned HTTP {error.code}.") from None
    except Exception:
        raise _AuthenticationError("Authentication failed: could not complete backend login.") from None
    return _require_access_token(data.get("access_token") if isinstance(data, dict) else None)


def _report_headers(token: str) -> dict[str, str]:
    return {"Content-Type": "application/json", "Authorization": f"Bearer {_require_access_token(token)}"}


def _post_report(
    server: str, path: str, payload: dict, headers: dict[str, str], auth_rejected: Event
) -> dict | None:
    if auth_rejected.is_set():
        return None

    try:
        url = f"{server.rstrip('/')}{path}"
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        if isinstance(data, dict):
            return data
        logger.error("[drishti-watch] Invalid response from %s", path)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            auth_rejected.set()
        else:
            logger.error("[drishti-watch] Failed to POST %s: HTTP %s", path, error.code)
    except Exception:
        logger.error("[drishti-watch] Could not POST %s", path)
    return None


def get_default_gateway() -> str | None:
    try:
        out = subprocess.check_output(["route", "-n", "get", "default"], stderr=subprocess.DEVNULL).decode()
        m = re.search(r"gateway:\s*(\S+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def get_local_ip_and_mac() -> tuple[str, str | None]:
    ip = "127.0.0.1"
    mac = None
    try:
        out = subprocess.check_output(["ifconfig", "en0"], stderr=subprocess.DEVNULL).decode()
        address = re.search(r"\binet\s+(\d+(?:\.\d+){3})", out)
        if address:
            ip = address.group(1)
        m = re.search(r"ether\s+([0-9a-fA-F:]+)", out)
        if m:
            mac = _normalize_mac(m.group(1))
    except Exception:
        pass
    return ip, mac


def _normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    cleaned = mac.strip().lower()
    parts = cleaned.split(":")
    if len(parts) == 6:
        try:
            return ":".join(f"{int(p, 16):02x}" for p in parts)
        except ValueError:
            pass
    return cleaned


def read_arp_table(auth_rejected: Event) -> list[dict]:
    devices = []
    if auth_rejected.is_set():
        return devices
    arp_output = ""
    if os.path.exists("/tmp/drishti_arp.cache"):
        try:
            with open("/tmp/drishti_arp.cache", "r", encoding="utf-8", errors="ignore") as f:
                arp_output = f.read()
        except Exception:
            pass
    if not arp_output:
        try:
            arp_output = subprocess.check_output(["arp", "-n", "-a"], stderr=subprocess.DEVNULL).decode()
        except Exception:
            pass

    for line in arp_output.splitlines():
        m = re.search(r"\(([\d.]+)\)\s+at\s+([0-9a-fA-F:]+)", line)
        if m:
            ip, mac = m.group(1), _normalize_mac(m.group(2))
            if not ip.startswith(("224.", "239.", "255.")) and "incomplete" not in (mac or ""):
                devices.append({"ip": ip, "mac": mac, "hostname": None, "subnet": None, "discovery": "arp"})
    return devices


def sweep_and_report_devices(server: str, token: str, auth_rejected: Event) -> None:
    headers = _report_headers(token)
    if auth_rejected.is_set():
        return
    local_ip, local_mac = get_local_ip_and_mac()
    gw_ip = get_default_gateway()
    devices = read_arp_table(auth_rejected)
    if auth_rejected.is_set():
        return

    # Tag local host and gateway explicitly
    for d in devices:
        if local_ip and d["ip"] == local_ip:
            d["hostname"] = socket.gethostname()
            d["discovery"] = "self"
            if local_mac:
                d["mac"] = local_mac
        elif gw_ip and d["ip"] == gw_ip:
            d["discovery"] = "gateway"
            if not d.get("hostname"):
                d["hostname"] = "gateway.router"

    # Ensure local host is included
    if local_ip and local_ip != "127.0.0.1" and not any(d["ip"] == local_ip for d in devices):
        devices.append({
            "ip": local_ip,
            "mac": local_mac,
            "hostname": socket.gethostname(),
            "subnet": None,
            "discovery": "self",
        })

    # Ensure gateway is included
    if gw_ip and not any(d["ip"] == gw_ip for d in devices):
        devices.append({
            "ip": gw_ip,
            "mac": None,
            "hostname": "gateway.router",
            "subnet": None,
            "discovery": "gateway",
        })

    subnet = f"{local_ip.rsplit('.', 1)[0]}.0/24" if local_ip and "." in local_ip else "192.168.1.0/24"
    batch = {
        "devices": devices,
        "self_mac": local_mac,
        "gateway_ip": gw_ip,
        "subnet": subnet,
        "label": f"Local LAN ({subnet})",
        "agent_id": f"agent-{socket.gethostname()}",
    }

    data = _post_report(server, "/api/live/devices", batch, headers, auth_rejected)
    if data is not None:
        logger.info(f"[drishti-watch] {subnet}: reported {data.get('total', len(devices))} devices ({data.get('new', 0)} new, on-link)")


def watch_dns(server: str, token: str, auth_rejected: Event) -> None:
    """Observe DNS queries for authenticated domain checks."""
    headers = _report_headers(token)
    if auth_rejected.is_set():
        return
    logger.info("[drishti-watch] starting DNS observer on UDP port 53...")
    try:
        from scapy.all import sniff, DNS, DNSQR
    except ImportError:
        logger.error("[drishti-watch] Scapy not installed. Install with `pip install scapy` for live packet capture.")
        return

    seen_domains: set[str] = set()

    def process_pkt(pkt):
        if auth_rejected.is_set():
            return
        if pkt.haslayer(DNS) and pkt.getlayer(DNS).qr == 0:  # DNS query
            qname = pkt.getlayer(DNSQR).qname.decode("utf-8", errors="ignore").rstrip(".")
            if qname and "." in qname and qname not in seen_domains:
                seen_domains.add(qname)
                logger.info(f"[drishti-watch] observed domain: {qname}")
                result = _post_report(server, "/api/live/check", {"domain": qname}, headers, auth_rejected)
                if result is not None:
                    band = result.get("band", "Trusted")
                    score = result.get("score", 100)
                    logger.info(f"[drishti-watch] -> URL Trust Score: {score}/100 ({band})")

    try:
        if not auth_rejected.is_set():
            sniff(filter="udp port 53", prn=process_pkt, store=0, stop_filter=lambda _: auth_rejected.is_set())
    except PermissionError:
        logger.error("[drishti-watch] Permission denied: packet capture requires root. Run with: sudo python3 agent/drishti_watch.py --mode dns")
    except Exception:
        logger.error("[drishti-watch] DNS capture failed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="DrishtiNet Live Watch Edge Agent. Set DRISHTI_EMAIL and DRISHTI_PASSWORD to authenticate."
    )
    parser.add_argument("--server", default=DEFAULT_SERVER, help="Backend server URL (defaults to DRISHTI_SERVER_URL or local port 8000)")
    parser.add_argument("--mode", choices=["devices", "dns", "all"], default="devices", help="Agent mode")
    parser.add_argument("--interval", type=int, default=10, help="Device sweep interval in seconds (default: 10)")
    args = parser.parse_args()

    try:
        token = get_auth_token(args.server)
    except _AuthenticationError as error:
        logger.error("[drishti-watch] %s", error)
        return 1

    logger.info("[drishti-watch] authenticated with backend (mode=%s)", args.mode)
    auth_rejected = Event()

    if args.mode == "dns":
        watch_dns(args.server, token, auth_rejected)
    else:
        if args.mode == "all":
            Thread(target=watch_dns, args=(args.server, token, auth_rejected), daemon=True).start()
        while not auth_rejected.is_set():
            sweep_and_report_devices(args.server, token, auth_rejected)
            auth_rejected.wait(args.interval)

    if auth_rejected.is_set():
        logger.error("[drishti-watch] Backend rejected reporting authentication. Collection stopped.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
