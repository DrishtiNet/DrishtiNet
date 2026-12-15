"""Per-packet feature extraction (length, TTL, flags, window, entropy)."""
from __future__ import annotations

import math
from collections import Counter
from typing import Any


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_packet_features(pkt: Any) -> dict:
    """Extract features from a single packet."""
    feats: dict = {
        "pkt_len": 0,
        "header_len": 0,
        "ttl": 64,
        "tcp_flags": 0,
        "window_size": 0,
        "ip_options_len": 0,
        "tcp_options_len": 0,
        "payload_len": 0,
        "payload_entropy": 0.0,
    }
    try:
        if hasattr(pkt, "ip"):
            feats["pkt_len"] = len(pkt)
            feats["header_len"] = pkt.ip.ihl * 4 if hasattr(pkt.ip, "ihl") else 20
            feats["ttl"] = getattr(pkt.ip, "ttl", 64)
        if hasattr(pkt, "tcp"):
            feats["window_size"] = getattr(pkt.tcp, "window", 0)
            feats["tcp_flags"] = int(pkt.tcp.flags) if hasattr(pkt.tcp, "flags") else 0
            payload = bytes(pkt.tcp.payload) if hasattr(pkt.tcp, "payload") else b""
        else:
            payload = bytes(pkt.payload) if hasattr(pkt, "payload") else b""
        feats["payload_len"] = len(payload)
        feats["payload_entropy"] = shannon_entropy(payload[:200])
    except Exception:
        pass
    return feats
