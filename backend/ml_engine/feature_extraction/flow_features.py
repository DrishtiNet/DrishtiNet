"""Per-flow aggregation features."""
from __future__ import annotations

import math
from collections import defaultdict


def compute_flow_features(flow_packets: list[dict]) -> dict:
    """Aggregate packet-level data into flow-level features."""
    if not flow_packets:
        return {}

    bytes_fwd = sum(p.get("fwd_bytes", p.get("bytes", 0)) for p in flow_packets)
    bytes_bwd = sum(p.get("bwd_bytes", 0) for p in flow_packets)
    pkts = len(flow_packets)
    duration = flow_packets[-1].get("timestamp", 0) - flow_packets[0].get("timestamp", 0)
    duration = max(duration, 0.001)

    iats = []
    for i in range(1, len(flow_packets)):
        t1 = flow_packets[i - 1].get("timestamp", 0)
        t2 = flow_packets[i].get("timestamp", 0)
        iats.append(t2 - t1)
    iat_mean = sum(iats) / len(iats) if iats else 0.0
    iat_std = (sum((x - iat_mean) ** 2 for x in iats) / max(len(iats), 1)) ** 0.5 if iats else 0.0

    syn_count = sum(1 for p in flow_packets if p.get("syn", False))
    ack_count = sum(1 for p in flow_packets if p.get("ack", False))
    fin_count = sum(1 for p in flow_packets if p.get("fin", False))
    rst_count = sum(1 for p in flow_packets if p.get("rst", False))

    payloads = [p.get("payload", b"") for p in flow_packets if p.get("payload")]
    all_payload = b"".join(payloads[:50])

    return {
        "flow_duration": duration,
        "total_fwd_bytes": bytes_fwd,
        "total_bwd_bytes": bytes_bwd,
        "total_bytes": bytes_fwd + bytes_bwd,
        "bytes_per_sec": (bytes_fwd + bytes_bwd) / duration,
        "packets_per_sec": pkts / duration,
        "total_packets": pkts,
        "fwd_packets": sum(1 for p in flow_packets if p.get("direction", "fwd") == "fwd"),
        "bwd_packets": sum(1 for p in flow_packets if p.get("direction", "fwd") == "bwd"),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_max": max(iats) if iats else 0.0,
        "iat_min": min(iats) if iats else 0.0,
        "syn_count": syn_count,
        "ack_count": ack_count,
        "fin_count": fin_count,
        "rst_count": rst_count,
        "syn_ratio": syn_count / max(pkts, 1),
        "ack_ratio": ack_count / max(pkts, 1),
        "fin_ratio": fin_count / max(pkts, 1),
        "rst_ratio": rst_count / max(pkts, 1),
        "unique_dst_ports": len(set(p.get("dst_port", 0) for p in flow_packets)),
        "unique_src_ports": len(set(p.get("src_port", 0) for p in flow_packets)),
        "payload_entropy": _entropy(all_payload[:1000]) if all_payload else 0.0,
        "pkt_len_mean": sum(p.get("pkt_len", 0) for p in flow_packets) / max(pkts, 1),
        "pkt_len_std": (sum((p.get("pkt_len", 0) - sum(p.get("pkt_len", 0) for p in flow_packets) / max(pkts, 1)) ** 2 for p in flow_packets) / max(pkts, 1)) ** 0.5,
        "mean_ttl": sum(p.get("ttl", 64) for p in flow_packets) / max(pkts, 1),
    }


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter
    c = Counter(data)
    total = len(data)
    return -sum((v / total) * math.log2(v / total) for v in c.values())
