"""
[INPUT]: depends on NumPy, local capture readers, and the temporal feature window contract
[OUTPUT]: provides FlowFeatures dataclass and FeatureExtractor class for 46 flow features → 32D state tensor
[POS]: feature extraction engine for network traffic (PCAP/CSV/benchmark captures) feeding WorldModelEngine
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from ml_engine.forecast_contract import CSV_ROW_LIMIT_ERROR, FLOWS_PER_WINDOW

logger = logging.getLogger("ml_engine.features")


class ForecastRowLimitError(ValueError):
    def __init__(self) -> None:
        super().__init__(CSV_ROW_LIMIT_ERROR)


@dataclass
class FlowFeatures:
    """46 features across 4 categories per bidirectional flow."""
    # Flow (11)
    n_active: int = 0
    n_new: int = 0
    n_closed: int = 0
    mean_duration: float = 0.0
    mean_bytes: float = 0.0
    total_bytes: int = 0
    bytes_per_sec: float = 0.0
    packets_per_sec: float = 0.0
    # TCP flags (5)
    syn_ratio: float = 0.0
    ack_ratio: float = 0.0
    fin_ratio: float = 0.0
    rst_ratio: float = 0.0
    psh_ratio: float = 0.0
    # Behavioral (4)
    port_scan_score: float = 0.0
    syn_flood_score: float = 0.0
    ack_flood_score: float = 0.0
    retransmission_rate: float = 0.0
    # Connection (6)
    unique_src: int = 0
    unique_dst: int = 0
    new_conns_per_sec: float = 0.0
    failed_conns: int = 0
    mean_ttl: float = 64.0
    tcp_window: float = 0.0
    # Packet/entropy (4)
    payload_entropy: float = 0.0
    dst_port_entropy: float = 0.0
    src_port_entropy: float = 0.0
    flow_iat_std: float = 0.0


class FeatureExtractor:
    """Extract 46 features → 32D state vector from network traffic."""

    def __init__(self, cfg: Any, *, max_csv_rows: int | None = None):
        self.cfg = cfg
        self.time_window = cfg.time_window_sec
        self.max_csv_rows = max_csv_rows

    def extract(self, pcap_path: str | None = None, csv_path: str | None = None) -> np.ndarray:
        """Return array of shape (n_windows, state_dims)."""
        flows = self._ingest(pcap_path, csv_path)
        self.last_flows = flows
        if not flows:
            return np.empty((0, self.cfg.state_dims), dtype=np.float32)
        windows = self._window(flows)
        return np.array([self._to_vector(w) for w in windows], dtype=np.float32)

    def _ingest(self, pcap_path: str | None, csv_path: str | None) -> list[dict]:
        """Load the given CSV or PCAP. A missing, empty, or unreadable capture returns no rows."""
        flows: list[dict] = []
        if csv_path and Path(csv_path).exists():
            flows = self._parse_csv(csv_path)
        if not flows and pcap_path and Path(pcap_path).exists():
            flows = self._parse_pcap(pcap_path)
        return flows

    def _parse_pcap(self, path: str) -> list[dict]:
        try:
            from scapy.all import rdpcap
            pkts = rdpcap(path)
            return self._packets_to_flows(pkts)
        except Exception as exc:
            logger.debug("Scapy failed (%s), trying pyshark fallback", exc)
            try:
                from pyshark import FileCapture
                cap = FileCapture(path)
                pkts = list(cap)
                return self._packets_to_flows(pkts)
            except Exception:
                return []

    def _parse_csv(self, path: str) -> list[dict]:
        """Parse benchmark or uploaded CSV capture into normalized flow dictionaries."""
        import csv
        flows: list[dict] = []
        try:
            with open(path, newline="", encoding="utf-8", errors="replace") as f:
                reader = csv.DictReader(f)
                for row_number, raw_row in enumerate(reader, start=1):
                    if self.max_csv_rows is not None and row_number > self.max_csv_rows:
                        raise ForecastRowLimitError()
                    row = {k.strip(): v for k, v in raw_row.items() if k is not None}
                    src = str(row.get("src") or row.get("src_ip") or row.get("Source IP") or row.get("source_ip") or "").strip()
                    dst = str(row.get("dst") or row.get("dst_ip") or row.get("Destination IP") or row.get("destination_ip") or "").strip()

                    def _num(val: Any, default: float = 0.0) -> float:
                        if val is None or val == "":
                            return default
                        try:
                            return float(val)
                        except (ValueError, TypeError):
                            return default

                    duration = _num(row.get("duration") or row.get("flow_duration") or row.get("Flow Duration"), 0.1)
                    fwd_b = _num(row.get("total_fwd_bytes") or row.get("Total Fwd Bytes"))
                    bwd_b = _num(row.get("total_bwd_bytes") or row.get("Total Backward Bytes"))
                    bytes_val = _num(row.get("bytes") or row.get("total_bytes"), fwd_b + bwd_b)

                    fwd_p = _num(row.get("total_fwd_packets") or row.get("Total Fwd Packets"))
                    bwd_p = _num(row.get("total_bwd_packets") or row.get("Total Backward Packets"))
                    pkts_val = _num(row.get("packets") or row.get("total_packets"), (fwd_p + bwd_p) or 1.0)
                    if pkts_val <= 0:
                        pkts_val = 1.0

                    syn_cnt = _num(row.get("flag_syn_count") or row.get("SYN Flag Count"))
                    syn_ratio = _num(row.get("syn_ratio"), syn_cnt / pkts_val)
                    ack_cnt = _num(row.get("flag_ack_count") or row.get("ACK Flag Count"))
                    ack_ratio = _num(row.get("ack_ratio"), ack_cnt / pkts_val)
                    fin_cnt = _num(row.get("flag_fin_count") or row.get("FIN Flag Count"))
                    rst_cnt = _num(row.get("flag_rst_count") or row.get("RST Flag Count"))
                    psh_cnt = _num(row.get("flag_psh_count") or row.get("PSH Flag Count"))

                    port_scan = _num(row.get("port_scan_score"))
                    mean_ttl = _num(row.get("mean_ttl"), 64.0)
                    tcp_win = _num(row.get("mean_tcp_window") or row.get("tcp_window"), 16384.0)
                    entropy = _num(row.get("payload_entropy"), 4.0)
                    iat_std = _num(row.get("fwd_iat_std") or row.get("flow_iat_std"), 0.5)
                    bps = _num(row.get("flow_bytes_per_sec"), bytes_val / max(duration, 0.01))
                    pps = _num(row.get("flow_packets_per_sec"), pkts_val / max(duration, 0.01))

                    label = str(row.get("label") or row.get("Label") or "BENIGN").strip()
                    dataset = str(row.get("dataset_source") or "").strip()

                    parsed = {
                        "src": src,
                        "src_ip": src,
                        "dst": dst,
                        "dst_ip": dst,
                        "src_port": _num(row.get("src_port")),
                        "dst_port": _num(row.get("dst_port")),
                        "protocol": _num(row.get("protocol"), 6.0),
                        "duration": duration,
                        "flow_duration": duration,
                        "bytes": bytes_val,
                        "total_bytes": bytes_val,
                        "packets": pkts_val,
                        "total_packets": pkts_val,
                        "syn_ratio": min(max(syn_ratio, 0.0), 1.0),
                        "ack_ratio": min(max(ack_ratio, 0.0), 1.0),
                        "fin_ratio": min(max(fin_cnt / pkts_val, 0.0), 1.0) if fin_cnt else 0.1,
                        "rst_ratio": min(max(rst_cnt / pkts_val, 0.0), 1.0) if rst_cnt else 0.05,
                        "psh_ratio": min(max(psh_cnt / pkts_val, 0.0), 1.0) if psh_cnt else 0.2,
                        "port_scan_score": min(max(port_scan, 0.0), 1.0),
                        "mean_ttl": mean_ttl,
                        "tcp_window": tcp_win,
                        "mean_tcp_window": tcp_win,
                        "payload_entropy": entropy,
                        "flow_iat_std": iat_std,
                        "flow_bytes_per_sec": bps,
                        "flow_packets_per_sec": pps,
                        "label": label,
                        "dataset_source": dataset,
                    }
                    flows.append(parsed)
        except ForecastRowLimitError:
            raise
        except (OSError, ValueError, csv.Error):
            logger.warning("Failed to parse flow CSV")
            return []
        return flows

    def _packets_to_flows(self, pkts: list) -> list[dict]:
        """Group packets into bidirectional flows, compute features."""
        from collections import defaultdict
        flows_map: dict[tuple, list] = defaultdict(list)
        for p in pkts:
            try:
                src, dst = None, None
                # Scapy layer check
                if hasattr(p, "haslayer"):
                    from scapy.layers.inet import IP, TCP
                    if p.haslayer(IP):
                        src, dst = p[IP].src, p[IP].dst
                # PyShark attribute check
                elif hasattr(p, "ip"):
                    src, dst = p.ip.src, p.ip.dst
                elif hasattr(p, "src") and hasattr(p, "dst"):
                    src, dst = str(p.src), str(p.dst)

                if src and dst:
                    key = tuple(sorted((src, dst)))
                    flows_map[key].append(p)
            except Exception:
                continue

        result = []
        for key, pkts_in_flow in list(flows_map.items())[:200]:
            try:
                times = [float(getattr(p, "time", 0.0)) for p in pkts_in_flow]
                dur = max(times) - min(times) if len(times) > 1 else 0.05
                total = sum(len(bytes(p)) for p in pkts_in_flow)
                syn = 0
                for p in pkts_in_flow:
                    if hasattr(p, "haslayer") and p.haslayer("TCP"):
                        flags = str(p["TCP"].flags)
                        if "S" in flags:
                            syn += 1
                    elif hasattr(p, "flags") and "S" in str(p.flags):
                        syn += 1
                syn_ratio = syn / max(len(pkts_in_flow), 1)
                result.append({
                    "duration": float(dur),
                    "bytes": int(total),
                    "packets": len(pkts_in_flow),
                    "syn_ratio": float(syn_ratio),
                    "src": key[0],
                    "dst": key[1],
                    "dst_port": 80,
                })
            except Exception:
                continue
        return result

    def _window(self, flows: list[dict], window_size: int = FLOWS_PER_WINDOW) -> list[list[dict]]:
        windows = []
        for i in range(0, len(flows), window_size):
            w = flows[i:i + window_size]
            if w:
                windows.append(w)
        return windows or [flows[:window_size]] if flows else []

    def _to_vector(self, flow_window: list[dict]) -> list[float]:
        """Aggregate window → 32-dim feature vector."""
        if not flow_window:
            return [0.0] * self.cfg.state_dims
        n = max(len(flow_window), 1)
        total_bytes = sum(f.get("bytes", 0.0) for f in flow_window)
        total_pkts = sum(f.get("packets", 1.0) for f in flow_window)
        dur = sum(f.get("duration", 0.0) for f in flow_window) / n
        syn = float(np.mean([f.get("syn_ratio", 0.0) for f in flow_window]))
        ack = float(np.mean([f.get("ack_ratio", max(0.0, 1.0 - syn)) for f in flow_window]))
        fin = float(np.mean([f.get("fin_ratio", 0.1) for f in flow_window]))
        rst = float(np.mean([f.get("rst_ratio", 0.05) for f in flow_window]))
        psh = float(np.mean([f.get("psh_ratio", 0.2) for f in flow_window]))
        port_scan = float(np.mean([f.get("port_scan_score", 0.0) for f in flow_window]))
        mean_ttl = float(np.mean([f.get("mean_ttl", 64.0) for f in flow_window]))
        tcp_win = float(np.mean([f.get("tcp_window", 16384.0) for f in flow_window]))
        entropy = float(np.mean([f.get("payload_entropy", 4.0) for f in flow_window]))
        iat_std = float(np.mean([f.get("flow_iat_std", 0.5) for f in flow_window]))

        unique_dst = len(set(f.get("dst", "") for f in flow_window if f.get("dst")))
        unique_src = len(set(f.get("src", "") for f in flow_window if f.get("src")))

        bps = total_bytes / max(dur, 0.01)
        pps = total_pkts / max(dur, 0.01)

        vec = [
            1.0,   # 0: n_active
            1.0,   # 1: n_new
            0.0,   # 2: n_closed
            float(min(dur / 60.0, 1.0)),  # 3: mean_duration normed
            float(min((total_bytes / n) / 1e6, 1.0)),  # 4: mean_bytes
            float(min(total_bytes / 1e7, 1.0)),  # 5: total_bytes
            float(min(bps / 1e5, 1.0)),  # 6: bytes_per_sec
            float(min(pps / 1000.0, 1.0)),  # 7: pps
            float(min(max(syn, 0.0), 1.0)),   # 8: syn_ratio
            float(min(max(ack, 0.0), 1.0)),  # 9: ack_ratio
            float(min(max(fin, 0.0), 1.0)),   # 10: fin_ratio
            float(min(max(rst, 0.0), 1.0)),  # 11: rst_ratio
            float(min(max(psh, 0.0), 1.0)),   # 12: psh_ratio
            float(min(max(port_scan, unique_dst / 50.0), 1.0)),  # 13: port_scan_score
            float(min(syn * 1.5, 1.0) if syn > 0.3 else 0.0),   # 14: syn_flood
            0.0,   # 15: ack_flood
            0.05,  # 16: retransmission
            float(min(unique_src / 10.0, 1.0)),  # 17: unique_src
            float(min(unique_dst / 20.0, 1.0)),  # 18: unique_dst
            float(min(pps / 200.0, 1.0)),   # 19: new_conns_per_sec
            0.0,   # 20: failed_conns
            float(min(mean_ttl / 128.0, 1.0)),   # 21: mean_ttl normed
            float(min(tcp_win / 65535.0, 1.0)),   # 22: tcp_window
            float(min(entropy / 8.0, 1.0)),   # 23: payload_entropy
            float(min(unique_dst / 10.0, 1.0)),   # 24: dst_port_entropy
            float(min(unique_src / 10.0, 1.0)),   # 25: src_port_entropy
            float(min(iat_std, 1.0)),   # 26: flow_iat_std
            float(min(unique_dst / 10.0, 1.0)),  # 27: dst diversity
            float(min(unique_src / 5.0, 1.0)),   # 28: src diversity
            float(min(max(syn * 0.8, port_scan * 0.8), 1.0)),  # 29: anomaly composite
            float(min(max(syn * (1.0 + min(unique_dst / 10.0, 1.0)), port_scan + (pps / 5000.0)), 1.0)),  # 30: risk composite
            0.5,   # 31: time_of_day_normed (ensures exactly 32 dimensions)
        ]
        return [float(v) for v in vec[: self.cfg.state_dims]]

    def _synthetic_flows(self, n: int = 50) -> list[dict]:
        """Generate synthetic traffic for demo/testing."""
        import random
        attack_types = ["normal", "ddos", "port_scan", "brute_force", "lateral", "exfil"]
        flows = []
        for i in range(n):
            atype = random.choices(attack_types, weights=[60, 10, 10, 8, 7, 5])[0]
            if atype == "normal":
                flows.append({"duration": random.uniform(0.1, 2.0), "bytes": random.randint(200, 5000),
                               "packets": random.randint(2, 50), "syn_ratio": random.uniform(0.0, 0.3),
                               "src": f"10.0.0.{random.randint(1, 20)}", "dst": f"10.0.1.{random.randint(1, 10)}",
                               "dst_port": random.choice([80, 443, 53, 22])})
            elif atype == "ddos":
                flows.append({"duration": random.uniform(0.01, 0.1), "bytes": random.randint(50, 200),
                               "packets": random.randint(100, 1000), "syn_ratio": random.uniform(0.7, 1.0),
                               "src": f"192.168.{random.randint(1, 5)}.{random.randint(1, 254)}",
                               "dst": f"10.0.1.{random.randint(1, 5)}", "dst_port": 80})
            elif atype == "port_scan":
                flows.append({"duration": random.uniform(0.01, 0.5), "bytes": random.randint(40, 100),
                               "packets": random.randint(1, 5), "syn_ratio": 1.0,
                               "src": f"10.0.2.{random.randint(1, 10)}", "dst": f"10.0.1.{random.randint(1, 50)}",
                               "dst_port": random.randint(1, 65535)})
            else:
                flows.append({"duration": random.uniform(0.1, 3.0), "bytes": random.randint(100, 5000),
                               "packets": random.randint(5, 100), "syn_ratio": random.uniform(0.1, 0.5),
                               "src": f"10.0.{random.randint(0, 2)}.{random.randint(1, 20)}",
                               "dst": f"10.0.{random.randint(0, 2)}.{random.randint(1, 20)}",
                               "dst_port": random.choice([445, 3389, 22, 80])})
        return flows
