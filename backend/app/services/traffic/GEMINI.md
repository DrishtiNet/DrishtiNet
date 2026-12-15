# app/services/traffic/
> L2 | Parent: [Project map](../../../../GEMINI.md)

Member list
capture_adapter.py: Gates legacy Scapy capture, backend detection, and passive socket observation. A separate active-scan grant controls reachability checks.
packet_inspector.py: Deep packet inspection (DPI) evaluating protocol headers (TCP, UDP, ICMP, DNS, HTTP, TLS) for MITRE attack patterns and forensic verdicts.
flow_aggregator.py: Stateful 27-dimensional network flow metric aggregator with exponential moving averages and destination tracking.
time_window.py: Sliding temporal window engine aggregating sequential flow features for temporal models.
session_manager.py: Gates tracking start and telemetry processing. Serves historical counters without collection when monitoring is disabled.
detection_engine.py: Rule-based heuristics and behavioral baseline anomaly scoring for live packet sequences.
feature_extractor.py: Converts session flow metrics into normalized canonical feature vectors.
fleet_coordinator.py: Gates new fleet tracking sessions and reads cached status for paired devices.
fleet_graph.py: Dynamic communication network graph tracking lateral movement across fleet endpoints.
graph_engine.py: Dynamic network topology graph engine for localized device communication mapping.

[PROTOCOL]: Update this header on change, then check AGENTS.md
