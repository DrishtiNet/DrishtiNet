"""
[INPUT]: A migrated workspace connection and the leased principal.
[OUTPUT]: The production DANIE runtime, flow projection, graph status, prediction status, scoped retention, and inbox review.
[POS]: Desktop integration for authorization-bound decisions, scoped evidence, and persistent incidents.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from .coordinator import DanieRuntime, DanieRuntimeError, DesktopNotificationAdapter
from .flows import FlowWindowProjection, project_committed_flow_window
from .intelligence import graph_status, prediction_status, retain_endpoint
from .review import commit_review, incident_detail, incident_page

__all__ = [
    "DanieRuntime",
    "DanieRuntimeError",
    "DesktopNotificationAdapter",
    "FlowWindowProjection",
    "commit_review",
    "graph_status",
    "incident_detail",
    "incident_page",
    "prediction_status",
    "project_committed_flow_window",
    "retain_endpoint",
]
