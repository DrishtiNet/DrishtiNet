"""
[INPUT]: Disposable SQLite connections, committed counter and flow fixtures, and a writer-lease token.
[OUTPUT]: The danie-evidence-v1 projection, detector decisions, worker, and redacted history reads.
[POS]: Package entry for the evidence projection. Workspace revision 12 applies the same tables. Disposable apply_danie_tables does not set user_version.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from .decisions import (
    ModelBundle,
    activate_model,
    active_model_digest,
    approve_policy,
    commit_detection,
    commit_observation,
    detector_high_water,
    enroll_endpoint,
    publish_model_bundle,
    read_decision,
    record_source_loss,
    revoke_policy,
    set_storage_quota,
)
from .mapping import (
    CounterIntervalFixture,
    FlowWindowFixture,
    GatewayObservationFixture,
    ImportedCaptureFixture,
    map_counter_interval,
    map_flow_window,
    project_counter_intervals,
    project_flow_windows,
    project_gateway_observations,
    project_imported_captures,
    project_source,
    read_evidence,
)
from .retention import apply_retention, delete_scoped, export_redacted, read_derived_features
from .schema import (
    PROPOSED_SCHEMA_VERSION,
    SCHEMA_ID,
    DanieEvidenceError,
    WriterLease,
    apply_danie_tables,
    open_writer_lease,
    retire_writer_lease,
)
from .worker import DecisionWorker

__all__ = [
    "PROPOSED_SCHEMA_VERSION",
    "SCHEMA_ID",
    "CounterIntervalFixture",
    "DanieEvidenceError",
    "DecisionWorker",
    "FlowWindowFixture",
    "GatewayObservationFixture",
    "ImportedCaptureFixture",
    "ModelBundle",
    "WriterLease",
    "activate_model",
    "active_model_digest",
    "apply_danie_tables",
    "apply_retention",
    "approve_policy",
    "commit_detection",
    "commit_observation",
    "delete_scoped",
    "detector_high_water",
    "enroll_endpoint",
    "export_redacted",
    "map_counter_interval",
    "map_flow_window",
    "open_writer_lease",
    "project_counter_intervals",
    "project_flow_windows",
    "project_gateway_observations",
    "project_imported_captures",
    "project_source",
    "publish_model_bundle",
    "read_decision",
    "read_derived_features",
    "read_evidence",
    "record_source_loss",
    "retire_writer_lease",
    "revoke_policy",
    "set_storage_quota",
]
