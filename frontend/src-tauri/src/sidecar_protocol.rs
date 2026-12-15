// [INPUT]: Uses OS randomness, child pipes and fixed bounded HTTP routes for the desktop and peer broker.
// [OUTPUT]: Verifies readiness and exchanges bounded authenticated frames for fixed operations and credential-bound writes.
// [POS]: Owns the sidecar supervisor's bootstrap and authenticated numeric IPv4 loopback transport.
// [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde_json::Value;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const MAX_ANNOUNCEMENT_BYTES: usize = 1024;
const MAX_HEALTH_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_DESKTOP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IMPORT_BYTES: u64 = 100 * 1024 * 1024;
const IMPORT_CHUNK_BYTES: usize = 16 * 1024;
const CANCELLATION_POLL: Duration = Duration::from_millis(100);
const MAX_TELEMETRY_BATCH_BYTES: usize = 64 * 1024;
const MAX_TELEMETRY_RESPONSE_BYTES: usize = 4 * 1024;
const MAX_TELEMETRY_HISTORY_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_DIAGNOSTICS_RESPONSE_BYTES: usize = 16 * 1024;
#[cfg(target_os = "macos")]
pub(crate) const MAX_LIVE_FLOW_COMMIT_BYTES: usize = 128 * 1024;
#[cfg(target_os = "macos")]
const MAX_LIVE_FLOW_CONTROL_BYTES: usize = 4 * 1024;
#[cfg(target_os = "macos")]
const MAX_LIVE_FLOW_HISTORY_RESPONSE_BYTES: usize = 2 * 1024 * 1024 + MAX_LIVE_FLOW_CONTROL_BYTES;
#[cfg(target_os = "macos")]
const MAX_ENDPOINT_PEER_LIST_RESPONSE_BYTES: usize = 64 * 1024;
#[cfg(target_os = "macos")]
const MAX_PEER_COUNTER_HISTORY_RESPONSE_BYTES: usize = 8 * 1024;
#[cfg(target_os = "macos")]
const MAX_PEER_FLOW_HISTORY_RESPONSE_BYTES: usize = 4 * MAX_LIVE_FLOW_COMMIT_BYTES + 16 * 1024;
#[cfg(target_os = "macos")]
const MAX_PEER_FLOW_GRAPH_RESPONSE_BYTES: usize = 512 * 1024;
#[cfg(target_os = "macos")]
const MAX_PEER_FLOW_TWIN_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const TOKEN_BYTES: usize = 32;
pub(crate) const STORAGE_PRESSURE: &str = "Local workspace storage is full";
pub(crate) const COUNTER_BACKPRESSURE: &str = "counter_admission_backpressure";
pub(crate) const PEER_CREDENTIAL_CHANGED: &str = "pairing_peer_credential_changed";

#[derive(Clone, Copy)]
pub(crate) enum DesktopOperation {
    Inventory,
    Graph,
    Forecast,
    Report,
    MonitorIdentity,
    IntelStatus,
    EvidenceGraph,
}

#[derive(Clone, Copy)]
pub(crate) enum IntelligencePost {
    #[cfg(target_os = "macos")]
    PredictionStatus,
    RollbackPack,
    Preview,
    Cancel,
    #[cfg(target_os = "macos")]
    SaveCapture,
    #[cfg(target_os = "macos")]
    CaptureHistory,
    #[cfg(target_os = "macos")]
    SaveAdvisoryReview,
    #[cfg(target_os = "macos")]
    OllamaModelProposal,
    #[cfg(target_os = "macos")]
    AdvisoryReviewHistory,
    #[cfg(target_os = "macos")]
    SaveTopologyCheckpoint,
    #[cfg(target_os = "macos")]
    ListTopologyCheckpoints,
    #[cfg(target_os = "macos")]
    ReadTopologyCheckpoint,
    #[cfg(target_os = "macos")]
    SaveDeviceObservation,
    #[cfg(target_os = "macos")]
    DeviceObservationHistory,
    #[cfg(target_os = "macos")]
    AnalyzeUrl,
    #[cfg(target_os = "macos")]
    AnalyzeConfiguration,
    #[cfg(target_os = "macos")]
    ReadAssetDetail,
    #[cfg(target_os = "macos")]
    ReviewAssetPackage,
    #[cfg(target_os = "macos")]
    AssetPackageObservations,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(crate) enum LiveFlowPost {
    Approve,
    Commit,
    Retire,
    History,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(crate) enum EndpointPeerPost {
    Register,
    Resolve,
    Revoke,
    Rotate,
    List,
    ReadMonitoring,
    FleetCoverage,
    PeerPermission,
    PeerCounters,
    DanieDeferredCounters,
    PeerCounterHistory,
    PeerFlow,
    PeerFlowHistory,
    PeerFlowGraph,
    PeerFlowTwin,
    ApproveReference,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(crate) enum IncidentRead {
    List,
    Detail,
    Notifications,
    Review,
    Model,
}

#[derive(Clone, Copy)]
enum ImportKind<'a> {
    Forecast,
    IntelPack,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    FlowCsvPreview(&'a dyn Fn() -> bool),
}

enum EngineRequest<'a> {
    Health,
    Desktop(DesktopOperation),
    Import {
        input: &'a mut dyn Read,
        length: u64,
        kind: ImportKind<'a>,
    },
    IntelCatalog(&'a str),
    IntelligencePost(IntelligencePost, &'a [u8]),
    #[cfg(target_os = "macos")]
    RollbackEvidence(&'a [u8]),
    #[cfg(target_os = "macos")]
    LiveFlowHistory(LiveFlowPost, &'a [u8]),
    #[cfg(target_os = "macos")]
    EndpointPeer(EndpointPeerPost, &'a [u8]),
    #[cfg(target_os = "macos")]
    Incident(IncidentRead, &'a [u8]),
    #[cfg(target_os = "macos")]
    MonitorPauseAudit(&'a [u8]),
    TelemetryBatch(&'a [u8]),
    TelemetryRecovery(u64),
    TelemetryHistory {
        limit: u32,
        after: Option<&'a str>,
    },
    WorkspaceDiagnostics,
}

pub(crate) struct EngineSession {
    generation: u64,
    token: String,
}

impl EngineSession {
    pub(crate) fn new(generation: u64) -> Result<Self, String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut bytes = [0; TOKEN_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| "sidecar session randomness is unavailable")?;
        let mut token = String::with_capacity(TOKEN_BYTES * 2);
        for byte in bytes {
            token.push(char::from(HEX[usize::from(byte >> 4)]));
            token.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(Self { generation, token })
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn write_bootstrap(&self, writer: &mut impl Write) -> Result<(), String> {
        let record = format!(
            "{{\"type\":\"drishtinet-bootstrap-v1\",\"generation\":{},\"token\":\"{}\"}}\n",
            self.generation, self.token,
        );
        writer
            .write_all(record.as_bytes())
            .and_then(|()| writer.flush())
            .map_err(|_| "sidecar bootstrap write failed".into())
    }
}

impl fmt::Debug for EngineSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EngineSession")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_announcement(
    line: &str,
    expected_pid: u32,
    expected_generation: u64,
) -> Result<u16, String> {
    if line.len() > MAX_ANNOUNCEMENT_BYTES {
        return Err("sidecar announcement exceeds the size limit".into());
    }
    let record = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if record.bytes().any(|byte| matches!(byte, b'\r' | b'\n')) {
        return Err("sidecar announcement must be a single line".into());
    }
    let record: Value =
        serde_json::from_str(record).map_err(|_| "sidecar announcement is invalid JSON")?;

    if record["type"].as_str() != Some("drishtinet-sidecar-v2") {
        return Err("sidecar announcement has an unexpected type".into());
    }
    if expected_pid == 0 || record["pid"].as_u64() != Some(u64::from(expected_pid)) {
        return Err("sidecar announcement does not match the child PID".into());
    }
    if record["generation"].as_u64() != Some(expected_generation) {
        return Err("sidecar announcement does not match the engine generation".into());
    }
    record["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "sidecar announcement has an invalid port".into())
}

#[derive(Clone, Copy)]
pub(crate) enum WorkspaceSchema {
    Primary,
    Recovery,
    #[cfg(target_os = "macos")]
    Paired(u32),
}

impl WorkspaceSchema {
    fn accepts(self, version: u64) -> bool {
        // Match backend/app/local_runtime/migrations.py and recovery_open.py.
        const CURRENT: u64 = 22;
        const RECOVERY: std::ops::RangeInclusive<u64> = 4..=CURRENT;
        match self {
            Self::Primary => version == CURRENT,
            Self::Recovery => RECOVERY.contains(&version),
            #[cfg(target_os = "macos")]
            Self::Paired(expected) => RECOVERY.contains(&version) && version == u64::from(expected),
        }
    }
}

pub(crate) fn probe_health(
    port: u16,
    session: &EngineSession,
    timeout: Duration,
    schema: WorkspaceSchema,
) -> Result<(), String> {
    let body = request_body(port, session, EngineRequest::Health, timeout)?;
    validate_health_body(&body, session.generation(), schema)
}

pub(crate) fn request_desktop(
    port: u16,
    session: &EngineSession,
    operation: DesktopOperation,
    timeout: Duration,
) -> Result<Value, String> {
    let body = request_body(port, session, EngineRequest::Desktop(operation), timeout)?;
    serde_json::from_slice(&body).map_err(|_| "sidecar desktop body is invalid JSON".into())
}

pub(crate) fn request_import(
    port: u16,
    session: &EngineSession,
    input: &mut impl Read,
    length: u64,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    if !(1..=MAX_IMPORT_BYTES).contains(&length) {
        return Err("sidecar import length is out of range".into());
    }
    let body = request_body(
        port,
        session,
        EngineRequest::Import {
            input,
            length,
            kind: ImportKind::Forecast,
        },
        timeout,
    )?;
    serde_json::from_slice(&body).map_err(|_| "sidecar import body is invalid JSON".into())
}

pub(crate) fn request_intel_import(
    port: u16,
    session: &EngineSession,
    input: &mut impl Read,
    length: u64,
) -> Result<Value, String> {
    if !(1..=16 * 1024 * 1024).contains(&length) {
        return Err("Advisory pack size is invalid".into());
    }
    let body = request_body(
        port,
        session,
        EngineRequest::Import {
            input,
            length,
            kind: ImportKind::IntelPack,
        },
        Duration::from_secs(20),
    )?;
    serde_json::from_slice(&body).map_err(|_| "Local engine response is invalid".into())
}

#[cfg(target_os = "macos")]
pub(crate) fn request_flow_csv_preview(
    port: u16,
    session: &EngineSession,
    input: &mut impl Read,
    length: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value, String> {
    let body = request_body(
        port,
        session,
        EngineRequest::Import {
            input,
            length,
            kind: ImportKind::FlowCsvPreview(cancelled),
        },
        Duration::from_secs(15),
    )?;
    serde_json::from_slice(&body).map_err(|_| "Local engine response is invalid".into())
}

pub(crate) fn request_intel_catalog(
    port: u16,
    session: &EngineSession,
    product: &str,
) -> Result<Value, String> {
    let product_part = |part: &str| {
        let is_id = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        part.bytes().next().is_some_and(is_id)
            && part
                .bytes()
                .all(|byte| is_id(byte) || matches!(byte, b'.' | b'_' | b'+' | b'-'))
    };
    if product.len() > 128
        || !product
            .split_once(':')
            .is_some_and(|(vendor, product)| product_part(vendor) && product_part(product))
    {
        return Err("Product identifier is invalid".into());
    }
    let body = request_body(
        port,
        session,
        EngineRequest::IntelCatalog(product),
        Duration::from_secs(6),
    )?;
    serde_json::from_slice(&body).map_err(|_| "Local engine response is invalid".into())
}

pub(crate) fn request_intelligence_post(
    port: u16,
    session: &EngineSession,
    operation: IntelligencePost,
    payload: &[u8],
) -> Result<Value, String> {
    request_intelligence_post_within(port, session, operation, payload, Duration::from_secs(6), None)
}

pub(crate) fn request_intelligence_post_within(
    port: u16,
    session: &EngineSession,
    operation: IntelligencePost,
    payload: &[u8],
    timeout: Duration,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<Value, String> {
    let request_limit = match operation {
        #[cfg(target_os = "macos")]
        IntelligencePost::AnalyzeUrl => 12 * 2048 + b"{\"url\":\"\"}".len(),
        #[cfg(target_os = "macos")]
        IntelligencePost::AnalyzeConfiguration => 4096,
        #[cfg(target_os = "macos")]
        IntelligencePost::OllamaModelProposal => 16 * 1024,
        #[cfg(target_os = "macos")]
        IntelligencePost::ReviewAssetPackage => 2048 + 4 * crate::intel_pack_files::MAX_PACKAGE_RANGE_BYTES.div_ceil(3),
        #[cfg(target_os = "macos")]
        IntelligencePost::SaveDeviceObservation => 24 * 1024,
        _ => 2048,
    };
    if payload.len() > request_limit {
        return Err("Local intelligence request exceeds the size limit".into());
    }
    let body = request_body_with_cancellation(
        port,
        session,
        EngineRequest::IntelligencePost(operation, payload),
        timeout,
        cancelled,
    )?;
    serde_json::from_slice(&body).map_err(|_| "Local engine response is invalid".into())
}

#[cfg(target_os = "macos")]
pub(crate) fn request_monitor_pause_audit(
    port: u16,
    session: &EngineSession,
    payload: &[u8],
    timeout: Duration,
) -> Result<Value, String> {
    if !(1..=1024).contains(&payload.len()) {
        return Err("sidecar pause audit request size is invalid".into());
    }
    let body = request_body(port, session, EngineRequest::MonitorPauseAudit(payload), timeout)?;
    serde_json::from_slice(&body).map_err(|_| "sidecar pause audit response is invalid".into())
}

pub(crate) fn request_telemetry_batch(
    port: u16,
    session: &EngineSession,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if payload.is_empty() || payload.len() > MAX_TELEMETRY_BATCH_BYTES {
        return Err("sidecar telemetry batch length is out of range".into());
    }
    request_body(
        port,
        session,
        EngineRequest::TelemetryBatch(payload),
        timeout,
    )
}

pub(crate) fn request_telemetry_recovery(
    port: u16,
    session: &EngineSession,
    recovery_id: u64,
    timeout: Duration,
) -> Result<Value, String> {
    let body = request_body(
        port,
        session,
        EngineRequest::TelemetryRecovery(recovery_id),
        timeout,
    )?;
    serde_json::from_slice(&body)
        .map_err(|_| "sidecar telemetry recovery body is invalid JSON".into())
}

pub(crate) fn request_telemetry_history(
    port: u16,
    session: &EngineSession,
    limit: u32,
    after: Option<&str>,
    timeout: Duration,
) -> Result<Value, String> {
    if !(1..=50).contains(&limit) {
        return Err("sidecar telemetry history limit is out of range".into());
    }
    if after.is_some_and(|cursor| {
        cursor.is_empty()
            || cursor.len() > 128
            || !cursor
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return Err("sidecar telemetry history cursor is invalid".into());
    }
    let body = request_body(
        port,
        session,
        EngineRequest::TelemetryHistory { limit, after },
        timeout,
    )?;
    serde_json::from_slice(&body)
        .map_err(|_| "sidecar telemetry history body is invalid JSON".into())
}

pub(crate) fn request_workspace_diagnostics(
    port: u16,
    session: &EngineSession,
    timeout: Duration,
) -> Result<Value, String> {
    let body = request_body(port, session, EngineRequest::WorkspaceDiagnostics, timeout)?;
    serde_json::from_slice(&body)
        .map_err(|_| "sidecar workspace diagnostics body is invalid JSON".into())
}

#[cfg(target_os = "macos")]
pub(crate) fn request_rollback_evidence(
    port: u16,
    session: &EngineSession,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    request_rollback_evidence_within(port, session, payload, Duration::from_secs(6), None)
}

#[cfg(target_os = "macos")]
pub(crate) fn request_rollback_evidence_within(
    port: u16,
    session: &EngineSession,
    payload: &[u8],
    timeout: Duration,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<Vec<u8>, String> {
    if !(1..=4096).contains(&payload.len()) {
        return Err("Rollback evidence request size is invalid".into());
    }
    request_body_with_cancellation(
        port,
        session,
        EngineRequest::RollbackEvidence(payload),
        timeout,
        cancelled,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn request_live_flow_post(
    port: u16,
    session: &EngineSession,
    operation: LiveFlowPost,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let request_limit = match operation {
        LiveFlowPost::Commit => MAX_LIVE_FLOW_COMMIT_BYTES,
        _ => MAX_LIVE_FLOW_CONTROL_BYTES,
    };
    if !(1..=request_limit).contains(&payload.len()) {
        return Err("sidecar live flow request size is invalid".into());
    }
    request_body(
        port,
        session,
        EngineRequest::LiveFlowHistory(operation, payload),
        timeout,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn request_endpoint_peer_post(
    port: u16,
    session: &EngineSession,
    operation: EndpointPeerPost,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let request_limit = match operation {
        EndpointPeerPost::Register => 8 * 1024,
        EndpointPeerPost::PeerPermission => crate::endpoint_telemetry::renewal::MAX_RENEWAL_MESSAGE,
        EndpointPeerPost::PeerCounters | EndpointPeerPost::DanieDeferredCounters | EndpointPeerPost::Rotate => 2048,
        EndpointPeerPost::PeerFlow => crate::endpoint_flow_wire::FLOW_MESSAGE_LIMIT,
        EndpointPeerPost::PeerFlowTwin => 2048,
        EndpointPeerPost::Resolve | EndpointPeerPost::Revoke | EndpointPeerPost::List
        | EndpointPeerPost::ReadMonitoring | EndpointPeerPost::FleetCoverage | EndpointPeerPost::ApproveReference
        | EndpointPeerPost::PeerCounterHistory | EndpointPeerPost::PeerFlowHistory | EndpointPeerPost::PeerFlowGraph => 256,
    };
    if !(1..=request_limit).contains(&payload.len()) {
        return Err("sidecar endpoint peer request size is invalid".into());
    }
    request_body(
        port,
        session,
        EngineRequest::EndpointPeer(operation, payload),
        timeout,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn request_incident_read(
    port: u16,
    session: &EngineSession,
    operation: IncidentRead,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    if !(1..=384).contains(&payload.len()) {
        return Err("invalid_incident_selector".into());
    }
    request_body(port, session, EngineRequest::Incident(operation, payload), timeout)
}

fn request_body(
    port: u16,
    session: &EngineSession,
    request: EngineRequest<'_>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    request_body_with_cancellation(port, session, request, timeout, None)
}

#[derive(Clone, Copy)]
struct Cancellation<'a> {
    requested: &'a dyn Fn() -> bool,
    code: &'static str,
}

fn request_body_with_cancellation(
    port: u16,
    session: &EngineSession,
    request: EngineRequest<'_>,
    timeout: Duration,
    advisory_cancelled: Option<&dyn Fn() -> bool>,
) -> Result<Vec<u8>, String> {
    let history_request_line;
    let intel_catalog_request_line;
    let (request_line, max_response_bytes, content_headers) = match &request {
        EngineRequest::Health => ("GET /health", MAX_HEALTH_RESPONSE_BYTES, String::new()),
        EngineRequest::Desktop(operation) => {
            let request_line = match operation {
                DesktopOperation::Inventory => "GET /desktop/v1/inventory",
                DesktopOperation::Graph => "GET /desktop/v1/graph",
                DesktopOperation::Forecast => "GET /desktop/v1/forecast/preview",
                DesktopOperation::Report => "GET /desktop/v1/report",
                DesktopOperation::MonitorIdentity => "GET /desktop/v1/monitor/identity",
                DesktopOperation::IntelStatus => "GET /desktop/v1/intel/status",
                DesktopOperation::EvidenceGraph => "GET /desktop/v1/evidence-graph",
            };
            (request_line, MAX_DESKTOP_RESPONSE_BYTES, String::new())
        }
        EngineRequest::Import { length, kind, .. } => {
            let (route, limit, media_type) = match kind {
                ImportKind::Forecast => ("POST /desktop/v1/forecast/import", MAX_DESKTOP_RESPONSE_BYTES, "text/csv"),
                ImportKind::IntelPack => ("POST /desktop/v1/intel/import", MAX_DESKTOP_RESPONSE_BYTES, "application/octet-stream"),
                ImportKind::FlowCsvPreview(_) => ("POST /desktop/v1/captures/preview-csv", 4096, "text/csv"),
            };
            (route, limit, format!("Content-Type: {media_type}\r\nContent-Length: {length}\r\n"))
        }
        EngineRequest::IntelCatalog(product) => {
            intel_catalog_request_line = format!("GET /desktop/v1/intel/catalog?product={}", product.replace('+', "%2B"));
            (intel_catalog_request_line.as_str(), MAX_DESKTOP_RESPONSE_BYTES, String::new())
        }
        EngineRequest::IntelligencePost(operation, payload) => {
            let path = match operation {
                #[cfg(target_os = "macos")]
                IntelligencePost::PredictionStatus => "POST /desktop/v1/danie/prediction",
                IntelligencePost::RollbackPack => "POST /desktop/v1/intel/rollback",
                IntelligencePost::Preview => "POST /desktop/v1/counterfactual/preview",
                IntelligencePost::Cancel => "POST /desktop/v1/counterfactual/cancel",
                #[cfg(target_os = "macos")]
                IntelligencePost::SaveCapture => "POST /desktop/v1/captures/save",
                #[cfg(target_os = "macos")]
                IntelligencePost::CaptureHistory => "POST /desktop/v1/captures/history",
                #[cfg(target_os = "macos")]
                IntelligencePost::SaveAdvisoryReview => "POST /desktop/v1/advisory/review",
                #[cfg(target_os = "macos")]
                IntelligencePost::OllamaModelProposal => "POST /desktop/v1/advisory/model-proposal",
                #[cfg(target_os = "macos")]
                IntelligencePost::AdvisoryReviewHistory => "POST /desktop/v1/advisory/history",
                #[cfg(target_os = "macos")]
                IntelligencePost::SaveTopologyCheckpoint => "POST /desktop/v1/topology-checkpoints/save",
                #[cfg(target_os = "macos")]
                IntelligencePost::ListTopologyCheckpoints => "POST /desktop/v1/topology-checkpoints/list",
                #[cfg(target_os = "macos")]
                IntelligencePost::ReadTopologyCheckpoint => "POST /desktop/v1/topology-checkpoints/read",
                #[cfg(target_os = "macos")]
                IntelligencePost::SaveDeviceObservation => "POST /desktop/v1/device-observations/save",
                #[cfg(target_os = "macos")]
                IntelligencePost::DeviceObservationHistory => "POST /desktop/v1/device-observations/history",
                #[cfg(target_os = "macos")]
                IntelligencePost::AnalyzeUrl => "POST /desktop/v1/analysis/url",
                #[cfg(target_os = "macos")]
                IntelligencePost::AnalyzeConfiguration => "POST /desktop/v1/analysis/configuration",
                #[cfg(target_os = "macos")]
                IntelligencePost::ReadAssetDetail => "POST /desktop/v1/evidence-graph/asset-detail",
                #[cfg(target_os = "macos")]
                IntelligencePost::ReviewAssetPackage => "POST /desktop/v1/evidence-graph/asset-package-review",
                #[cfg(target_os = "macos")]
                IntelligencePost::AssetPackageObservations => "POST /desktop/v1/asset-package-observations",
            };
            let response_limit = match operation {
                IntelligencePost::Preview => 2 * 1024 * 1024,
                #[cfg(target_os = "macos")]
                IntelligencePost::OllamaModelProposal => 16 * 1024,
                #[cfg(target_os = "macos")]
                IntelligencePost::ReadAssetDetail => 256 * 1024,
                #[cfg(target_os = "macos")]
                IntelligencePost::ReviewAssetPackage => 32 * 1024,
                #[cfg(target_os = "macos")]
                IntelligencePost::AssetPackageObservations => 128 * 1024,
                #[cfg(target_os = "macos")]
                IntelligencePost::CaptureHistory | IntelligencePost::AdvisoryReviewHistory => 64 * 1024,
                #[cfg(target_os = "macos")]
                IntelligencePost::ReadTopologyCheckpoint => 3 * 1024 * 1024 + 4096,
                #[cfg(target_os = "macos")]
                IntelligencePost::DeviceObservationHistory => 1024 * 1024,
                _ => MAX_DIAGNOSTICS_RESPONSE_BYTES,
            };
            (path, response_limit, format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()))
        }
        #[cfg(target_os = "macos")]
        EngineRequest::RollbackEvidence(payload) => (
            "POST /desktop/v1/rollback/evidence",
            4096,
            format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()),
        ),
        #[cfg(target_os = "macos")]
        EngineRequest::LiveFlowHistory(operation, payload) => {
            let path = match operation {
                LiveFlowPost::Approve => "POST /desktop/v1/live-flow-history/approve",
                LiveFlowPost::Commit => "POST /desktop/v1/live-flow-history/commit",
                LiveFlowPost::Retire => "POST /desktop/v1/live-flow-history/retire",
                LiveFlowPost::History => "POST /desktop/v1/live-flow-history/history",
            };
            let limit = match operation {
                LiveFlowPost::History => MAX_LIVE_FLOW_HISTORY_RESPONSE_BYTES,
                _ => MAX_LIVE_FLOW_CONTROL_BYTES,
            };
            (path, limit, format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()))
        }
        #[cfg(target_os = "macos")]
        EngineRequest::EndpointPeer(operation, payload) => {
            let path = match operation {
                EndpointPeerPost::Register => "POST /desktop/v1/endpoint-peers/register",
                EndpointPeerPost::Resolve => "POST /desktop/v1/endpoint-peers/resolve",
                EndpointPeerPost::Revoke => "POST /desktop/v1/endpoint-peers/revoke",
                EndpointPeerPost::Rotate => "POST /desktop/v1/endpoint-peers/rotation",
                EndpointPeerPost::List => "POST /desktop/v1/endpoint-peers/list",
                EndpointPeerPost::ReadMonitoring | EndpointPeerPost::FleetCoverage | EndpointPeerPost::PeerCounterHistory => "POST /desktop/v1/danie/monitoring",
                EndpointPeerPost::PeerPermission => "POST /desktop/v1/danie/peer-permission",
                EndpointPeerPost::PeerCounters => "POST /desktop/v1/danie/counters",
                EndpointPeerPost::DanieDeferredCounters => "POST /desktop/v1/danie/counters-deferred",
                EndpointPeerPost::PeerFlow => "POST /desktop/v1/danie/peer-flow",
                EndpointPeerPost::PeerFlowHistory => "POST /desktop/v1/danie/peer-flow",
                EndpointPeerPost::PeerFlowGraph | EndpointPeerPost::PeerFlowTwin => "POST /desktop/v1/danie/graph",
                EndpointPeerPost::ApproveReference => "POST /desktop/v1/danie/reference",
            };
            let limit = match operation {
                EndpointPeerPost::DanieDeferredCounters => 2048,
                EndpointPeerPost::List => MAX_ENDPOINT_PEER_LIST_RESPONSE_BYTES,
                EndpointPeerPost::FleetCoverage => 512 * 1024,
                EndpointPeerPost::PeerCounterHistory => MAX_PEER_COUNTER_HISTORY_RESPONSE_BYTES,
                EndpointPeerPost::PeerFlowHistory => MAX_PEER_FLOW_HISTORY_RESPONSE_BYTES,
                EndpointPeerPost::PeerFlowGraph => MAX_PEER_FLOW_GRAPH_RESPONSE_BYTES,
                EndpointPeerPost::PeerFlowTwin => MAX_PEER_FLOW_TWIN_RESPONSE_BYTES,
                _ => 4 * 1024,
            };
            (path, limit, format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()))
        }
        #[cfg(target_os = "macos")]
        EngineRequest::Incident(operation, payload) => {
            let (path, limit) = match operation {
                IncidentRead::List => ("POST /desktop/v1/danie/incidents", 64 * 1024),
                IncidentRead::Detail => ("POST /desktop/v1/danie/incident", 4096),
                IncidentRead::Notifications => ("POST /desktop/v1/danie/notifications", 4096),
                IncidentRead::Review => ("POST /desktop/v1/danie/review", 4096),
                IncidentRead::Model => ("POST /desktop/v1/danie/model", 4096),
            };
            (path, limit, format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()))
        }
        #[cfg(target_os = "macos")]
        EngineRequest::MonitorPauseAudit(payload) => (
            "POST /desktop/v1/monitor/pause-audit",
            4096,
            format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()),
        ),
        EngineRequest::TelemetryBatch(payload) => (
            "POST /desktop/v1/telemetry/batches",
            MAX_TELEMETRY_RESPONSE_BYTES,
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            ),
        ),
        EngineRequest::TelemetryRecovery(recovery_id) => (
            "POST /desktop/v1/telemetry/recover",
            MAX_TELEMETRY_RESPONSE_BYTES,
            format!("Content-Length: 0\r\nX-Drishti-Recovery: {recovery_id}\r\nX-Drishti-Maintenance: retention\r\n"),
        ),
        EngineRequest::TelemetryHistory { limit, after } => {
            let mut line = format!("GET /desktop/v1/telemetry/history?limit={limit}");
            if let Some(cursor) = after {
                line.push_str("&after=");
                line.push_str(cursor);
            }
            history_request_line = line;
            (
                history_request_line.as_str(),
                MAX_TELEMETRY_HISTORY_RESPONSE_BYTES,
                String::new(),
            )
        }
        EngineRequest::WorkspaceDiagnostics => (
            "GET /desktop/v1/diagnostics",
            MAX_DIAGNOSTICS_RESPONSE_BYTES,
            String::new(),
        ),
    };
    if port == 0 {
        return Err("sidecar request requires a nonzero port".into());
    }
    let reports_pressure = matches!(
        &request,
        EngineRequest::TelemetryBatch(_) | EngineRequest::TelemetryRecovery(_)
    );
    #[cfg(target_os = "macos")]
    let reports_pressure =
        reports_pressure || matches!(&request, EngineRequest::LiveFlowHistory(..));
    #[cfg(target_os = "macos")]
    let history_read = matches!(&request, EngineRequest::LiveFlowHistory(LiveFlowPost::History, _));
    #[cfg(not(target_os = "macos"))]
    let history_read = false;
    #[cfg(target_os = "macos")]
    let peer_counters = matches!(&request, EngineRequest::EndpointPeer(
        EndpointPeerPost::PeerCounters | EndpointPeerPost::DanieDeferredCounters, _
    ));
    #[cfg(not(target_os = "macos"))]
    let peer_counters = false;
    #[cfg(target_os = "macos")]
    let peer_revocation = matches!(&request, EngineRequest::EndpointPeer(EndpointPeerPost::Revoke, _));
    #[cfg(not(target_os = "macos"))]
    let peer_revocation = false;
    let intelligence_operation = match &request {
        EngineRequest::IntelligencePost(operation, _) => Some(*operation),
        _ => None,
    };
    let csv_cancelled = match &request {
        EngineRequest::Import {
            kind: ImportKind::FlowCsvPreview(cancelled),
            ..
        } => Some(*cancelled),
        _ => None,
    };
    let cancelled = csv_cancelled
        .map(|requested| Cancellation { requested, code: "csv_preview_cancelled" })
        .or_else(|| advisory_cancelled.map(|requested| Cancellation { requested, code: "cancelled" }));
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("sidecar request timeout is out of range")?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&address, io_window(deadline, cancelled)?)
        .map_err(|_| "sidecar connection failed")?;
    let headers = format!(
        "{request_line} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {}\r\nConnection: close\r\n{content_headers}\r\n",
        session.token, session.generation,
    );
    write_request_bytes(&mut stream, headers.as_bytes(), deadline, cancelled)?;
    #[cfg(target_os = "macos")]
    if let EngineRequest::RollbackEvidence(payload)
        | EngineRequest::LiveFlowHistory(_, payload)
        | EngineRequest::EndpointPeer(_, payload)
        | EngineRequest::MonitorPauseAudit(payload)
        | EngineRequest::Incident(_, payload) = &request
    {
        write_request_bytes(&mut stream, payload, deadline, cancelled)?;
    }
    if let EngineRequest::TelemetryBatch(payload) | EngineRequest::IntelligencePost(_, payload) =
        request
    {
        write_request_bytes(&mut stream, payload, deadline, cancelled)?;
    } else if let EngineRequest::Import { input, length, .. } = request {
        let mut buffer = [0; IMPORT_CHUNK_BYTES];
        let mut bytes_left = length;
        while bytes_left != 0 {
            io_window(deadline, cancelled)?;
            let chunk_size = bytes_left.min(IMPORT_CHUNK_BYTES as u64) as usize;
            let count = input.read(&mut buffer[..chunk_size]);
            remaining(deadline)?;
            let count = match count {
                Ok(0) => return Err("sidecar import ended before Content-Length".into()),
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err("sidecar import input read failed".into()),
            };
            write_request_bytes(&mut stream, &buffer[..count], deadline, cancelled)?;
            bytes_left -= count as u64;
        }
    }

    let mut response = Vec::new();
    let mut buffer = [0; 1024];
    let mut framing = None;
    loop {
        stream
            .set_read_timeout(Some(io_window(deadline, cancelled)?))
            .map_err(|_| "sidecar read timeout setup failed")?;
        let count = match stream.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if poll_elapsed(&error, cancelled) => continue,
            Err(_) => return Err("sidecar response read failed".into()),
        };
        if count == 0 {
            break;
        }
        if response.len() + count > max_response_bytes {
            return Err("sidecar response exceeds the size limit".into());
        }
        let header_scan_start = response.len().saturating_sub(3);
        response.extend_from_slice(&buffer[..count]);

        if framing.is_none() {
            if let Some(offset) = response[header_scan_start..]
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
            {
                let header_end = header_scan_start + offset;
                let body_start = header_end + 4;
                let content_length = parse_content_length(
                    &response[..header_end],
                    reports_pressure,
                    intelligence_operation,
                    csv_cancelled.is_some(),
                    history_read,
                    peer_counters,
                    peer_revocation,
                )?;
                let max_body_bytes = max_response_bytes - body_start;
                if content_length.is_some_and(|length| length > max_body_bytes) {
                    return Err("sidecar response exceeds the size limit".into());
                }
                framing = Some((body_start, content_length.map(|length| body_start + length)));
            }
        }
        if framing.is_some_and(|(_, end)| end.is_some_and(|end| response.len() >= end)) {
            break;
        }
    }

    if advisory_cancelled.is_some() {
        io_window(deadline, cancelled)?;
    } else {
        remaining(deadline)?;
    }
    let (body_start, body_end) = framing.ok_or("sidecar response has incomplete headers")?;
    if body_end.is_some_and(|end| response.len() != end) {
        return Err("sidecar body does not match Content-Length".into());
    }
    drop(response.drain(..body_start));
    Ok(response)
}

fn write_request_bytes(
    stream: &mut TcpStream,
    mut pending: &[u8],
    deadline: Instant,
    cancelled: Option<Cancellation<'_>>,
) -> Result<(), String> {
    while !pending.is_empty() {
        stream
            .set_write_timeout(Some(io_window(deadline, cancelled)?))
            .map_err(|_| "sidecar write timeout setup failed")?;
        let written = match stream.write(pending) {
            Ok(written) => written,
            Err(error) if poll_elapsed(&error, cancelled) => continue,
            Err(_) => return Err("sidecar request failed".into()),
        };
        if written == 0 {
            return Err("sidecar connection closed during request".into());
        }
        pending = &pending[written..];
    }
    Ok(())
}

fn io_window(deadline: Instant, cancelled: Option<Cancellation<'_>>) -> Result<Duration, String> {
    let time = remaining(deadline)?;
    match cancelled {
        Some(cancel) if (cancel.requested)() => Err(cancel.code.into()),
        Some(_) => Ok(time.min(CANCELLATION_POLL)),
        None => Ok(time),
    }
}

fn poll_elapsed(error: &std::io::Error, cancelled: Option<Cancellation<'_>>) -> bool {
    cancelled.is_some() && matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| "sidecar request timed out".into())
}

fn parse_content_length(
    headers: &[u8],
    reports_pressure: bool,
    intelligence_operation: Option<IntelligencePost>,
    flow_csv_preview: bool,
    live_flow_history_read: bool,
    peer_counters: bool,
    peer_revocation: bool,
) -> Result<Option<usize>, String> {
    let headers = std::str::from_utf8(headers).map_err(|_| "sidecar headers are invalid")?;
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    if status_line
        .bytes()
        .any(|byte| byte != b'\t' && byte.is_ascii_control())
    {
        return Err("sidecar status line is invalid".into());
    }
    let mut status = status_line.splitn(3, ' ');
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err("sidecar response requires HTTP 200".into());
    }
    let status = status.next();
    if peer_counters && status == Some("429") {
        return Err(COUNTER_BACKPRESSURE.into());
    }
    if peer_revocation && status == Some("412") {
        return Err(PEER_CREDENTIAL_CHANGED.into());
    }
    if live_flow_history_read && status == Some("501") {
        return Err("live_flow_history_unsupported".into());
    }
    if flow_csv_preview {
        match status {
            Some("400") => return Err("invalid_flow_csv".into()),
            Some("413") => return Err("file_too_large".into()),
            Some("429") => return Err("csv_preview_busy".into()),
            Some("503") => return Err("engine_unavailable".into()),
            Some("507") => return Err("csv_workspace_full".into()),
            _ => {}
        }
    }
    if reports_pressure && status == Some("507") {
        return Err(STORAGE_PRESSURE.into());
    }
    if matches!(intelligence_operation, Some(IntelligencePost::Preview)) {
        let error = match status {
            Some("404") => Some("target_unavailable"),
            Some("408") => Some("simulation_cancelled"),
            Some("409") => Some("stale_generation"),
            Some("412") => Some("stale_snapshot"),
            Some("429") => Some("simulation_busy"),
            Some("504") => Some("simulation_budget_exceeded"),
            _ => None,
        };
        if let Some(error) = error {
            return Err(error.into());
        }
    }
    #[cfg(target_os = "macos")]
    if matches!(
        intelligence_operation,
        Some(IntelligencePost::SaveAdvisoryReview)
    ) && status == Some("412")
    {
        return Err("stale_review".into());
    }
    #[cfg(target_os = "macos")]
    if let Some(error) = match (intelligence_operation, status) {
        (Some(IntelligencePost::OllamaModelProposal), Some("400" | "413")) => Some("invalid_advisory_input"),
        (Some(IntelligencePost::OllamaModelProposal), Some("403" | "404" | "409" | "503")) => Some("advisory_unavailable"),
        (Some(IntelligencePost::OllamaModelProposal), Some("412")) => Some("stale_snapshot"),
        (Some(IntelligencePost::OllamaModelProposal), Some("422")) => Some("invalid_output"),
        (Some(IntelligencePost::AnalyzeUrl | IntelligencePost::AnalyzeConfiguration), Some("400" | "413")) => Some("invalid_analysis_input"),
        (Some(IntelligencePost::ReadAssetDetail), Some("412")) => Some("stale_snapshot"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("400" | "413")) => Some("invalid_asset_package_review_request"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("403")) => Some("asset_package_review_workspace_unavailable"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("404")) => Some("asset_not_in_snapshot"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("412")) => Some("stale_snapshot"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("422")) => Some("invalid_or_unbound_package_ranges"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("429")) => Some("intel_pack_busy"),
        (Some(IntelligencePost::ReviewAssetPackage), Some("503")) => Some("asset_package_review_unavailable"),
        (Some(IntelligencePost::AssetPackageObservations), Some("400" | "413")) => Some("invalid_package_observation"),
        (Some(IntelligencePost::AssetPackageObservations), Some("403")) => Some("package_observation_reauthorization_required"),
        (Some(IntelligencePost::AssetPackageObservations), Some("404")) => Some("asset_not_in_snapshot"),
        (Some(IntelligencePost::AssetPackageObservations), Some("409")) => Some("stale_package_observation_approval"),
        (Some(IntelligencePost::AssetPackageObservations), Some("412")) => Some("stale_snapshot"),
        (Some(IntelligencePost::AssetPackageObservations), Some("429")) => Some("package_observation_pending_limit"),
        (Some(IntelligencePost::AssetPackageObservations), Some("507")) => Some("package_observation_limit"),
        (Some(IntelligencePost::SaveTopologyCheckpoint), Some("409")) => Some("checkpoint_limit"),
        (Some(IntelligencePost::SaveTopologyCheckpoint), Some("412")) => Some("stale_snapshot"),
        (Some(IntelligencePost::SaveDeviceObservation), Some("409")) => Some("observation_snapshot_conflict"),
        (Some(IntelligencePost::SaveDeviceObservation), Some("507")) => Some("observation_storage_full"),
        (Some(IntelligencePost::SaveDeviceObservation | IntelligencePost::DeviceObservationHistory), Some("501")) => {
            Some("observation_history_unsupported")
        }
        (Some(IntelligencePost::ReadTopologyCheckpoint), Some("404")) => {
            Some("checkpoint_not_found")
        }
        (
            Some(
                IntelligencePost::SaveTopologyCheckpoint
                | IntelligencePost::ListTopologyCheckpoints
                | IntelligencePost::ReadTopologyCheckpoint,
            ),
            Some("501"),
        ) => Some("checkpoint_unsupported"),
        _ => None,
    } {
        return Err(error.into());
    }
    if status != Some("200") {
        return Err("sidecar response requires HTTP 200".into());
    }
    let mut content_length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .filter(|(name, value)| {
                !name.is_empty()
                    && name.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
                    })
                    && !value
                        .bytes()
                        .any(|byte| byte != b'\t' && byte.is_ascii_control())
            })
            .ok_or("sidecar header is invalid")?;
        if name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err("sidecar response uses unsupported transfer encoding".into());
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            let value = value.trim_matches([' ', '\t']);
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err("sidecar Content-Length is invalid".into());
            }
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| "sidecar Content-Length is out of range")?,
            );
        }
    }
    Ok(content_length)
}

fn validate_health_body(body: &[u8], expected_generation: u64, schema: WorkspaceSchema) -> Result<(), String> {
    let health: Value =
        serde_json::from_slice(body).map_err(|_| "sidecar health body is invalid JSON")?;
    if health["generation"].as_u64() != Some(expected_generation) {
        return Err("sidecar health response does not match the engine generation".into());
    }
    if health["profile"].as_str() != Some("desktop-release")
        || health["egress"].as_str() != Some("offline")
    {
        return Err("sidecar health requires the offline desktop-release profile".into());
    }
    if health["ready"].as_bool() != Some(true)
        || health["capabilities"]["workspace"].as_bool() != Some(true)
    {
        return Err("sidecar workspace is not ready".into());
    }
    if !health["schema_version"].as_u64().is_some_and(|version| schema.accepts(version)) {
        return Err("sidecar workspace schema does not match launch mode".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::TcpListener;
    use std::thread;

    const GENERATION: u64 = 7;
    const ANNOUNCEMENT: &str =
        r#"{"type":"drishtinet-sidecar-v2","pid":42,"port":65535,"generation":7}"#;
    const READY_HEALTH: &str = r#"{"profile":"desktop-release","egress":"offline","ready":true,"capabilities":{"workspace":true},"schema_version":22,"generation":7}"#;

    #[test]
    fn bootstrap_writes_one_bounded_record_with_a_fresh_token() {
        let session = EngineSession::new(u64::MAX).unwrap();
        let next = EngineSession::new(u64::MAX).unwrap();
        assert_eq!(session.generation(), u64::MAX);
        assert!(session.token != next.token);
        assert!(!format!("{session:?}").contains(session.token.as_str()));

        let mut bytes = Vec::new();
        session.write_bootstrap(&mut bytes).unwrap();
        assert!(bytes.len() <= 256);
        let record = bytes.strip_suffix(b"\n").unwrap();
        assert!(!record.iter().any(|byte| matches!(*byte, b'\r' | b'\n')));
        let record: Value = serde_json::from_slice(record).unwrap();
        assert_eq!(record["type"].as_str(), Some("drishtinet-bootstrap-v1"));
        assert_eq!(record["generation"].as_u64(), Some(u64::MAX));
        let token = record["token"].as_str().unwrap();
        assert!(token == session.token.as_str());
        assert_eq!(token.len(), 64);
        assert!(token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    }

    #[test]
    fn bootstrap_error_does_not_echo_the_record() {
        struct EchoingWriter;

        impl Write for EchoingWriter {
            fn write(&mut self, record: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other(
                    String::from_utf8_lossy(record).into_owned(),
                ))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let session = EngineSession::new(GENERATION).unwrap();
        let result = session.write_bootstrap(&mut EchoingWriter);
        assert!(matches!(result, Err(message) if message == "sidecar bootstrap write failed"));
    }

    #[test]
    fn accepts_one_announcement_with_optional_line_ending() {
        for ending in ["", "\n", "\r\n"] {
            assert_eq!(
                parse_announcement(&format!("{ANNOUNCEMENT}{ending}"), 42, GENERATION),
                Ok(u16::MAX)
            );
        }
    }

    #[test]
    fn rejects_wrong_type_pid_generation_and_port() {
        assert!(parse_announcement(ANNOUNCEMENT, 43, GENERATION).is_err());
        assert!(parse_announcement(ANNOUNCEMENT, 42, GENERATION + 1).is_err());
        for announcement in [
            ANNOUNCEMENT.replace("-v2", "-v1"),
            ANNOUNCEMENT.replace(",\"generation\":7", ""),
            ANNOUNCEMENT.replace("\"generation\":7", "\"generation\":\"7\""),
        ] {
            assert!(parse_announcement(&announcement, 42, GENERATION).is_err());
        }
        for port in ["0", "65536", "-1", "1.0", "\"1\"", "null"] {
            let line = ANNOUNCEMENT.replace("65535", port);
            assert!(parse_announcement(&line, 42, GENERATION).is_err());
        }
    }

    #[test]
    fn rejects_oversized_multiline_and_concatenated_announcements() {
        let padding = " ".repeat(MAX_ANNOUNCEMENT_BYTES);
        for line in [
            format!("{ANNOUNCEMENT}{padding}"),
            format!("{ANNOUNCEMENT}\n{ANNOUNCEMENT}"),
            format!("{ANNOUNCEMENT}{ANNOUNCEMENT}"),
            ANNOUNCEMENT.replace(",\"pid\"", ",\n\"pid\""),
            ANNOUNCEMENT.replace(":65535", ":"),
        ] {
            assert!(parse_announcement(&line, 42, GENERATION).is_err());
        }
    }

    #[test]
    fn health_probe_sends_the_session_to_the_fixed_loopback_route() {
        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let timeout = Duration::from_secs(2);
        let expected = format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\n\r\n",
            session.token,
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert!(request.as_slice() == expected.as_bytes());
            stream.set_write_timeout(Some(timeout)).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{READY_HEALTH}",
                READY_HEALTH.len(),
            )
            .unwrap();
        });
        assert_eq!(probe_health(port, &session, timeout, WorkspaceSchema::Primary), Ok(()));
        server.join().unwrap();
    }

    #[test]
    fn health_requires_each_workspace_readiness_field_and_matching_generation() {
        assert_eq!(
            validate_health_body(READY_HEALTH.as_bytes(), GENERATION, WorkspaceSchema::Primary),
            Ok(())
        );
        let health: Value = serde_json::from_str(READY_HEALTH).unwrap();
        for (field, wrong_value) in [
            ("profile", json!("development")),
            ("egress", json!("online")),
            ("ready", json!(false)),
            ("capabilities", json!({"workspace": false})),
            ("schema_version", json!(1)),
            ("generation", json!(GENERATION + 1)),
            ("generation", json!("7")),
            ("generation", Value::Null),
        ] {
            let mut invalid = health.clone();
            invalid[field] = wrong_value;
            assert!(validate_health_body(invalid.to_string().as_bytes(), GENERATION, WorkspaceSchema::Primary).is_err());
        }
    }

    #[test]
    fn health_recovery_accepts_supported_copies_and_paired_requires_exact_schema() {
        let mut health: Value = serde_json::from_str(READY_HEALTH).unwrap();
        for version in [3, 4, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23] {
            health["schema_version"] = json!(version);
            let body = health.to_string();
            assert_eq!(validate_health_body(body.as_bytes(), GENERATION, WorkspaceSchema::Recovery).is_ok(), (4..=22).contains(&version));
            assert_eq!(validate_health_body(body.as_bytes(), GENERATION, WorkspaceSchema::Primary).is_ok(), version == 22);
            #[cfg(target_os = "macos")]
            assert_eq!(validate_health_body(body.as_bytes(), GENERATION, WorkspaceSchema::Paired(9)).is_ok(), version == 9);
        }
    }

    #[test]
    fn desktop_reads_use_only_fixed_get_routes_with_generation_authentication() {
        let session = EngineSession::new(GENERATION).unwrap();
        let timeout = Duration::from_secs(2);
        for (operation, path) in [
            (DesktopOperation::Inventory, "/desktop/v1/inventory"),
            (DesktopOperation::Graph, "/desktop/v1/graph"),
            (DesktopOperation::Forecast, "/desktop/v1/forecast/preview"),
            (DesktopOperation::Report, "/desktop/v1/report"),
            (
                DesktopOperation::MonitorIdentity,
                "/desktop/v1/monitor/identity",
            ),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let expected = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\n\r\n",
                session.token,
            );
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(timeout)).unwrap();
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).unwrap();
                assert!(request.as_slice() == expected.as_bytes());
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .unwrap();
            });
            assert_eq!(
                request_desktop(port, &session, operation, timeout),
                Ok(json!({}))
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn import_streams_only_the_declared_body_to_the_fixed_authenticated_route() {
        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let timeout = Duration::from_secs(2);
        let length = IMPORT_CHUNK_BYTES + 9;
        let expected = format!(
            "POST /desktop/v1/forecast/import HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: text/csv\r\nContent-Length: {length}\r\n\r\n",
            session.token,
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            let mut headers = vec![0; expected.len()];
            stream.read_exact(&mut headers).unwrap();
            assert!(headers.as_slice() == expected.as_bytes());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            assert!(body.iter().all(|byte| *byte == b'a'));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });
        let mut input = std::io::Cursor::new(vec![b'a'; length + 1]);
        assert_eq!(
            request_import(port, &session, &mut input, length as u64, timeout),
            Ok(json!({}))
        );
        assert_eq!(input.position(), length as u64);
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn offline_analysis_submits_only_the_fixed_routes_and_bounded_json() {
        let session = EngineSession::new(GENERATION).unwrap();
        for (operation, route, body, limit) in [
            (IntelligencePost::AnalyzeUrl, "url", r#"{"url":"https://fixture.invalid"}"#, 24586),
            (IntelligencePost::AnalyzeConfiguration, "configuration", r#"{"version":1}"#, 4096),
        ] {
            let error = request_intelligence_post(0, &session, operation, &vec![b' '; limit + 1]);
            assert_eq!(error, Err("Local intelligence request exceeds the size limit".into()));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let expected = format!(
                "POST /desktop/v1/analysis/{route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                session.token, body.len(),
            );
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut wire = vec![0; expected.len()];
                stream.read_exact(&mut wire).unwrap();
                assert!(wire == expected.as_bytes());
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").unwrap();
            });
            assert_eq!(request_intelligence_post(port, &session, operation, body.as_bytes()), Err("invalid_analysis_input".into()));
            server.join().unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn incident_reads_send_the_selector_to_the_fixed_authenticated_route() {
        let session = EngineSession::new(GENERATION).unwrap();
        let timeout = Duration::from_secs(2);
        for (operation, route, selector) in [
            (IncidentRead::List, "incidents", json!({"limit": 1, "before": null})),
            (IncidentRead::Detail, "incident", json!({"incident_id": "92d85051-c7cf-55f9-92ec-8f08a88d63fb"})),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let body = selector.to_string();
            let expected = format!(
                "POST /desktop/v1/danie/{route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                session.token, body.len(),
            );
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(timeout)).unwrap();
                let mut frame = vec![0; expected.len()];
                socket.read_exact(&mut frame).unwrap();
                assert!(frame == expected.as_bytes());
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
            });
            let reply = request_incident_read(port, &session, operation, body.as_bytes(), timeout).unwrap();
            assert_eq!(reply.as_slice(), b"{}");
            server.join().unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn served_profile_reads_the_fixed_authenticated_prediction_route() {
        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = format!(
            "POST /desktop/v1/danie/prediction HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
            session.token,
        );
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut wire = vec![0; expected.len()];
            socket.read_exact(&mut wire).unwrap();
            assert!(wire == expected.as_bytes());
            let body = r#"{"schema":"danie-prediction-status-v1"}"#;
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        });
        let result = request_intelligence_post(port, &session, IntelligencePost::PredictionStatus, b"{}").unwrap();
        assert_eq!(result["schema"], "danie-prediction-status-v1");
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn selected_peer_monitoring_sends_only_its_id_over_the_authenticated_read() {
        let session = EngineSession::new(GENERATION).unwrap();
        let peer = "e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc";
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = json!({ "endpoint_id": peer }).to_string();
        let frame = format!(
            "POST /desktop/v1/danie/monitoring HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            session.token, body.len(),
        );
        let timeout = Duration::from_secs(2);
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(timeout)).unwrap();
            let mut wire = vec![0; frame.len()];
            socket.read_exact(&mut wire).unwrap();
            assert!(wire == frame.as_bytes());
            let reply = json!({
                "endpoint_id": peer, "runtime_generation": GENERATION, "grant_recorded": false,
                "state": "enrolled_not_authorized", "host_authorized": false, "endpoint_authorized": false,
                "os_permission": "unknown", "source_state": "unknown", "interval_state": "empty", "first_interval": null
            }).to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}", reply.len()).unwrap();
        });
        let view = crate::danie_peer_status::read(port, &session, peer, None, timeout).unwrap();
        assert_eq!(serde_json::to_value(view).unwrap()["interval_state"], "empty");
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_host_approval_is_bound_to_the_reviewed_credential() {
        let session = EngineSession::new(GENERATION).unwrap();
        let peer = "e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc";
        let fingerprint = "a".repeat(64);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let request = json!({ "operation": "approve_host", "endpoint_id": peer, "fingerprint": fingerprint }).to_string();
        let expected = format!(
            "POST /desktop/v1/danie/monitoring HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}",
            session.token, request.len(),
        );
        let timeout = Duration::from_secs(2);
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(timeout)).unwrap();
            let mut wire = vec![0; expected.len()];
            socket.read_exact(&mut wire).unwrap();
            assert_eq!(wire, expected.as_bytes());
            let reply = json!({
                "endpoint_id": peer, "runtime_generation": GENERATION, "grant_recorded": true,
                "state": "authorization_pending", "host_authorized": true, "endpoint_authorized": false,
                "os_permission": "unknown", "source_state": "unknown", "interval_state": "empty", "first_interval": null
            }).to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}", reply.len()).unwrap();
        });
        let result = crate::danie_peer_status::approve_host(port, &session, peer, &fingerprint, timeout).unwrap();
        let view = serde_json::to_value(result).unwrap();
        assert_eq!(view["state"], "authorization_pending");
        assert_eq!(view["endpoint_authorized"], false);
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn endpoint_peer_list_uses_an_authenticated_route_with_a_larger_bounded_response() {
        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let timeout = Duration::from_secs(2);
        let expected = format!(
            "POST /desktop/v1/endpoint-peers/list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
            session.token,
        );
        let server = thread::spawn(move || {
            for length in [48 * 1024, MAX_ENDPOINT_PEER_LIST_RESPONSE_BYTES] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(timeout)).unwrap();
                let mut wire = vec![0; expected.len()];
                stream.read_exact(&mut wire).unwrap();
                assert!(wire == expected.as_bytes());
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n").unwrap();
                if length < MAX_ENDPOINT_PEER_LIST_RESPONSE_BYTES {
                    stream.write_all(&vec![b' '; length]).unwrap();
                }
            }
        });
        let send = || request_endpoint_peer_post(port, &session, EndpointPeerPost::List, b"{}", timeout);
        assert_eq!(send().unwrap().len(), 48 * 1024);
        assert_eq!(send().unwrap_err(), "sidecar response exceeds the size limit");
        server.join().unwrap();
    }

    #[test]
    fn revocation_precondition_has_a_scoped_transport_result() {
        let read_length = |headers: &[u8], revocation| {
            parse_content_length(headers, false, None, false, false, false, revocation)
        };
        let changed = b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0";
        let stale = b"HTTP/1.1 409 Conflict\r\nContent-Length: 0";
        let committed = b"HTTP/1.1 200 OK\r\nContent-Length: 1";
        assert_eq!(read_length(changed, true), Err(PEER_CREDENTIAL_CHANGED.into()));
        assert_eq!(read_length(changed, false), Err("sidecar response requires HTTP 200".into()));
        assert_eq!(read_length(stale, true), Err("sidecar response requires HTTP 200".into()));
        assert_eq!(read_length(committed, true), Ok(Some(1)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn peer_counter_backpressure_is_transient_only_on_the_authenticated_counter_route() {
        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let timeout = Duration::from_secs(2);
        let requests = [
            (EndpointPeerPost::PeerCounters, "counters", "429 Too Many Requests", COUNTER_BACKPRESSURE),
            (EndpointPeerPost::DanieDeferredCounters, "counters-deferred", "429 Too Many Requests", COUNTER_BACKPRESSURE),
            (EndpointPeerPost::PeerCounters, "counters", "403 Forbidden", "sidecar response requires HTTP 200"),
            (EndpointPeerPost::PeerFlow, "peer-flow", "429 Too Many Requests", "sidecar response requires HTTP 200"),
        ];
        let server = thread::spawn({
            let token = session.token.clone();
            move || {
                for (_, path, status, _) in requests {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket.set_read_timeout(Some(timeout)).unwrap();
                    let expected = format!(
                        "POST /desktop/v1/danie/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
                    );
                    let mut wire = vec![0; expected.len()];
                    socket.read_exact(&mut wire).unwrap();
                    assert_eq!(wire, expected.as_bytes());
                    write!(socket, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
                }
            }
        });
        for (operation, _, _, error) in requests {
            let result = request_endpoint_peer_post(port, &session, operation, b"{}", timeout);
            assert_eq!(result.unwrap_err(), error);
        }
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn asset_package_review_uses_a_fixed_authenticated_route_and_bounded_failures() {
        let session = EngineSession::new(GENERATION).unwrap();
        let operation = IntelligencePost::ReviewAssetPackage;
        let max = 2048 + 4 * crate::intel_pack_files::MAX_PACKAGE_RANGE_BYTES.div_ceil(3);
        assert_eq!(max, 1_400_152);
        assert_eq!(request_intelligence_post(0, &session, operation, &vec![0; max + 1]),
                   Err("Local intelligence request exceeds the size limit".into()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = format!(
            "POST /desktop/v1/evidence-graph/asset-package-review HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
            session.token,
        );
        let errors = [
            ("412 Precondition Failed", "stale_snapshot"),
            ("422 Unprocessable Entity", "invalid_or_unbound_package_ranges"),
            ("429 Too Many Requests", "intel_pack_busy"),
        ];
        let server = thread::spawn(move || {
            for (status, _) in errors {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut wire = vec![0; expected.len()];
                stream.read_exact(&mut wire).unwrap();
                assert_eq!(wire, expected.as_bytes());
                write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        for (_, error) in errors {
            assert_eq!(request_intelligence_post(port, &session, operation, b"{}"), Err(error.into()));
        }
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn advisory_cancellation_closes_stalled_private_prepare_validate_and_scope() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};

        for (path, body, advisory) in [
            ("/desktop/v1/advisory/model-proposal", r#"{"operation":"prepare"}"#, true),
            ("/desktop/v1/advisory/model-proposal", r#"{"operation":"validate"}"#, true),
            ("/desktop/v1/rollback/evidence", r#"{"version":2}"#, false),
        ] {
            let session = EngineSession::new(GENERATION).unwrap();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let expected = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                session.token, body.len(),
            );
            let cancelled = Arc::new(AtomicBool::new(false));
            let signal = Arc::clone(&cancelled);
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut request = vec![0; expected.len()];
                socket.read_exact(&mut request).unwrap();
                assert_eq!(request, expected.as_bytes());
                // Neither HTTP headers nor a body are sent. The client must stop polling the socket.
                signal.store(true, Ordering::Release);
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            });
            let timeout = Duration::from_secs(6);
            let cancellation = || cancelled.load(Ordering::Acquire);
            let result = if advisory {
                request_intelligence_post_within(
                    port, &session, IntelligencePost::OllamaModelProposal, body.as_bytes(), timeout, Some(&cancellation),
                ).map(|_| ())
            } else {
                request_rollback_evidence_within(port, &session, body.as_bytes(), timeout, Some(&cancellation)).map(|_| ())
            };
            assert_eq!(result, Err("cancelled".into()));
            server.join().unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn model_advisory_uses_a_bounded_authenticated_read_route() {
        let session = EngineSession::new(GENERATION).unwrap();
        let operation = IntelligencePost::OllamaModelProposal;
        assert_eq!(
            request_intelligence_post(0, &session, operation, &vec![0; 16 * 1024 + 1]),
            Err("Local intelligence request exceeds the size limit".into()),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = format!(
            "POST /desktop/v1/advisory/model-proposal HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
            session.token,
        );
        let errors = [
            ("403 Forbidden", "advisory_unavailable"),
            ("412 Precondition Failed", "stale_snapshot"),
            ("422 Unprocessable Entity", "invalid_output"),
        ];
        let server = thread::spawn(move || {
            for (status, _) in errors {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut frame = vec![0; expected.len()];
                stream.read_exact(&mut frame).unwrap();
                assert!(frame == expected.as_bytes(), "unexpected advisory route frame");
                write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        for (_, error) in errors {
            assert_eq!(request_intelligence_post(port, &session, operation, b"{}"), Err(error.into()));
        }
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn twin_request_limit_accepts_long_checkpoint_assets_without_expanding_graph_requests() {
        let session = EngineSession::new(GENERATION).unwrap();
        let timeout = Duration::from_secs(2);
        let send = |operation, length| request_endpoint_peer_post(0, &session, operation, &vec![b' '; length], timeout);
        assert_eq!(send(EndpointPeerPost::PeerFlowTwin, 2048), Err("sidecar request requires a nonzero port".into()));
        assert_eq!(
            send(EndpointPeerPost::PeerFlowTwin, 2049),
            Err("sidecar endpoint peer request size is invalid".into()),
        );
        assert_eq!(send(EndpointPeerPost::PeerFlowGraph, 256), Err("sidecar request requires a nonzero port".into()));
        assert_eq!(
            send(EndpointPeerPost::PeerFlowGraph, 257),
            Err("sidecar endpoint peer request size is invalid".into()),
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn authenticated_peer_flow_read_limits_do_not_expand_control_replies() {
        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let timeout = Duration::from_secs(2);
        let server = thread::spawn({
            let token = session.token.clone();
            move || {
                for (path, cap) in [("peer-flow", MAX_PEER_FLOW_HISTORY_RESPONSE_BYTES),
                    ("graph", MAX_PEER_FLOW_GRAPH_RESPONSE_BYTES), ("graph", MAX_PEER_FLOW_TWIN_RESPONSE_BYTES),
                    ("peer-flow", 4 * 1024)] {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket.set_read_timeout(Some(timeout)).unwrap();
                    let expected = format!(
                        "POST /desktop/v1/danie/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
                    );
                    let mut wire = vec![0; expected.len()];
                    socket.read_exact(&mut wire).unwrap();
                    assert_eq!(wire, expected.as_bytes());
                    let length = if cap == 4 * 1024 { cap } else { cap - 1024 };
                    write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n").unwrap();
                    if length < cap { socket.write_all(&vec![b' '; length]).unwrap(); }
                }
            }
        });
        let send = |operation| request_endpoint_peer_post(port, &session, operation, b"{}", timeout);
        assert_eq!(send(EndpointPeerPost::PeerFlowHistory).unwrap().len(), MAX_PEER_FLOW_HISTORY_RESPONSE_BYTES - 1024);
        assert_eq!(send(EndpointPeerPost::PeerFlowGraph).unwrap().len(), MAX_PEER_FLOW_GRAPH_RESPONSE_BYTES - 1024);
        assert_eq!(send(EndpointPeerPost::PeerFlowTwin).unwrap().len(), MAX_PEER_FLOW_TWIN_RESPONSE_BYTES - 1024);
        assert_eq!(send(EndpointPeerPost::PeerFlow).unwrap_err(), "sidecar response exceeds the size limit");
        server.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_flow_posts_use_fixed_authenticated_routes_and_operation_limits() {
        let session = EngineSession::new(GENERATION).unwrap();
        let timeout = Duration::from_secs(3);
        for (operation, route, request_limit, response_limit) in [
            (LiveFlowPost::Approve, "approve", 4096, 4096),
            (LiveFlowPost::Commit, "commit", 128 * 1024, 4096),
            (LiveFlowPost::Retire, "retire", 4096, 4096),
            (LiveFlowPost::History, "history", 4096, 2 * 1024 * 1024 + 4096),
        ] {
            let mut payload = vec![b' '; request_limit + 1];
            payload[..2].copy_from_slice(b"{}");
            assert_eq!(
                request_live_flow_post(0, &session, operation, &payload, timeout),
                Err("sidecar live flow request size is invalid".into()),
            );
            payload.pop();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut expected = format!(
                "POST /desktop/v1/live-flow-history/{route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {request_limit}\r\n\r\n",
                session.token,
            ).into_bytes();
            expected.extend_from_slice(&payload);
            let body_len = response_limit - b"HTTP/1.1 200 OK\r\nContent-Length: 0000000\r\n\r\n".len();
            let server = thread::spawn(move || {
                for extra_bytes in 0..=1 {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream.set_read_timeout(Some(timeout)).unwrap();
                    let mut received = vec![0; expected.len()];
                    stream.read_exact(&mut received).unwrap();
                    assert!(received == expected);
                    let length = body_len + extra_bytes;
                    let headers = format!("HTTP/1.1 200 OK\r\nContent-Length: {length:07}\r\n\r\n");
                    stream.write_all(headers.as_bytes()).unwrap();
                    if extra_bytes == 0 {
                        let mut body = vec![b' '; body_len];
                        body[..2].copy_from_slice(b"{}");
                        stream.write_all(&body).unwrap();
                    }
                }
            });
            let response = request_live_flow_post(port, &session, operation, &payload, timeout).unwrap();
            assert_eq!(response.len(), body_len);
            assert_eq!(&response[..2], b"{}");
            assert_eq!(
                request_live_flow_post(port, &session, operation, &payload, timeout),
                Err("sidecar response exceeds the size limit".into()),
            );
            server.join().unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn csv_preview_cancellation_closes_the_fixed_authenticated_request() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let session = EngineSession::new(GENERATION).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = format!(
            "POST /desktop/v1/captures/preview-csv HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: text/csv\r\nContent-Length: 3\r\n\r\nabc",
            session.token,
        );
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&cancelled);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert!(request.as_slice() == expected.as_bytes());
            signal.store(true, Ordering::Release);
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        });
        let mut input = b"abcd".as_slice();
        assert_eq!(
            request_flow_csv_preview(port, &session, &mut input, 3, &|| cancelled
                .load(Ordering::Acquire)),
            Err("csv_preview_cancelled".into()),
        );
        assert_eq!(input, b"d");
        server.join().unwrap();
    }
}
