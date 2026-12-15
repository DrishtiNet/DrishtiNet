//! [INPUT]: Uses native launcher inputs, authenticated broker transport, and the reviewed native flow scope. Uses `windows::child` on Windows x64.
//! [OUTPUT]: Provides a verified engine generation with bounded desktop operations, native pause audit, renderer drain deadlines, and macOS child reaping.
//! [POS]: Owns the packaged engine from spawn through shutdown. Renderer retirement leaves the native telemetry transport available for final delivery.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
#[cfg(target_os = "macos")]
use std::{collections::BTreeSet, net::IpAddr};
use std::path::Path;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, RecvTimeoutError},
    Arc, Condvar, Mutex, MutexGuard, PoisonError,
};
use std::thread;
use std::time::{Duration, Instant};

use crate::sidecar_protocol::{
    parse_announcement, probe_health, request_desktop, request_import, request_intel_catalog,
    request_intel_import, request_intelligence_post, request_telemetry_batch,
    request_telemetry_history, request_telemetry_recovery, request_workspace_diagnostics,
    DesktopOperation, EngineSession, IntelligencePost, WorkspaceSchema,
};
#[cfg(target_os = "macos")]
use crate::{
    live_flow_delivery::{self, LiveFlowBatch},
    live_flow_window::LiveFlowScope,
};
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
use crate::windows::child::WindowsChild as Child;

const ANNOUNCEMENT_TIMEOUT: Duration = Duration::from_secs(15);
const READINESS_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(target_os = "macos")]
const PAIRED_STARTUP_TIMEOUT: Duration = Duration::from_secs(45);
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_ANNOUNCEMENT_BYTES: u64 = 4096;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_os = "macos")]
const LIVE_FLOW_CONTROL_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(target_os = "macos")]
const LIVE_FLOW_COMMIT_TIMEOUT: Duration = Duration::from_millis(200);
#[cfg(target_os = "macos")]
const PAIRING_REGISTRY_TIMEOUT: Duration = Duration::from_secs(3);

#[cfg(target_os = "macos")]
pub(crate) struct PairedStartup<'a> {
    pub(crate) ticket: &'a crate::recovery_selection::PairedActivationTicket,
    pub(crate) trial: bool,
    pub(crate) key: &'a [u8; 32],
}

#[cfg(target_os = "macos")]
impl PairedStartup<'_> {
    fn write(&self, output: &mut impl io::Write) -> Result<(), String> {
        let frame = serde_json::to_vec(&serde_json::json!({
            "ticket": self.ticket,
            "trial": self.trial,
        }))
        .map_err(|_| "Paired recovery startup request is invalid")?;
        if frame.len() > 8192 {
            return Err("Paired recovery startup request is too large".into());
        }
        crate::paired_capture::write_bootstrap(output, self.key, &frame)
            .map_err(|_| "Paired recovery startup request could not be sent".into())
    }
}

pub(crate) struct RunningSidecar {
    child: Child,
    ready: Option<Arc<ReadyEngine>>,
}

pub(crate) struct ReadyEngine {
    port: u16,
    session: EngineSession,
    #[cfg(target_os = "macos")]
    pairing_primary: bool,
    renderer_admission: Mutex<RendererAdmission>,
    renderer_drained: Condvar,
    inventory_pending: AtomicBool,
    graph_pending: AtomicBool,
    forecast_pending: AtomicBool,
    report_pending: AtomicBool,
    monitor_identity_pending: AtomicBool,
    intel_status_pending: AtomicBool,
    evidence_graph_pending: AtomicBool,
    intel_catalog_read: Mutex<()>,
    history_read: Mutex<()>,
    diagnostics_read: Mutex<()>,
}

#[cfg(target_os = "macos")]
pub(crate) struct ApprovedLiveFlowStorage {
    engine: Arc<ReadyEngine>,
    session_id: String,
    scope: LiveFlowScope,
    local_addresses: BTreeSet<IpAddr>,
}

#[cfg(target_os = "macos")]
impl ApprovedLiveFlowStorage {
    pub(crate) fn matches(&self, scope: LiveFlowScope, local_addresses: &BTreeSet<IpAddr>) -> bool {
        self.scope == scope && &self.local_addresses == local_addresses
    }

    pub(crate) fn delivery_parts(&self) -> (String, Arc<ReadyEngine>) {
        (self.session_id.clone(), Arc::clone(&self.engine))
    }

    /// Retire an approval that did not transfer to a capture worker.
    pub(crate) fn retire(&self) -> Result<(), String> {
        self.engine.retire_live_flow_storage(&self.session_id)
    }
}

#[derive(Default)]
struct RendererAdmission {
    closed: bool,
    in_flight: usize,
}

struct RendererExchange<'a>(&'a ReadyEngine);

impl Drop for RendererExchange<'_> {
    fn drop(&mut self) {
        let mut admission = self.0.lock_renderer_admission();
        admission.in_flight -= 1;
        if admission.closed && admission.in_flight == 0 {
            self.0.renderer_drained.notify_all();
        }
    }
}

impl ReadyEngine {
    fn new(port: u16, session: EngineSession) -> Self {
        Self {
            port,
            session,
            #[cfg(target_os = "macos")]
            pairing_primary: false,
            renderer_admission: Mutex::new(RendererAdmission::default()),
            renderer_drained: Condvar::new(),
            inventory_pending: AtomicBool::new(false),
            graph_pending: AtomicBool::new(false),
            forecast_pending: AtomicBool::new(false),
            report_pending: AtomicBool::new(false),
            monitor_identity_pending: AtomicBool::new(false),
            intel_status_pending: AtomicBool::new(false),
            evidence_graph_pending: AtomicBool::new(false),
            intel_catalog_read: Mutex::new(()),
            history_read: Mutex::new(()),
            diagnostics_read: Mutex::new(()),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.session.generation()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn allows_pairing(&self) -> bool {
        self.pairing_primary
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn read_incidents(
        &self,
        operation: crate::sidecar_protocol::IncidentRead,
        selector: &[u8],
    ) -> Result<Vec<u8>, String> {
        if !self.pairing_primary {
            return Err("incident_workspace_unavailable".into());
        }
        let _exchange = self.admit_renderer()?;
        crate::sidecar_protocol::request_incident_read(
            self.port, &self.session, operation, selector, Duration::from_secs(3),
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn read_peer_monitoring(
        &self, endpoint_id: &str, version: Option<u8>,
    ) -> Result<crate::danie_peer_status::PeerMonitoring, String> {
        if !self.allows_pairing() {
            return Err("peer_monitoring_workspace_unavailable".into());
        }
        let _exchange = self.admit_renderer()?;
        crate::danie_peer_status::read(self.port, &self.session, endpoint_id, version, PAIRING_REGISTRY_TIMEOUT)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn approve_counter_host(
        &self, endpoint_id: &str, fingerprint: &str,
    ) -> Result<crate::danie_peer_status::PeerMonitoring, String> {
        if !self.allows_pairing() {
            return Err("peer_monitoring_workspace_unavailable".into());
        }
        let _exchange = self.admit_renderer()?;
        crate::danie_peer_status::approve_host(
            self.port, &self.session, endpoint_id, fingerprint, PAIRING_REGISTRY_TIMEOUT,
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn peer_telemetry(
        &self, operation: crate::sidecar_protocol::EndpointPeerPost, payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        if !self.allows_pairing() {
            return Err("peer_telemetry_workspace_unavailable".into());
        }
        let _exchange = self.admit_renderer()?;
        crate::sidecar_protocol::request_endpoint_peer_post(
            self.port, &self.session, operation, payload, PAIRING_REGISTRY_TIMEOUT,
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn list_pairing_peers(
        &self,
    ) -> Result<Vec<crate::endpoint_peer_client::EndpointPeerSummary>, String> {
        crate::endpoint_peer_client::list_peers(self.port, &self.session, PAIRING_REGISTRY_TIMEOUT)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn revoke_pairing_peer(
        &self,
        endpoint_id: &str,
        fingerprint: &str,
    ) -> Result<crate::endpoint_peer_client::EndpointPeerRevocationReceipt, String> {
        crate::endpoint_peer_client::revoke_peer(
            self.port, &self.session, endpoint_id, fingerprint, PAIRING_REGISTRY_TIMEOUT,
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn register_pairing_peer(
        &self,
        binding: &crate::endpoint_enrollment::PublicKeyBinding,
        deadline: Instant,
    ) -> Result<crate::endpoint_enrollment_exchange::CommittedEndpointId, ()> {
        if !self.pairing_primary {
            return Err(());
        }
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(PAIRING_REGISTRY_TIMEOUT);
        if timeout.is_zero() {
            return Err(());
        }
        let receipt = crate::endpoint_peer_client::register_peer(
            self.port,
            &self.session,
            binding.public_key(),
            binding.fingerprint(),
            timeout,
        )
        .map_err(|_| ())?;
        crate::endpoint_enrollment_exchange::CommittedEndpointId::from_registry_uuid(
            &receipt.endpoint_id,
        )
        .ok_or(())
    }

    pub(crate) fn retire_renderer(&self) {
        self.lock_renderer_admission().closed = true;
    }

    pub(crate) fn retire_and_drain(&self, deadline: Instant) -> Result<(), &'static str> {
        let mut admission = self.lock_renderer_admission();
        admission.closed = true;
        while admission.in_flight > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("Renderer drain timed out");
            }
            let (state, _) = self
                .renderer_drained
                .wait_timeout(admission, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            admission = state;
        }
        Ok(())
    }

    #[cfg(test)]
    fn renderer_in_flight(&self) -> usize {
        self.lock_renderer_admission().in_flight
    }

    fn lock_renderer_admission(&self) -> MutexGuard<'_, RendererAdmission> {
        self.renderer_admission
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn admit_renderer(&self) -> Result<RendererExchange<'_>, String> {
        let mut admission = self.lock_renderer_admission();
        if admission.closed {
            return Err("Local engine generation changed".into());
        }
        admission.in_flight += 1;
        Ok(RendererExchange(self))
    }

    pub(crate) fn telemetry_history(
        &self,
        limit: u32,
        after: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let _read = self
            .history_read
            .try_lock()
            .map_err(|_| "Monitoring history is busy")?;
        let _exchange = self.admit_renderer()?;
        request_telemetry_history(
            self.port,
            &self.session,
            limit,
            after,
            Duration::from_secs(6),
        )
    }

    /// Call only after separate native storage consent for the reviewed scope.
    #[cfg(target_os = "macos")]
    pub(crate) fn approve_live_flow_storage(
        self: &Arc<Self>,
        scope: LiveFlowScope,
        local_addresses: &BTreeSet<IpAddr>,
    ) -> Result<ApprovedLiveFlowStorage, String> {
        if self.generation() != scope.engine_generation {
            return Err("sidecar live flow approval belongs to another generation".into());
        }
        let session_id = live_flow_delivery::approve(
            self.port,
            &self.session,
            scope.interface_index,
            local_addresses,
            LIVE_FLOW_CONTROL_TIMEOUT,
        )?;
        Ok(ApprovedLiveFlowStorage {
            engine: Arc::clone(self),
            session_id,
            scope,
            local_addresses: local_addresses.clone(),
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn commit_live_flow_batch(&self, batch: &LiveFlowBatch) -> Result<(), String> {
        batch.commit(self.port, &self.session, LIVE_FLOW_COMMIT_TIMEOUT)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn retire_live_flow_storage(&self, session_id: &str) -> Result<(), String> {
        live_flow_delivery::retire(
            self.port,
            &self.session,
            session_id,
            LIVE_FLOW_CONTROL_TIMEOUT,
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn live_flow_history(
        &self,
        before: Option<i64>,
        limit: u8,
    ) -> Result<crate::live_flow_delivery::LiveFlowHistoryPage, String> {
        let _read = self.history_read.try_lock().map_err(|_| "live_flow_history_busy")?;
        let _exchange = self.admit_renderer()?;
        crate::live_flow_delivery::history(
            self.port, &self.session, None, before, limit, Duration::from_secs(6),
        )
    }

    pub(crate) fn workspace_diagnostics(&self) -> Result<serde_json::Value, String> {
        let _read = self
            .diagnostics_read
            .try_lock()
            .map_err(|_| "Workspace diagnostics are busy")?;
        let _exchange = self.admit_renderer()?;
        request_workspace_diagnostics(self.port, &self.session, Duration::from_secs(6))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn rollback_evidence(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let _exchange = self.admit_renderer()?;
        crate::sidecar_protocol::request_rollback_evidence(self.port, &self.session, payload)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn rollback_evidence_before(
        &self, payload: &[u8], deadline: Instant, cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, String> {
        let _exchange = self.admit_renderer()?;
        let timeout = advisory_time_left(deadline)?;
        crate::sidecar_protocol::request_rollback_evidence_within(self.port, &self.session, payload, timeout, Some(cancelled))
    }

    pub(crate) fn monitor_identity(&self, timeout: Duration) -> Result<serde_json::Value, String> {
        request_desktop(
            self.port,
            &self.session,
            DesktopOperation::MonitorIdentity,
            timeout,
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn monitor_pause_audit(
        &self,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<serde_json::Value, String> {
        if !self.pairing_primary {
            return Err("monitor_pause_workspace_unavailable".into());
        }
        let _exchange = self.admit_renderer()?;
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err("monitor_pause_audit_deadline".into());
        }
        crate::sidecar_protocol::request_monitor_pause_audit(self.port, &self.session, payload, timeout)
    }

    pub(crate) fn submit_telemetry(
        &self,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        request_telemetry_batch(self.port, &self.session, payload, timeout)
    }

    pub(crate) fn recover_telemetry(
        &self,
        recovery_id: u64,
        timeout: Duration,
    ) -> Result<serde_json::Value, String> {
        request_telemetry_recovery(self.port, &self.session, recovery_id, timeout)
    }

    pub(crate) fn import_csv(
        &self,
        mut input: File,
        length: u64,
    ) -> Result<serde_json::Value, String> {
        let _exchange = self.admit_renderer()?;
        request_import(
            self.port,
            &self.session,
            &mut input,
            length,
            Duration::from_secs(90),
        )
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn preview_flow_csv(
        &self,
        input: &mut impl Read,
        length: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<serde_json::Value, String> {
        let _exchange = self.admit_renderer()?;
        crate::sidecar_protocol::request_flow_csv_preview(
            self.port,
            &self.session,
            input,
            length,
            cancelled,
        )
    }

    pub(crate) fn reserve(self: &Arc<Self>, operation: DesktopOperation) -> Option<EngineRead> {
        if self.lock_renderer_admission().closed {
            return None;
        }
        self.pending(operation)
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .ok()?;
        Some(EngineRead {
            engine: Arc::clone(self),
            operation,
        })
    }

    pub(crate) fn import_intel_pack(
        &self,
        mut input: impl Read,
        length: u64,
    ) -> Result<serde_json::Value, String> {
        let _exchange = self.admit_renderer()?;
        request_intel_import(self.port, &self.session, &mut input, length)
    }

    pub(crate) fn intel_catalog(&self, product: &str) -> Result<serde_json::Value, String> {
        let _read = self
            .intel_catalog_read
            .try_lock()
            .map_err(|_| "Advisory lookup is busy")?;
        let _exchange = self.admit_renderer()?;
        request_intel_catalog(self.port, &self.session, product)
    }

    pub(crate) fn intelligence_post(
        &self,
        action: IntelligencePost,
        payload: &[u8],
    ) -> Result<serde_json::Value, String> {
        let _exchange = self.admit_renderer()?;
        request_intelligence_post(self.port, &self.session, action, payload)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn ollama_advisory_before(
        &self, payload: &[u8], deadline: Instant, cancelled: &dyn Fn() -> bool,
    ) -> Result<serde_json::Value, String> {
        let _exchange = self.admit_renderer()?;
        let timeout = advisory_time_left(deadline)?;
        crate::sidecar_protocol::request_intelligence_post_within(
            self.port, &self.session, IntelligencePost::OllamaModelProposal, payload, timeout, Some(cancelled),
        )
    }

    fn pending(&self, operation: DesktopOperation) -> &AtomicBool {
        match operation {
            DesktopOperation::Inventory => &self.inventory_pending,
            DesktopOperation::Graph => &self.graph_pending,
            DesktopOperation::Forecast => &self.forecast_pending,
            DesktopOperation::Report => &self.report_pending,
            DesktopOperation::MonitorIdentity => &self.monitor_identity_pending,
            DesktopOperation::IntelStatus => &self.intel_status_pending,
            DesktopOperation::EvidenceGraph => &self.evidence_graph_pending,
        }
    }
}

#[cfg(target_os = "macos")]
fn advisory_time_left(deadline: Instant) -> Result<Duration, String> {
    let timeout = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(6));
    if timeout.is_zero() {
        return Err("deadline_exceeded".into());
    }
    Ok(timeout)
}

pub(crate) struct EngineRead {
    engine: Arc<ReadyEngine>,
    operation: DesktopOperation,
}

impl EngineRead {
    pub(crate) fn request(&self) -> Result<serde_json::Value, String> {
        let timeout = match self.operation {
            DesktopOperation::Forecast => Duration::from_secs(30),
            _ => Duration::from_secs(6),
        };
        let _exchange = self.engine.admit_renderer()?;
        request_desktop(
            self.engine.port,
            &self.engine.session,
            self.operation,
            timeout,
        )
    }
}

impl Drop for EngineRead {
    fn drop(&mut self) {
        self.engine
            .pending(self.operation)
            .store(false, Ordering::Release);
    }
}

impl RunningSidecar {
    pub(crate) fn start(
        executable: &Path,
        data_root: &Path,
        recovered: bool,
        generation: u64,
        cancellation: &AtomicBool,
        #[cfg(target_os = "macos")] launch: &Mutex<()>,
        #[cfg(target_os = "macos")] paired: Option<PairedStartup<'_>>,
    ) -> Result<Self, String> {
        check_cancelled(cancellation)?;
        if !executable.is_absolute() || !data_root.is_absolute() {
            return Err("Desktop engine requires absolute paths".into());
        }
        if generation == 0 {
            return Err("Desktop engine requires a positive generation".into());
        }
        let session = EngineSession::new(generation)?;
        let schema = if recovered { WorkspaceSchema::Recovery } else { WorkspaceSchema::Primary };
        #[cfg(target_os = "macos")]
        let schema = paired.as_ref().map_or(schema, |startup| WorkspaceSchema::Paired(startup.ticket.claims.schema_version));
        let timeouts = (ANNOUNCEMENT_TIMEOUT, READINESS_TIMEOUT);
        #[cfg(target_os = "macos")]
        // The paired engine validates SQLite before announcing the listener.
        let timeouts = if paired.is_some() {
            (PAIRED_STARTUP_TIMEOUT, PAIRED_STARTUP_TIMEOUT)
        } else {
            timeouts
        };
        let (announcement_timeout, readiness_timeout) = timeouts;
        let child = {
            #[cfg(target_os = "macos")]
            let _launch = launch.lock().unwrap_or_else(PoisonError::into_inner);
            check_cancelled(cancellation)?;
            spawn_engine(
                executable,
                data_root,
                recovered,
                #[cfg(target_os = "macos")]
                paired.is_some(),
            )?
        };
        let mut sidecar = Self { child, ready: None };
        let started = Instant::now();
        let expected_pid = sidecar.child.id();
        #[cfg(unix)]
        let input = sidecar.child.stdin.take();
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        let input = sidecar.child.take_stdin();
        let mut stdin = input.ok_or("Desktop engine bootstrap input is unavailable")?;
        #[cfg(target_os = "macos")]
        if let Some(paired) = paired {
            paired.write(&mut stdin)?;
        }
        session.write_bootstrap(&mut stdin)?;
        drop(stdin);

        #[cfg(unix)]
        let output = sidecar.child.stdout.take();
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        let output = sidecar.child.take_stdout();
        let stdout = output.ok_or("Desktop engine startup output is unavailable")?;
        let (announcement_tx, announcement_rx) = mpsc::sync_channel(1);
        drop(
            thread::Builder::new()
                .name("drishti-sidecar-stdout".into())
                .spawn(move || {
                    let mut stdout = BufReader::new(stdout);
                    let _ = announcement_tx.send(read_announcement(
                        &mut stdout,
                        expected_pid,
                        generation,
                    ));
                    // Drain later output so the child can always write to the pipe.
                    let _ = io::copy(&mut stdout, &mut io::sink());
                })
                .map_err(|_| "Desktop engine startup reader could not be started")?,
        );

        let port = loop {
            check_cancelled(cancellation)?;
            sidecar.ensure_alive()?;
            let budget = announcement_timeout.saturating_sub(started.elapsed());
            if budget.is_zero() {
                return Err("Desktop engine announcement timed out".into());
            }
            match announcement_rx.recv_timeout(budget.min(POLL_INTERVAL)) {
                Ok(record) => break record?,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("Desktop engine startup output closed".into());
                }
            }
        };

        let ready_deadline = started + readiness_timeout;
        loop {
            check_cancelled(cancellation)?;
            sidecar.ensure_alive()?;
            let remaining = ready_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("Desktop engine health check timed out".into());
            }
            if probe_health(port, &session, remaining.min(HEALTH_PROBE_TIMEOUT), schema).is_ok() {
                check_cancelled(cancellation)?;
                sidecar.ensure_alive()?;
                let ready = ReadyEngine::new(port, session);
                #[cfg(target_os = "macos")]
                let ready = ReadyEngine { pairing_primary: matches!(schema, WorkspaceSchema::Primary), ..ready };
                sidecar.ready = Some(Arc::new(ready));
                return Ok(sidecar);
            }
            let remaining = ready_deadline.saturating_duration_since(Instant::now());
            thread::sleep(POLL_INTERVAL.min(remaining));
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn reap_for_capture(mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_none() && !terminate_gracefully(&mut self.child) {
            self.child.kill()?;
            self.child.wait()?;
        }
        Ok(())
    }

    pub(crate) fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub(crate) fn ready(&self) -> Arc<ReadyEngine> {
        Arc::clone(
            self.ready
                .as_ref()
                .expect("only verified engines may publish their transport"),
        )
    }

    fn ensure_alive(&mut self) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err("Desktop engine exited during startup".into()),
            Err(_) => Err("Desktop engine process could not be verified".into()),
        }
    }
}

#[cfg(unix)]
fn spawn_engine(
    executable: &Path,
    data_root: &Path,
    recovered: bool,
    #[cfg(target_os = "macos")] paired: bool,
) -> Result<Child, String> {
    let directory = executable
        .parent()
        .ok_or("Desktop engine launcher path is invalid")?;
    let mut command = Command::new(executable);
    let mode = recovered.then_some("--recovered-workspace");
    #[cfg(target_os = "macos")]
    let mode = if paired {
        Some("--paired-recovery-workspace")
    } else {
        mode
    };
    if let Some(mode) = mode {
        command.arg(mode);
    }
    command
        .current_dir(directory)
        .env_clear()
        .env("APP_ENV", "desktop-release")
        .env("DRISHTI_DESKTOP_DATA_ROOT", data_root)
        .env("DRISHTI_SUPERVISOR_PID", std::process::id().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Desktop engine could not be launched".into())
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
fn spawn_engine(executable: &Path, data_root: &Path, recovered: bool) -> Result<Child, String> {
    if recovered {
        return Err("Recovered workspace startup is unavailable on Windows".into());
    }
    Child::spawn(executable, data_root)
}

fn check_cancelled(cancellation: &AtomicBool) -> Result<(), String> {
    if cancellation.load(Ordering::Relaxed) {
        return Err("Desktop engine startup stopped".into());
    }
    Ok(())
}

fn read_announcement(
    stdout: &mut impl BufRead,
    expected_pid: u32,
    expected_generation: u64,
) -> Result<u16, &'static str> {
    let mut line = Vec::new();
    Read::take(stdout, MAX_ANNOUNCEMENT_BYTES)
        .read_until(b'\n', &mut line)
        .map_err(|_| "Desktop engine announcement could not be read")?;
    let line = line
        .strip_suffix(b"\n")
        .ok_or("Desktop engine announcement is incomplete")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = std::str::from_utf8(line).map_err(|_| "Desktop engine announcement is invalid")?;
    parse_announcement(line, expected_pid, expected_generation)
        .map_err(|_| "Desktop engine announcement is invalid")
}

impl Drop for RunningSidecar {
    fn drop(&mut self) {
        let status = self.child.try_wait();
        #[cfg(unix)]
        {
            if matches!(status, Ok(Some(_))) {
                return;
            }
            if matches!(status, Ok(None)) && terminate_gracefully(&mut self.child) {
                return;
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            if matches!(status, Ok(None)) && self.child.signal_shutdown().is_ok() {
                let _ = self.child.wait_timeout(SHUTDOWN_TIMEOUT);
            }
            // The root can exit before a contained descendant.
            let _ = self.child.terminate_and_wait(Duration::from_secs(2));
        }
    }
}

#[cfg(unix)]
fn terminate_gracefully(child: &mut Child) -> bool {
    let Ok(pid) = libc::pid_t::try_from(child.id()) else {
        return false;
    };
    // SAFETY: The owned, unreaped child reserves this positive PID.
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        return false;
    }

    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Err(_) => return false,
            Ok(None) => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        thread::sleep(POLL_INTERVAL.min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};

    const SYNC_TIMEOUT: Duration = Duration::from_secs(5);

    #[cfg(target_os = "macos")]
    #[test]
    fn stale_capture_keeps_the_replacement_generation_admitting_requests() {
        let status = crate::runtime_status::EngineStatus::default();
        let engine = Arc::new(ReadyEngine::new(0, EngineSession::new(2).unwrap()));
        assert!(status.publish(Arc::clone(&engine)));
        assert!(!status.retire_for_capture(1));
        assert!(engine.admit_renderer().is_ok());
        assert!(Arc::ptr_eq(&engine, &status.connection().unwrap()));
        assert!(status.retire_for_capture(2));
        assert!(engine.admit_renderer().is_err());
        assert!(status.connection().is_none());
    }

    #[test]
    fn renderer_drain_waits_for_its_generations_loopback_request() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let engine = Arc::new(ReadyEngine::new(
            listener.local_addr().unwrap().port(),
            EngineSession::new(1).unwrap(),
        ));
        let request = engine.reserve(DesktopOperation::Forecast).unwrap();
        let reserved = engine.reserve(DesktopOperation::Inventory).unwrap();
        let (received_tx, received_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (drained_tx, drained_rx) = mpsc::channel();

        thread::scope(|scope| {
            scope.spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(SYNC_TIMEOUT)).unwrap();
                let mut headers = BufReader::new(&socket);
                let mut line = String::new();
                loop {
                    line.clear();
                    assert!(headers.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                received_tx.send(()).unwrap();
                release_rx.recv_timeout(SYNC_TIMEOUT).unwrap();
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .unwrap();
            });
            let client = scope.spawn(move || request.request());
            received_rx.recv_timeout(SYNC_TIMEOUT).unwrap();
            let retiring = Arc::clone(&engine);
            scope.spawn(move || {
                let result = retiring.retire_and_drain(Instant::now() + Duration::from_secs(30));
                drained_tx.send(result).unwrap();
            });

            let deadline = Instant::now() + SYNC_TIMEOUT;
            while !engine.lock_renderer_admission().closed {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            assert_eq!(
                reserved.request(),
                Err("Local engine generation changed".into())
            );
            assert_eq!(
                engine.retire_and_drain(Instant::now() + Duration::from_millis(10)),
                Err("Renderer drain timed out")
            );
            assert!(engine.reserve(DesktopOperation::Graph).is_none());
            assert!(matches!(
                drained_rx.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));

            let next = ReadyEngine::new(0, EngineSession::new(2).unwrap());
            let _next_exchange = next.admit_renderer().unwrap();
            release_tx.send(()).unwrap();
            client.join().unwrap().unwrap();
            assert_eq!(drained_rx.recv_timeout(SYNC_TIMEOUT).unwrap(), Ok(()));
            assert_eq!(engine.renderer_in_flight(), 0);
            assert_eq!(next.renderer_in_flight(), 1);
        });
    }

    #[test]
    fn renderer_admission_tracks_an_exchange_until_its_guard_drops() {
        let engine = ReadyEngine::new(0, EngineSession::new(1).unwrap());
        thread::scope(|scope| {
            let engine = &engine;
            let (admitted_tx, admitted_rx) = mpsc::channel();
            let (finish_tx, finish_rx) = mpsc::channel();
            let exchange = scope.spawn(move || {
                let _exchange = engine.admit_renderer().unwrap();
                admitted_tx.send(()).unwrap();
                finish_rx.recv_timeout(SYNC_TIMEOUT).unwrap();
            });

            admitted_rx.recv_timeout(SYNC_TIMEOUT).unwrap();
            engine.retire_renderer();
            assert_eq!(engine.renderer_in_flight(), 1);
            assert!(engine.admit_renderer().is_err());

            finish_tx.send(()).unwrap();
            exchange.join().unwrap();
            assert_eq!(engine.renderer_in_flight(), 0);
        });
    }

    #[test]
    fn renderer_admission_rejects_a_reserved_read_after_retirement() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let engine = Arc::new(ReadyEngine::new(
            listener.local_addr().unwrap().port(),
            EngineSession::new(1).unwrap(),
        ));
        let read = engine.reserve(DesktopOperation::Inventory).unwrap();
        assert_eq!(engine.renderer_in_flight(), 0);

        engine.retire_renderer();

        assert_eq!(
            read.request(),
            Err("Local engine generation changed".into())
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert_eq!(engine.renderer_in_flight(), 0);
    }

    #[test]
    fn renderer_admission_is_independent_across_generations() {
        let retired = ReadyEngine::new(0, EngineSession::new(1).unwrap());
        let old_exchange = retired.admit_renderer().unwrap();
        retired.retire_renderer();

        let current = ReadyEngine::new(0, EngineSession::new(2).unwrap());
        let new_exchange = current.admit_renderer().unwrap();
        assert!(retired.admit_renderer().is_err());
        assert_eq!(retired.renderer_in_flight(), 1);
        assert_eq!(current.renderer_in_flight(), 1);

        drop(old_exchange);
        assert_eq!(retired.renderer_in_flight(), 0);
        assert_eq!(current.renderer_in_flight(), 1);
        drop(new_exchange);
        assert_eq!(current.renderer_in_flight(), 0);
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "sidecar_supervisor_counter_fence_tests.rs"]
mod counter_fence_tests;
