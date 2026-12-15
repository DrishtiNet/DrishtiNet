//! [INPUT]: Uses native consent, OS interface counters and neighbor cache, and the current workspace engine.
//! [OUTPUT]: Exposes monitoring and consented cache snapshots, and fences new starts through detached cleanup.
//! [POS]: Revokes generation-scoped sampling and detaches the journal before joining a retired sampler.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tauri::{async_runtime, AppHandle, Manager, State, WebviewWindow};

use crate::{
    desktop_features::{ensure_current, NativeFileActions},
    desktop_tray::{request_monitoring_status, update_monitoring_status, TrayMonitoringStatus},
    live_flow_session::LiveFlowSession,
    monitor_consent::{confirm_monitoring, confirm_neighbor_save, confirm_neighbor_snapshot},
    monitor_neighbors::{read_neighbors, NeighborObservation, NeighborScope, NeighborUnavailable},
    monitor_source::{list_interfaces, read_counters, MonitorInterface, SourceError},
    monitor_state::{MonitorEpoch, MonitorPhase, MonitorSnapshot, MonitorState},
    monitor_worker::MonitorWorker,
    runtime_status::EngineStatus,
    sidecar_protocol::IntelligencePost,
    sidecar_supervisor::ReadyEngine,
    telemetry_delivery::DeliveryEvent,
    telemetry_journal::{CoverageGap, JournalSession, TelemetryJournal},
};

#[path = "desktop_live_flow.rs"]
pub(crate) mod live_flows;

#[cfg(target_os = "macos")]
#[path = "desktop_monitor_pause.rs"]
pub(crate) mod audited_pause;

#[cfg(target_os = "macos")]
#[derive(PartialEq)]
pub(crate) enum NativeStop {
    Capture,
    Quit,
}

#[cfg(target_os = "macos")]
impl NativeStop {
    pub(crate) fn drain(
        self,
        delivery: Option<MonitorWorker>,
        drain_renderer: impl FnOnce() -> Result<(), &'static str>,
        final_delivery: impl FnOnce(),
    ) -> Result<(), &'static str> {
        drop(delivery);
        let drained = drain_renderer();
        if self == Self::Quit {
            final_delivery();
        }
        drained
    }
}

pub(crate) struct DesktopMonitor {
    runtime: Arc<Mutex<MonitorRuntime>>,
    enumerating: async_runtime::Mutex<()>,
    reading_neighbor_history: async_runtime::Mutex<()>,
    teardown: Mutex<()>,
}

struct MonitorRuntime {
    state: MonitorState,
    worker: Option<MonitorWorker>,
    telemetry: Option<Arc<TelemetryJournal>>,
    session: Option<JournalSession>,
    gap: Option<CoverageGap>,
    last_sample_at_ms: Option<u64>,
    neighbor_candidate: Option<NeighborCandidate>,
    live_flow: Option<LiveFlowSession>,
    live_flow_intent: u64,
    cleanup_count: usize,
}

enum MonitorFailure {
    ConsentDenied,
    Source(SourceError),
    Unavailable,
}

impl Default for DesktopMonitor {
    fn default() -> Self {
        Self {
            runtime: Arc::new(Mutex::new(MonitorRuntime {
                state: MonitorState::new(cfg!(target_os = "macos")),
                worker: None,
                telemetry: None,
                session: None,
                gap: None,
                last_sample_at_ms: None,
                neighbor_candidate: None,
                live_flow: None,
                live_flow_intent: 0,
                cleanup_count: 0,
            })),
            enumerating: async_runtime::Mutex::new(()),
            reading_neighbor_history: async_runtime::Mutex::new(()),
            teardown: Mutex::new(()),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct MonitorCapabilities {
    supported: bool,
    mode: Option<&'static str>,
    interfaces: Vec<MonitorInterface>,
}

#[derive(Serialize)]
pub(crate) struct MonitorStatus {
    running_epoch: Option<String>,
    #[serde(flatten)]
    monitor: MonitorSnapshot,
    telemetry_ready: bool,
    coverage_gap: Option<CoverageGap>,
    recovered_interruption: bool,
    last_sample_at_ms: Option<u64>,
}

impl MonitorRuntime {
    fn cleanup_in_progress(&self) -> bool {
        self.cleanup_count != 0
    }
    fn begin_monitor_start(
        &mut self,
        generation: u64,
    ) -> Result<(MonitorEpoch, Arc<TelemetryJournal>), &'static str> {
        if self.cleanup_in_progress() {
            return Err("The previous monitoring session is still stopping");
        }
        let journal = self
            .telemetry
            .as_ref()
            .filter(|journal| journal.ready() && journal.generation == generation)
            .cloned()
            .ok_or("Local telemetry is not ready")?;
        let epoch = self
            .state
            .begin_start()
            .ok_or("Monitoring cannot start in its current state")?;
        self.neighbor_candidate = None;
        Ok((epoch, journal))
    }

    fn fail(&mut self, app: &AppHandle, epoch: MonitorEpoch, error: MonitorFailure) {
        let changed = match error {
            MonitorFailure::ConsentDenied => self.state.deny(epoch),
            MonitorFailure::Source(SourceError::PermissionDenied) => {
                self.state.permission_changed(epoch)
            }
            MonitorFailure::Source(SourceError::Unavailable) => {
                self.state.interface_unavailable(epoch)
            }
            MonitorFailure::Source(SourceError::Unsupported) => self.state.unsupported(epoch),
            MonitorFailure::Unavailable => self.state.unavailable(epoch),
        };
        if changed {
            self.last_sample_at_ms = None;
            self.neighbor_candidate = None;
            if let Some(flow) = &self.live_flow {
                flow.request_stop();
            }
            let _ = update_monitoring_status(app, TrayMonitoringStatus::Off);
        }
    }

    fn end_session(&mut self, outcome: Option<DeliveryEvent>) {
        if let (Some(mut session), Some(journal)) = (self.session.take(), &self.telemetry) {
            if let Some(event) = outcome {
                if let Err(error) = session.record(journal, event) {
                    self.gap = Some(error);
                    journal.require_recovery();
                }
            }
        }
    }
}

struct MonitorCleanupFence(Arc<Mutex<MonitorRuntime>>);

impl MonitorCleanupFence {
    fn reserve(runtime: &mut MonitorRuntime, shared: &Arc<Mutex<MonitorRuntime>>) -> Self {
        runtime.cleanup_count += 1;
        Self(Arc::clone(shared))
    }
}

impl Drop for MonitorCleanupFence {
    fn drop(&mut self) {
        lock(&self.0).cleanup_count -= 1;
    }
}

struct MonitorCleanup {
    worker: Option<MonitorWorker>,
    flow: Option<LiveFlowSession>,
    _fence: Option<MonitorCleanupFence>,
}

impl MonitorCleanup {
    fn detach(monitor: &DesktopMonitor, runtime: &mut MonitorRuntime, stop_sampler: bool) -> Self {
        let worker = if stop_sampler {
            runtime.worker.take()
        } else {
            None
        };
        let flow = runtime.detach_live_flow();
        let fence = (worker.is_some() || flow.is_some())
            .then(|| MonitorCleanupFence::reserve(runtime, &monitor.runtime));
        Self {
            worker,
            flow,
            _fence: fence,
        }
    }

    fn stop(mut self) {
        if let Some(worker) = self.worker.take() {
            worker.stop();
        }
        if let Some(flow) = self.flow.take() {
            flow.stop();
        }
    }
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn set_telemetry(app: &AppHandle, journal: Option<Arc<TelemetryJournal>>) {
    let monitor = app.state::<DesktopMonitor>();
    let mut runtime = lock(&monitor.runtime);
    runtime.gap = if journal.is_none() && cfg!(target_os = "macos") {
        Some(CoverageGap::StorageUnavailable)
    } else {
        None
    };
    runtime.telemetry = journal;
}

fn stop_monitoring(app: &AppHandle, outcome: Option<DeliveryEvent>) {
    let Some(monitor) = app.try_state::<DesktopMonitor>() else {
        return;
    };
    let _teardown = lock(&monitor.teardown);
    let cleanup = {
        let mut runtime = lock(&monitor.runtime);
        runtime.neighbor_candidate = None;
        if matches!(outcome, Some(DeliveryEvent::Pause)) {
            runtime.state.pause();
        } else {
            runtime.state.revoke();
            runtime.last_sample_at_ms = None;
        }
        runtime.end_session(outcome);
        if outcome.is_none() {
            runtime.telemetry = None;
            runtime.gap = Some(CoverageGap::StorageUnavailable);
        }
        let tray = if runtime.state.snapshot().phase == MonitorPhase::Paused {
            TrayMonitoringStatus::Paused
        } else {
            TrayMonitoringStatus::Off
        };
        let _ = update_monitoring_status(app, tray);
        MonitorCleanup::detach(&monitor, &mut runtime, true)
    };
    cleanup.stop();
}

pub(crate) fn pause_from_tray(app: &AppHandle) {
    stop_monitoring(app, Some(DeliveryEvent::Pause));
}

pub(crate) fn quit_monitoring(app: &AppHandle) {
    stop_monitoring(app, Some(DeliveryEvent::Quit));
}

pub(crate) fn engine_unavailable(app: &AppHandle) {
    stop_monitoring(app, None);
}

pub(crate) fn storage_pressure(app: &AppHandle, journal: &Arc<TelemetryJournal>) {
    let monitor = app.state::<DesktopMonitor>();
    let _teardown = lock(&monitor.teardown);
    let cleanup = {
        let mut runtime = lock(&monitor.runtime);
        if !runtime
            .telemetry
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, journal))
        {
            return;
        }
        runtime.gap = Some(CoverageGap::StoragePressure);
        if runtime.session.is_none() {
            return;
        }
        let epoch = runtime.state.epoch();
        runtime.end_session(None);
        runtime.fail(app, epoch, MonitorFailure::Unavailable);
        MonitorCleanup::detach(&monitor, &mut runtime, true)
    };
    cleanup.stop();
}

pub(crate) fn monitoring_is_active(app: &AppHandle) -> bool {
    lock(&app.state::<DesktopMonitor>().runtime)
        .session
        .is_some()
}

#[tauri::command]
pub(crate) async fn monitor_capabilities(
    monitor: State<'_, DesktopMonitor>,
) -> Result<MonitorCapabilities, String> {
    let _enumeration = monitor
        .enumerating
        .try_lock()
        .map_err(|_| "Monitoring capability is busy")?;
    let supported = lock(&monitor.runtime).state.snapshot().phase != MonitorPhase::Unsupported;
    let interfaces = if supported {
        async_runtime::spawn_blocking(list_interfaces)
            .await
            .map_err(|_| "Network interface selection is unavailable")?
    } else {
        Err(SourceError::Unsupported)
    };
    match interfaces {
        Ok(interfaces) => Ok(MonitorCapabilities {
            supported: true,
            mode: Some("interface_counters"),
            interfaces,
        }),
        Err(SourceError::Unsupported) => Ok(MonitorCapabilities {
            supported: false,
            mode: None,
            interfaces: Vec::new(),
        }),
        Err(error) => Err(error.to_string()),
    }
}

#[tauri::command]
pub(crate) fn monitor_status(monitor: State<'_, DesktopMonitor>) -> MonitorStatus {
    let runtime = lock(&monitor.runtime);
    MonitorStatus {
        running_epoch: runtime.state.running_epoch_id(),
        monitor: runtime.state.snapshot(),
        telemetry_ready: runtime
            .telemetry
            .as_ref()
            .is_some_and(|journal| journal.ready()),
        coverage_gap: runtime.gap,
        last_sample_at_ms: runtime.last_sample_at_ms,
        recovered_interruption: runtime
            .telemetry
            .as_ref()
            .is_some_and(|journal| journal.interrupted()),
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct MonitorNeighbors {
    version: u8,
    source: String,
    snapshot_id: String,
    interface_index: u16,
    acquired_at_ms: u64,
    observed_at_ms: (),
    observations: Vec<NeighborObservation>,
    truncated: bool,
}

struct NeighborCandidate {
    epoch: MonitorEpoch,
    generation: u64,
    interface_id: String,
    snapshot: MonitorNeighbors,
}

impl MonitorRuntime {
    fn neighbor_candidate(
        &self,
        generation: u64,
        snapshot_id: &str,
    ) -> Result<&NeighborCandidate, &'static str> {
        self.neighbor_candidate
            .as_ref()
            .filter(|candidate| {
                candidate.generation == generation
                    && candidate.snapshot.snapshot_id == snapshot_id
                    && self.state.is_running(candidate.epoch)
            })
            .ok_or("stale_scope")
    }
}

fn cache_interface_available(interface_id: &str) -> Result<bool, &'static str> {
    list_interfaces()
        .map(|interfaces| interfaces.into_iter().any(|entry| entry.id == interface_id && !entry.loopback))
        .map_err(|_| "unavailable")
}

fn ready_generation(state: &EngineStatus, generation: u64) -> Result<Arc<ReadyEngine>, &'static str> {
    state.connection().filter(|engine| engine.generation() == generation).ok_or("stale_scope")
}

#[tauri::command]
pub(crate) async fn monitor_neighbors(
    window: WebviewWindow,
    generation: u64,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<Option<MonitorNeighbors>, &'static str> {
    let engine = ready_generation(&engine_state, generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| "native_dialog_busy")?;
    let (epoch, interface_id) = {
        let mut runtime = lock(&monitor.runtime);
        let epoch = runtime.state.epoch();
        if !runtime.state.is_running(epoch) {
            return Err("stale_scope");
        }
        runtime.neighbor_candidate = None;
        (
            epoch,
            runtime.state.snapshot().interface_id.ok_or("stale_scope")?,
        )
    };
    let (index, label) = interface_id.split_once(':').ok_or("stale_scope")?;
    let index = index.parse::<u16>().map_err(|_| "stale_scope")?;
    if !confirm_neighbor_snapshot(&window, label)
        .await
        .map_err(|_| "unavailable")?
    {
        return Ok(None);
    }
    ensure_current(&engine_state, &engine).map_err(|_| "stale_scope")?;

    let runtime = Arc::clone(&monitor.runtime);
    let reader_engine = Arc::clone(&engine);
    let app = window.app_handle().clone();
    let result = async_runtime::spawn_blocking(move || {
        ensure_current(&app.state::<EngineStatus>(), &reader_engine).map_err(|_| "stale_scope")?;
        let mut runtime = lock(&runtime);
        if !runtime.state.is_running(epoch) {
            return Err("stale_scope");
        }
        if !cache_interface_available(&interface_id)? {
            return Err("stale_scope");
        }
        let snapshot = read_neighbors(u32::from(index)).map_err(|error| match error {
            NeighborUnavailable::PermissionDenied => "permission_denied",
            NeighborUnavailable::DumpLimitExceeded => "dump_limit_exceeded",
            _ => "unavailable",
        })?;
        if snapshot.scope
            != (NeighborScope::Ipv4NeighborCache {
                interface_index: u32::from(index),
            })
            || !cache_interface_available(&interface_id)?
        {
            return Err("stale_scope");
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| "unavailable")?;
        let random = u128::from_be_bytes(random);
        let acquired_at_ms = SystemTime::now().duration_since(UNIX_EPOCH)
            .ok().and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
            .filter(|time| *time <= (1 << 53) - 1).ok_or("unavailable")?;
        let snapshot = MonitorNeighbors {
            version: 1,
            source: "ipv4_neighbor_cache".into(),
            snapshot_id: format!("{random:032x}"),
            interface_index: index,
            acquired_at_ms,
            observed_at_ms: (),
            observations: snapshot.observations,
            truncated: snapshot.truncated,
        };
        runtime.neighbor_candidate = Some(NeighborCandidate {
            epoch, generation, interface_id, snapshot: snapshot.clone(),
        });
        Ok(snapshot)
    })
    .await
    .map_err(|_| "unavailable")?;
    ensure_current(&engine_state, &engine).map_err(|_| "stale_scope")?;
    if !lock(&monitor.runtime).state.is_running(epoch) {
        return Err("stale_scope");
    }
    result.map(Some)
}

#[derive(Deserialize, Serialize)]
pub(crate) struct SavedNeighborSnapshot {
    snapshot_id: String,
    saved_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct NeighborHistoryRecord {
    #[serde(flatten)]
    snapshot: MonitorNeighbors,
    saved_at_ms: u64,
    identity_confidence: String,
    current_presence: String,
    coverage: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct NeighborHistory {
    records: Vec<NeighborHistoryRecord>,
}

fn neighbor_history_error(error: String) -> &'static str {
    match error.as_str() {
        "observation_history_unsupported" => "observation_history_unsupported",
        "observation_storage_full" => "observation_storage_full",
        "observation_snapshot_conflict" => "stale_scope",
        _ => "observation_history_unavailable",
    }
}

#[tauri::command]
pub(crate) async fn monitor_save_neighbors(
    window: WebviewWindow,
    generation: u64,
    snapshot_id: String,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<Option<SavedNeighborSnapshot>, &'static str> {
    let engine = ready_generation(&engine_state, generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| "native_dialog_busy")?;
    let (label, count) = {
        let runtime = lock(&monitor.runtime);
        let candidate = runtime.neighbor_candidate(generation, &snapshot_id)?;
        let (_, label) = candidate.interface_id.split_once(':').ok_or("stale_scope")?;
        (label.to_owned(), candidate.snapshot.observations.len())
    };
    if !confirm_neighbor_save(&window, &label, count).await.map_err(|_| "unavailable")? {
        return Ok(None);
    }

    let app = window.app_handle().clone();
    let runtime = Arc::clone(&monitor.runtime);
    let writer = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        let runtime = lock(&runtime);
        ensure_current(&app.state::<EngineStatus>(), &writer).map_err(|_| "stale_scope")?;
        let candidate = runtime.neighbor_candidate(generation, &snapshot_id)?;
        if !cache_interface_available(&candidate.interface_id)? {
            return Err("stale_scope");
        }
        // Serialize the bounded write with session revocation and source-loss handling.
        let payload = serde_json::to_vec(&candidate.snapshot).map_err(|_| "unavailable")?;
        let response = writer.intelligence_post(IntelligencePost::SaveDeviceObservation, &payload)
            .map_err(neighbor_history_error)?;
        let receipt: SavedNeighborSnapshot =
            serde_json::from_value(response).map_err(|_| "observation_history_unavailable")?;
        if receipt.snapshot_id != snapshot_id {
            return Err("observation_history_unavailable");
        }
        Ok(Some(receipt))
    }).await.map_err(|_| "observation_history_unavailable")?;
    ensure_current(&engine_state, &engine).map_err(|_| "stale_scope")?;
    result
}

#[tauri::command]
pub(crate) async fn monitor_neighbor_history(
    generation: u64,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
) -> Result<NeighborHistory, &'static str> {
    let _read = monitor.reading_neighbor_history.try_lock().map_err(|_| "observation_history_busy")?;
    let engine = ready_generation(&engine_state, generation)?;
    let reader = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        let response = reader.intelligence_post(IntelligencePost::DeviceObservationHistory, b"{}")
            .map_err(neighbor_history_error)?;
        serde_json::from_value(response).map_err(|_| "observation_history_unavailable")
    }).await.map_err(|_| "observation_history_unavailable")?;
    ensure_current(&engine_state, &engine).map_err(|_| "stale_scope")?;
    result
}

async fn prepare(
    window: &WebviewWindow,
    monitor: &DesktopMonitor,
    engine_state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    epoch: MonitorEpoch,
    interface_id: String,
) -> Result<(String, [u64; 4]), MonitorFailure> {
    let interface = async_runtime::spawn_blocking(move || {
        list_interfaces()?
            .into_iter()
            .find(|entry| entry.id == interface_id)
            .ok_or(SourceError::Unavailable)
    })
    .await
    .map_err(|_| MonitorFailure::Unavailable)?
    .map_err(MonitorFailure::Source)?;
    ensure_current(engine_state, engine).map_err(|_| MonitorFailure::Unavailable)?;
    if lock(&monitor.runtime).state.epoch() != epoch {
        return Err(MonitorFailure::Unavailable);
    }
    if !confirm_monitoring(window, &interface.label, interface.loopback)
        .await
        .map_err(|_| MonitorFailure::Unavailable)?
    {
        return Err(MonitorFailure::ConsentDenied);
    }

    let baseline_id = interface.id.clone();
    let runtime = Arc::clone(&monitor.runtime);
    let baseline = async_runtime::spawn_blocking(move || {
        let runtime = lock(&runtime);
        if runtime.state.epoch() != epoch {
            return Err(MonitorFailure::Unavailable);
        }
        read_counters(&baseline_id).map_err(MonitorFailure::Source)
    })
    .await
    .map_err(|_| MonitorFailure::Unavailable)??;
    Ok((interface.id, baseline))
}

#[tauri::command]
pub(crate) async fn monitor_start(
    window: WebviewWindow,
    interface_id: String,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
    native_dialogs: State<'_, NativeFileActions>,
) -> Result<(), String> {
    let _dialog = native_dialogs
        .0
        .try_lock()
        .map_err(|_| "Another native dialog is active")?;
    let engine = engine_state
        .connection()
        .ok_or("Local engine is unavailable")?;
    let app = window.app_handle();
    let (epoch, journal, cleanup) = {
        let mut runtime = lock(&monitor.runtime);
        let (epoch, journal) = runtime.begin_monitor_start(engine.generation())?;
        (
            epoch,
            journal,
            MonitorCleanup::detach(&monitor, &mut runtime, true),
        )
    };
    cleanup.stop();

    let (interface_id, baseline) = match prepare(
        &window,
        &monitor,
        &engine_state,
        &engine,
        epoch,
        interface_id,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => {
            lock(&monitor.runtime).fail(app, epoch, error);
            return Ok(());
        }
    };
    let visibility = {
        let mut runtime = lock(&monitor.runtime);
        if runtime.state.epoch() != epoch {
            return Ok(());
        }
        if ensure_current(&engine_state, &engine).is_err() {
            runtime.fail(app, epoch, MonitorFailure::Unavailable);
            return Ok(());
        }
        request_monitoring_status(app, TrayMonitoringStatus::Active)
    };
    let visible = match visibility {
        Ok(mut acknowledgement) => acknowledgement.recv().await == Some(true),
        Err(_) => false,
    };
    let mut runtime = lock(&monitor.runtime);
    if !visible || !journal.ready() || ensure_current(&engine_state, &engine).is_err() {
        runtime.fail(app, epoch, MonitorFailure::Unavailable);
        return Ok(());
    }
    if runtime.state.epoch() != epoch {
        return Ok(());
    }
    let session = match JournalSession::start(&journal, baseline) {
        Ok(session) => session,
        Err(gap) => {
            journal.require_recovery();
            runtime.gap = Some(gap);
            runtime.fail(app, epoch, MonitorFailure::Unavailable);
            return Ok(());
        }
    };
    let Some(epoch) = runtime.state.start(epoch, interface_id.clone(), baseline) else {
        journal.require_recovery();
        return Ok(());
    };
    runtime.session = Some(session);
    runtime.last_sample_at_ms = None;
    runtime.gap = None;
    let worker_journal = Arc::clone(&journal);

    let owned_runtime = Arc::downgrade(&monitor.runtime);
    let owned_engine = Arc::downgrade(&engine);
    let worker_app = app.clone();
    match MonitorWorker::start(move || {
        let Some(runtime) = owned_runtime.upgrade() else {
            return false;
        };
        let Some(engine) = owned_engine.upgrade() else {
            return false;
        };
        let Some(engine_state) = worker_app.try_state::<EngineStatus>() else {
            return false;
        };
        let mut runtime = lock(&runtime);
        if !runtime.state.is_running(epoch) {
            return false;
        }
        if ensure_current(&engine_state, &engine).is_err() {
            // The supervisor ends this generation and recovers any spooled observations.
            return false;
        }
        match read_counters(&interface_id) {
            Ok(counters) => {
                let Some(session) = runtime.session.as_mut() else {
                    return false;
                };
                match session.sample(&worker_journal, counters) {
                    Ok(observed_at_ms) => {
                        if runtime.state.sample(epoch, &interface_id, counters) {
                            runtime.last_sample_at_ms = Some(observed_at_ms);
                            true
                        } else {
                            false
                        }
                    }
                    Err(gap) => {
                        runtime.gap = Some(gap);
                        if gap == CoverageGap::CounterDiscontinuity {
                            runtime.end_session(Some(DeliveryEvent::Unavailable));
                        } else {
                            runtime.session = None;
                            worker_journal.require_recovery();
                        }
                        runtime.fail(&worker_app, epoch, MonitorFailure::Unavailable);
                        false
                    }
                }
            }
            Err(error) => {
                runtime.end_session(Some(DeliveryEvent::Unavailable));
                runtime.fail(&worker_app, epoch, MonitorFailure::Source(error));
                false
            }
        }
    }) {
        Ok(worker) => runtime.worker = Some(worker),
        Err(_) => {
            runtime.end_session(Some(DeliveryEvent::Unavailable));
            runtime.fail(app, epoch, MonitorFailure::Unavailable);
        }
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn monitor_pause(app: AppHandle) {
    pause_from_tray(&app);
}

#[tauri::command]
pub(crate) fn monitor_revoke(app: AppHandle) {
    stop_monitoring(&app, Some(DeliveryEvent::Revoke));
}

#[cfg(all(test, target_os = "macos"))]
#[path = "desktop_monitor_tests.rs"]
mod tests;
