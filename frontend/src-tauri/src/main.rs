//! [INPUT]: Uses the bundled renderer, platform application data and resource paths, and the sidecar supervisor. Registers native providers, DANIE reference, model and incident actions, notification services, offline PCAP review and rollback on macOS.
//! [OUTPUT]: Owns native commands, the authenticated engine lifecycle, and macOS paired startup promotion or fallback.
//! [POS]: Serializes capture handoff, child replacement, and quit. Capture ownership retains the exclusive backup reservation until the helper is reaped.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#[allow(dead_code)]
mod danie_codecs;
#[allow(dead_code)]
mod danie_pake;
#[cfg(target_os = "macos")]
mod danie_fusion;
#[cfg(target_os = "macos")]
mod danie_fleet;
#[cfg(target_os = "macos")]
mod danie_notify;
#[cfg(target_os = "macos")]
mod danie_incidents;
#[cfg(target_os = "macos")]
mod danie_model;
#[cfg(target_os = "macos")]
mod danie_peer_flow;
#[cfg(target_os = "macos")]
mod danie_counter_history;
#[cfg(target_os = "macos")]
mod danie_twin;
#[cfg(target_os = "macos")]
mod danie_peer_status;

#[cfg(any(target_os = "macos", test))]
mod ai_provider_approval;
#[cfg(any(target_os = "macos", test))]
mod ai_provider_keychain;
#[cfg(target_os = "macos")]
mod ai_provider_status;
#[cfg(target_os = "macos")]
mod gemini_api;
#[cfg(target_os = "macos")]
mod byok_provider;
#[cfg(target_os = "macos")]
mod byok_commands;
#[cfg(target_os = "macos")]
mod byok_workspace;
#[cfg(target_os = "macos")]
mod openai_api;
#[cfg(target_os = "macos")]
mod anthropic_api;
#[cfg(target_os = "macos")]
mod chat_completions_api;
#[cfg(target_os = "macos")]
mod custom_provider_endpoint;
#[cfg(target_os = "macos")]
mod capture_preview;
#[cfg(target_os = "macos")]
mod capture_flow_metadata;
#[cfg(target_os = "macos")]
mod gemini_audit;
#[cfg(target_os = "macos")]
mod gemini_broker;
#[cfg(target_os = "macos")]
mod gemini_https;
#[cfg(target_os = "macos")]
mod gemini_input;
#[cfg(target_os = "macos")]
mod gemini_profile;
#[cfg(target_os = "macos")]
mod backup_files;
#[cfg(target_os = "macos")]
mod backup_keychain;
#[cfg(target_os = "macos")]
mod backup_operations;
#[cfg(target_os = "macos")]
mod counterfactual_state;
#[cfg(target_os = "macos")]
mod counterfactual_types;
mod desktop_features;
#[cfg(target_os = "macos")]
mod desktop_analysis;
#[cfg(target_os = "macos")]
mod desktop_intelligence;
#[cfg(target_os = "macos")]
mod desktop_monitor;
#[cfg(target_os = "macos")]
mod desktop_monitor_pause_action;
#[cfg(target_os = "macos")]
mod desktop_pairing;
#[cfg(target_os = "macos")]
mod desktop_endpoint_rotation;
#[cfg(target_os = "macos")]
mod endpoint_rotation_wire;
#[cfg(target_os = "macos")]
mod desktop_endpoint_telemetry;
#[cfg(target_os = "macos")]
mod desktop_endpoint_flow;
#[cfg(target_os = "macos")]
mod desktop_tray;
#[cfg(target_os = "macos")]
mod endpoint_counter_wire;
#[cfg(target_os = "macos")]
mod endpoint_counter_deferred_wire;
#[cfg(target_os = "macos")]
mod endpoint_flow;
#[cfg(target_os = "macos")]
mod endpoint_flow_capture;
#[cfg(target_os = "macos")]
mod endpoint_flow_wire;
#[cfg(target_os = "macos")]
mod endpoint_enrollment;
#[cfg(target_os = "macos")]
mod endpoint_enrollment_proof;
#[cfg(target_os = "macos")]
mod endpoint_enrollment_protocol;
#[cfg(target_os = "macos")]
mod endpoint_enrollment_exchange;
#[cfg(target_os = "macos")]
mod endpoint_enrollment_io;
#[cfg(target_os = "macos")]
mod endpoint_invitation_bundle;
#[cfg(target_os = "macos")]
mod endpoint_pairing_qr;
#[cfg(target_os = "macos")]
mod endpoint_pairing_camera;
#[cfg(target_os = "macos")]
mod endpoint_pairing_consent;
#[cfg(target_os = "macos")]
mod endpoint_pairing_connection;
#[cfg(target_os = "macos")]
mod endpoint_pairing_host;
#[cfg(target_os = "macos")]
mod endpoint_pairing_peer_key;
#[cfg(target_os = "macos")]
mod endpoint_pairing_identity;
#[cfg(target_os = "macos")]
mod endpoint_pairing_listener;
#[cfg(target_os = "macos")]
mod endpoint_pairing_tls_client;
#[cfg(target_os = "macos")]
mod endpoint_pairing_tls_server;
#[cfg(target_os = "macos")]
mod endpoint_peer_client;
#[cfg(target_os = "macos")]
mod endpoint_telemetry;
#[cfg(target_os = "macos")]
mod endpoint_telemetry_wire;
#[cfg(target_os = "macos")]
mod evidence_graph_types;
#[cfg(target_os = "macos")]
mod intel_pack_files;
#[cfg(target_os = "macos")]
mod live_flow_delivery;
#[cfg(target_os = "macos")]
mod live_flow_outbox;
#[cfg(target_os = "macos")]
mod live_flow_session;
#[cfg(target_os = "macos")]
mod live_flow_source;
#[cfg(target_os = "macos")]
mod live_flow_window;
#[cfg(target_os = "macos")]
mod monitor_consent;
#[cfg(target_os = "macos")]
mod monitor_neighbors;
#[cfg(target_os = "macos")]
mod native_confirmation;
#[cfg(target_os = "macos")]
mod monitor_source;
#[cfg(target_os = "macos")]
mod monitor_state;
#[cfg(target_os = "macos")]
mod monitor_worker;
#[cfg(target_os = "macos")]
mod native_files;
#[cfg(target_os = "macos")]
mod ollama_catalog;
#[cfg(target_os = "macos")]
mod ollama_daemon;
#[cfg(target_os = "macos")]
mod ollama_endpoint;
#[cfg(target_os = "macos")]
mod ollama_http;
#[cfg(target_os = "macos")]
mod ollama_probe;
#[cfg(target_os = "macos")]
mod ollama_stream;
#[cfg(target_os = "macos")]
mod paired_capture;
#[cfg(target_os = "macos")]
mod paired_replay_consent;
#[cfg(target_os = "macos")]
mod rollback_capture_action;
#[cfg(target_os = "macos")]
mod rollback_evidence;
#[cfg(target_os = "macos")]
mod rollback_installer;
#[cfg(target_os = "macos")]
mod rollback_running_bundle;
#[cfg(target_os = "macos")]
mod rollback_trust;
#[cfg(target_os = "macos")]
mod recovery_consent;
#[cfg(target_os = "macos")]
mod recovery_resolver;
#[cfg(target_os = "macos")]
mod recovery_selection;
#[cfg(target_os = "macos")]
mod recovery_workspace;
mod runtime_status;
mod sidecar_protocol;
mod sidecar_supervisor;
#[cfg(target_os = "macos")]
mod single_instance;
#[cfg(target_os = "macos")]
mod telemetry_delivery;
#[cfg(target_os = "macos")]
mod telemetry_journal;
#[cfg(target_os = "macos")]
mod telemetry_spool;
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod windows;
mod workspace_inspection;

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
use desktop_monitor::NativeStop;
#[cfg(target_os = "macos")]
use monitor_worker::MonitorWorker;
#[cfg(target_os = "macos")]
use recovery_workspace::RecoveryWorkspace;
use runtime_status::{EnginePhase, EngineStatus};
use sidecar_supervisor::RunningSidecar;
#[cfg(target_os = "macos")]
use single_instance::PrimaryInstance;
use tauri::{webview::NewWindowResponse, Manager, RunEvent, WebviewWindow, WindowEvent};
#[cfg(target_os = "macos")]
use telemetry_journal::TelemetryJournal;

const STATUS_INTERVAL: Duration = Duration::from_millis(200);
const RESTART_DELAY: Duration = Duration::from_millis(250);
const RENDERER_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_CRASHES: u64 = 2;

#[cfg(target_os = "macos")]
use std::sync::mpsc;

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureFailure {
    Busy,
    StaleGeneration,
    Timeout,
    Quitting,
    SupervisorStopped,
    ReapFailed,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct QuitGate {
    stop: Arc<AtomicBool>,
    launch: Mutex<()>,
}

#[cfg(target_os = "macos")]
impl QuitGate {
    // Only the handoff or helper spawn runs under this lock. Helper I/O runs outside it.
    fn while_live<T>(&self, operation: impl FnOnce() -> T) -> Result<T, CaptureFailure> {
        let _launch = self.launch.lock().unwrap_or_else(|error| error.into_inner());
        if self.stop.load(Ordering::Acquire) {
            return Err(CaptureFailure::Quitting);
        }
        Ok(operation())
    }

    fn quit(&self) {
        let _launch = self.launch.lock().unwrap_or_else(|error| error.into_inner());
        self.stop.store(true, Ordering::Release);
    }
}

#[cfg(target_os = "macos")]
struct CaptureOwnership {
    workspace: PathBuf,
    recovered: bool,
    generation: u64,
    quit: Arc<QuitGate>,
    // Drop the backup reservation before waking the supervisor for restart.
    reservation: backup_operations::CaptureReservation,
    _release: mpsc::Sender<()>,
}

#[cfg(target_os = "macos")]
impl CaptureOwnership {
    // The caller retains ownership until the spawned maintenance child is reaped.
    fn start_helper<T>(&self, spawn: impl FnOnce(&Path, bool, u64) -> T) -> Result<T, CaptureFailure> {
        self.quit.while_live(|| spawn(&self.workspace, self.recovered, self.generation))
    }
}

#[cfg(target_os = "macos")]
type CaptureResult = Result<CaptureOwnership, CaptureFailure>;

#[cfg(target_os = "macos")]
struct CaptureRequest {
    generation: u64,
    workspace: PathBuf,
    deadline: Instant,
    reply: mpsc::Sender<CaptureResult>,
}

#[cfg(target_os = "macos")]
impl CaptureRequest {
    fn handoff(
        self,
        workspace: &Path,
        recovered: bool,
        quit: &Arc<QuitGate>,
        reservation: backup_operations::CaptureReservation,
        drained: Result<(), &'static str>,
        reaped: io::Result<()>,
    ) -> bool {
        if reaped.is_err() {
            let _ = self.reply.send(Err(CaptureFailure::ReapFailed));
            return false;
        }
        if drained.is_err() {
            let _ = self.reply.send(Err(CaptureFailure::Timeout));
            // The old engine is gone. Restore service on the pinned root.
            return true;
        }
        let (release, released) = mpsc::channel();
        let ownership = CaptureOwnership {
            workspace: workspace.to_owned(), recovered, generation: self.generation,
            quit: Arc::clone(quit), reservation, _release: release,
        };
        let result = quit.while_live(|| {
            if Instant::now() >= self.deadline {
                Err(CaptureFailure::Timeout)
            } else {
                Ok(self.reply.send(Ok(ownership)).is_ok())
            }
        }).and_then(|grant| grant);
        match result {
            Ok(true) => { let _ = released.recv(); }
            Ok(false) => {}
            Err(error) => { let _ = self.reply.send(Err(error)); }
        }
        true
    }
}

struct EngineWorker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    #[cfg(target_os = "macos")]
    capture: mpsc::SyncSender<CaptureRequest>,
    #[cfg(target_os = "macos")]
    quit: Arc<QuitGate>,
}

impl EngineWorker {
    fn start(
        window: WebviewWindow,
        #[cfg(not(target_os = "macos"))] workspace: PathBuf,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let cancellation = Arc::clone(&stop);
        #[cfg(target_os = "macos")]
        let (capture, requests) = mpsc::sync_channel(1);
        #[cfg(target_os = "macos")]
        let quit = Arc::new(QuitGate { stop: Arc::clone(&stop), ..Default::default() });
        #[cfg(target_os = "macos")]
        let supervisor_quit = Arc::clone(&quit);
        let thread = thread::Builder::new()
            .name("drishti-engine-supervisor".into())
            .spawn(move || supervise_engine(
                &window,
                #[cfg(not(target_os = "macos"))]
                &workspace,
                &cancellation,
                #[cfg(target_os = "macos")]
                requests,
                #[cfg(target_os = "macos")]
                &supervisor_quit,
            ))?;
        Ok(Self {
            stop, thread,
            #[cfg(target_os = "macos")]
            capture,
            #[cfg(target_os = "macos")]
            quit,
        })
    }

    #[cfg(target_os = "macos")]
    // Called from a native background task after verification and consent.
    fn stop_for_capture(
        app: &tauri::AppHandle,
        generation: u64,
        workspace: PathBuf,
        expires_at: Instant,
    ) -> CaptureResult {
        let deadline = expires_at.min(Instant::now() + Duration::from_secs(15));
        let (reply, result) = mpsc::channel();
        let quit = {
            let state = app.state::<Mutex<Option<EngineWorker>>>();
            let worker = state.lock().unwrap_or_else(|error| error.into_inner());
            let worker = worker.as_ref().ok_or(CaptureFailure::SupervisorStopped)?;
            worker.quit.while_live(|| worker.capture.try_send(CaptureRequest {
                generation, workspace, deadline, reply,
            }))?.map_err(|error| match error {
                mpsc::TrySendError::Full(_) => CaptureFailure::Busy,
                mpsc::TrySendError::Disconnected(_) => CaptureFailure::SupervisorStopped,
            })?;
            Arc::clone(&worker.quit)
        };
        match result.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(result) => quit.while_live(|| result)?,
            Err(_) if quit.stop.load(Ordering::Acquire) => Err(CaptureFailure::Quitting),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(CaptureFailure::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(CaptureFailure::SupervisorStopped),
        }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.thread.join();
    }
}

#[cfg(target_os = "macos")]
fn start_paired_engine(
    launcher: &Path,
    root: &Path,
    ticket: &recovery_selection::PairedActivationTicket,
    trial: bool,
    generation: u64,
    quit: &QuitGate,
) -> Result<RunningSidecar, String> {
    let release = rollback_trust::approved_release(&ticket.claims.installer.release_id)
        .map_err(|_| "The paired workspace release is not approved")?;
    if release.capture_protocol_version() != 3
        || release.approval().workspace_schema != ticket.claims.schema_version
    {
        return Err("The paired workspace requires a compatible approved release".into());
    }
    rollback_running_bundle::verify_running_bundle(&release, &ticket.claims.cdhash)
        .map_err(|_| "The running app does not match the paired workspace release")?;
    quit.while_live(|| ()).map_err(|_| "Paired recovery startup stopped")?;
    let key = backup_keychain::key_for_recovery()
        .map_err(|_| "The paired workspace verification key is unavailable")?;
    RunningSidecar::start(
        launcher,
        root,
        true,
        generation,
        &quit.stop,
        &quit.launch,
        Some(sidecar_supervisor::PairedStartup { ticket, trial, key: key.as_bytes() }),
    )
}

#[cfg(target_os = "macos")]
fn try_paired_trial(
    window: &WebviewWindow,
    launcher: &Path,
    choice: &recovery_selection::RecoverySelection,
    generation: u64,
    quit: &QuitGate,
) -> Result<(PathBuf, RunningSidecar), String> {
    use recovery_selection::RecoverySelection;

    let RecoverySelection::PendingPaired { ticket, .. } = choice else {
        return Err("No paired workspace is scheduled".into());
    };
    let state = window.state::<RecoveryWorkspace>();
    let actions = window.state::<desktop_features::NativeFileActions>();
    let _action = actions.0.try_lock().map_err(|_| {
        state.mark_paired_unavailable();
        "Another native action prevented the paired workspace trial"
    })?;
    let started = (|| {
        let root = state.resolve(choice)?;
        let mut engine = start_paired_engine(launcher, &root, ticket, true, generation, quit)?;
        let promotion = quit.while_live(|| {
            if !engine.is_running() {
                return Err("The paired workspace engine exited before activation".into());
            }
            state.promote_paired_trial()
        });
        match promotion {
            Ok(Ok(())) => Ok((root, engine)),
            result => {
                let error = match result {
                    Ok(Err(error)) => error,
                    _ => "Paired recovery startup stopped".into(),
                };
                engine.reap_for_capture().map_err(|_| "Could not reap the trial engine")?;
                Err(error)
            }
        }
    })();
    let _ = quit.while_live(|| {
        if started.is_err() {
            state.reject_paired_trial();
        }
    });
    started
}

#[cfg(target_os = "macos")]
fn start_active_workspace(
    window: &WebviewWindow,
    launcher: &Path,
    generation: u64,
    quit: &QuitGate,
) -> Result<(PathBuf, bool, RunningSidecar), String> {
    use recovery_selection::RecoverySelection;

    let state = window.state::<RecoveryWorkspace>();
    let choice = state.active()?;
    let recovered = !matches!(choice, RecoverySelection::Primary);
    let root = state.resolve(&choice).inspect_err(|_| {
        if matches!(choice, RecoverySelection::Paired { .. }) {
            state.mark_paired_unavailable();
        }
    })?;
    let engine = match choice {
        RecoverySelection::Paired { ticket } => {
            start_paired_engine(launcher, &root, &ticket, false, generation, quit).inspect_err(|_| {
                state.mark_paired_unavailable();
            })?
        }
        _ => RunningSidecar::start(launcher, &root, recovered, generation, &quit.stop, &quit.launch, None)?,
    };
    Ok((root, recovered, engine))
}

fn supervise_engine(
    window: &WebviewWindow,
    #[cfg(not(target_os = "macos"))] workspace: &Path,
    cancellation: &AtomicBool,
    #[cfg(target_os = "macos")] requests: mpsc::Receiver<CaptureRequest>,
    #[cfg(target_os = "macos")] quit: &Arc<QuitGate>,
) {
    let launcher = match bundled_launcher(window) {
        Ok(path) => path,
        Err(error) => {
            report_status(window, EnginePhase::Unavailable, 1);
            eprintln!("DrishtiNet: {error}");
            return;
        }
    };
    let mut crashes = 0;
    #[allow(unused_labels)]
    'generations: for generation in 1..=u64::MAX {
        if cancellation.load(Ordering::Relaxed) {
            return;
        }
        if generation > 1 {
            thread::sleep(RESTART_DELAY);
        }
        #[cfg(target_os = "macos")]
        let started = {
            let state = window.state::<RecoveryWorkspace>();
            if let Some(choice) = state.pending().filter(|_| generation == 1) {
                match try_paired_trial(window, &launcher, choice, generation, quit) {
                    Ok((root, engine)) => Ok((root, true, engine)),
                    Err(error) => {
                        if cancellation.load(Ordering::Acquire) {
                            return;
                        }
                        eprintln!("DrishtiNet: Paired recovery trial failed. {error}");
                        report_status(window, EnginePhase::Restarting, generation + 1);
                        continue 'generations;
                    }
                }
            } else {
                start_active_workspace(window, &launcher, generation, quit)
            }
        };
        #[cfg(not(target_os = "macos"))]
        let started = RunningSidecar::start(
            &launcher,
            workspace,
            false,
            generation,
            cancellation,
        );
        let started = match started {
            Ok(started) => started,
            Err(error) => {
                if !cancellation.load(Ordering::Relaxed) {
                    report_status(window, EnginePhase::Unavailable, generation);
                    eprintln!("DrishtiNet: {error}");
                }
                return;
            }
        };
        #[cfg(target_os = "macos")]
        let (root, recovered, mut engine) = started;
        #[cfg(target_os = "macos")]
        let workspace = root.as_path();
        #[cfg(not(target_os = "macos"))]
        let mut engine = started;
        if cancellation.load(Ordering::Relaxed) {
            return;
        }
        let ready = engine.ready();
        #[cfg(target_os = "macos")]
        let telemetry = TelemetryJournal::open(workspace, recovered, &ready)
            .ok()
            .map(Arc::new);
        #[cfg(target_os = "macos")]
        let delivery = telemetry.as_ref().and_then(|journal| {
            let journal = Arc::clone(journal);
            let ready = Arc::clone(&ready);
            let app = window.app_handle().clone();
            let mut retry_at = Instant::now();
            let mut backoff = Duration::from_secs(1);
            MonitorWorker::start_periodic("drishti-telemetry-delivery", Duration::ZERO, move || {
                if Instant::now() >= retry_at {
                    if journal.deliver(&ready).is_ok() {
                        backoff = Duration::from_secs(1);
                    } else {
                        if journal.pressured() {
                            desktop_monitor::storage_pressure(&app, &journal);
                        }
                        retry_at = Instant::now() + backoff;
                        backoff = (backoff * 2).min(Duration::from_secs(16));
                    }
                }
                true
            })
            .ok()
        });
        #[cfg(target_os = "macos")]
        desktop_monitor::set_telemetry(
            window.app_handle(),
            telemetry.clone().filter(|_| delivery.is_some()),
        );
        if window.state::<EngineStatus>().publish(ready.clone()) {
            announce_status(window, EnginePhase::Ready, generation);
        }
        #[cfg(target_os = "macos")]
        let final_delivery = || {
            if let Some(journal) = telemetry.as_ref() {
                let _ = journal.deliver(&ready);
            }
        };
        while !cancellation.load(Ordering::Relaxed) && engine.is_running() {
            #[cfg(target_os = "macos")]
            if let Ok(request) = requests.recv_timeout(STATUS_INTERVAL) {
                if !engine.is_running() {
                    let _ = request.reply.send(Err(CaptureFailure::SupervisorStopped));
                    continue;
                }
                if request.generation != generation || request.workspace.as_path() != workspace {
                    let _ = request.reply.send(Err(CaptureFailure::StaleGeneration));
                    continue;
                }
                if Instant::now() >= request.deadline {
                    let _ = request.reply.send(Err(CaptureFailure::Timeout));
                    continue;
                }
                let actions = window.state::<desktop_features::NativeFileActions>();
                let Ok(_action) = actions.0.try_lock() else {
                    let _ = request.reply.send(Err(CaptureFailure::Busy));
                    continue;
                };
                let jobs = window.state::<backup_operations::BackupJobs>();
                let Some(reservation) = jobs.reserve_capture() else {
                    let _ = request.reply.send(Err(CaptureFailure::Busy));
                    continue;
                };
                let retired = quit.while_live(|| {
                    window.state::<EngineStatus>().retire_for_capture(generation)
                });
                if retired != Ok(true) {
                    let _ = request.reply.send(Err(retired.err().unwrap_or(CaptureFailure::StaleGeneration)));
                    continue;
                }
                window.state::<gemini_broker::ExternalProviders>().suspend();
                desktop_monitor_pause_action::cancel(window.app_handle());
                desktop_endpoint_telemetry::retire(window);
                desktop_pairing::retire(window);
                desktop_endpoint_rotation::retire(window);
                announce_status(window, EnginePhase::Unavailable, generation);
                window.state::<counterfactual_state::CounterfactualState>()
                    .invalidate_generation(generation);
                desktop_monitor::engine_unavailable(window.app_handle());
                let drain_deadline = request.deadline.min(Instant::now() + RENDERER_DRAIN_TIMEOUT);
                let drained = NativeStop::Capture.drain(
                    delivery, || ready.retire_and_drain(drain_deadline), final_delivery,
                );
                let reaped = engine.reap_for_capture();
                drop(telemetry);
                if !request.handoff(workspace, recovered, quit, reservation, drained, reaped) {
                    return;
                }
                if cancellation.load(Ordering::Acquire) {
                    return;
                }
                let Some(next) = generation.checked_add(1) else { return };
                report_status(window, EnginePhase::Restarting, next);
                crashes = 0;
                continue 'generations;
            }
            #[cfg(not(target_os = "macos"))]
            thread::sleep(STATUS_INTERVAL);
        }
        #[cfg(target_os = "macos")]
        window
            .state::<counterfactual_state::CounterfactualState>()
            .invalidate_generation(generation);
        if !cancellation.load(Ordering::Relaxed) {
            crashes += 1;
            if crashes < MAX_CRASHES && generation < u64::MAX {
                report_status(window, EnginePhase::Restarting, generation + 1);
            } else {
                report_status(window, EnginePhase::Unavailable, generation);
            }
        }
        if cancellation.load(Ordering::Acquire) {
            #[cfg(target_os = "macos")]
            let drained = {
                desktop_monitor::quit_monitoring(window.app_handle());
                NativeStop::Quit.drain(delivery, || {
                    ready.retire_and_drain(Instant::now() + RENDERER_DRAIN_TIMEOUT)
                }, final_delivery)
            };
            #[cfg(not(target_os = "macos"))]
            let drained = ready.retire_and_drain(Instant::now() + RENDERER_DRAIN_TIMEOUT);
            if let Err(error) = drained {
                eprintln!("DrishtiNet: {error}");
            }
            return;
        }
        if crashes >= MAX_CRASHES {
            return;
        }
    }
}

#[cfg(target_os = "macos")]
fn bundled_launcher(_window: &WebviewWindow) -> Result<PathBuf, String> {
    let app_executable =
        std::env::current_exe().map_err(|_| "Could not locate the application bundle")?;
    Ok(app_executable
        .parent()
        .ok_or("Could not locate the packaged engine launcher")?
        .join("drishtinet-sidecar"))
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
fn bundled_launcher(window: &WebviewWindow) -> Result<PathBuf, String> {
    Ok(window
        .path()
        .resource_dir()
        .map_err(|_| "Could not locate packaged resources")?
        .join("sidecar")
        .join("runtime")
        .join("drishtinet-engine.exe"))
}

fn report_status(window: &WebviewWindow, phase: EnginePhase, generation: u64) {
    if window.state::<EngineStatus>().update(phase, generation) {
        #[cfg(target_os = "macos")]
        {
            window.state::<gemini_broker::ExternalProviders>().suspend();
            desktop_monitor_pause_action::cancel(window.app_handle());
            desktop_endpoint_telemetry::retire(window);
            desktop_pairing::retire(window);
                desktop_endpoint_rotation::retire(window);
            desktop_monitor::engine_unavailable(window.app_handle());
        }
        announce_status(window, phase, generation);
    }
}

fn announce_status(window: &WebviewWindow, phase: EnginePhase, generation: u64) {
    let status = match phase {
        EnginePhase::Starting => "Starting local engine",
        EnginePhase::Ready => "Local engine ready",
        EnginePhase::Restarting => "Restarting local engine",
        EnginePhase::Unavailable => "Local engine unavailable",
        EnginePhase::Stopping => "Stopping local engine",
    };
    let status_window = window.clone();
    let _ = window.run_on_main_thread(move || {
        let _ = status_window.set_title(&format!("DrishtiNet | {status}"));
    });
    eprintln!("DrishtiNet: {status} (generation {generation})");
}

#[cfg(target_os = "macos")]
fn main() -> tauri::Result<()> {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(EngineStatus::default())
        .manage(ai_provider_status::OllamaProvider::default())
        .manage(gemini_broker::ProviderModeSwitch::default())
        .manage(gemini_broker::ExternalProviders::default())
        .manage(capture_preview::CapturePreviewState::default())
        .manage(desktop_features::NativeFileActions::default())
        .manage(backup_operations::BackupJobs::default())
        .manage(desktop_monitor::DesktopMonitor::default())
        .manage(desktop_monitor_pause_action::PauseActions::default())
        .manage(desktop_pairing::DesktopPairing::default())
        .manage(desktop_endpoint_rotation::RotationService::default())
        .manage(desktop_endpoint_telemetry::EndpointTelemetry::default())
        .manage(counterfactual_state::CounterfactualState::default())
        .invoke_handler(tauri::generate_handler![
            runtime_status::runtime_status,
            ai_provider_status::ai_ollama_status,
            ai_provider_status::ai_ollama_configure,
            ai_provider_status::ai_ollama_check,
            ai_provider_status::ai_ollama_select_model,
            ai_provider_status::ai_ollama_generate,
            ai_provider_status::advisory::ai_ollama_propose,
            ai_provider_status::ai_ollama_cancel,
            byok_commands::ai_gemini_status,
            byok_commands::ai_gemini_configure,
            byok_commands::ai_gemini_set_credential,
            byok_commands::ai_gemini_remove_credential,
            byok_commands::ai_gemini_check,
            byok_commands::ai_gemini_select_model,
            byok_commands::ai_gemini_generate,
            byok_commands::ai_gemini_cancel,
            byok_commands::ai_openai_status,
            byok_commands::ai_openai_configure,
            byok_commands::ai_openai_set_credential,
            byok_commands::ai_openai_remove_credential,
            byok_commands::ai_openai_check,
            byok_commands::ai_openai_select_model,
            byok_commands::ai_openai_generate,
            byok_commands::ai_openai_cancel,
            byok_commands::ai_anthropic_status,
            byok_commands::ai_anthropic_configure,
            byok_commands::ai_anthropic_set_credential,
            byok_commands::ai_anthropic_remove_credential,
            byok_commands::ai_anthropic_check,
            byok_commands::ai_anthropic_select_model,
            byok_commands::ai_anthropic_generate,
            byok_commands::ai_anthropic_cancel,
            byok_commands::ai_groq_status,
            byok_commands::ai_groq_configure,
            byok_commands::ai_groq_set_credential,
            byok_commands::ai_groq_remove_credential,
            byok_commands::ai_groq_check,
            byok_commands::ai_groq_select_model,
            byok_commands::ai_groq_generate,
            byok_commands::ai_groq_cancel,
            byok_commands::ai_nvidia_status,
            byok_commands::ai_nvidia_configure,
            byok_commands::ai_nvidia_set_credential,
            byok_commands::ai_nvidia_remove_credential,
            byok_commands::ai_nvidia_check,
            byok_commands::ai_nvidia_select_model,
            byok_commands::ai_nvidia_generate,
            byok_commands::ai_nvidia_cancel,
            byok_commands::ai_custom_status,
            byok_commands::ai_custom_configure,
            byok_commands::ai_custom_set_credential,
            byok_commands::ai_custom_remove_credential,
            byok_commands::ai_custom_check,
            byok_commands::ai_custom_select_model,
            byok_commands::ai_custom_generate,
            byok_commands::ai_custom_cancel,
            capture_preview::desktop_capture_preview_status,
            capture_preview::desktop_capture_preview,
            capture_preview::desktop_capture_preview_cancel,
            capture_preview::desktop_save_capture,
            capture_preview::desktop_capture_history,
            recovery_workspace::recovery_workspace_status,
            recovery_workspace::recovery_select_workspace,
            desktop_features::desktop_inventory,
            desktop_features::desktop_graph,
            desktop_analysis::desktop_analyze_url,
            desktop_analysis::desktop_analyze_configuration,
            desktop_intelligence::desktop_intel_status,
            desktop_intelligence::desktop_prediction_status,
            desktop_intelligence::desktop_counter_shadow,
            desktop_intelligence::desktop_intel_catalog,
            desktop_intelligence::desktop_intel_import,
            desktop_intelligence::desktop_intel_rollback,
            desktop_intelligence::desktop_evidence_graph,
            desktop_intelligence::desktop_asset_detail,
            desktop_intelligence::asset_package::desktop_review_asset_package,
            desktop_intelligence::asset_observations::desktop_record_asset_package_observation,
            desktop_intelligence::asset_observations::desktop_list_asset_package_observations,
            desktop_intelligence::asset_observations::desktop_check_asset_package_observation,
            desktop_intelligence::desktop_counterfactual_preview,
            desktop_intelligence::desktop_counterfactual_cancel,
            desktop_intelligence::desktop_save_advisory_review,
            desktop_intelligence::desktop_advisory_review_history,
            desktop_intelligence::desktop_save_topology_checkpoint,
            desktop_intelligence::desktop_list_topology_checkpoints,
            desktop_intelligence::desktop_read_topology_checkpoint,
            desktop_features::desktop_forecast,
            workspace_inspection::desktop_telemetry_history,
            workspace_inspection::desktop_workspace_diagnostics,
            workspace_inspection::desktop_export_diagnostics,
            desktop_features::desktop_import_forecast,
            desktop_features::desktop_export_report,
            backup_operations::desktop_backup_export,
            backup_operations::desktop_backup_recover,
            backup_operations::desktop_import_legacy_copy,
            desktop_monitor::monitor_capabilities,
            desktop_monitor::monitor_status,
            desktop_monitor::monitor_start,
            desktop_monitor::monitor_pause,
            desktop_monitor_pause_action::monitor_pause_preview,
            desktop_monitor_pause_action::monitor_pause_confirm,
            desktop_monitor_pause_action::monitor_pause_cancel,
            desktop_monitor_pause_action::monitor_pause_check_audit,
            desktop_monitor::monitor_revoke,
            desktop_monitor::monitor_neighbors,
            desktop_monitor::monitor_save_neighbors,
            desktop_monitor::monitor_neighbor_history,
            desktop_monitor::live_flows::monitor_start_live_flow,
            desktop_monitor::live_flows::monitor_live_flow_status,
            desktop_monitor::live_flows::monitor_stop_live_flow,
            desktop_monitor::live_flows::monitor_live_flow_history,
            desktop_pairing::pairing_interfaces,
            desktop_pairing::pairing_status,
            desktop_pairing::pairing_host,
            desktop_pairing::pairing_host_qr,
            desktop_pairing::pairing_host_text,
            desktop_pairing::join::pairing_join,
            desktop_pairing::join::pairing_join_qr,
            desktop_pairing::join::pairing_join_camera,
            desktop_pairing::join::pairing_join_text,
            desktop_pairing::pairing_cancel,
            desktop_pairing::pairing_list_peers,
            desktop_endpoint_telemetry::endpoint_telemetry_listen,
            desktop_endpoint_telemetry::endpoint_telemetry_connect,
            desktop_endpoint_flow::endpoint_flow_listen,
            desktop_endpoint_flow::endpoint_flow_connect,
            danie_peer_flow::danie_peer_flow_history,
            danie_counter_history::danie_peer_counter_history,
            danie_peer_flow::danie_peer_flow_graph,
            danie_fusion::danie_fusion_shadow,
            danie_fleet::danie_fleet_coverage,
            danie_twin::danie_peer_flow_twin,
            desktop_endpoint_telemetry::endpoint_telemetry_status,
            desktop_endpoint_telemetry::endpoint_telemetry_stop,
            danie_peer_status::danie_peer_monitoring,
            danie_peer_status::danie_peer_approve_host,
            danie_peer_status::danie_reference_approve,
            danie_incidents::danie_list_incidents,
            danie_incidents::danie_incident_detail,
            danie_incidents::danie_incident_evidence,
            danie_incidents::danie_incident_review,
            danie_model::danie_model_status,
            danie_model::danie_model_change,
            #[cfg(target_os = "macos")]
            danie_model::danie_training,
            danie_model::schedule::danie_evaluation_schedule,
            danie_notify::danie_notification_permission,
            danie_notify::danie_notification_open,
            desktop_pairing::pairing_revoke_peer,
            desktop_endpoint_rotation::endpoint_rotation_listen,
            desktop_endpoint_rotation::endpoint_rotation_connect,
            desktop_endpoint_rotation::endpoint_rotation_cancel,
        ])
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            let Some(mut instance) = PrimaryInstance::acquire(&data_dir).map_err(|_| {
                io::Error::other("Could not acquire the native application instance")
            })?
            else {
                // Setup has not opened a WebView, workspace, or engine in this process.
                std::process::exit(0);
            };
            let workspace = RecoveryWorkspace::new(data_dir.canonicalize()?);
            app.manage(workspace);
            let config = app
                .config()
                .app
                .windows
                .iter()
                .find(|window| window.label == "main")
                .ok_or_else(|| io::Error::other("Desktop window configuration is missing"))?;
            let window = tauri::WebviewWindowBuilder::from_config(app, config)?
                .title("DrishtiNet | Starting local engine")
                .on_navigation(|url| {
                    url.scheme() == "tauri"
                        && url.host_str() == Some("localhost")
                        && matches!(url.path(), "" | "/" | "/index.html")
                        && url.port().is_none()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                })
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            let closing_app = app.handle().clone();
            window.on_window_event(move |event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    desktop_monitor_pause_action::cancel(&closing_app);
                    closing_app.exit(0);
                }
            });
            desktop_tray::install_tray(app, desktop_monitor::pause_from_tray)?;

            let activation_window = window.clone();
            instance.listen(move || {
                let window = activation_window.clone();
                let _ = activation_window.run_on_main_thread(move || {
                    desktop_tray::focus_main_window(&window);
                });
            })?;
            app.manage(Mutex::new(Some(instance)));
            let worker = EngineWorker::start(window.clone()).ok();
            if worker.is_none() {
                report_status(&window, EnginePhase::Unavailable, 1);
            }
            app.manage(Mutex::new(worker));
            danie_notify::start(app.handle().clone());
            Ok(())
        })
        .build(tauri::generate_context!())?;
    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            desktop_monitor_pause_action::cancel(handle);
            handle.state::<gemini_broker::ExternalProviders>().stop();
            handle.state::<ai_provider_status::OllamaProvider>().stop();
            let workers = handle.state::<Mutex<Option<EngineWorker>>>();
            let worker = {
                let mut workers = workers.lock().unwrap_or_else(|error| error.into_inner());
                if let Some(worker) = workers.as_ref() {
                    worker.quit.quit();
                }
                workers.take()
            };
            let status = handle.state::<EngineStatus>();
            let generation = status.snapshot().generation;
            status.update(EnginePhase::Stopping, generation);
            danie_notify::stop(handle);
            if let Some(window) = handle.get_webview_window("main") {
                desktop_endpoint_telemetry::retire(&window);
                desktop_pairing::retire(&window);
                desktop_endpoint_rotation::retire(&window);
            }
            handle
                .state::<counterfactual_state::CounterfactualState>()
                .invalidate_generation(generation);
            #[cfg(target_os = "macos")]
            handle.state::<backup_operations::BackupJobs>().stop();
            if let Some(worker) = worker {
                worker.stop();
            }
            if let Ok(mut instance) = handle.state::<Mutex<Option<PrimaryInstance>>>().lock() {
                instance.take();
            }
        }
    });
    Ok(())
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
fn main() -> tauri::Result<()> {
    use crate::windows::instance::PrimaryInstance;

    let app = tauri::Builder::default()
        .manage(EngineStatus::default())
        .invoke_handler(tauri::generate_handler![
            runtime_status::runtime_status,
            desktop_features::desktop_inventory,
            desktop_features::desktop_graph,
            workspace_inspection::desktop_workspace_diagnostics,
        ])
        .setup(|app| {
            let Some(mut instance) = PrimaryInstance::acquire().map_err(|_| {
                io::Error::other("Could not acquire the native application instance")
            })?
            else {
                std::process::exit(0);
            };
            let root = app.path().app_local_data_dir()?.join("workspace-data");
            // Keep WebView2's inherited ACLs outside the engine's private workspace path.
            let webview_data = app
                .path()
                .local_data_dir()?
                .join(format!("{}.webview", app.config().identifier));
            let config = app
                .config()
                .app
                .windows
                .iter()
                .find(|window| window.label == "main")
                .ok_or_else(|| io::Error::other("Desktop window configuration is missing"))?;
            let window = tauri::WebviewWindowBuilder::from_config(app, config)?
                .title("DrishtiNet | Starting local engine")
                .data_directory(webview_data)
                .on_navigation(|url| {
                    url.scheme() == "http"
                        && url.host_str() == Some("tauri.localhost")
                        && matches!(url.path(), "" | "/" | "/index.html")
                        && url.port().is_none()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                })
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            let closing_app = window.app_handle().clone();
            window.on_window_event(move |event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    closing_app.exit(0);
                }
            });
            let activation_window = window.clone();
            instance
                .listen(move || {
                    let window = activation_window.clone();
                    let active = window.clone();
                    let _ = window.run_on_main_thread(move || {
                        let _ = active.unminimize();
                        let _ = active.show();
                        let _ = active.set_focus();
                    });
                })
                .map_err(|_| io::Error::other("Could not start the native activation listener"))?;
            app.manage(Mutex::new(Some(instance)));
            let worker = EngineWorker::start(window.clone(), root).ok();
            if worker.is_none() {
                report_status(&window, EnginePhase::Unavailable, 1);
            }
            app.manage(Mutex::new(worker));
            Ok(())
        })
        .build(tauri::generate_context!())?;
    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            let status = handle.state::<EngineStatus>();
            status.update(EnginePhase::Stopping, status.snapshot().generation);
            if let Ok(mut worker) = handle.state::<Mutex<Option<EngineWorker>>>().lock() {
                if let Some(worker) = worker.take() {
                    worker.stop();
                }
            }
            if let Ok(mut instance) = handle.state::<Mutex<Option<PrimaryInstance>>>().lock() {
                instance.take();
            }
        }
    });
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod capture_tests {
    use super::*;

    fn request() -> (CaptureRequest, mpsc::Receiver<CaptureResult>) {
        let (reply, result) = mpsc::channel();
        (CaptureRequest {
            generation: 7, workspace: PathBuf::from("/fixture"),
            deadline: Instant::now() + Duration::from_secs(30), reply,
        }, result)
    }

    #[test]
    fn drain_timeout_and_reap_failure_withhold_ownership() {
        let quit = Arc::new(QuitGate::default());
        for (drained, reaped, expected, can_restart) in [
            (Err("timed out"), Ok(()), CaptureFailure::Timeout, true),
            (
                Ok(()),
                Err(io::Error::other("wait failed")),
                CaptureFailure::ReapFailed,
                false,
            ),
        ] {
            let (request, result) = request();
            let reservation = backup_operations::BackupJobs::default().reserve_capture().unwrap();
            assert_eq!(
                request.handoff(Path::new("/fixture"), false, &quit, reservation, drained, reaped),
                can_restart,
            );
            assert_eq!(result.recv().unwrap().err(), Some(expected));
        }
    }

    #[test]
    fn quit_during_ownership_blocks_helper_and_restart() {
        let quit = Arc::new(QuitGate::default());
        let worker_quit = Arc::clone(&quit);
        let (request, result) = request();
        let reservation = backup_operations::BackupJobs::default().reserve_capture().unwrap();
        let worker = thread::spawn(move || {
            request.handoff(Path::new("/fixture"), true, &worker_quit, reservation, Ok(()), Ok(()));
            worker_quit.while_live(|| panic!("restart after quit"))
        });
        let ownership = result.recv().unwrap().unwrap();
        assert_eq!(ownership.start_helper(|path, recovered, generation| {
            (path.to_path_buf(), recovered, generation)
        }), Ok((PathBuf::from("/fixture"), true, 7)));
        quit.quit();
        assert_eq!(ownership.start_helper(|_, _, _| panic!("helper after quit")),
                   Err::<(), _>(CaptureFailure::Quitting));
        drop(ownership);
        assert_eq!(worker.join().unwrap(), Err::<(), _>(CaptureFailure::Quitting));
    }
}
