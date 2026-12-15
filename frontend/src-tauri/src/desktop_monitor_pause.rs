//! [INPUT]: Uses the exact native monitor session, active engine, and shared cleanup ownership.
//! [OUTPUT]: Stops the approved sampling epoch and verifies worker exit, journal close, and tray state.
//! [POS]: Owns local pause cleanup until verification settles. The caller owns approval and audit writes.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

use super::*;

const VERIFY_BUDGET: Duration = Duration::from_secs(2);
const PENDING: u8 = 0;
const CANCELLED: u8 = 1;
const APPLYING: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PauseTarget {
    generation: u64,
    epoch: MonitorEpoch,
    interface_id: String,
    journal_session_id: String,
}

impl PauseTarget {
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn monitor_epoch(&self) -> u64 {
        self.epoch.value()
    }

    pub(crate) fn journal_session_id(&self) -> &str {
        &self.journal_session_id
    }

    pub(crate) fn interface_id(&self) -> &str {
        &self.interface_id
    }

    fn from_running(runtime: &MonitorRuntime, generation: u64) -> Option<Self> {
        let epoch = runtime.state.epoch();
        if runtime.cleanup_in_progress()
            || !runtime.state.is_running(epoch)
            || runtime.worker.is_none()
            || runtime.telemetry.as_ref()?.generation != generation
        {
            return None;
        }
        Some(Self {
            generation,
            epoch,
            interface_id: runtime.state.snapshot().interface_id?,
            journal_session_id: runtime.session.as_ref()?.session_id().to_owned(),
        })
    }
}

#[derive(Clone, Default)]
pub(crate) struct PauseCancellation(Arc<AtomicU8>);

impl PauseCancellation {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire) == CANCELLED
    }

    pub(crate) fn cancel_before_effect(&self) -> bool {
        self.0
            .compare_exchange(PENDING, CANCELLED, Ordering::AcqRel, Ordering::Acquire)
            != Err(APPLYING)
    }

    fn enter_effect(&self) -> bool {
        self.0
            .compare_exchange(PENDING, APPLYING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

struct CancelOnDrop(PauseCancellation);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel_before_effect();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PauseFailure {
    StaleScope,
    Cancelled,
    DeadlineExpired,
    EffectDeadlineExpired,
    HandlerFailed,
    VerificationFailed,
    WorkerExitUnconfirmed,
    Interrupted,
}

impl PauseFailure {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::StaleScope => "stale_scope",
            Self::Cancelled => "cancelled",
            Self::DeadlineExpired | Self::EffectDeadlineExpired => "deadline_expired",
            Self::HandlerFailed => "handler_failed",
            Self::VerificationFailed => "verification_failed",
            Self::WorkerExitUnconfirmed => "worker_exit_unconfirmed",
            Self::Interrupted => "interrupted",
        }
    }

    pub(crate) fn uncertain(self) -> bool {
        matches!(
            self,
            Self::EffectDeadlineExpired | Self::WorkerExitUnconfirmed | Self::Interrupted
        )
    }
}

pub(crate) struct VerifiedPause {
    pub(crate) paused_epoch: u64,
    pub(crate) finish_by: Instant,
    _fence: MonitorCleanupFence,
}

struct DetachedPause {
    worker: MonitorWorker,
    flow: Option<LiveFlowSession>,
    session: JournalSession,
    journal: Arc<TelemetryJournal>,
    paused_epoch: MonitorEpoch,
    fence: MonitorCleanupFence,
}

struct StoppedPause {
    paused_epoch: MonitorEpoch,
    finish_by: Instant,
    outcome: Result<(), PauseFailure>,
    tray: tauri::Result<async_runtime::Receiver<bool>>,
    journal: Arc<TelemetryJournal>,
    fence: MonitorCleanupFence,
}

pub(crate) fn capture(
    app: &AppHandle,
    engine: &Arc<ReadyEngine>,
) -> Result<PauseTarget, PauseFailure> {
    let monitor = app.state::<DesktopMonitor>();
    let runtime = lock(&monitor.runtime);
    if !engine.allows_pairing() {
        return Err(PauseFailure::StaleScope);
    }
    app.state::<EngineStatus>()
        .while_current(engine, || {
            PauseTarget::from_running(&runtime, engine.generation())
        })
        .flatten()
        .ok_or(PauseFailure::StaleScope)
}

pub(crate) async fn effect(
    app: AppHandle,
    engine: Arc<ReadyEngine>,
    target: PauseTarget,
    execute_by: Instant,
    cancellation: PauseCancellation,
) -> Result<VerifiedPause, PauseFailure> {
    let _cancel = CancelOnDrop(cancellation.clone());
    let (stopped, mut stop_result) = async_runtime::channel(1);
    let (verified, mut verification_result) = async_runtime::channel(1);
    let worker_cancellation = cancellation.clone();
    async_runtime::spawn(async move {
        let worker_app = app.clone();
        let worker_engine = Arc::clone(&engine);
        let result = async_runtime::spawn_blocking(move || {
            stop_owned(
                &worker_app,
                &worker_engine,
                &target,
                execute_by,
                &worker_cancellation,
            )
        })
        .await
        .unwrap_or(Err(PauseFailure::Interrupted));
        match result {
            Ok(stopped_pause) => {
                let _ = stopped.try_send(Ok(stopped_pause.finish_by));
                let result = stopped_pause.verify(&app, &engine).await;
                let _ = verified.try_send(result);
            }
            Err(error) => {
                let _ = stopped.try_send(Err(error));
            }
        }
    });
    let finish_by = match tokio::time::timeout_at(execute_by.into(), stop_result.recv()).await {
        Ok(Some(result)) => result?,
        Ok(None) => return Err(PauseFailure::Interrupted),
        Err(_) if cancellation.cancel_before_effect() => return Err(PauseFailure::DeadlineExpired),
        Err(_) => return Err(PauseFailure::EffectDeadlineExpired),
    };
    tokio::time::timeout_at(finish_by.into(), verification_result.recv())
        .await
        .ok()
        .flatten()
        .ok_or(PauseFailure::VerificationFailed)?
}

fn stop_owned(
    app: &AppHandle,
    engine: &Arc<ReadyEngine>,
    target: &PauseTarget,
    execute_by: Instant,
    cancellation: &PauseCancellation,
) -> Result<StoppedPause, PauseFailure> {
    let monitor = app.state::<DesktopMonitor>();
    let (detached, tray) = {
        let _teardown = lock(&monitor.teardown);
        let mut runtime = lock(&monitor.runtime);
        if !engine.allows_pairing() || target.generation != engine.generation() {
            return Err(PauseFailure::StaleScope);
        }
        app.state::<EngineStatus>()
            .while_current(engine, || {
                let detached = detach(&monitor, &mut runtime, target, execute_by, cancellation)?;
                let tray = request_monitoring_status(app, TrayMonitoringStatus::Paused);
                Ok::<_, PauseFailure>((detached, tray))
            })
            .ok_or(PauseFailure::StaleScope)??
    };
    Ok(detached.stop(tray, execute_by))
}

fn detach(
    monitor: &DesktopMonitor,
    runtime: &mut MonitorRuntime,
    target: &PauseTarget,
    execute_by: Instant,
    cancellation: &PauseCancellation,
) -> Result<DetachedPause, PauseFailure> {
    if PauseTarget::from_running(runtime, target.generation).as_ref() != Some(target) {
        return Err(PauseFailure::StaleScope);
    }
    if Instant::now() >= execute_by {
        return Err(PauseFailure::DeadlineExpired);
    }
    if !cancellation.enter_effect() {
        return Err(PauseFailure::Cancelled);
    }
    if Instant::now() >= execute_by {
        return Err(PauseFailure::DeadlineExpired);
    }

    let fence = MonitorCleanupFence::reserve(runtime, &monitor.runtime);
    runtime.state.pause();
    runtime.neighbor_candidate = None;
    let worker = runtime.worker.take().unwrap();
    worker.request_stop();
    let flow = runtime.detach_live_flow();
    Ok(DetachedPause {
        worker,
        flow,
        session: runtime.session.take().unwrap(),
        journal: Arc::clone(runtime.telemetry.as_ref().unwrap()),
        paused_epoch: runtime.state.epoch(),
        fence,
    })
}

impl DetachedPause {
    fn stop(
        mut self,
        tray: tauri::Result<async_runtime::Receiver<bool>>,
        execute_by: Instant,
    ) -> StoppedPause {
        let record = self.session.record(&self.journal, DeliveryEvent::Pause);
        let worker_exited = self.worker.stop_checked();
        let flow_exited = self.flow.is_none_or(LiveFlowSession::stop_checked);
        if let Err(gap) = record {
            self.journal.require_recovery();
            let mut runtime = lock(&self.fence.0);
            if runtime.state.epoch() == self.paused_epoch
                && runtime
                    .telemetry
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &self.journal))
            {
                runtime.gap = Some(gap);
            }
        }
        let completed = Instant::now();
        let outcome = if completed >= execute_by {
            Err(PauseFailure::EffectDeadlineExpired)
        } else if !worker_exited || !flow_exited {
            Err(PauseFailure::WorkerExitUnconfirmed)
        } else {
            record.map(|_| ()).map_err(|_| PauseFailure::HandlerFailed)
        };
        StoppedPause {
            paused_epoch: self.paused_epoch,
            finish_by: completed + VERIFY_BUDGET,
            outcome,
            tray,
            journal: self.journal,
            fence: self.fence,
        }
    }
}

impl StoppedPause {
    async fn verify(
        self,
        app: &AppHandle,
        engine: &Arc<ReadyEngine>,
    ) -> Result<VerifiedPause, PauseFailure> {
        let tray_confirmed = match self.tray {
            Ok(mut tray) => tray.recv().await == Some(true),
            Err(_) => false,
        };
        self.outcome?;
        let valid = {
            let runtime = lock(&self.fence.0);
            app.state::<EngineStatus>()
                .while_current(engine, || {
                    Instant::now() < self.finish_by
                        && tray_confirmed
                        && paused(&runtime, self.paused_epoch)
                        && runtime
                            .telemetry
                            .as_ref()
                            .is_some_and(|active| Arc::ptr_eq(active, &self.journal))
                })
                .unwrap_or(false)
        };
        if !valid {
            return Err(PauseFailure::VerificationFailed);
        }
        Ok(VerifiedPause {
            paused_epoch: self.paused_epoch.value(),
            finish_by: self.finish_by,
            _fence: self.fence,
        })
    }
}

fn paused(runtime: &MonitorRuntime, epoch: MonitorEpoch) -> bool {
    runtime.cleanup_in_progress()
        && runtime.state.epoch() == epoch
        && runtime.state.snapshot().phase == MonitorPhase::Paused
        && runtime.worker.is_none()
        && runtime.session.is_none()
        && runtime.live_flow.is_none()
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf, sync::mpsc, thread};

    use super::*;
    use crate::{telemetry_journal::random_uuid, telemetry_spool::TelemetrySpool};

    const GENERATION: u64 = 7;
    const INTERFACE: &str = "7:fixture";

    struct Fixture {
        monitor: DesktopMonitor,
        target: PauseTarget,
        root: PathBuf,
        installation_id: String,
    }

    impl Fixture {
        fn new(worker: MonitorWorker) -> Self {
            let root =
                std::env::temp_dir().join(format!("drishti-pause-{}", random_uuid().unwrap()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let installation_id = random_uuid().unwrap();
            let journal = Arc::new(TelemetryJournal::fixture(
                &root,
                &installation_id,
                GENERATION,
            ));
            let monitor = DesktopMonitor::default();
            let target = {
                let mut runtime = lock(&monitor.runtime);
                let consent = runtime.state.begin_start().unwrap();
                runtime
                    .state
                    .start(consent, INTERFACE.into(), [10; 4])
                    .unwrap();
                runtime.session = Some(JournalSession::start(&journal, [10; 4]).unwrap());
                runtime.telemetry = Some(journal);
                runtime.worker = Some(worker);
                PauseTarget::from_running(&runtime, GENERATION).unwrap()
            };
            Self {
                monitor,
                target,
                root,
                installation_id,
            }
        }

        fn detach(
            &self,
            deadline: Instant,
            cancellation: &PauseCancellation,
        ) -> Result<DetachedPause, PauseFailure> {
            let mut runtime = lock(&self.monitor.runtime);
            detach(
                &self.monitor,
                &mut runtime,
                &self.target,
                deadline,
                cancellation,
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn stale_cutoff_and_cancelled_approval_leave_the_current_session_running() {
        let fixture = Fixture::new(MonitorWorker::start(|| true).unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        let cancellation = PauseCancellation::default();
        {
            let mut runtime = lock(&fixture.monitor.runtime);
            let mut stale = fixture.target.clone();
            stale.journal_session_id = random_uuid().unwrap();
            assert_eq!(
                detach(
                    &fixture.monitor,
                    &mut runtime,
                    &stale,
                    deadline,
                    &cancellation
                )
                .err(),
                Some(PauseFailure::StaleScope),
            );
        }
        assert_eq!(
            fixture.detach(Instant::now(), &cancellation).err(),
            Some(PauseFailure::DeadlineExpired),
        );
        assert!(cancellation.cancel_before_effect());
        assert_eq!(
            fixture.detach(deadline, &cancellation).err(),
            Some(PauseFailure::Cancelled)
        );
        let runtime = lock(&fixture.monitor.runtime);
        assert_eq!(
            PauseTarget::from_running(&runtime, GENERATION),
            Some(fixture.target.clone())
        );
        assert!(!runtime.cleanup_in_progress());
    }

    #[test]
    fn checked_pause_holds_start_fence_until_the_exact_session_closes() {
        let (entered, observed) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let worker =
            MonitorWorker::start_periodic("drishti-pause-fixture", Duration::ZERO, move || {
                entered.send(()).unwrap();
                let _ = released.recv_timeout(Duration::from_secs(4));
                false
            })
            .unwrap();
        let fixture = Fixture::new(worker);
        observed.recv_timeout(Duration::from_secs(4)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let cancellation = PauseCancellation::default();
        let detached = fixture.detach(deadline, &cancellation).unwrap();
        {
            let mut runtime = lock(&fixture.monitor.runtime);
            assert!(paused(&runtime, detached.paused_epoch));
            assert!(!runtime
                .state
                .sample(fixture.target.epoch, INTERFACE, [100; 4]));
        }
        assert!(!cancellation.cancel_before_effect());
        assert_eq!(
            fixture.detach(deadline, &cancellation).err(),
            Some(PauseFailure::StaleScope)
        );

        let (tray, acknowledgement) = async_runtime::channel(1);
        tray.try_send(true).unwrap();
        let cleanup = thread::spawn(move || detached.stop(Ok(acknowledgement), deadline));
        assert!(lock(&fixture.monitor.runtime).cleanup_in_progress());
        release.send(()).unwrap();
        let stopped = cleanup.join().ok().unwrap();
        assert_eq!(stopped.outcome, Ok(()));
        assert_eq!(
            stopped.paused_epoch.value(),
            fixture.target.monitor_epoch() + 1
        );
        assert!(paused(
            &lock(&fixture.monitor.runtime),
            stopped.paused_epoch
        ));
        let records = TelemetrySpool::open(&fixture.root, &fixture.installation_id, false)
            .unwrap()
            .pending()
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].session_id, fixture.target.journal_session_id());
        let payload: serde_json::Value = serde_json::from_slice(&records[1].payload).unwrap();
        assert_eq!(payload["records"][0]["kind"], "pause");

        let paused_epoch = stopped.paused_epoch;
        lock(&fixture.monitor.runtime).state.revoke();
        assert!(!paused(&lock(&fixture.monitor.runtime), paused_epoch));
        drop(stopped);
        assert!(!lock(&fixture.monitor.runtime).cleanup_in_progress());
    }
}
