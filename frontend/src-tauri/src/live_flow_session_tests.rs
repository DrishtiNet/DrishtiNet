//! [INPUT]: Supplies deterministic clocks, synthetic metadata, and a scoped storage transport.
//! [OUTPUT]: Verifies window coverage, bounded delivery, retry admission, and approval retirement.
//! [POS]: Exercises the session without opening libpcap or a capture interface.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use crate::{
    capture_flow_metadata::{FlowEndpoint, FlowProtocol},
    live_flow_window::{LiveFlowSample, LiveFlowSource},
    monitor_state::MonitorState,
};
use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

const START_MS: u64 = 1_700_000_000_000;
const STORAGE_UUID: &str = "8b0a3282-3c64-42bb-830e-c73ecaa1ff02";
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const FIXTURE_TIMEOUT: Duration = Duration::from_secs(2);

fn scope() -> LiveFlowScope {
    let mut monitor = MonitorState::new(true);
    let pending = monitor.begin_start().unwrap();
    LiveFlowScope {
        engine_generation: 2,
        session: monitor.start(pending, "fixture".into(), [0; 4]).unwrap(),
        interface_index: 7,
    }
}

fn addresses() -> BTreeSet<IpAddr> {
    BTreeSet::from([LOCAL.into()])
}

fn clock(elapsed_ms: u64) -> ClockReading {
    ClockReading {
        elapsed_ms,
        unix_ms: START_MS + elapsed_ms,
    }
}

fn sample(scope: LiveFlowScope, elapsed_ms: u64) -> LiveFlowSample {
    LiveFlowSample {
        scope,
        timestamp_ms: START_MS + elapsed_ms,
        source: FlowEndpoint {
            address: LOCAL.into(),
            port: 50000,
        },
        destination: FlowEndpoint {
            address: REMOTE.into(),
            port: 443,
        },
        protocol: FlowProtocol::Tcp,
        observed_bytes: 64,
    }
}

fn batch(samples: Vec<LiveFlowSample>, read_limit_reached: bool) -> LiveFlowRead {
    LiveFlowRead {
        samples,
        evidence: LiveFlowSourceEvidence::Observed {
            source_drops: false,
            truncated: false,
        },
        read_limit_reached,
    }
}

fn tick(
    windows: &mut WindowSeries,
    status: &mut LiveFlowSessionStatus,
    elapsed_ms: u64,
    batches: Vec<LiveFlowRead>,
) -> Option<LiveFlowWindow> {
    windows
        .collect(elapsed_ms, Some(clock(elapsed_ms)), batches)
        .unwrap()
        .apply(status)
}

fn empty_ticks(
    windows: &mut WindowSeries,
    status: &mut LiveFlowSessionStatus,
    from_ms: u64,
    through_ms: u64,
) {
    for elapsed in (from_ms..=through_ms).step_by(POLL_MS as usize) {
        let _ = tick(windows, status, elapsed, vec![batch(vec![], false)]);
    }
}

fn active() -> LiveFlowSessionStatus {
    LiveFlowSessionStatus::Active {
        window: None,
        delivery_gap: false,
    }
}

fn latest(status: &LiveFlowSessionStatus) -> &LiveFlowWindow {
    let LiveFlowSessionStatus::Active {
        window: Some(window),
        ..
    } = status else {
        panic!("expected a completed window");
    };
    window
}

#[test]
fn assigns_boundary_samples_by_capture_time_and_replaces_the_latest_window() {
    let scope = scope();
    let mut windows = WindowSeries::new(scope, addresses(), Some(clock(0)));
    let mut status = active();
    empty_ticks(&mut windows, &mut status, 0, 4_750);
    let _ = tick(
        &mut windows,
        &mut status,
        5_000,
        vec![batch(vec![sample(scope, 5_000)], false)],
    );
    assert_eq!(status, active());

    // The kernel can deliver a pre-boundary capture during the boundary drain.
    let _ = tick(
        &mut windows,
        &mut status,
        5_250,
        vec![batch(vec![sample(scope, 4_999)], false)],
    );
    let first = latest(&status);
    assert_eq!((first.start_ms, first.end_ms), (START_MS, START_MS + 5_000));
    assert_eq!(first.coverage, LiveFlowCoverage::Complete);
    assert_eq!(first.flows[0].packet_count, 1);
    assert_eq!(first.flows[0].last_timestamp_ms, START_MS + 4_999);

    empty_ticks(&mut windows, &mut status, 5_500, 10_250);
    let second = latest(&status);
    assert_eq!(
        (second.start_ms, second.end_ms),
        (START_MS + 5_000, START_MS + 10_000)
    );
    assert_eq!(second.coverage, LiveFlowCoverage::Complete);
    assert_eq!(second.flows[0].packet_count, 1);
    assert_eq!(second.flows[0].first_timestamp_ms, START_MS + 5_000);
}

#[test]
fn caps_each_drain_and_reports_loss_when_the_boundary_drain_is_unfinished() {
    let scope = scope();
    let mut windows = WindowSeries::new(scope, addresses(), Some(clock(0)));
    let mut status = active();
    empty_ticks(&mut windows, &mut status, 0, 5_000);

    let mut reads = 0;
    let batches = drain_batches(|| {
        reads += 1;
        let mut batch = batch(vec![sample(scope, 5_251)], true);
        batch.evidence = LiveFlowSourceEvidence::Observed {
            source_drops: true,
            truncated: false,
        };
        Some(Ok(batch))
    })
    .unwrap()
    .unwrap();
    assert_eq!(reads, 4);
    let _ = tick(&mut windows, &mut status, 5_250, batches);
    let window = latest(&status);
    assert!(window.flows.is_empty());
    assert_eq!(
        window.coverage,
        LiveFlowCoverage::Partial(LiveFlowGaps {
            source_unconfirmed: true,
            source_drops: true,
            truncated: true,
            ..LiveFlowGaps::default()
        })
    );

    let mut reads = 0;
    let drained = drain_batches(|| {
        reads += 1;
        Some(Ok(batch(vec![], reads == 1)))
    })
    .unwrap()
    .unwrap();
    assert_eq!(reads, 2);
    assert!(!drained.last().unwrap().read_limit_reached);
}

#[test]
fn late_capture_marks_the_published_window_partial() {
    let scope = scope();
    let mut windows = WindowSeries::new(scope, addresses(), Some(clock(0)));
    let mut status = active();
    empty_ticks(&mut windows, &mut status, 0, 5_250);
    let window = latest(&status);
    assert!(window.flows.is_empty());
    assert_eq!(window.coverage, LiveFlowCoverage::Complete);

    let _ = tick(
        &mut windows,
        &mut status,
        5_500,
        vec![batch(vec![sample(scope, 4_999)], false)],
    );
    let window = latest(&status);
    assert!(window.flows.is_empty());
    assert_eq!(
        window.coverage,
        LiveFlowCoverage::Partial(LiveFlowGaps {
            source_unconfirmed: true,
            ..LiveFlowGaps::default()
        })
    );
}

#[test]
fn a_late_sample_on_replacement_marks_the_window_returned_for_delivery() {
    let scope = scope();
    let mut windows = WindowSeries::new(scope, addresses(), Some(clock(0)));
    let mut status = active();
    empty_ticks(&mut windows, &mut status, 0, 10_000);
    assert_eq!(latest(&status).coverage, LiveFlowCoverage::Complete);
    let previous = tick(
        &mut windows,
        &mut status,
        10_250,
        vec![batch(vec![sample(scope, 4_999)], false)],
    )
    .unwrap();
    assert_eq!(previous.start_ms, START_MS);
    assert_eq!(latest(&status).start_ms, START_MS + WINDOW_MS);
    assert_eq!(
        previous.coverage,
        LiveFlowCoverage::Partial(LiveFlowGaps {
            source_unconfirmed: true,
            ..LiveFlowGaps::default()
        })
    );
}

#[test]
fn a_clock_step_clears_stale_windows_and_marks_the_first_reanchored_window_partial() {
    let scope = scope();
    let mut windows = WindowSeries::new(scope, addresses(), Some(clock(0)));
    let mut status = active();
    empty_ticks(&mut windows, &mut status, 0, 5_250);
    assert_eq!(latest(&status).coverage, LiveFlowCoverage::Complete);

    for elapsed_ms in (5_500..=10_750).step_by(POLL_MS as usize) {
        let unix_ms = START_MS + elapsed_ms - 1_000;
        let reading = ClockReading {
            elapsed_ms,
            unix_ms,
        };
        let _ = windows
            .collect(elapsed_ms, Some(reading), vec![batch(vec![], false)])
            .unwrap()
            .apply(&mut status);
        if elapsed_ms == 5_500 {
            assert_eq!(status, active());
        }
    }
    let window = latest(&status);
    assert_eq!(
        (window.start_ms, window.end_ms),
        (START_MS + 4_500, START_MS + 9_500)
    );
    assert_eq!(
        window.coverage,
        LiveFlowCoverage::Partial(LiveFlowGaps {
            source_unconfirmed: true,
            ..LiveFlowGaps::default()
        })
    );
}

#[test]
fn a_delayed_tick_keeps_only_the_latest_completed_window_and_reports_the_gap() {
    let scope = scope();
    let mut windows = WindowSeries::new(scope, addresses(), Some(clock(0)));
    let mut status = active();
    let _ = tick(
        &mut windows,
        &mut status,
        0,
        vec![batch(vec![sample(scope, 0)], false)],
    );
    let _ = tick(
        &mut windows,
        &mut status,
        20_250,
        vec![batch(vec![sample(scope, 19_999)], false)],
    );
    let window = latest(&status);
    assert_eq!(
        (window.start_ms, window.end_ms),
        (START_MS + 15_000, START_MS + 20_000)
    );
    assert_eq!(window.flows[0].packet_count, 1);
    assert_eq!(
        window.coverage,
        LiveFlowCoverage::Partial(LiveFlowGaps {
            source_unconfirmed: true,
            ..LiveFlowGaps::default()
        })
    );
}

#[derive(Default)]
struct FixtureDelivery {
    current: Mutex<Option<LiveFlowScope>>,
    attempts: Mutex<Vec<usize>>,
    accept: AtomicBool,
    retired: Mutex<Vec<String>>,
}

impl FixtureDelivery {
    fn new(current: Option<LiveFlowScope>) -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(current),
            ..Self::default()
        })
    }

    fn with_scope(&self, action: &mut dyn FnMut(Option<LiveFlowScope>)) {
        let current = lock(&self.current);
        action(*current);
    }

    fn recording(self: &Arc<Self>, scope: LiveFlowScope) -> FlowRecording {
        FlowRecording::new(scope, STORAGE_UUID.into(), self.clone())
    }

    fn pending(self: &Arc<Self>, scope: LiveFlowScope) -> FlowRecording {
        let mut recording = self.recording(scope);
        recording.outbox.enqueue(&completed_window(scope, 0)).unwrap();
        recording
    }
}

impl RecordingTransport for FixtureDelivery {
    fn commit(&self, batch: &LiveFlowBatch) -> Result<(), String> {
        assert!(self.current.try_lock().is_err());
        lock(&self.attempts).push(std::ptr::from_ref(batch) as usize);
        self.accept
            .load(Ordering::Relaxed)
            .then_some(())
            .ok_or_else(|| "lost ACK".into())
    }

    fn retire(&self, session_id: &str) {
        assert!(self.current.try_lock().is_ok());
        lock(&self.retired).push(session_id.into());
    }
}

fn completed_window(scope: LiveFlowScope, index: u64) -> LiveFlowWindow {
    LiveFlowWindow {
        version: 1,
        source: LiveFlowSource::MacosPcapBpf,
        scope,
        start_ms: START_MS + index * WINDOW_MS,
        end_ms: START_MS + (index + 1) * WINDOW_MS,
        coverage: LiveFlowCoverage::Complete,
        flows: Vec::new(),
    }
}

fn completed(scope: LiveFlowScope, index: u64) -> WindowUpdate {
    WindowUpdate::Collect {
        completed: Some(completed_window(scope, index)),
        late_timestamp: false,
    }
}

#[test]
fn approved_delivery_waits_for_replacement_and_retries_the_same_batch_at_one_second() {
    let scope = scope();
    let delivery = FixtureDelivery::new(Some(scope));
    let mut recording = delivery.recording(scope);
    let status = Mutex::new(Some(active()));
    let guard = WorkerScope {
        scope,
        with_current_scope: &|action| delivery.with_scope(action),
        status: &status,
    };
    let started = Instant::now();
    let publish = |recording: &mut FlowRecording, update, elapsed| {
        assert_eq!(
            guard.publish(update, Some(recording), || started + Duration::from_millis(elapsed)),
            Some(())
        );
    };

    publish(&mut recording, completed(scope, 0), 5_250);
    assert!(lock(&delivery.attempts).is_empty());
    publish(&mut recording, completed(scope, 1), 10_250);
    let first = lock(&delivery.attempts)[0];
    let idle = || WindowUpdate::Collect {
        completed: None,
        late_timestamp: false,
    };
    delivery.accept.store(true, Ordering::Relaxed);
    publish(&mut recording, idle(), 11_249);
    assert_eq!(*lock(&delivery.attempts), [first]);
    publish(&mut recording, idle(), 11_250);
    publish(&mut recording, idle(), 12_250);
    assert_eq!(*lock(&delivery.attempts), [first, first]);
}

#[test]
fn overflow_and_clock_reset_latch_a_gap_and_allow_only_prepared_batches_to_drain() {
    let scope = scope();
    for reset in [false, true] {
        let delivery = FixtureDelivery::new(Some(scope));
        let mut recording = delivery.recording(scope);
        let status = Mutex::new(Some(active()));
        let guard = WorkerScope {
            scope,
            with_current_scope: &|action| delivery.with_scope(action),
            status: &status,
        };
        let started = Instant::now();
        let publish = |recording: &mut FlowRecording, update, seconds| {
            assert_eq!(
                guard.publish(update, Some(recording), || started + Duration::from_secs(seconds)),
                Some(())
            );
        };
        let last = if reset { 1 } else { 5 };
        for index in 0..=last {
            publish(&mut recording, completed(scope, index), index * 5);
        }
        if reset {
            publish(&mut recording, WindowUpdate::Reset, 6);
        }
        assert!(matches!(
            *lock(&status),
            Some(LiveFlowSessionStatus::Active { delivery_gap: true, .. })
        ));

        let attempts = lock(&delivery.attempts).len();
        delivery.accept.store(true, Ordering::Relaxed);
        for index in 6..=11 {
            publish(&mut recording, completed(scope, index), index * 5);
        }
        assert_eq!(
            lock(&delivery.attempts).len() - attempts,
            if reset { 1 } else { 4 }
        );
    }
}

struct FixtureSource {
    batches: VecDeque<Result<LiveFlowRead, LiveFlowSourceError>>,
    reads: Arc<AtomicUsize>,
    first_read: Option<Sender<()>>,
    closed: Sender<()>,
}

impl BatchSource for FixtureSource {
    fn read_batch(&mut self, _: LiveFlowScope) -> Result<LiveFlowRead, LiveFlowSourceError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if let Some(first_read) = self.first_read.take() {
            let _ = first_read.send(());
        }
        self.batches
            .pop_front()
            .unwrap_or_else(|| Ok(batch(vec![], false)))
    }
}

impl Drop for FixtureSource {
    fn drop(&mut self) {
        let _ = self.closed.send(());
    }
}

#[test]
fn terminal_source_failure_discards_the_drain_and_reports_unavailable() {
    let scope = scope();
    let delivery = FixtureDelivery::new(Some(scope));
    let status = Mutex::new(Some(LiveFlowSessionStatus::Opening));
    let (_stop_tx, stop_rx) = mpsc::channel();
    let (closed, source_closed) = mpsc::channel();
    let reads = Arc::new(AtomicUsize::new(0));
    let source = FixtureSource {
        batches: VecDeque::from([
            Ok(batch(vec![sample(scope, 0)], true)),
            Err(LiveFlowSourceError::InterfaceChanged),
        ]),
        reads: Arc::clone(&reads),
        first_read: None,
        closed,
    };
    run_worker(
        scope,
        addresses(),
        &|action| delivery.with_scope(action),
        &status,
        stop_rx,
        || Ok(source),
        Some(delivery.pending(scope)),
    );
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert_eq!(source_closed.try_recv(), Ok(()));
    assert!(lock(&delivery.attempts).is_empty());
    assert_eq!(*lock(&delivery.retired), [STORAGE_UUID]);
    assert_eq!(
        *lock(&status),
        Some(LiveFlowSessionStatus::Unavailable(
            LiveFlowSourceError::InterfaceChanged
        ))
    );
}

#[test]
fn checks_scope_again_before_each_batch_and_before_publication() {
    let scope = scope();
    let replacement = LiveFlowScope {
        engine_generation: scope.engine_generation + 1,
        ..scope
    };
    for more in [true, false] {
        let delivery = FixtureDelivery::new(Some(scope));
        let status = Mutex::new(Some(LiveFlowSessionStatus::Opening));
        let (_stop_tx, stop_rx) = mpsc::channel();
        let (closed, source_closed) = mpsc::channel();
        let reads = Arc::new(AtomicUsize::new(0));
        let source = FixtureSource {
            batches: VecDeque::from([Ok(batch(vec![], more))]),
            reads: Arc::clone(&reads),
            first_read: None,
            closed,
        };
        let guard_reads = Arc::clone(&reads);
        let with_current_scope = |action: &mut dyn FnMut(Option<LiveFlowScope>)| {
            delivery.with_scope(&mut |current| {
                let current = if guard_reads.load(Ordering::Relaxed) == 0 {
                    current
                } else {
                    Some(replacement)
                };
                action(current);
            });
        };
        run_worker(
            scope,
            addresses(),
            &with_current_scope,
            &status,
            stop_rx,
            || Ok(source),
            Some(delivery.pending(scope)),
        );
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        assert_eq!(source_closed.try_recv(), Ok(()));
        assert_eq!(*lock(&status), None);
        assert!(lock(&delivery.attempts).is_empty());
        assert_eq!(*lock(&delivery.retired), [STORAGE_UUID]);
    }
}

#[test]
fn retired_approval_never_opens_a_source() {
    let scope = scope();
    let delivery = FixtureDelivery::new(None);
    let status = Mutex::new(Some(LiveFlowSessionStatus::Opening));
    let (_stop_tx, stop_rx) = mpsc::channel();
    run_worker::<FixtureSource>(
        scope,
        addresses(),
        &|action| delivery.with_scope(action),
        &status,
        stop_rx,
        || panic!("a retired approval cannot open a source"),
        Some(delivery.pending(scope)),
    );
    assert_eq!(*lock(&status), None);
    assert!(lock(&delivery.attempts).is_empty());
    assert_eq!(*lock(&delivery.retired), [STORAGE_UUID]);
}

#[test]
fn stopped_worker_discards_pending_delivery_before_retiring_the_approval() {
    let scope = scope();
    let delivery = FixtureDelivery::new(Some(scope));
    let status = Mutex::new(Some(LiveFlowSessionStatus::Opening));
    let (stop_tx, stop_rx) = mpsc::channel();
    let (closed, source_closed) = mpsc::channel();
    let reads = Arc::new(AtomicUsize::new(0));
    run_worker(
        scope,
        addresses(),
        &|action| delivery.with_scope(action),
        &status,
        stop_rx,
        || {
            stop_tx.send(()).unwrap();
            Ok(FixtureSource {
                batches: VecDeque::new(),
                reads: Arc::clone(&reads),
                first_read: None,
                closed,
            })
        },
        Some(delivery.pending(scope)),
    );
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    assert_eq!(source_closed.try_recv(), Ok(()));
    assert_eq!(*lock(&status), None);
    assert!(lock(&delivery.attempts).is_empty());
    assert_eq!(*lock(&delivery.retired), [STORAGE_UUID]);
}

#[test]
fn retirement_withholds_status_then_joins_and_closes_the_worker() {
    let scope = scope();
    let current = Arc::new(Mutex::new(Some(scope)));
    let worker_current = Arc::clone(&current);
    let (first_read, read_started) = mpsc::channel();
    let (closed, source_closed) = mpsc::channel();
    let worker = LiveFlowSession::spawn(
        scope,
        addresses(),
        None,
        move |action| {
            let current = lock(&worker_current);
            action(*current);
        },
        move || {
            Ok(FixtureSource {
                batches: VecDeque::new(),
                reads: Arc::new(AtomicUsize::new(0)),
                first_read: Some(first_read),
                closed,
            })
        },
    )
    .unwrap();

    read_started.recv_timeout(FIXTURE_TIMEOUT).unwrap();
    {
        let mut current = lock(&current);
        assert_eq!(
            worker.with_status(*current, |status| matches!(
                status,
                LiveFlowSessionStatus::Active { .. }
            )),
            Some(true)
        );
        *current = None;
        assert_eq!(worker.with_status(*current, |_| ()), None);
        worker.request_stop();
        assert_eq!(worker.with_status(Some(scope), |_| ()), None);
    }
    worker.stop();
    assert_eq!(source_closed.try_recv(), Ok(()));
}
