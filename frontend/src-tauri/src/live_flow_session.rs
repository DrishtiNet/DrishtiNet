//! [INPUT]: Takes native capture approval, a scope guard, and optional separate broker storage approval.
//! [OUTPUT]: Provides a stoppable local worker with checked exit, shared window assembly, and a latched local delivery gap.
//! [POS]: Owns libpcap and the approved delivery outbox. It freezes a window when a newer one replaces it.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::{BTreeSet, VecDeque},
    io,
    net::IpAddr,
    sync::{
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    live_flow_delivery::LiveFlowBatch,
    live_flow_outbox::LiveFlowOutbox,
    live_flow_source::{LiveFlowInterface, LiveFlowRead, LiveFlowSourceError, MacosLiveFlowSource},
    live_flow_window::{
        LiveFlowCoverage, LiveFlowGaps, LiveFlowScope, LiveFlowSourceEvidence, LiveFlowWindow,
        LiveFlowWindowAccumulator, LiveFlowWindowError,
    },
    sidecar_supervisor::{ApprovedLiveFlowStorage, ReadyEngine},
};

const WINDOW_MS: u64 = 5_000;
const POLL_MS: u64 = 250;
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(POLL_MS);
const CLOCK_TOLERANCE_MS: u64 = 100;
const MAX_BATCHES_PER_TICK: usize = 4;
const DELIVERY_INTERVAL: Duration = Duration::from_secs(1);

type ScopeGuard<'a> = dyn Fn(&mut dyn FnMut(Option<LiveFlowScope>)) + Send + 'a;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowSessionStatus {
    Opening,
    Active {
        window: Option<LiveFlowWindow>,
        delivery_gap: bool,
    },
    Unavailable(LiveFlowSourceError),
}

pub(crate) struct LiveFlowSession {
    scope: LiveFlowScope,
    saves_history: bool,
    status: Arc<Mutex<Option<LiveFlowSessionStatus>>>,
    stop_tx: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl LiveFlowSession {
    /// Call after native capture approval. Pass storage only after separate local storage consent.
    /// Invoke the scope guard's action once while holding the lock that serializes retirement.
    /// On spawn failure the caller retains responsibility for retiring the unused approval.
    pub(crate) fn start_after_approval(
        scope: LiveFlowScope,
        interface: LiveFlowInterface,
        storage: Option<&ApprovedLiveFlowStorage>,
        with_current_scope: impl Fn(&mut dyn FnMut(Option<LiveFlowScope>)) + Send + 'static,
    ) -> io::Result<Self> {
        let approved_addresses = interface.addresses().clone();
        if storage.is_some_and(|approval| !approval.matches(scope, &approved_addresses)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "live flow storage approval scope changed",
            ));
        }
        Self::spawn(
            scope,
            approved_addresses,
            storage,
            with_current_scope,
            move || MacosLiveFlowSource::open(scope, interface),
        )
    }

    fn spawn<S: BatchSource + 'static>(
        scope: LiveFlowScope,
        approved_addresses: BTreeSet<IpAddr>,
        storage: Option<&ApprovedLiveFlowStorage>,
        with_current_scope: impl Fn(&mut dyn FnMut(Option<LiveFlowScope>)) + Send + 'static,
        open: impl FnOnce() -> Result<S, LiveFlowSourceError> + Send + 'static,
    ) -> io::Result<Self> {
        let status = Arc::new(Mutex::new(Some(LiveFlowSessionStatus::Opening)));
        let worker_status = Arc::clone(&status);
        let (stop_tx, stop_rx) = mpsc::channel();
        let saves_history = storage.is_some();
        let storage = storage.map(ApprovedLiveFlowStorage::delivery_parts);
        let worker = thread::Builder::new()
            .name("drishti-live-flow".into())
            .spawn(move || {
                let recording = storage
                    .map(|(session_id, engine)| FlowRecording::new(scope, session_id, engine));
                run_worker(
                    scope,
                    approved_addresses,
                    &with_current_scope,
                    &worker_status,
                    stop_rx,
                    open,
                    recording,
                );
            })?;
        Ok(Self {
            scope,
            saves_history,
            status,
            stop_tx,
            worker: Some(worker),
        })
    }

    pub(crate) fn saves_history(&self) -> bool {
        self.saves_history
    }

    /// Project the status while the caller holds the current monitor scope.
    pub(crate) fn with_status<T>(
        &self,
        current_scope: Option<LiveFlowScope>,
        inspect: impl FnOnce(&LiveFlowSessionStatus) -> T,
    ) -> Option<T> {
        if current_scope != Some(self.scope) {
            return None;
        }
        lock(&self.status).as_ref().map(inspect)
    }

    /// Clear results and signal the worker while detaching it under the monitor lock.
    pub(crate) fn request_stop(&self) {
        if lock(&self.status).take().is_some() {
            let _ = self.stop_tx.send(());
        }
    }

    /// Join only after releasing the monitor lock used by the scope guard.
    pub(crate) fn stop(self) {
        drop(self);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn stop_checked(mut self) -> bool {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> bool {
        self.request_stop();
        self.worker.take().is_none_or(|worker| worker.join().is_ok())
    }
}

impl Drop for LiveFlowSession {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

trait BatchSource {
    fn read_batch(&mut self, scope: LiveFlowScope) -> Result<LiveFlowRead, LiveFlowSourceError>;
}

impl BatchSource for MacosLiveFlowSource {
    fn read_batch(&mut self, scope: LiveFlowScope) -> Result<LiveFlowRead, LiveFlowSourceError> {
        self.read(Some(scope))
    }
}

trait RecordingTransport: Send + Sync {
    fn commit(&self, batch: &LiveFlowBatch) -> Result<(), String>;
    fn retire(&self, session_id: &str);
}

impl RecordingTransport for ReadyEngine {
    fn commit(&self, batch: &LiveFlowBatch) -> Result<(), String> {
        self.commit_live_flow_batch(batch)
    }

    fn retire(&self, session_id: &str) {
        let _ = self.retire_live_flow_storage(session_id);
    }
}

struct FlowRecording {
    outbox: LiveFlowOutbox,
    transport: Arc<dyn RecordingTransport>,
    last_attempt: Option<Instant>,
}

impl FlowRecording {
    fn new(scope: LiveFlowScope, session_id: String, transport: Arc<dyn RecordingTransport>) -> Self {
        Self {
            outbox: LiveFlowOutbox::after_approval(session_id, scope),
            transport,
            last_attempt: None,
        }
    }

    fn deliver(&mut self, scope: LiveFlowScope, now: Instant) {
        if self
            .last_attempt
            .is_some_and(|last| now.saturating_duration_since(last) < DELIVERY_INTERVAL)
        {
            return;
        }
        let transport = &self.transport;
        let last_attempt = &mut self.last_attempt;
        let _ = self.outbox.deliver_next(Some(scope), |batch| {
            *last_attempt = Some(now);
            transport.commit(batch)
        });
    }
}

impl Drop for FlowRecording {
    fn drop(&mut self) {
        self.outbox.retire();
        self.transport.retire(self.outbox.session_id());
    }
}

struct WorkerScope<'a> {
    scope: LiveFlowScope,
    with_current_scope: &'a ScopeGuard<'a>,
    status: &'a Mutex<Option<LiveFlowSessionStatus>>,
}

impl WorkerScope<'_> {
    fn authorized<T>(&self, action: impl FnOnce(&mut LiveFlowSessionStatus) -> T) -> Option<T> {
        let mut action = Some(action);
        let mut result = None;
        (self.with_current_scope)(&mut |current| {
            if current == Some(self.scope) {
                if let (Some(status), Some(action)) = (lock(self.status).as_mut(), action.take()) {
                    result = Some(action(status));
                }
            }
        });
        result
    }

    fn publish(
        &self,
        update: WindowUpdate,
        recording: Option<&mut FlowRecording>,
        now: impl FnOnce() -> Instant,
    ) -> Option<()> {
        self.authorized(|status| {
            let reset = matches!(&update, WindowUpdate::Reset);
            let previous = update.apply(status);
            if let (Some(recording), LiveFlowSessionStatus::Active { delivery_gap, .. }) =
                (recording, status)
            {
                // A reanchored window can overlap timestamps already accepted by the broker.
                *delivery_gap |= reset;
                if let Some(window) = previous.filter(|_| !*delivery_gap) {
                    *delivery_gap = recording.outbox.enqueue(&window).is_err();
                }
                recording.deliver(self.scope, now());
            }
        })
    }

    fn unavailable(&self, error: LiveFlowSourceError) {
        if self
            .authorized(|status| *status = LiveFlowSessionStatus::Unavailable(error))
            .is_none()
        {
            self.retire();
        }
    }

    fn retire(&self) {
        lock(self.status).take();
    }
}

fn run_worker<S: BatchSource>(
    scope: LiveFlowScope,
    approved_addresses: BTreeSet<IpAddr>,
    with_current_scope: &ScopeGuard<'_>,
    status: &Mutex<Option<LiveFlowSessionStatus>>,
    stop_rx: Receiver<()>,
    open: impl FnOnce() -> Result<S, LiveFlowSourceError>,
    mut recording: Option<FlowRecording>,
) {
    let guard = WorkerScope {
        scope,
        with_current_scope,
        status,
    };
    let mut source = match guard.authorized(|status| {
        let source = open()?;
        *status = LiveFlowSessionStatus::Active {
            window: None,
            delivery_gap: false,
        };
        Ok(source)
    }) {
        Some(Ok(source)) => source,
        Some(Err(error)) => return guard.unavailable(error),
        None => return guard.retire(),
    };

    let started = Instant::now();
    let mut windows = WindowSeries::new(scope, approved_addresses, read_clock(started));
    let mut next_poll = started;
    while let Err(RecvTimeoutError::Timeout) =
        stop_rx.recv_timeout(next_poll.saturating_duration_since(Instant::now()))
    {
        let drain_started_ms = elapsed_ms(started);
        let batches = drain_batches(|| guard.authorized(|_| source.read_batch(scope)));
        let batches = match batches {
            Some(Ok(batches)) => batches,
            Some(Err(error)) => {
                drop(source);
                return guard.unavailable(error);
            }
            None => break,
        };
        let update = match windows.collect(drain_started_ms, read_clock(started), batches) {
            Ok(update) => update,
            Err(_) => {
                drop(source);
                return guard.unavailable(LiveFlowSourceError::Unavailable);
            }
        };
        if guard
            .publish(update, recording.as_mut(), Instant::now)
            .is_none()
        {
            break;
        }

        next_poll += POLL_INTERVAL;
        let now = Instant::now();
        if next_poll <= now {
            next_poll = now + POLL_INTERVAL;
        }
    }
    drop(source);
    guard.retire();
}

pub(crate) fn drain_batches(
    mut read: impl FnMut() -> Option<Result<LiveFlowRead, LiveFlowSourceError>>,
) -> Option<Result<Vec<LiveFlowRead>, LiveFlowSourceError>> {
    let mut batches = Vec::with_capacity(MAX_BATCHES_PER_TICK);
    for _ in 0..MAX_BATCHES_PER_TICK {
        let batch = match read()? {
            Ok(batch) => batch,
            Err(error) => return Some(Err(error)),
        };
        let more = batch.read_limit_reached;
        batches.push(batch);
        if !more {
            break;
        }
    }
    Some(Ok(batches))
}

#[derive(Clone, Copy)]
pub(crate) struct ClockReading {
    elapsed_ms: u64,
    unix_ms: u64,
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn read_clock(started: Instant) -> Option<ClockReading> {
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    Some(ClockReading {
        elapsed_ms: elapsed_ms(started),
        unix_ms: u64::try_from(unix_ms).ok()?,
    })
}

impl ClockReading {
    fn follows(self, previous: Self, tolerance_ms: u64) -> bool {
        let elapsed = self.elapsed_ms.checked_sub(previous.elapsed_ms);
        let wall = self.unix_ms.checked_sub(previous.unix_ms);
        matches!((elapsed, wall), (Some(elapsed), Some(wall))
            if elapsed.abs_diff(wall) <= tolerance_ms)
    }
}

pub(crate) struct WindowSeries {
    scope: LiveFlowScope,
    addresses: BTreeSet<IpAddr>,
    origin: Option<ClockReading>,
    previous_clock: Option<ClockReading>,
    clock_tolerance_ms: u64,
    clock_gap: bool,
    next_to_publish: u64,
    pending: VecDeque<PendingWindow>,
}

impl WindowSeries {
    pub(crate) fn new(
        scope: LiveFlowScope,
        addresses: BTreeSet<IpAddr>,
        origin: Option<ClockReading>,
    ) -> Self {
        Self {
            scope,
            addresses,
            origin,
            previous_clock: origin,
            clock_tolerance_ms: CLOCK_TOLERANCE_MS,
            clock_gap: false,
            next_to_publish: 0,
            pending: VecDeque::new(),
        }
    }

    pub(crate) fn with_clock_tolerance(mut self, tolerance_ms: u64) -> Self {
        self.clock_tolerance_ms = tolerance_ms;
        self
    }

    pub(crate) fn collect(
        &mut self,
        drain_started_ms: u64,
        clock: Option<ClockReading>,
        batches: Vec<LiveFlowRead>,
    ) -> Result<WindowUpdate, LiveFlowWindowError> {
        let (Some(origin), Some(previous), Some(now)) = (self.origin, self.previous_clock, clock)
        else {
            return Ok(self.reset_clock(clock));
        };
        if !now.follows(origin, self.clock_tolerance_ms)
            || !now.follows(previous, self.clock_tolerance_ms)
        {
            return Ok(self.reset_clock(clock));
        }
        self.previous_clock = clock;

        let elapsed = now.elapsed_ms - origin.elapsed_ms;
        // Let libpcap's buffered packets drain after the half-open boundary before publication.
        let due = elapsed.saturating_sub(POLL_MS) / WINDOW_MS;
        let first = self.next_to_publish.max(due.saturating_sub(1));
        let newest = elapsed / WINDOW_MS;
        self.pending.retain(|window| window.index >= first);
        for index in first..=newest {
            if self
                .pending
                .back()
                .is_some_and(|window| index <= window.index)
            {
                continue;
            }
            let start_ms = origin
                .unix_ms
                .checked_add(index * WINDOW_MS)
                .ok_or(LiveFlowWindowError::InvalidWindow)?;
            let end_ms = start_ms
                .checked_add(WINDOW_MS)
                .ok_or(LiveFlowWindowError::InvalidWindow)?;
            self.pending.push_back(PendingWindow {
                index,
                accumulator: LiveFlowWindowAccumulator::new(
                    self.scope,
                    self.addresses.clone(),
                    start_ms,
                    end_ms,
                )?,
                observed: false,
                gaps: LiveFlowGaps::default(),
            });
        }

        let closing = due > self.next_to_publish;
        let unfinished = closing && batches.last().is_some_and(|batch| batch.read_limit_reached);
        let drain_started = drain_started_ms.saturating_sub(origin.elapsed_ms);
        let missed_poll = first > self.next_to_publish
            || now.elapsed_ms - previous.elapsed_ms > 2 * POLL_MS
            || due > drain_started.saturating_sub(POLL_MS) / WINDOW_MS;
        let mut unassignable = false;
        let mut late_timestamp = false;
        for batch in batches {
            // Drop counters and truncation have no packet timestamp. A drain can span windows.
            for window in &mut self.pending {
                window.add_evidence(batch.evidence);
            }
            for sample in batch.samples {
                let index = sample
                    .timestamp_ms
                    .checked_sub(origin.unix_ms)
                    .map(|offset| offset / WINDOW_MS);
                let window = self
                    .pending
                    .iter_mut()
                    .find(|window| Some(window.index) == index);
                if let Some(window) = window.filter(|_| sample.timestamp_ms <= now.unix_ms) {
                    if matches!(
                        window.accumulator.observe(sample),
                        Err(LiveFlowWindowError::StaleScope
                            | LiveFlowWindowError::OutOfScope
                            | LiveFlowWindowError::OutOfWindow)
                    ) {
                        window.gaps.source_unconfirmed = true;
                    }
                } else {
                    unassignable = true;
                    late_timestamp |=
                        index.is_some() && index == self.next_to_publish.checked_sub(1);
                }
            }
        }
        for window in &mut self.pending {
            window.gaps.source_unconfirmed |= unassignable || missed_poll || self.clock_gap;
            window.gaps.truncated |= unfinished;
        }
        self.clock_gap = false;

        let completed = if closing {
            self.next_to_publish = due;
            self.pending
                .pop_front()
                .map(|window| window.finish(self.scope))
                .transpose()?
        } else {
            None
        };
        Ok(WindowUpdate::Collect {
            completed,
            late_timestamp,
        })
    }

    fn reset_clock(&mut self, clock: Option<ClockReading>) -> WindowUpdate {
        self.origin = clock;
        self.previous_clock = clock;
        self.clock_gap = true;
        self.next_to_publish = 0;
        self.pending.clear();
        WindowUpdate::Reset
    }
}

struct PendingWindow {
    index: u64,
    accumulator: LiveFlowWindowAccumulator,
    observed: bool,
    gaps: LiveFlowGaps,
}

impl PendingWindow {
    fn add_evidence(&mut self, evidence: LiveFlowSourceEvidence) {
        match evidence {
            LiveFlowSourceEvidence::Missing => self.gaps.source_unconfirmed = true,
            LiveFlowSourceEvidence::Observed {
                source_drops,
                truncated,
            } => {
                self.observed = true;
                self.gaps.source_drops |= source_drops;
                self.gaps.truncated |= truncated;
            }
        }
    }

    fn finish(self, scope: LiveFlowScope) -> Result<LiveFlowWindow, LiveFlowWindowError> {
        let evidence = if self.observed {
            LiveFlowSourceEvidence::Observed {
                source_drops: self.gaps.source_drops,
                truncated: self.gaps.truncated,
            }
        } else {
            LiveFlowSourceEvidence::Missing
        };
        let mut window = self.accumulator.finish(Some(scope), evidence)?;
        if self.gaps.source_unconfirmed {
            mark_unconfirmed(&mut window);
        }
        Ok(window)
    }
}

pub(crate) enum WindowUpdate {
    Reset,
    Collect {
        completed: Option<LiveFlowWindow>,
        late_timestamp: bool,
    },
}

impl WindowUpdate {
    pub(crate) fn apply(self, status: &mut LiveFlowSessionStatus) -> Option<LiveFlowWindow> {
        let LiveFlowSessionStatus::Active { window: latest, .. } = status else {
            return None;
        };
        match self {
            Self::Reset => {
                *latest = None;
                None
            }
            Self::Collect {
                completed,
                late_timestamp,
            } => {
                if let Some(window) = latest.as_mut().filter(|_| late_timestamp) {
                    mark_unconfirmed(window);
                }
                completed.and_then(|window| latest.replace(window))
            }
        }
    }
}

fn mark_unconfirmed(window: &mut LiveFlowWindow) {
    match &mut window.coverage {
        LiveFlowCoverage::Complete => {
            window.coverage = LiveFlowCoverage::Partial(LiveFlowGaps {
                source_unconfirmed: true,
                ..LiveFlowGaps::default()
            });
        }
        LiveFlowCoverage::Partial(gaps) => gaps.source_unconfirmed = true,
        LiveFlowCoverage::Unavailable => {}
    }
}

#[cfg(test)]
#[path = "live_flow_session_tests.rs"]
mod tests;
