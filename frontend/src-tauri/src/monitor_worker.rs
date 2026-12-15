//! [INPUT]: Uses a callback supplied after native monitor consent and baseline sampling.
//! [OUTPUT]: Provides a periodic worker and checked exit for audited pause.
//! [POS]: Owns sampling cadence and shutdown. The caller owns collection and publication.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io,
    sync::mpsc::{self, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) struct MonitorWorker {
    stop_tx: Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl MonitorWorker {
    pub(crate) fn start(sample: impl FnMut() -> bool + Send + 'static) -> io::Result<Self> {
        Self::start_periodic("drishti-monitor", SAMPLE_INTERVAL, sample)
    }

    pub(crate) fn start_periodic(
        name: &str,
        initial_delay: Duration,
        mut sample: impl FnMut() -> bool + Send + 'static,
    ) -> io::Result<Self> {
        let (stop_tx, stop_rx) = mpsc::channel();
        let thread = thread::Builder::new().name(name.into()).spawn(move || {
            let mut delay = initial_delay;
            while let Err(RecvTimeoutError::Timeout) = stop_rx.recv_timeout(delay) {
                let started = Instant::now();
                if !sample() {
                    break;
                }
                delay = SAMPLE_INTERVAL.saturating_sub(started.elapsed());
            }
        })?;
        Ok(Self {
            stop_tx,
            thread: Some(thread),
        })
    }

    pub(crate) fn stop(self) {
        drop(self);
    }

    pub(crate) fn request_stop(&self) {
        let _ = self.stop_tx.send(());
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn stop_checked(mut self) -> bool {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> bool {
        self.request_stop();
        self.thread
            .take()
            .is_none_or(|thread| thread.join().is_ok())
    }
}

impl Drop for MonitorWorker {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_joins_the_worker_and_closes_its_callback() {
        let (samples, observed) = mpsc::channel();
        let worker = MonitorWorker::start(move || samples.send(()).is_ok()).unwrap();
        observed.recv_timeout(Duration::from_secs(4)).unwrap();
        worker.stop();
        assert_eq!(
            observed.recv_timeout(Duration::from_millis(100)),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn checked_stop_distinguishes_a_worker_panic() {
        let (entered, observed) = mpsc::channel();
        let worker =
            MonitorWorker::start_periodic("drishti-monitor-fixture", Duration::ZERO, move || {
                entered.send(()).unwrap();
                panic!("synthetic worker failure");
            })
            .unwrap();
        observed.recv_timeout(Duration::from_secs(4)).unwrap();
        assert!(!worker.stop_checked());
    }
}
