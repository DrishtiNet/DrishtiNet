//! [INPUT]: Receives native consent outcomes, source failures, and interface counter samples from the monitor coordinator.
//! [OUTPUT]: Provides MonitorState, MonitorEpoch, MonitorPhase, MonitorSourceIssue, MonitorSnapshot, and MonitorTotals.
//! [POS]: Owns the approved interface, source issue, sample admission, and session totals for native monitoring.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorEpoch(u64);

impl MonitorEpoch {
    #[cfg(target_os = "macos")]
    pub(crate) fn value(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorPhase {
    Idle,
    Running,
    Paused,
    Denied,
    Unavailable,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorSourceIssue {
    PermissionChanged,
    InterfaceUnavailable,
    Unsupported,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_and_revoke_reject_pending_consent_and_old_samples() {
        let mut state = MonitorState::new(true);
        let pending = state.begin_start().unwrap();
        assert!(state.begin_start().is_none());
        state.revoke();
        assert!(state.start(pending, "fixture".into(), [100; 4]).is_none());
        let pending = state.begin_start().unwrap();
        let first = state.start(pending, "fixture".into(), [100; 4]).unwrap();
        assert!(!state.sample(first, "other", [110; 4]));
        assert!(state.sample(first, "fixture", [110; 4]));
        let totals = state.snapshot().totals.unwrap();
        assert_eq!(totals.rx_bytes, 10);

        state.pause();
        assert!(!state.sample(first, "fixture", [200; 4]));
        assert_eq!(state.snapshot().totals, Some(totals));
        let pending = state.begin_start().unwrap();
        let second = state.start(pending, "fixture".into(), [300; 4]).unwrap();
        assert!(!state.sample(first, "fixture", [400; 4]));
        assert!(state.sample(second, "fixture", [304; 4]));
        assert_eq!(state.snapshot().totals.unwrap().tx_packets, 4);
        state.revoke();
        assert_eq!(state.snapshot().phase, MonitorPhase::Idle);
        assert_eq!(state.snapshot().totals, None);
        assert!(!state.sample(second, "fixture", [500; 4]));
    }

    #[test]
    fn denied_unsupported_and_lost_interfaces_admit_no_samples() {
        let mut unsupported = MonitorState::new(false);
        assert_eq!(unsupported.snapshot().phase, MonitorPhase::Unsupported);
        assert!(unsupported.begin_start().is_none());
        unsupported.revoke();
        assert_eq!(unsupported.snapshot().phase, MonitorPhase::Unsupported);

        let mut state = MonitorState::new(true);
        let epoch = state.begin_start().unwrap();
        assert!(state.deny(epoch));
        assert_eq!(state.snapshot().phase, MonitorPhase::Denied);
        assert!(state.start(epoch, "fixture".into(), [100; 4]).is_none());
        let pending = state.begin_start().unwrap();
        let running = state.start(pending, "fixture".into(), [100; 4]).unwrap();
        assert!(state.sample(running, "fixture", [110; 4]));
        assert!(state.sample(running, "fixture", [2; 4]));
        assert_eq!(state.snapshot().totals.unwrap().rx_bytes, 10);
        assert!(state.unavailable(running));
        assert_eq!(state.snapshot().phase, MonitorPhase::Unavailable);
        assert_eq!(state.snapshot().interface_id, None);
        assert_eq!(state.snapshot().totals, None);
        assert!(!state.sample(running, "fixture", [500; 4]));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct MonitorTotals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MonitorSnapshot {
    pub phase: MonitorPhase,
    pub source_issue: Option<MonitorSourceIssue>,
    pub interface_id: Option<String>,
    pub totals: Option<MonitorTotals>,
}

struct MonitorSession {
    interface_id: String,
    previous: [u64; 4],
    totals: [u64; 4],
}

pub struct MonitorState {
    phase: MonitorPhase,
    source_issue: Option<MonitorSourceIssue>,
    epoch: MonitorEpoch,
    start_pending: bool,
    session: Option<MonitorSession>,
}

impl MonitorState {
    pub fn new(supported: bool) -> Self {
        Self {
            phase: if supported {
                MonitorPhase::Idle
            } else {
                MonitorPhase::Unsupported
            },
            source_issue: (!supported).then_some(MonitorSourceIssue::Unsupported),
            epoch: MonitorEpoch(0),
            start_pending: false,
            session: None,
        }
    }

    pub fn epoch(&self) -> MonitorEpoch {
        self.epoch
    }

    pub(crate) fn running_epoch_id(&self) -> Option<String> {
        (self.phase == MonitorPhase::Running).then(|| self.epoch.0.to_string())
    }

    pub fn snapshot(&self) -> MonitorSnapshot {
        MonitorSnapshot {
            phase: self.phase,
            source_issue: self.source_issue,
            interface_id: self
                .session
                .as_ref()
                .map(|session| session.interface_id.clone()),
            totals: self.session.as_ref().map(|session| {
                let [rx_bytes, tx_bytes, rx_packets, tx_packets] = session.totals;
                MonitorTotals {
                    rx_bytes,
                    tx_bytes,
                    rx_packets,
                    tx_packets,
                }
            }),
        }
    }

    /// Reserve an epoch before opening the native consent prompt.
    pub fn begin_start(&mut self) -> Option<MonitorEpoch> {
        if self.start_pending
            || matches!(
                self.phase,
                MonitorPhase::Running | MonitorPhase::Unsupported
            )
        {
            return None;
        }

        self.invalidate_epoch();
        self.start_pending = true;
        Some(self.epoch)
    }

    /// Call after verifying native consent and scope and reading the approved interface baseline.
    /// The returned epoch belongs to the worker for this session.
    pub fn start(
        &mut self,
        consent_epoch: MonitorEpoch,
        interface_id: String,
        baseline: [u64; 4],
    ) -> Option<MonitorEpoch> {
        if !self.start_pending || self.epoch != consent_epoch {
            return None;
        }

        self.invalidate_epoch();
        self.phase = MonitorPhase::Running;
        self.source_issue = None;
        self.session = Some(MonitorSession {
            interface_id,
            previous: baseline,
            totals: [0; 4],
        });
        Some(self.epoch)
    }

    pub fn is_running(&self, epoch: MonitorEpoch) -> bool {
        self.epoch == epoch && self.phase == MonitorPhase::Running
    }

    pub fn sample(&mut self, epoch: MonitorEpoch, interface_id: &str, sample: [u64; 4]) -> bool {
        if !self.is_running(epoch) {
            return false;
        }
        let Some(session) = self.session.as_mut() else {
            return false;
        };
        if session.interface_id != interface_id {
            return false;
        }

        let previous = std::mem::replace(&mut session.previous, sample);
        // A reset or wrap breaks continuity across the sample.
        if sample
            .iter()
            .zip(previous)
            .any(|(&current, prior)| current < prior)
        {
            return true;
        }
        for ((total, current), prior) in session.totals.iter_mut().zip(sample).zip(previous) {
            *total = total.saturating_add(current - prior);
        }
        true
    }

    pub fn pause(&mut self) {
        self.invalidate_epoch();
        if self.phase == MonitorPhase::Running {
            self.phase = MonitorPhase::Paused;
        }
    }

    pub fn deny(&mut self, epoch: MonitorEpoch) -> bool {
        if !self.start_pending {
            return false;
        }
        self.stop_if_current(epoch, MonitorPhase::Denied, None)
    }

    pub fn permission_changed(&mut self, epoch: MonitorEpoch) -> bool {
        self.stop_if_current(
            epoch,
            MonitorPhase::Unavailable,
            Some(MonitorSourceIssue::PermissionChanged),
        )
    }

    pub fn interface_unavailable(&mut self, epoch: MonitorEpoch) -> bool {
        self.stop_if_current(
            epoch,
            MonitorPhase::Unavailable,
            Some(MonitorSourceIssue::InterfaceUnavailable),
        )
    }

    pub fn unavailable(&mut self, epoch: MonitorEpoch) -> bool {
        self.stop_if_current(epoch, MonitorPhase::Unavailable, None)
    }

    pub fn unsupported(&mut self, epoch: MonitorEpoch) -> bool {
        self.stop_if_current(
            epoch,
            MonitorPhase::Unsupported,
            Some(MonitorSourceIssue::Unsupported),
        )
    }

    pub fn revoke(&mut self) {
        let (phase, source_issue) = if self.phase == MonitorPhase::Unsupported {
            (self.phase, self.source_issue)
        } else {
            (MonitorPhase::Idle, None)
        };
        self.stop(phase, source_issue);
    }

    fn stop_if_current(
        &mut self,
        epoch: MonitorEpoch,
        phase: MonitorPhase,
        source_issue: Option<MonitorSourceIssue>,
    ) -> bool {
        if self.epoch != epoch || (!self.start_pending && self.phase != MonitorPhase::Running) {
            return false;
        }
        self.stop(phase, source_issue);
        true
    }

    fn stop(&mut self, phase: MonitorPhase, source_issue: Option<MonitorSourceIssue>) {
        self.invalidate_epoch();
        self.phase = phase;
        self.source_issue = source_issue;
        self.session = None;
    }

    fn invalidate_epoch(&mut self) {
        self.epoch.0 = self
            .epoch
            .0
            .checked_add(1)
            .expect("monitor epoch exhausted");
        self.start_pending = false;
    }
}
