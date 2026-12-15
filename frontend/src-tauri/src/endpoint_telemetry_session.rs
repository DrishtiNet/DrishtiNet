//! [INPUT]: Uses a native counter or flow consent descriptor, samples, and local clocks.
//! [OUTPUT]: Validates descriptor scope and preserves each counter's sampling and reconnect state.
//! [POS]: Holds the shared consent envelope and fences counter recovery by durable receipt progress.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::{
    endpoint_counter_deferred_wire::ReceiptSelector,
    endpoint_counter_wire::EndpointCounterAggregate,
    endpoint_enrollment::Fingerprint,
    endpoint_pairing_tls_client::{COUNTER_ALPN, COUNTER_DEFERRED_ALPN},
    endpoint_telemetry_wire::{hex, invalid, PermissionChallenge, PermissionReceipt, Scope},
};

use super::renewal::{
    RenewalPolicy, COUNTER_DESCRIPTOR_VERSION, FLOW_DESCRIPTOR_VERSION, MAX_APPROVAL_MS,
};
use super::{
    unix_ms, HostRenewal, CONNECTION_TIMEOUT, INITIAL_RECONNECT_DELAY, MAX_RECONNECT_DELAY,
    MESSAGE_TIMEOUT, RECONNECT_WINDOW, SAMPLE_CLOCK_TOLERANCE, SAMPLE_INTERVAL,
};

const MAX_DESCRIPTOR_LIFETIME_MS: u64 = 30 * 60 * 1000;
pub(crate) const DEFERRED_COUNTER_DESCRIPTOR_VERSION: u8 = 6;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum CounterProtocol {
    Atomic,
    Renewable,
    Deferred,
}

impl CounterProtocol {
    pub(crate) fn alpn(self) -> &'static [u8] {
        match self {
            Self::Atomic | Self::Renewable => COUNTER_ALPN,
            Self::Deferred => COUNTER_DEFERRED_ALPN,
        }
    }

    pub(super) fn hello_version(self) -> u8 {
        match self {
            Self::Atomic => 1,
            Self::Renewable | Self::Deferred => 2,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionDescriptor {
    pub(crate) version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) renewal: Option<RenewalPolicy>,
    pub(crate) address: SocketAddr,
    pub(crate) scope: Scope,
    pub(crate) runtime_generation: u64,
    pub(crate) writer_generation: u64,
    pub(crate) root_der: String,
    pub(crate) leaf_pin: String,
    pub(crate) expires_at_ms: u64,
}

#[derive(Default)]
pub(super) struct CounterHostSession {
    pub(super) grant: Option<PermissionReceipt>,
    pub(super) renewal: HostRenewal,
    deadline: Option<Instant>,
    committed: u64,
    deferred_attempt: Option<ReceiptSelector>,
}

impl CounterHostSession {
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(super) fn reconnecting(&mut self, now: Instant) {
        self.deadline.get_or_insert_with(|| now + RECONNECT_WINDOW);
    }

    pub(super) fn live(&self, now: Instant) -> bool {
        self.deadline.is_none_or(|deadline| now < deadline)
    }

    pub(super) fn handshake_timeout(&self, now: Instant) -> io::Result<Duration> {
        match self.deadline {
            Some(deadline) if now < deadline => Ok(CONNECTION_TIMEOUT.min(deadline - now)),
            Some(_) => Err(io::ErrorKind::TimedOut.into()),
            None => Ok(CONNECTION_TIMEOUT),
        }
    }

    pub(super) fn record_commit(
        &mut self,
        sequence: u64,
        duplicated: bool,
        now: Instant,
    ) -> io::Result<()> {
        if !self.live(now) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if !duplicated && sequence > self.committed {
            self.committed = sequence;
            self.deadline = None;
            self.deferred_attempt
                .take_if(|attempt| attempt.sequence <= sequence);
        }
        Ok(())
    }

    pub(super) fn record_deferred_attempt(&mut self, selector: &ReceiptSelector) {
        if selector.sequence > self.committed {
            self.deferred_attempt = Some(selector.clone());
        }
    }

    pub(super) fn reconcile_deferred(
        &mut self,
        selector: &ReceiptSelector,
        now: Instant,
    ) -> io::Result<()> {
        if self.deferred_attempt.as_ref() == Some(selector) {
            self.record_commit(selector.sequence, false, now)?;
        }
        Ok(())
    }
}

impl SessionDescriptor {
    pub(crate) fn counter_protocol(&self) -> Option<CounterProtocol> {
        match (self.version, self.renewal.is_some()) {
            (1, false) => Some(CounterProtocol::Atomic),
            (COUNTER_DESCRIPTOR_VERSION, true) => Some(CounterProtocol::Renewable),
            (DEFERRED_COUNTER_DESCRIPTOR_VERSION, false) => Some(CounterProtocol::Deferred),
            _ => None,
        }
    }

    pub(crate) fn pins(&self) -> Option<(Vec<u8>, Fingerprint)> {
        let now = unix_ms().ok()?;
        if !self.valid_renewal_at(now)
            || !self.scope.valid()
            || self.runtime_generation == 0
            || self.writer_generation == 0
            || self.address.port() == 0
            || self.expires_at_ms <= now
            || !(1..=12 * 1024).contains(&self.root_der.len())
        {
            return None;
        }
        let root = STANDARD.decode(&self.root_der).ok()?;
        (root.len() <= 8 * 1024 && !root.is_empty()).then_some((root, hex(&self.leaf_pin)?))
    }

    pub(super) fn matches(&self, challenge: &PermissionChallenge) -> bool {
        challenge.scope == self.scope
            && challenge.runtime_generation == self.runtime_generation
            && challenge.writer_generation == self.writer_generation
    }

    pub(super) fn admits_collection_at(&self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }

    pub(crate) fn monotonic_expiry(&self) -> io::Result<Instant> {
        let now = unix_ms()?;
        if !self.valid_renewal_at(now) {
            return Err(invalid());
        }
        let limit = if self.renewal.is_some() {
            MAX_APPROVAL_MS
        } else {
            MAX_DESCRIPTOR_LIFETIME_MS
        };
        expiry_at(Instant::now(), now, self.expires_at_ms, limit).ok_or_else(invalid)
    }

    fn valid_renewal_at(&self, now: u64) -> bool {
        match (self.version, self.renewal.as_ref()) {
            (1..=3 | DEFERRED_COUNTER_DESCRIPTOR_VERSION, None) => true,
            (COUNTER_DESCRIPTOR_VERSION | FLOW_DESCRIPTOR_VERSION, Some(policy)) => {
                policy.valid()
                    && self
                        .expires_at_ms
                        .checked_sub(now)
                        .is_some_and(|remaining| (1..=MAX_APPROVAL_MS).contains(&remaining))
            }
            _ => false,
        }
    }
}

fn expiry_at(start: Instant, utc_ms: u64, expires_at_ms: u64, limit: u64) -> Option<Instant> {
    let remaining = expires_at_ms.checked_sub(utc_ms)?.min(limit);
    start.checked_add(Duration::from_millis(remaining))
}

pub(super) struct Pending {
    pub(super) session_id: String,
    pub(super) authorization_id: String,
    pub(super) sequence: u64,
    pub(super) frame: String,
}

#[derive(Default)]
pub(super) struct Collector {
    pub(super) baseline: Option<(Instant, u64, [u64; 4])>,
    pub(super) pending: Option<Pending>,
    pub(super) acknowledged: u64,
}

pub(super) struct Reconnect {
    pub(super) deadline: Instant,
    delay: Duration,
}

impl Reconnect {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            deadline: now + RECONNECT_WINDOW,
            delay: INITIAL_RECONNECT_DELAY,
        }
    }

    pub(super) fn next_attempt(&mut self, now: Instant) -> Option<Instant> {
        if now >= self.deadline {
            return None;
        }
        let next = (now + self.delay).min(self.deadline);
        self.delay = (self.delay * 2).min(MAX_RECONNECT_DELAY);
        (next < self.deadline).then_some(next)
    }
}

impl Collector {
    pub(super) fn discard_deferred_pending(&mut self) {
        self.pending = None;
        self.baseline = None;
    }

    pub(super) fn record_deferred_ack(&mut self, sequence: u64) -> bool {
        if sequence <= self.acknowledged {
            return false;
        }
        self.acknowledged = sequence;
        true
    }

    pub(super) fn measure(
        &mut self,
        sampled_at: Instant,
        end: u64,
        counts: [u64; 4],
        sequence: u64,
    ) -> Option<EndpointCounterAggregate> {
        let (prior_sample, start, previous) = self.baseline.replace((sampled_at, end, counts))?;
        let elapsed = sampled_at.checked_duration_since(prior_sample)?;
        let utc_elapsed = Duration::from_millis(end.checked_sub(start)?);
        if utc_elapsed.is_zero()
            || utc_elapsed > 2 * MESSAGE_TIMEOUT
            || elapsed.abs_diff(utc_elapsed) > SAMPLE_CLOCK_TOLERANCE
        {
            return None;
        }
        Some(EndpointCounterAggregate {
            sequence,
            interval_start_ms: start,
            interval_end_ms: end,
            rx_packets: counts[0].checked_sub(previous[0])?,
            tx_packets: counts[1].checked_sub(previous[1])?,
            rx_bytes: counts[2].checked_sub(previous[2])?,
            tx_bytes: counts[3].checked_sub(previous[3])?,
        })
    }
}

pub(super) fn next_sample_deadline(previous: Instant, now: Instant) -> (Instant, bool) {
    let next = previous + SAMPLE_INTERVAL;
    if next > now {
        (next, false)
    } else {
        (now + SAMPLE_INTERVAL, true)
    }
}

pub(super) fn utc_sample_deadline(now: Instant, utc_ms: u64) -> Instant {
    let cadence_ms = SAMPLE_INTERVAL.as_millis() as u64;
    now + Duration::from_millis((cadence_ms - utc_ms % cadence_ms) % cadence_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_deadline_preserves_the_remaining_scope_and_caps_invalid_lifetimes() {
        let start = Instant::now();
        assert_eq!(
            expiry_at(start, 1000, 2000, MAX_DESCRIPTOR_LIFETIME_MS),
            Some(start + Duration::from_secs(1))
        );
        assert_eq!(
            expiry_at(start, 3000, 2000, MAX_DESCRIPTOR_LIFETIME_MS),
            None
        );
        assert_eq!(
            expiry_at(start, 1000, u64::MAX, MAX_DESCRIPTOR_LIFETIME_MS),
            Some(start + Duration::from_millis(MAX_DESCRIPTOR_LIFETIME_MS))
        );
    }
}
