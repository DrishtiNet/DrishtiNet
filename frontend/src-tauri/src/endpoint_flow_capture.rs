//! [INPUT]: Uses the operator-reviewed Darwin interface, a scoped native flow accumulator, and the enrolled Keychain signer.
//! [OUTPUT]: Supplies flow-only permission, report and clock signatures and one bounded, coverage-aware metadata window at a time.
//! [POS]: Shares libpcap and time-window logic with the local monitor. Network interruptions discard unsubmitted capture state.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    thread,
    time::{Duration, Instant},
};

use crate::{
    endpoint_flow::{Capture, EndpointSource},
    endpoint_pairing_peer_key::PairingPeerKey,
    live_flow_session::{
        drain_batches, elapsed_ms, read_clock, LiveFlowSessionStatus, WindowSeries, POLL_INTERVAL,
    },
    live_flow_source::{LiveFlowInterface, LiveFlowSourceError, MacosLiveFlowSource},
    live_flow_window::{LiveFlowScope, LiveFlowWindow},
};

const CLOCK_TOLERANCE_MS: u64 = 4;
const WINDOW_DEADLINE: Duration = Duration::from_secs(12);

pub(crate) struct NativeFlowEndpoint {
    pub(crate) scope: LiveFlowScope,
    pub(crate) interface: LiveFlowInterface,
    pub(crate) key: PairingPeerKey,
}

impl EndpointSource for NativeFlowEndpoint {
    type Capture = FlowCapture;

    fn interface(&self) -> (u32, &BTreeSet<IpAddr>) {
        (self.scope.interface_index, self.interface.addresses())
    }

    fn open(&self) -> Result<Self::Capture, LiveFlowSourceError> {
        let source = MacosLiveFlowSource::open(self.scope, self.interface.clone())?;
        Ok(FlowCapture {
            source,
            scope: self.scope,
            addresses: self.interface.addresses().clone(),
            assembling: None,
        })
    }

    fn sign_permission(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key
            .sign_flow_permission(transcript)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    fn sign_report(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key
            .sign_flow_report(transcript)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    fn sign_clock(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key
            .sign_flow_clock(transcript)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    fn sign_renewal(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key.sign_monitoring_renewal(transcript).map_err(|_| io::ErrorKind::PermissionDenied.into())
    }
}

pub(crate) struct FlowCapture {
    source: MacosLiveFlowSource,
    scope: LiveFlowScope,
    addresses: BTreeSet<IpAddr>,
    assembling: Option<Assembly>,
}

struct Assembly {
    started: Instant,
    windows: WindowSeries,
    status: LiveFlowSessionStatus,
    next_poll: Instant,
}

impl Capture for FlowCapture {
    fn next_window(
        &mut self,
        last_end_ms: Option<u64>,
        active: impl Fn() -> bool,
    ) -> Result<LiveFlowWindow, LiveFlowSourceError> {
        let assembly = self.assembling.get_or_insert_with(|| {
            let started = Instant::now();
            Assembly {
                started,
                windows: WindowSeries::new(self.scope, self.addresses.clone(), read_clock(started))
                    .with_clock_tolerance(CLOCK_TOLERANCE_MS),
                status: LiveFlowSessionStatus::Active {
                    window: None,
                    delivery_gap: false,
                },
                next_poll: started,
            }
        });
        let deadline = Instant::now() + WINDOW_DEADLINE;
        while Instant::now() < deadline {
            if !active() {
                return Err(LiveFlowSourceError::StaleScope);
            }
            let timestamp = Instant::now();
            if assembly.next_poll > timestamp {
                thread::sleep(assembly.next_poll - timestamp);
                continue;
            }
            let drain_started = elapsed_ms(assembly.started);
            let batches = drain_batches(|| active().then(|| self.source.read(Some(self.scope))))
                .ok_or(LiveFlowSourceError::StaleScope)??;
            let update = assembly
                .windows
                .collect(drain_started, read_clock(assembly.started), batches)
                .map_err(|_| LiveFlowSourceError::Unavailable)?;
            let completed = update.apply(&mut assembly.status);
            assembly.next_poll = timestamp + POLL_INTERVAL;
            if let Some(window) = completed {
                if last_end_ms.is_none_or(|end| window.start_ms >= end) && active() {
                    return Ok(window);
                }
            }
        }
        Err(LiveFlowSourceError::Unavailable)
    }
}
