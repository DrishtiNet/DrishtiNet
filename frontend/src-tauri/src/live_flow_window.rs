//! [INPUT]: Receives scoped packet metadata and window coverage from the authorized native flow source.
//! [OUTPUT]: Provides bounded v1 live flow windows with directional totals and coverage.
//! [POS]: Aggregates native metadata in memory for the monitor coordinator. Shares endpoint and protocol types with capture import.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::BTreeSet, net::IpAddr};

use crate::{
    capture_flow_metadata::{FlowEndpoint, FlowProtocol},
    monitor_state::MonitorEpoch,
};

const MAX_WINDOW_MS: u64 = 60_000;
const MAX_FLOWS: usize = 256;
pub(crate) const MAX_LOCAL_ADDRESSES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LiveFlowScope {
    pub(crate) engine_generation: u64,
    pub(crate) session: MonitorEpoch,
    pub(crate) interface_index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LiveFlowSample {
    pub(crate) scope: LiveFlowScope,
    pub(crate) timestamp_ms: u64,
    pub(crate) source: FlowEndpoint,
    pub(crate) destination: FlowEndpoint,
    pub(crate) protocol: FlowProtocol,
    /// The source's captured packet length in bytes.
    pub(crate) observed_bytes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LiveFlowRecord {
    pub(crate) source: FlowEndpoint,
    pub(crate) destination: FlowEndpoint,
    pub(crate) protocol: FlowProtocol,
    pub(crate) direction: LiveFlowDirection,
    pub(crate) packet_count: u64,
    pub(crate) observed_bytes: u64,
    pub(crate) first_timestamp_ms: u64,
    pub(crate) last_timestamp_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowSource {
    MacosPcapBpf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowSourceEvidence {
    Missing,
    /// The source reports coverage for this window, including loss before tuple decoding.
    Observed {
        source_drops: bool,
        truncated: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveFlowGaps {
    pub(crate) source_unconfirmed: bool,
    pub(crate) source_drops: bool,
    pub(crate) truncated: bool,
    pub(crate) capacity_loss: bool,
    pub(crate) counter_overflow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowCoverage {
    Unavailable,
    Complete,
    Partial(LiveFlowGaps),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LiveFlowWindow {
    pub(crate) version: u8,
    pub(crate) source: LiveFlowSource,
    pub(crate) scope: LiveFlowScope,
    pub(crate) start_ms: u64,
    pub(crate) end_ms: u64,
    pub(crate) coverage: LiveFlowCoverage,
    pub(crate) flows: Vec<LiveFlowRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowWindowError {
    InvalidWindow,
    InvalidScope,
    StaleScope,
    OutOfWindow,
    OutOfScope,
    CapacityExceeded,
    CounterOverflow,
}

pub(crate) struct LiveFlowWindowAccumulator {
    scope: LiveFlowScope,
    approved_local_addresses: BTreeSet<IpAddr>,
    start_ms: u64,
    end_ms: u64,
    flows: Vec<LiveFlowRecord>,
    gaps: LiveFlowGaps,
}

impl LiveFlowWindowAccumulator {
    /// Open a half-open Unix-millisecond window for the ready native monitoring scope.
    pub(crate) fn new(
        scope: LiveFlowScope,
        approved_local_addresses: BTreeSet<IpAddr>,
        start_ms: u64,
        end_ms: u64,
    ) -> Result<Self, LiveFlowWindowError> {
        if !matches!(end_ms.checked_sub(start_ms), Some(1..=MAX_WINDOW_MS)) {
            return Err(LiveFlowWindowError::InvalidWindow);
        }
        if scope.engine_generation == 0
            || scope.interface_index == 0
            || approved_local_addresses.is_empty()
            || approved_local_addresses.len() > MAX_LOCAL_ADDRESSES
            || !approved_local_addresses.iter().copied().all(is_unicast)
        {
            return Err(LiveFlowWindowError::InvalidScope);
        }
        Ok(Self {
            scope,
            approved_local_addresses,
            start_ms,
            end_ms,
            flows: Vec::new(),
            gaps: LiveFlowGaps::default(),
        })
    }

    pub(crate) fn observe(&mut self, sample: LiveFlowSample) -> Result<(), LiveFlowWindowError> {
        if sample.scope != self.scope {
            return Err(LiveFlowWindowError::StaleScope);
        }
        if !(self.start_ms..self.end_ms).contains(&sample.timestamp_ms) {
            return Err(LiveFlowWindowError::OutOfWindow);
        }
        let source = sample.source.address;
        let destination = sample.destination.address;
        if source.is_ipv4() != destination.is_ipv4()
            || !is_unicast(source)
            || !is_unicast(destination)
        {
            return Err(LiveFlowWindowError::OutOfScope);
        }
        let direction = match (
            self.approved_local_addresses.contains(&source),
            self.approved_local_addresses.contains(&destination),
        ) {
            (true, false) => LiveFlowDirection::Outbound,
            (false, true) => LiveFlowDirection::Inbound,
            _ => return Err(LiveFlowWindowError::OutOfScope),
        };

        let key = (sample.source, sample.destination, sample.protocol);
        let observed_bytes = u64::from(sample.observed_bytes);
        match self
            .flows
            .binary_search_by_key(&key, |flow| (flow.source, flow.destination, flow.protocol))
        {
            Ok(index) => {
                let flow = &mut self.flows[index];
                let (Some(packets), Some(bytes)) = (
                    flow.packet_count.checked_add(1),
                    flow.observed_bytes.checked_add(observed_bytes),
                ) else {
                    self.gaps.counter_overflow = true;
                    return Err(LiveFlowWindowError::CounterOverflow);
                };
                flow.packet_count = packets;
                flow.observed_bytes = bytes;
                flow.first_timestamp_ms = flow.first_timestamp_ms.min(sample.timestamp_ms);
                flow.last_timestamp_ms = flow.last_timestamp_ms.max(sample.timestamp_ms);
            }
            Err(_) if self.flows.len() == MAX_FLOWS => {
                self.gaps.capacity_loss = true;
                return Err(LiveFlowWindowError::CapacityExceeded);
            }
            Err(index) => self.flows.insert(
                index,
                LiveFlowRecord {
                    source: sample.source,
                    destination: sample.destination,
                    protocol: sample.protocol,
                    direction,
                    packet_count: 1,
                    observed_bytes,
                    first_timestamp_ms: sample.timestamp_ms,
                    last_timestamp_ms: sample.timestamp_ms,
                },
            ),
        }
        Ok(())
    }

    /// Recheck active authorization before returning the first admitted tuples in tuple order.
    pub(crate) fn finish(
        mut self,
        current_scope: Option<LiveFlowScope>,
        evidence: LiveFlowSourceEvidence,
    ) -> Result<LiveFlowWindow, LiveFlowWindowError> {
        if current_scope != Some(self.scope) {
            return Err(LiveFlowWindowError::StaleScope);
        }
        let coverage = match evidence {
            LiveFlowSourceEvidence::Missing if self.flows.is_empty() => {
                LiveFlowCoverage::Unavailable
            }
            LiveFlowSourceEvidence::Missing => {
                self.gaps.source_unconfirmed = true;
                LiveFlowCoverage::Partial(self.gaps)
            }
            LiveFlowSourceEvidence::Observed {
                source_drops,
                truncated,
            } => {
                self.gaps.source_drops = source_drops;
                self.gaps.truncated = truncated;
                if self.gaps == LiveFlowGaps::default() {
                    LiveFlowCoverage::Complete
                } else {
                    LiveFlowCoverage::Partial(self.gaps)
                }
            }
        };
        Ok(LiveFlowWindow {
            version: 1,
            source: LiveFlowSource::MacosPcapBpf,
            scope: self.scope,
            start_ms: self.start_ms,
            end_ms: self.end_ms,
            coverage,
            flows: self.flows,
        })
    }
}

pub(crate) fn is_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => !address.is_loopback() && (1..224).contains(&address.octets()[0]),
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_multicast()
                && !address.is_loopback()
                && address.to_ipv4_mapped().is_none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor_state::MonitorState;
    use std::net::Ipv4Addr;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SECOND_LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const OBSERVED: LiveFlowSourceEvidence = LiveFlowSourceEvidence::Observed {
        source_drops: false,
        truncated: false,
    };

    fn start_session(state: &mut MonitorState) -> LiveFlowScope {
        let pending = state.begin_start().unwrap();
        let session = state.start(pending, "fixture".into(), [0; 4]).unwrap();
        LiveFlowScope {
            engine_generation: 2,
            session,
            interface_index: 7,
        }
    }

    fn scope() -> LiveFlowScope {
        start_session(&mut MonitorState::new(true))
    }

    fn window(scope: LiveFlowScope) -> LiveFlowWindowAccumulator {
        LiveFlowWindowAccumulator::new(scope, [LOCAL.into(), SECOND_LOCAL.into()].into(), 100, 200)
            .unwrap()
    }

    fn endpoint(address: Ipv4Addr, port: u16) -> FlowEndpoint {
        FlowEndpoint {
            address: address.into(),
            port,
        }
    }

    fn sample(scope: LiveFlowScope) -> LiveFlowSample {
        LiveFlowSample {
            scope,
            timestamp_ms: 150,
            source: endpoint(LOCAL, 53000),
            destination: endpoint(REMOTE, 443),
            protocol: FlowProtocol::Tcp,
            observed_bytes: 128,
        }
    }

    #[test]
    fn retains_sorted_directional_tuples_and_exact_totals() {
        let scope = scope();
        let mut window = window(scope);
        let outgoing = sample(scope);
        let incoming = LiveFlowSample {
            source: outgoing.destination,
            destination: outgoing.source,
            ..outgoing
        };
        window.observe(incoming).unwrap();
        window.observe(outgoing).unwrap();
        window
            .observe(LiveFlowSample {
                protocol: FlowProtocol::Udp,
                ..outgoing
            })
            .unwrap();
        window
            .observe(LiveFlowSample {
                timestamp_ms: 110,
                observed_bytes: 64,
                ..outgoing
            })
            .unwrap();

        let result = window.finish(Some(scope), OBSERVED).unwrap();
        assert_eq!(result.coverage, LiveFlowCoverage::Complete);
        let [tcp_out, udp_out, tcp_in] = result.flows.as_slice() else {
            panic!("expected three directional tuples");
        };
        assert_eq!(
            (tcp_out.direction, tcp_out.protocol),
            (LiveFlowDirection::Outbound, FlowProtocol::Tcp)
        );
        assert_eq!((tcp_out.packet_count, tcp_out.observed_bytes), (2, 192));
        assert_eq!(
            (tcp_out.first_timestamp_ms, tcp_out.last_timestamp_ms),
            (110, 150)
        );
        assert_eq!(
            (udp_out.direction, udp_out.protocol),
            (LiveFlowDirection::Outbound, FlowProtocol::Udp)
        );
        assert_eq!(
            (tcp_in.direction, tcp_in.protocol),
            (LiveFlowDirection::Inbound, FlowProtocol::Tcp)
        );
        assert_eq!(
            (tcp_in.source, tcp_in.destination),
            (incoming.source, incoming.destination)
        );
    }

    #[test]
    fn rejects_zero_or_two_approved_endpoints() {
        let scope = scope();
        let mut window = window(scope);
        let sample = sample(scope);
        for observation in [
            LiveFlowSample {
                source: endpoint(REMOTE, 80),
                ..sample
            },
            LiveFlowSample {
                destination: endpoint(SECOND_LOCAL, 80),
                ..sample
            },
        ] {
            assert_eq!(
                window.observe(observation),
                Err(LiveFlowWindowError::OutOfScope)
            );
        }
        let result = window.finish(Some(scope), OBSERVED).unwrap();
        assert!(result.flows.is_empty());
        assert_eq!(result.coverage, LiveFlowCoverage::Complete);
    }

    #[test]
    fn rejects_stale_generation_session_and_interface() {
        let mut state = MonitorState::new(true);
        let retired_session = start_session(&mut state);
        state.pause();
        let current = start_session(&mut state);
        let mut window = window(current);
        for stale in [
            retired_session,
            LiveFlowScope {
                engine_generation: 1,
                ..current
            },
            LiveFlowScope {
                interface_index: 8,
                ..current
            },
        ] {
            assert_eq!(
                window.observe(sample(stale)),
                Err(LiveFlowWindowError::StaleScope)
            );
        }
        assert_eq!(
            window.finish(None, OBSERVED),
            Err(LiveFlowWindowError::StaleScope)
        );
    }

    #[test]
    fn requires_positive_bounded_duration_and_half_open_timestamps() {
        let scope = scope();
        let addresses = BTreeSet::from([IpAddr::from(LOCAL)]);
        let mut window =
            LiveFlowWindowAccumulator::new(scope, addresses.clone(), 1, 60_001).unwrap();
        for timestamp_ms in [0, 60_001] {
            let sample = LiveFlowSample {
                timestamp_ms,
                ..sample(scope)
            };
            assert_eq!(
                window.observe(sample),
                Err(LiveFlowWindowError::OutOfWindow)
            );
        }
        for timestamp_ms in [1, 60_000] {
            window
                .observe(LiveFlowSample {
                    timestamp_ms,
                    ..sample(scope)
                })
                .unwrap();
        }
        let result = window.finish(Some(scope), OBSERVED).unwrap();
        assert_eq!(result.flows[0].packet_count, 2);
        for end_ms in [0, 1, 60_002] {
            assert!(matches!(
                LiveFlowWindowAccumulator::new(scope, addresses.clone(), 1, end_ms),
                Err(LiveFlowWindowError::InvalidWindow)
            ));
        }
    }

    #[test]
    fn rejects_non_unicast_approved_addresses() {
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "239.1.2.3",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:192.0.2.1",
            "ff02::1",
        ] {
            let addresses = BTreeSet::from([address.parse().unwrap()]);
            assert!(matches!(
                LiveFlowWindowAccumulator::new(scope(), addresses, 100, 200),
                Err(LiveFlowWindowError::InvalidScope)
            ));
        }
    }

    #[test]
    fn rejects_unsupported_peers_and_bounds_the_local_address_set() {
        let scope = scope();
        let addresses = (1..=65)
            .map(|host| IpAddr::from(Ipv4Addr::new(192, 0, 2, host)))
            .collect();
        assert!(matches!(
            LiveFlowWindowAccumulator::new(scope, addresses, 100, 200),
            Err(LiveFlowWindowError::InvalidScope)
        ));
        let mut window = window(scope);
        for address in ["255.255.255.255", "239.1.2.3", "2001:db8::1"] {
            let observation = LiveFlowSample {
                destination: FlowEndpoint {
                    address: address.parse().unwrap(),
                    port: 443,
                },
                ..sample(scope)
            };
            assert_eq!(
                window.observe(observation),
                Err(LiveFlowWindowError::OutOfScope)
            );
        }
    }

    #[test]
    fn capacity_loss_preserves_admitted_tuple_totals() {
        let scope = scope();
        let mut window = window(scope);
        let sample = sample(scope);
        let at_port = |port| LiveFlowSample {
            destination: endpoint(REMOTE, port),
            ..sample
        };
        for port in (1..=256).rev() {
            window.observe(at_port(port)).unwrap();
        }
        assert_eq!(
            window.observe(at_port(257)),
            Err(LiveFlowWindowError::CapacityExceeded)
        );
        window.observe(at_port(1)).unwrap();
        let result = window.finish(Some(scope), OBSERVED).unwrap();
        assert_eq!(result.flows.len(), 256);
        assert_eq!(result.flows[0].destination.port, 1);
        assert_eq!(
            (result.flows[0].packet_count, result.flows[0].observed_bytes),
            (2, 256)
        );
        assert_eq!(
            result.coverage,
            LiveFlowCoverage::Partial(LiveFlowGaps {
                capacity_loss: true,
                ..LiveFlowGaps::default()
            })
        );
    }

    #[test]
    fn counter_overflow_preserves_the_last_exact_record() {
        let scope = scope();
        let mut window = window(scope);
        window.observe(sample(scope)).unwrap();
        window.flows[0].observed_bytes = u64::MAX;
        assert_eq!(
            window.observe(sample(scope)),
            Err(LiveFlowWindowError::CounterOverflow)
        );
        let result = window.finish(Some(scope), OBSERVED).unwrap();
        assert_eq!(
            (result.flows[0].packet_count, result.flows[0].observed_bytes),
            (1, u64::MAX)
        );
        assert_eq!(
            result.coverage,
            LiveFlowCoverage::Partial(LiveFlowGaps {
                counter_overflow: true,
                ..LiveFlowGaps::default()
            })
        );
    }

    #[test]
    fn distinguishes_missing_empty_and_partial_coverage() {
        let scope = scope();
        let missing = window(scope)
            .finish(Some(scope), LiveFlowSourceEvidence::Missing)
            .unwrap();
        let empty = window(scope).finish(Some(scope), OBSERVED).unwrap();
        assert!(missing.flows.is_empty() && empty.flows.is_empty());
        assert_eq!(missing.coverage, LiveFlowCoverage::Unavailable);
        assert_eq!(empty.coverage, LiveFlowCoverage::Complete);

        let loss = LiveFlowSourceEvidence::Observed {
            source_drops: true,
            truncated: true,
        };
        let partial = window(scope).finish(Some(scope), loss).unwrap();
        assert_eq!(
            partial.coverage,
            LiveFlowCoverage::Partial(LiveFlowGaps {
                source_drops: true,
                truncated: true,
                ..LiveFlowGaps::default()
            })
        );

        let mut with_sample = window(scope);
        with_sample.observe(sample(scope)).unwrap();
        let partial = with_sample
            .finish(Some(scope), LiveFlowSourceEvidence::Missing)
            .unwrap();
        assert_eq!(
            partial.coverage,
            LiveFlowCoverage::Partial(LiveFlowGaps {
                source_unconfirmed: true,
                ..LiveFlowGaps::default()
            })
        );
    }
}
