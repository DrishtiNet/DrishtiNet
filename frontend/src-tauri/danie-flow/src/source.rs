//! [INPUT]: Takes consented scope and fixture frames that carry header metadata only.
//! [OUTPUT]: Emits one signed danie-flow-v1 window, or counter-only / unavailable / retired.
//! [POS]: Pure source adapter. Native BPF qualification is BLOCKED and no broad capture exists.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use crate::envelope::{
    decode, encode, is_unicast, Addr, AdmitContext, FlowEnvelope, FlowError, FlowTuple,
    COVERAGE_COMPLETE, COVERAGE_PARTIAL, DIRECTION_INBOUND, DIRECTION_OUTBOUND, ETHER_IPV4,
    ETHER_IPV6, MAX_TUPLES, PROTO_TCP, PROTO_UDP, REASON_COUNTER_OVERFLOW, REASON_KERNEL_LOSS,
    REASON_TRUNCATED, REASON_TUPLE_OVERFLOW, REASON_UNSUPPORTED,
};

pub const BPF_QUALIFICATION: &str = "BLOCKED";

pub fn bpf_qualification() -> &'static str {
    BPF_QUALIFICATION
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureFrame {
    pub timestamp_ms: u64,
    pub ether_type: u16,
    pub truncated: bool,
    pub headers_complete: bool,
    pub source: Option<Addr>,
    pub source_port: u16,
    pub destination: Option<Addr>,
    pub destination_port: u16,
    pub protocol: u8,
    pub observed_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceResult {
    pub state: &'static str,
    pub capture_mode: &'static str,
    pub bpf_qualification: &'static str,
    pub frame: Option<Vec<u8>>,
    pub envelope: Option<FlowEnvelope>,
    pub frames_examined: usize,
    pub ignored_unsupported: usize,
    pub ignored_out_of_scope: usize,
    pub dropped_for_cap: usize,
}

pub struct FlowSourceAdapter {
    native_flow_permission: bool,
    counter_permission: bool,
    retired: bool,
    workspace_id: [u8; 16],
    endpoint_id: [u8; 16],
    key_id: [u8; 16],
    hmac_key: [u8; 32],
    policy_revision: u64,
    engine_generation: u64,
    sequence: u64,
    interface_index: u32,
    local_addresses: Vec<Addr>,
    start_ms: u64,
    end_ms: u64,
}

impl FlowSourceAdapter {
    pub fn new(
        native_flow_permission: bool,
        counter_permission: bool,
        workspace_id: [u8; 16],
        endpoint_id: [u8; 16],
        key_id: [u8; 16],
        hmac_key: [u8; 32],
        policy_revision: u64,
        engine_generation: u64,
        sequence: u64,
        interface_index: u32,
        local_addresses: Vec<Addr>,
        start_ms: u64,
        end_ms: u64,
    ) -> Self {
        Self {
            native_flow_permission,
            counter_permission,
            retired: false,
            workspace_id,
            endpoint_id,
            key_id,
            hmac_key,
            policy_revision,
            engine_generation,
            sequence,
            interface_index,
            local_addresses,
            start_ms,
            end_ms,
        }
    }

    pub fn retire(&mut self) {
        self.retired = true;
    }

    pub fn ingest(&self, frames: &[FixtureFrame], source_drops: bool) -> Result<SourceResult, FlowError> {
        if self.retired {
            return Ok(idle("retired"));
        }
        if !self.native_flow_permission {
            return Ok(idle(if self.counter_permission {
                "counter_only"
            } else {
                "unavailable"
            }));
        }
        let mut reasons = if source_drops { REASON_KERNEL_LOSS } else { 0 };
        let mut ignored_unsupported = 0usize;
        let mut ignored_out_of_scope = 0usize;
        let mut dropped_for_cap = 0usize;
        let mut aggregated: Vec<FlowTuple> = Vec::new();
        for frame in frames {
            if frame.timestamp_ms < self.start_ms || frame.timestamp_ms >= self.end_ms {
                continue;
            }
            if frame.truncated && !frame.headers_complete {
                reasons |= REASON_TRUNCATED;
                continue;
            }
            if !matches!(frame.ether_type, ETHER_IPV4 | ETHER_IPV6) || !frame.headers_complete {
                reasons |= REASON_UNSUPPORTED;
                ignored_unsupported += 1;
                continue;
            }
            if frame.truncated {
                reasons |= REASON_TRUNCATED;
            }
            match admit_frame(frame, &self.local_addresses) {
                Admit::SkipUnsupported => {
                    reasons |= REASON_UNSUPPORTED;
                    ignored_unsupported += 1;
                }
                Admit::SkipScope => {
                    ignored_out_of_scope += 1;
                }
                Admit::Tuple(draft) => {
                    if let Some(index) = aggregated
                        .iter()
                        .position(|item| flow_identity(item) == flow_identity(&draft))
                    {
                        let current = aggregated[index];
                        let Some(packet_count) = current.packet_count.checked_add(1) else {
                            reasons |= REASON_COUNTER_OVERFLOW;
                            continue;
                        };
                        let Some(observed_bytes) =
                            current.observed_bytes.checked_add(draft.observed_bytes)
                        else {
                            reasons |= REASON_COUNTER_OVERFLOW;
                            continue;
                        };
                        aggregated[index] = FlowTuple {
                            packet_count,
                            observed_bytes,
                            first_ms: current.first_ms.min(draft.first_ms),
                            last_ms: current.last_ms.max(draft.last_ms),
                            ..current
                        };
                    } else if aggregated.len() == MAX_TUPLES {
                        reasons |= REASON_TUPLE_OVERFLOW;
                        dropped_for_cap += 1;
                    } else {
                        aggregated.push(draft);
                    }
                }
            }
        }
        let coverage = if reasons == 0 {
            COVERAGE_COMPLETE
        } else {
            COVERAGE_PARTIAL
        };
        let envelope = FlowEnvelope {
            workspace_id: self.workspace_id,
            endpoint_id: self.endpoint_id,
            key_id: self.key_id,
            policy_revision: self.policy_revision,
            engine_generation: self.engine_generation,
            sequence: self.sequence,
            interface_index: self.interface_index,
            local_addresses: self.local_addresses.clone(),
            start_ms: self.start_ms,
            end_ms: self.end_ms,
            coverage,
            reasons,
            tuples: aggregated,
        };
        let signed = encode(&envelope, &self.hmac_key)?;
        let decoded = decode(
            &signed,
            &AdmitContext {
                workspace_id: self.workspace_id,
                engine_generation: self.engine_generation,
                keys: vec![(self.key_id, self.hmac_key)],
            },
        )?;
        Ok(SourceResult {
            state: "emitted",
            capture_mode: "narrow_metadata",
            bpf_qualification: BPF_QUALIFICATION,
            frame: Some(signed),
            envelope: Some(decoded.envelope),
            frames_examined: frames.len(),
            ignored_unsupported,
            ignored_out_of_scope,
            dropped_for_cap,
        })
    }
}

fn idle(state: &'static str) -> SourceResult {
    SourceResult {
        state,
        capture_mode: "none",
        bpf_qualification: BPF_QUALIFICATION,
        frame: None,
        envelope: None,
        frames_examined: 0,
        ignored_unsupported: 0,
        ignored_out_of_scope: 0,
        dropped_for_cap: 0,
    }
}

enum Admit {
    Tuple(FlowTuple),
    SkipUnsupported,
    SkipScope,
}

fn admit_frame(frame: &FixtureFrame, locals: &[Addr]) -> Admit {
    let (Some(source), Some(destination)) = (frame.source, frame.destination) else {
        return Admit::SkipUnsupported;
    };
    if !matches!(frame.protocol, PROTO_TCP | PROTO_UDP) || frame.observed_bytes == 0 {
        return Admit::SkipUnsupported;
    }
    if family(source) != family(destination) {
        return Admit::SkipUnsupported;
    }
    let expected = if frame.ether_type == ETHER_IPV4 { 4 } else { 6 };
    if family(source) != expected {
        return Admit::SkipUnsupported;
    }
    if !is_unicast(&source) || !is_unicast(&destination) {
        return Admit::SkipScope;
    }
    let src_local = locals.contains(&source);
    let dst_local = locals.contains(&destination);
    if src_local == dst_local {
        return Admit::SkipScope;
    }
    let direction = if src_local {
        DIRECTION_OUTBOUND
    } else {
        DIRECTION_INBOUND
    };
    Admit::Tuple(FlowTuple {
        source,
        source_port: frame.source_port,
        destination,
        destination_port: frame.destination_port,
        protocol: frame.protocol,
        direction,
        packet_count: 1,
        observed_bytes: frame.observed_bytes,
        first_ms: frame.timestamp_ms,
        last_ms: frame.timestamp_ms,
    })
}

fn family(addr: Addr) -> u8 {
    match addr {
        Addr::V4(_) => 4,
        Addr::V6(_) => 6,
    }
}

fn flow_identity(item: &FlowTuple) -> (Addr, u16, Addr, u16, u8, u8) {
    (
        item.source,
        item.source_port,
        item.destination,
        item.destination_port,
        item.protocol,
        item.direction,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{
        COVERAGE_PARTIAL, DIRECTION_INBOUND, DIRECTION_OUTBOUND, PROTO_TCP, PROTO_UDP,
        REASON_KERNEL_LOSS, REASON_TRUNCATED, REASON_TUPLE_OVERFLOW, REASON_UNSUPPORTED,
    };

    #[test]
    fn directions_truncation_loss_non_ip_retirement_and_permission() {
        let mut adapter = adapter(true, true);
        let local = Addr::V4([192, 0, 2, 1]);
        let remote = Addr::V4([198, 51, 100, 1]);
        let result = adapter
            .ingest(
                &[
                    frame(local, 53000, remote, 443, PROTO_TCP, false, true, ETHER_IPV4),
                    frame(remote, 443, local, 53000, PROTO_UDP, false, true, ETHER_IPV4),
                ],
                false,
            )
            .unwrap();
        let tuples = &result.envelope.unwrap().tuples;
        assert_eq!(tuples.len(), 2);
        assert!(tuples.iter().any(|item| item.direction == DIRECTION_OUTBOUND && item.protocol == PROTO_TCP));
        assert!(tuples.iter().any(|item| item.direction == DIRECTION_INBOUND && item.protocol == PROTO_UDP));
        assert_eq!(result.capture_mode, "narrow_metadata");
        assert_eq!(result.bpf_qualification, "BLOCKED");

        let v6_local = Addr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let v6_remote = Addr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let v6 = adapter_with(true, false, vec![v6_local]);
        let result = v6
            .ingest(
                &[frame(v6_remote, 443, v6_local, 40000, PROTO_TCP, false, true, ETHER_IPV6)],
                false,
            )
            .unwrap();
        assert_eq!(result.envelope.unwrap().tuples[0].direction, DIRECTION_INBOUND);

        let truncated = adapter
            .ingest(&[frame(local, 1, remote, 80, PROTO_TCP, true, true, ETHER_IPV4)], false)
            .unwrap();
        let envelope = truncated.envelope.unwrap();
        assert_eq!(envelope.coverage, COVERAGE_PARTIAL);
        assert_ne!(envelope.reasons & REASON_TRUNCATED, 0);
        assert_eq!(envelope.tuples.len(), 1);

        let incomplete = frame(Addr::V4([10, 1, 1, 1]), 9, Addr::V4([10, 2, 2, 2]), 9, PROTO_TCP, true, false, ETHER_IPV4);
        let hidden = adapter.ingest(&[incomplete], false).unwrap();
        let envelope = hidden.envelope.unwrap();
        assert!(envelope.tuples.is_empty());
        assert_ne!(envelope.reasons & REASON_TRUNCATED, 0);

        let mut bait = frame(local, 1, remote, 80, PROTO_TCP, false, false, 0x0806);
        bait.source = Some(Addr::V4([10, 1, 1, 1]));
        bait.destination = Some(Addr::V4([10, 2, 2, 2]));
        let ignored = adapter.ingest(&[bait], false).unwrap();
        let ignored_envelope = ignored.envelope.unwrap();
        assert!(ignored_envelope.tuples.is_empty());
        assert_eq!(ignored.ignored_unsupported, 1);
        assert_ne!(ignored_envelope.reasons & REASON_UNSUPPORTED, 0);

        let loss = adapter
            .ingest(&[frame(local, 1, remote, 80, PROTO_TCP, false, true, ETHER_IPV4)], true)
            .unwrap();
        let envelope = loss.envelope.unwrap();
        assert_eq!(envelope.coverage, COVERAGE_PARTIAL);
        assert_ne!(envelope.reasons & REASON_KERNEL_LOSS, 0);

        let mut ports = Vec::new();
        for port in 1..=257 {
            ports.push(frame(local, 40000, remote, port, PROTO_UDP, false, true, ETHER_IPV4));
        }
        let capped = adapter.ingest(&ports, false).unwrap();
        let envelope = capped.envelope.unwrap();
        assert_eq!(envelope.tuples.len(), 256);
        assert_eq!(capped.dropped_for_cap, 1);
        assert_ne!(envelope.reasons & REASON_TUPLE_OVERFLOW, 0);
        assert!(envelope.tuples.iter().all(|item| item.destination_port != 257));

        adapter.retire();
        let stopped = adapter
            .ingest(&[frame(local, 1, remote, 80, PROTO_TCP, false, true, ETHER_IPV4)], false)
            .unwrap();
        assert_eq!(stopped.state, "retired");
        assert!(stopped.frame.is_none());
        assert_eq!(stopped.frames_examined, 0);

        let denied = FlowSourceAdapter::new(
            false,
            true,
            adapter.workspace_id,
            adapter.endpoint_id,
            adapter.key_id,
            adapter.hmac_key,
            1,
            2,
            1,
            7,
            vec![local],
            1_000,
            6_000,
        );
        let result = denied
            .ingest(&[frame(local, 1, remote, 80, PROTO_TCP, false, true, ETHER_IPV4)], false)
            .unwrap();
        assert_eq!(result.state, "counter_only");
        assert_eq!(result.capture_mode, "none");
        assert_eq!(result.frames_examined, 0);
        assert!(result.frame.is_none());

        let absent = FlowSourceAdapter::new(
            false,
            false,
            adapter.workspace_id,
            adapter.endpoint_id,
            adapter.key_id,
            adapter.hmac_key,
            1,
            2,
            1,
            7,
            vec![local],
            1_000,
            6_000,
        );
        let result = absent.ingest(&[], false).unwrap();
        assert_eq!(result.state, "unavailable");
        assert_eq!(bpf_qualification(), "BLOCKED");
        assert_ne!(result.capture_mode, "broad");
    }

    fn frame(
        source: Addr,
        source_port: u16,
        destination: Addr,
        destination_port: u16,
        protocol: u8,
        truncated: bool,
        headers_complete: bool,
        ether_type: u16,
    ) -> FixtureFrame {
        FixtureFrame {
            timestamp_ms: 1_500,
            ether_type,
            truncated,
            headers_complete,
            source: Some(source),
            source_port,
            destination: Some(destination),
            destination_port,
            protocol,
            observed_bytes: 64,
        }
    }

    fn adapter(flow: bool, counter: bool) -> FlowSourceAdapter {
        adapter_with(flow, counter, vec![Addr::V4([192, 0, 2, 1])])
    }

    fn adapter_with(flow: bool, counter: bool, locals: Vec<Addr>) -> FlowSourceAdapter {
        let mut hmac_key = [0u8; 32];
        for (index, byte) in hmac_key.iter_mut().enumerate() {
            *byte = index as u8;
        }
        FlowSourceAdapter::new(
            flow,
            counter,
            id(1),
            id(2),
            [0x0c; 16],
            hmac_key,
            1,
            2,
            1,
            7,
            locals,
            1_000,
            6_000,
        )
    }

    fn id(last: u8) -> [u8; 16] {
        let mut value = [0u8; 16];
        value[0] = 0x10;
        value[6] = 0x40;
        value[8] = 0x80;
        value[15] = last;
        value
    }
}
