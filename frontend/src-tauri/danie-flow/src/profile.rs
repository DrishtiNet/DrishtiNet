//! [INPUT]: Takes admitted danie-flow-v1 windows and an optional counter interval.
//! [OUTPUT]: Masked flow features and separate per-source totals.
//! [POS]: DN-F04 profile. Diversity is withheld unless coverage is complete. Counter totals stay on their own source id.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::{BTreeMap, BTreeSet};

use crate::envelope::{
    Addr, DecodedFlow, FlowEnvelope, FlowError, COVERAGE_COMPLETE, COVERAGE_PARTIAL,
    COVERAGE_UNAVAILABLE, DIRECTION_INBOUND, DIRECTION_OUTBOUND, DOMAIN, PROTO_TCP, PROTO_UDP,
    SOURCE_COUNTER, SOURCE_FLOW,
};
use crate::sha256::sha256;

pub const VOLUME_FEATURES: &[&str] = &[
    "admitted_tuple_count",
    "admitted_packets",
    "admitted_observed_bytes",
];
pub const DIVERSITY_FEATURES: &[&str] = &[
    "unique_remote_endpoints",
    "new_remote_endpoints",
    "tcp_tuples",
    "udp_tuples",
    "inbound_tuples",
    "outbound_tuples",
    "distinct_remote_ports",
];
pub const FEATURE_ORDER: &[&str] = &[
    "admitted_tuple_count",
    "admitted_packets",
    "admitted_observed_bytes",
    "unique_remote_endpoints",
    "new_remote_endpoints",
    "tcp_tuples",
    "udp_tuples",
    "inbound_tuples",
    "outbound_tuples",
    "distinct_remote_ports",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RemoteKey {
    family: u8,
    len: u8,
    octets: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowProfile {
    pub source_id: &'static str,
    pub contract: &'static str,
    pub status: &'static str,
    pub diversity_abstained: bool,
    pub admitted_tuple_count: Option<u64>,
    pub admitted_packets: Option<u64>,
    pub admitted_observed_bytes: Option<u64>,
    pub unique_remote_endpoints: Option<u64>,
    pub new_remote_endpoints: Option<u64>,
    pub tcp_tuples: Option<u64>,
    pub udp_tuples: Option<u64>,
    pub inbound_tuples: Option<u64>,
    pub outbound_tuples: Option<u64>,
    pub distinct_remote_ports: Option<u64>,
    pub mask: [bool; 10],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterInterval {
    pub source_id: &'static str,
    pub packet_count: u64,
    pub observed_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceRecord {
    pub source_id: &'static str,
    pub packet_count: Option<u64>,
    pub observed_bytes: Option<u64>,
}

pub fn contract_preimage() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN);
    for (index, name) in FEATURE_ORDER.iter().enumerate() {
        if index > 0 {
            out.push(b'|');
        }
        out.extend_from_slice(name.as_bytes());
    }
    out
}

pub fn contract_hash() -> [u8; 32] {
    sha256(&contract_preimage())
}

pub fn profile_window(
    envelope: &FlowEnvelope,
    prior_remotes: &BTreeSet<RemoteKey>,
) -> Result<(FlowProfile, BTreeSet<RemoteKey>), FlowError> {
    if envelope.coverage == COVERAGE_UNAVAILABLE {
        return Ok((masked("unavailable"), prior_remotes.clone()));
    }
    if !matches!(envelope.coverage, COVERAGE_COMPLETE | COVERAGE_PARTIAL) {
        return Err(FlowError::InvalidCoverage);
    }
    let mut remotes = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut tcp = 0u64;
    let mut udp = 0u64;
    let mut inbound = 0u64;
    let mut outbound = 0u64;
    let mut packets = 0u64;
    let mut observed = 0u64;
    for item in &envelope.tuples {
        packets = packets.checked_add(item.packet_count).ok_or(FlowError::Malformed)?;
        observed = observed
            .checked_add(item.observed_bytes)
            .ok_or(FlowError::Malformed)?;
        let (remote, remote_port) = remote_side(envelope, item)?;
        remotes.insert(remote);
        ports.insert((remote, remote_port));
        if item.protocol == PROTO_TCP {
            tcp += 1;
        } else if item.protocol == PROTO_UDP {
            udp += 1;
        }
        if item.direction == DIRECTION_INBOUND {
            inbound += 1;
        } else if item.direction == DIRECTION_OUTBOUND {
            outbound += 1;
        }
    }
    let admitted = envelope.tuples.len() as u64;
    if envelope.coverage != COVERAGE_COMPLETE {
        return Ok((
            FlowProfile {
                source_id: SOURCE_FLOW,
                contract: "danie-flow-v1",
                status: "abstain_diversity",
                diversity_abstained: true,
                admitted_tuple_count: Some(admitted),
                admitted_packets: Some(packets),
                admitted_observed_bytes: Some(observed),
                unique_remote_endpoints: None,
                new_remote_endpoints: None,
                tcp_tuples: None,
                udp_tuples: None,
                inbound_tuples: None,
                outbound_tuples: None,
                distinct_remote_ports: None,
                mask: [true, true, true, false, false, false, false, false, false, false],
            },
            prior_remotes.clone(),
        ));
    }
    let fresh = remotes.difference(prior_remotes).count() as u64;
    let mut updated = prior_remotes.clone();
    updated.extend(remotes.iter().copied());
    Ok((
        FlowProfile {
            source_id: SOURCE_FLOW,
            contract: "danie-flow-v1",
            status: "complete",
            diversity_abstained: false,
            admitted_tuple_count: Some(admitted),
            admitted_packets: Some(packets),
            admitted_observed_bytes: Some(observed),
            unique_remote_endpoints: Some(remotes.len() as u64),
            new_remote_endpoints: Some(fresh),
            tcp_tuples: Some(tcp),
            udp_tuples: Some(udp),
            inbound_tuples: Some(inbound),
            outbound_tuples: Some(outbound),
            distinct_remote_ports: Some(ports.len() as u64),
            mask: [true; 10],
        },
        updated,
    ))
}

pub fn replay(windows: &[DecodedFlow]) -> Result<Vec<FlowProfile>, FlowError> {
    let mut ordered = windows.to_vec();
    ordered.sort_by(|left, right| {
        (
            left.envelope.endpoint_id,
            left.envelope.sequence,
            left.envelope.start_ms,
            left.digest,
        )
            .cmp(&(
                right.envelope.endpoint_id,
                right.envelope.sequence,
                right.envelope.start_ms,
                right.digest,
            ))
    });
    let mut priors: BTreeMap<[u8; 16], BTreeSet<RemoteKey>> = BTreeMap::new();
    let mut seen: BTreeMap<([u8; 16], u64), [u8; 32]> = BTreeMap::new();
    let mut profiles = Vec::new();
    for item in ordered {
        let identity = (item.envelope.endpoint_id, item.envelope.sequence);
        if let Some(previous) = seen.get(&identity) {
            if previous != &item.digest {
                return Err(FlowError::Conflict);
            }
            continue;
        }
        seen.insert(identity, item.digest);
        let prior = priors.entry(item.envelope.endpoint_id).or_default();
        let (profile, updated) = profile_window(&item.envelope, prior)?;
        *prior = updated;
        profiles.push(profile);
    }
    Ok(profiles)
}

pub fn isolate_sources(counter: CounterInterval, flow: &FlowProfile) -> Result<(SourceRecord, SourceRecord), FlowError> {
    if counter.source_id != SOURCE_COUNTER || flow.source_id != SOURCE_FLOW {
        return Err(FlowError::Malformed);
    }
    Ok((
        SourceRecord {
            source_id: SOURCE_COUNTER,
            packet_count: Some(counter.packet_count),
            observed_bytes: Some(counter.observed_bytes),
        },
        SourceRecord {
            source_id: SOURCE_FLOW,
            packet_count: flow.admitted_packets,
            observed_bytes: flow.admitted_observed_bytes,
        },
    ))
}

fn masked(status: &'static str) -> FlowProfile {
    FlowProfile {
        source_id: SOURCE_FLOW,
        contract: "danie-flow-v1",
        status,
        diversity_abstained: true,
        admitted_tuple_count: None,
        admitted_packets: None,
        admitted_observed_bytes: None,
        unique_remote_endpoints: None,
        new_remote_endpoints: None,
        tcp_tuples: None,
        udp_tuples: None,
        inbound_tuples: None,
        outbound_tuples: None,
        distinct_remote_ports: None,
        mask: [false; 10],
    }
}

fn remote_side(envelope: &FlowEnvelope, item: &crate::envelope::FlowTuple) -> Result<(RemoteKey, u16), FlowError> {
    let src_local = envelope.local_addresses.contains(&item.source);
    let dst_local = envelope.local_addresses.contains(&item.destination);
    if src_local && !dst_local {
        Ok((remote_key(&item.destination), item.destination_port))
    } else if dst_local && !src_local {
        Ok((remote_key(&item.source), item.source_port))
    } else {
        Err(FlowError::OutOfScope)
    }
}

fn remote_key(addr: &Addr) -> RemoteKey {
    match addr {
        Addr::V4(octets) => {
            let mut wide = [0u8; 16];
            wide[..4].copy_from_slice(octets);
            RemoteKey {
                family: 4,
                len: 4,
                octets: wide,
            }
        }
        Addr::V6(octets) => RemoteKey {
            family: 6,
            len: 16,
            octets: *octets,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{
        decode, encode, Addr, AdmitContext, FlowEnvelope, FlowTuple, COVERAGE_COMPLETE,
        COVERAGE_PARTIAL, DIRECTION_OUTBOUND, PROTO_TCP, REASON_KERNEL_LOSS, REASON_TRUNCATED,
    };

    #[test]
    fn loss_or_truncation_abstains_diversity_and_replay_is_deterministic() {
        let (complete, key, context) = sample(COVERAGE_COMPLETE, 0, 1, 1, 443);
        let admitted = profile_window(&complete, &BTreeSet::new()).unwrap().0;
        assert!(!admitted.diversity_abstained);
        assert_eq!(admitted.admitted_tuple_count, Some(1));
        assert_eq!(admitted.unique_remote_endpoints, Some(1));
        assert_eq!(admitted.new_remote_endpoints, Some(1));
        assert_eq!(
            hex(&contract_hash()),
            "13efef5c3bdd7cfdadaeeb9ebd16b70f14bbf115870b835e21ff5844098f362a"
        );

        let (loss, _, _) = sample(COVERAGE_PARTIAL, REASON_KERNEL_LOSS, 1, 1, 443);
        let masked = profile_window(&loss, &BTreeSet::new()).unwrap().0;
        assert!(masked.diversity_abstained);
        assert_eq!(masked.admitted_tuple_count, Some(1));
        assert_eq!(masked.unique_remote_endpoints, None);
        assert_eq!(masked.status, "abstain_diversity");

        let (truncated, _, _) = sample(COVERAGE_PARTIAL, REASON_TRUNCATED, 1, 1, 443);
        assert!(profile_window(&truncated, &BTreeSet::new()).unwrap().0.diversity_abstained);

        let (second, _, _) = sample(COVERAGE_COMPLETE, 0, 2, 2, 80);
        let first = decode(&encode(&complete, &key).unwrap(), &context).unwrap();
        let next = decode(&encode(&second, &key).unwrap(), &context).unwrap();
        let forward = replay(&[first.clone(), next.clone()]).unwrap();
        let reversed = replay(&[next.clone(), first.clone()]).unwrap();
        let duplicated = replay(&[first.clone(), next.clone(), first]).unwrap();
        assert_eq!(forward, reversed);
        assert_eq!(forward, duplicated);
        assert_eq!(forward[1].new_remote_endpoints, Some(1));

        let counter = CounterInterval {
            source_id: SOURCE_COUNTER,
            packet_count: 5,
            observed_bytes: 50,
        };
        let (counter_record, flow_record) = isolate_sources(counter, &admitted).unwrap();
        assert_eq!(counter_record.source_id, SOURCE_COUNTER);
        assert_eq!(flow_record.source_id, SOURCE_FLOW);
        assert_eq!(counter_record.packet_count, Some(5));
        assert_eq!(flow_record.packet_count, Some(1));
        assert_ne!(counter_record.source_id, flow_record.source_id);
    }

    fn sample(
        coverage: u8,
        reasons: u8,
        sequence: u64,
        host: u8,
        port: u16,
    ) -> (FlowEnvelope, [u8; 32], AdmitContext) {
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let key_id = [0x0c; 16];
        let envelope = FlowEnvelope {
            workspace_id: id(1),
            endpoint_id: id(2),
            key_id,
            policy_revision: 1,
            engine_generation: 2,
            sequence,
            interface_index: 7,
            local_addresses: vec![Addr::V4([192, 0, 2, 1])],
            start_ms: 1_000,
            end_ms: 6_000,
            coverage,
            reasons,
            tuples: vec![FlowTuple {
                source: Addr::V4([192, 0, 2, 1]),
                source_port: 53000,
                destination: Addr::V4([198, 51, 100, host]),
                destination_port: port,
                protocol: PROTO_TCP,
                direction: DIRECTION_OUTBOUND,
                packet_count: 1,
                observed_bytes: 128,
                first_ms: 1_500,
                last_ms: 1_500,
            }],
        };
        let context = AdmitContext {
            workspace_id: id(1),
            engine_generation: 2,
            keys: vec![(key_id, key)],
        };
        (envelope, key, context)
    }

    fn id(last: u8) -> [u8; 16] {
        let mut value = [0u8; 16];
        value[0] = 0x10;
        value[6] = 0x40;
        value[8] = 0x80;
        value[15] = last;
        value
    }

    fn hex(bytes: &[u8]) -> String {
        const ALPHA: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(ALPHA[(byte >> 4) as usize] as char);
            out.push(ALPHA[(byte & 0x0f) as usize] as char);
        }
        out
    }
}
