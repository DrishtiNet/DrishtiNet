//! [INPUT]: Uses borrowed Ethernet prefixes and original frame lengths from native capture readers. Offline aggregation also takes captured lengths and timestamps.
//! [OUTPUT]: Provides directional TCP and UDP header metadata and bounded offline flow totals with an omission indicator.
//! [POS]: Shares a header decoder between the native live source and the offline capture parser.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

const MAX_CAPTURE_FLOWS: usize = 256;
const MAX_IPV6_EXTENSIONS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct FlowEndpoint {
    pub(crate) address: IpAddr,
    pub(crate) port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum FlowProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CaptureFlow {
    pub(crate) source: FlowEndpoint,
    pub(crate) destination: FlowEndpoint,
    pub(crate) protocol: FlowProtocol,
    pub(crate) packet_count: u32,
    pub(crate) captured_bytes: u64,
    pub(crate) first_timestamp_ms: u64,
    pub(crate) last_timestamp_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct CaptureFlowMetadata {
    pub(crate) flows: Vec<CaptureFlow>,
    pub(crate) flows_omitted: bool,
}

#[derive(Default)]
pub(crate) struct CaptureFlowAccumulator {
    metadata: CaptureFlowMetadata,
}

impl CaptureFlowAccumulator {
    /// Use the capture record's included and original frame lengths, excluding container padding.
    pub(crate) fn observe(
        &mut self,
        prefix: &[u8],
        captured_len: u32,
        original_len: u32,
        timestamp_ms: u64,
    ) {
        if prefix.len() > captured_len as usize || captured_len > original_len {
            return;
        }
        let Some(key) = ethernet_flow(prefix, original_len as usize) else {
            return;
        };

        let flows = &mut self.metadata.flows;
        match flows
            .binary_search_by_key(&key, |flow| (flow.source, flow.destination, flow.protocol))
        {
            Ok(index) => {
                let flow = &mut flows[index];
                flow.packet_count = flow.packet_count.saturating_add(1);
                flow.captured_bytes = flow.captured_bytes.saturating_add(u64::from(captured_len));
                flow.first_timestamp_ms = flow.first_timestamp_ms.min(timestamp_ms);
                flow.last_timestamp_ms = flow.last_timestamp_ms.max(timestamp_ms);
            }
            Err(_) if flows.len() == MAX_CAPTURE_FLOWS => self.metadata.flows_omitted = true,
            Err(index) => {
                let (source, destination, protocol) = key;
                flows.insert(
                    index,
                    CaptureFlow {
                        source,
                        destination,
                        protocol,
                        packet_count: 1,
                        captured_bytes: u64::from(captured_len),
                        first_timestamp_ms: timestamp_ms,
                        last_timestamp_ms: timestamp_ms,
                    },
                );
            }
        }
    }

    /// Returns the first admitted flows, sorted by source, destination, and protocol.
    pub(crate) fn finish(self) -> CaptureFlowMetadata {
        self.metadata
    }
}

pub(crate) type FlowKey = (FlowEndpoint, FlowEndpoint, FlowProtocol);

pub(crate) fn ethernet_flow(prefix: &[u8], original_len: usize) -> Option<FlowKey> {
    if prefix.len() > original_len {
        return None;
    }
    let (header, mut packet) = prefix.split_at_checked(14)?;
    let mut ether_type = u16::from_be_bytes([header[12], header[13]]);
    for _ in 0..2 {
        if !matches!(ether_type, 0x8100 | 0x88a8) {
            break;
        }
        let (tag, rest) = packet.split_at_checked(4)?;
        ether_type = u16::from_be_bytes([tag[2], tag[3]]);
        packet = rest;
    }

    let original_payload_len = original_len - (prefix.len() - packet.len());
    match ether_type {
        0x0800 => ipv4_flow(packet, original_payload_len),
        0x86dd => ipv6_flow(packet, original_payload_len),
        _ => None,
    }
}

fn ipv4_flow(packet: &[u8], original_payload_len: usize) -> Option<FlowKey> {
    let header = packet.get(..20)?;
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let packet_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[0] >> 4 != 4 || header_len < 20 || packet_len > original_payload_len {
        return None;
    }
    let transport = packet.get(header_len..packet_len.min(packet.len()))?;
    let fragment = u16::from_be_bytes([header[6], header[7]]);
    let more = fragment & 0x2000 != 0;
    let transport_len = packet_len - header_len;
    // A nonzero offset or the reserved flag makes the transport header unusable here.
    if fragment & 0x9fff != 0 || (more && (fragment & 0x4000 != 0 || transport_len % 8 != 0)) {
        return None;
    }
    let transport_limit = if more {
        usize::from(u16::MAX) - header_len
    } else {
        transport_len
    };
    let (protocol, source_port, destination_port) =
        transport_ports(header[9], transport, transport_limit)?;
    let source = Ipv4Addr::new(header[12], header[13], header[14], header[15]);
    let destination = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
    Some((
        FlowEndpoint {
            address: source.into(),
            port: source_port,
        },
        FlowEndpoint {
            address: destination.into(),
            port: destination_port,
        },
        protocol,
    ))
}

fn ipv6_flow(packet: &[u8], original_payload_len: usize) -> Option<FlowKey> {
    let header = packet.get(..40)?;
    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let packet_len = header.len() + payload_len;
    if header[0] >> 4 != 6 || packet_len > original_payload_len {
        return None;
    }
    let mut payload = packet.get(header.len()..packet_len.min(packet.len()))?;
    let mut transport_limit = payload_len;
    let mut next = header[6];
    let mut seen_fragment = false;
    for index in 0..MAX_IPV6_EXTENSIONS {
        let length = match next {
            0 | 43 | 60 => {
                if next == 0 && index != 0 {
                    return None;
                }
                (usize::from(*payload.get(1)?) + 1) * 8
            }
            44 if !seen_fragment => {
                let fragment = payload.get(..8)?;
                let offset_flags = u16::from_be_bytes([fragment[2], fragment[3]]);
                if fragment[1] != 0 || offset_flags & 0xfffe != 0 {
                    return None;
                }
                if offset_flags & 1 != 0 {
                    if (transport_limit - 8) % 8 != 0 {
                        return None;
                    }
                    // The Fragment header disappears from the reassembled payload.
                    transport_limit += usize::from(u16::MAX) - payload_len + 8;
                }
                seen_fragment = true;
                8
            }
            _ => break,
        };
        next = payload[0];
        payload = payload.get(length..)?;
        transport_limit -= length;
    }

    let (protocol, source_port, destination_port) =
        transport_ports(next, payload, transport_limit)?;
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&header[8..24]).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&header[24..40]).ok()?);
    Some((
        FlowEndpoint {
            address: source.into(),
            port: source_port,
        },
        FlowEndpoint {
            address: destination.into(),
            port: destination_port,
        },
        protocol,
    ))
}

fn transport_ports(
    protocol: u8,
    transport: &[u8],
    transport_limit: usize,
) -> Option<(FlowProtocol, u16, u16)> {
    let protocol = match protocol {
        6 => {
            let header = transport.get(..20)?;
            let header_len = usize::from(header[12] >> 4) * 4;
            if header_len < 20 || header_len > transport.len() {
                return None;
            }
            FlowProtocol::Tcp
        }
        17 => {
            let header = transport.get(..8)?;
            let datagram_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
            if datagram_len < 8 || datagram_len > transport_limit {
                return None;
            }
            FlowProtocol::Udp
        }
        _ => return None,
    };
    let source = u16::from_be_bytes([transport[0], transport[1]]);
    let destination = u16::from_be_bytes([transport[2], transport[3]]);
    Some((protocol, source, destination))
}

#[cfg(test)]
#[path = "capture_flow_metadata_tests.rs"]
mod tests;
