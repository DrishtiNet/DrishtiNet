//! [INPUT]: Uses the flow accumulator and synthetic Ethernet, IP, and transport headers.
//! [OUTPUT]: Covers flow totals, record and header lengths, fragmentation, and bounded admission.
//! [POS]: Exercises the offline flow accumulator with in-memory fixtures.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;

const SOURCE_V4: [u8; 4] = [192, 0, 2, 1];
const DESTINATION_V4: [u8; 4] = [198, 51, 100, 2];
const SOURCE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const DESTINATION_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

#[test]
fn aggregates_direction_and_protocol_with_timestamp_extrema() {
    let tcp_header = tcp(40_000, 443, 24);
    let forward = ethernet(0x0800, &[], &ipv4(6, 24, 0, &tcp_header));
    let mut reverse = ipv4(6, 20, 0, &tcp(443, 40_000, 20));
    reverse[12..16].copy_from_slice(&DESTINATION_V4);
    reverse[16..20].copy_from_slice(&SOURCE_V4);
    let reverse = ethernet(0x0800, &[], &reverse);
    let udp = ethernet(0x0800, &[], &ipv4(17, 20, 0, &udp(40_000, 443, 3)));

    let mut flows = CaptureFlowAccumulator::default();
    observe_full(&mut flows, &forward, 40);
    observe_full(&mut flows, &reverse, 30);
    observe_full(&mut flows, &udp, 30);
    observe_full(&mut flows, &forward, 20);
    observe_full(&mut flows, &forward, 60);
    let metadata = flows.finish();
    assert!(!metadata.flows_omitted);
    let [tcp, udp, reverse] = metadata.flows.as_slice() else {
        panic!("expected three directional flows");
    };
    assert_eq!(
        tcp,
        &CaptureFlow {
            source: FlowEndpoint {
                address: Ipv4Addr::from(SOURCE_V4).into(),
                port: 40_000,
            },
            destination: FlowEndpoint {
                address: Ipv4Addr::from(DESTINATION_V4).into(),
                port: 443,
            },
            protocol: FlowProtocol::Tcp,
            packet_count: 3,
            captured_bytes: 3 * forward.len() as u64,
            first_timestamp_ms: 20,
            last_timestamp_ms: 60,
        }
    );
    assert_eq!(udp.protocol, FlowProtocol::Udp);
    assert_eq!((udp.source, udp.destination), (tcp.source, tcp.destination));
    assert_eq!(udp.packet_count, 1);
    assert_eq!(reverse.protocol, FlowProtocol::Tcp);
    assert_eq!(
        (reverse.source, reverse.destination),
        (tcp.destination, tcp.source)
    );
}

#[test]
fn accepts_ipv6_extensions_and_vlan_tags() {
    let mut payload = vec![0; 24];
    payload[0] = 43;
    payload[8] = 60;
    payload[16] = 17;
    payload.extend(udp(5353, 53, 7));
    let frame = ethernet(0x86dd, &[0x88a8, 0x8100], &ipv6(0, &payload));
    let tcp_frame = ethernet(0x86dd, &[0x8100], &ipv6(6, &tcp(5353, 53, 20)));

    let mut flows = CaptureFlowAccumulator::default();
    observe_full(&mut flows, &frame, 10);
    observe_full(&mut flows, &tcp_frame, 11);
    let metadata = flows.finish();
    let [tcp, udp] = metadata.flows.as_slice() else {
        panic!("expected two IPv6 flows");
    };
    assert_eq!(tcp.protocol, FlowProtocol::Tcp);
    assert_eq!(udp.protocol, FlowProtocol::Udp);
    assert_eq!(
        udp.source,
        FlowEndpoint {
            address: SOURCE_V6.into(),
            port: 5353,
        }
    );
    assert_eq!(
        udp.destination,
        FlowEndpoint {
            address: DESTINATION_V6.into(),
            port: 53,
        }
    );
}

#[test]
fn counts_record_bytes_when_only_header_prefixes_are_available() {
    let frame = ethernet(0x0800, &[], &ipv4(17, 20, 0, &udp(100, 200, 32)));
    let header_end = 14 + 20 + 8;
    let original_len = frame.len() as u32;
    let mut flows = CaptureFlowAccumulator::default();
    flows.observe(&frame[..header_end], original_len, original_len, 0);
    flows.observe(&frame[..header_end], header_end as u32, original_len, 1);
    let metadata = flows.finish();
    assert_eq!(metadata.flows.len(), 1);
    assert_eq!(metadata.flows[0].packet_count, 2);
    assert_eq!(
        metadata.flows[0].captured_bytes,
        u64::from(original_len) + header_end as u64
    );
}

#[test]
fn rejects_truncated_or_inconsistent_frame_records() {
    let frame = ethernet(0x0800, &[0x8100], &ipv4(6, 24, 0, &tcp(100, 200, 24)));
    let length = frame.len() as u32;
    let mut flows = CaptureFlowAccumulator::default();
    for end in 0..frame.len() {
        flows.observe(&frame[..end], length, length, 0);
    }
    flows.observe(&frame, length - 1, length, 0);
    flows.observe(&frame, length, length - 1, 0);
    flows.observe(&frame[..frame.len() - 1], length - 1, length - 1, 0);
    assert_eq!(flows.finish(), CaptureFlowMetadata::default());
}

#[test]
fn rejects_invalid_ip_and_transport_lengths_even_with_trailing_bytes() {
    let ip = ipv4(17, 20, 0, &udp(100, 200, 4));
    for first_byte in [0x44, 0x4f, 0x65] {
        let mut invalid = ip.clone();
        invalid[0] = first_byte;
        assert_skipped(&ethernet(0x0800, &[], &invalid));
    }
    for total_len in [19_u16, 27, 33] {
        let mut invalid = ip.clone();
        invalid[2..4].copy_from_slice(&total_len.to_be_bytes());
        assert_skipped(&ethernet(0x0800, &[], &invalid));
    }
    for datagram_len in [0_u16, 7, 13] {
        let mut invalid = ip.clone();
        invalid[24..26].copy_from_slice(&datagram_len.to_be_bytes());
        assert_skipped(&ethernet(0x0800, &[], &invalid));
    }
    for data_offset in [4, 6] {
        let mut invalid = tcp(100, 200, 20);
        invalid[12] = data_offset << 4;
        assert_skipped(&ethernet(0x0800, &[], &ipv4(6, 20, 0, &invalid)));
    }

    let ip = ipv6(17, &udp(100, 200, 4));
    for payload_len in [0_u16, 7, 13] {
        let mut invalid = ip.clone();
        invalid[4..6].copy_from_slice(&payload_len.to_be_bytes());
        assert_skipped(&ethernet(0x86dd, &[], &invalid));
    }
    let mut invalid = ip;
    invalid[0] = 0x40;
    assert_skipped(&ethernet(0x86dd, &[], &invalid));
}

#[test]
fn resolves_initial_fragments_and_skips_later_or_incomplete_fragments() {
    let datagram = udp(100, 200, 16);
    let first_v4 = ethernet(0x0800, &[], &ipv4(17, 20, 0x2000, &datagram[..8]));
    let first_v6 = ethernet(0x86dd, &[], &ipv6(44, &fragment(17, 1, &datagram[..8])));
    let atomic_v6 = ethernet(0x86dd, &[], &ipv6(44, &fragment(17, 0, &datagram)));
    let mut flows = CaptureFlowAccumulator::default();
    observe_full(&mut flows, &first_v4, 0);
    observe_full(&mut flows, &first_v6, 0);
    observe_full(&mut flows, &atomic_v6, 1);
    let metadata = flows.finish();
    assert_eq!(metadata.flows.len(), 2);
    assert_eq!(metadata.flows[0].packet_count, 1);
    assert_eq!(metadata.flows[1].packet_count, 2);

    let short_tcp = tcp(100, 200, 20);
    assert_skipped(&ethernet(0x0800, &[], &ipv4(17, 20, 1, &datagram)));
    assert_skipped(&ethernet(
        0x0800,
        &[],
        &ipv4(17, 20, 0x2000, &datagram[..9]),
    ));
    assert_skipped(&ethernet(
        0x0800,
        &[],
        &ipv4(6, 20, 0x2000, &short_tcp[..16]),
    ));
    assert_skipped(&ethernet(
        0x86dd,
        &[],
        &ipv6(44, &fragment(17, 8, &datagram)),
    ));
    assert_skipped(&ethernet(
        0x86dd,
        &[],
        &ipv6(44, &fragment(17, 1, &datagram[..9])),
    ));
    assert_skipped(&ethernet(
        0x86dd,
        &[],
        &ipv6(44, &fragment(6, 1, &short_tcp[..16])),
    ));
    assert_skipped(&ethernet(0x86dd, &[], &ipv6(44, &[17, 0, 0, 0, 0, 0, 0])));
}

#[test]
fn skips_unsupported_or_out_of_bounds_header_chains() {
    let datagram = udp(100, 200, 0);
    assert_skipped(&ethernet(0x0806, &[], &ipv4(17, 20, 0, &datagram)));
    assert_skipped(&ethernet(0x0800, &[0x8100; 3], &ipv4(17, 20, 0, &datagram)));
    assert_skipped(&ethernet(0x0800, &[], &ipv4(1, 20, 0, &datagram)));
    for protocol in [50, 51, 58, 59] {
        assert_skipped(&ethernet(0x86dd, &[], &ipv6(protocol, &datagram)));
    }
    assert_skipped(&ethernet(
        0x86dd,
        &[],
        &ipv6(60, &[17, 1, 0, 0, 0, 0, 0, 0]),
    ));
    assert_skipped(&ethernet(0x86dd, &[], &ipv6(60, &[17])));

    let mut late_hop_by_hop = vec![0; 16];
    late_hop_by_hop[8] = 17;
    late_hop_by_hop.extend(&datagram);
    assert_skipped(&ethernet(0x86dd, &[], &ipv6(60, &late_hop_by_hop)));
    let duplicate = fragment(44, 0, &fragment(17, 0, &datagram));
    assert_skipped(&ethernet(0x86dd, &[], &ipv6(44, &duplicate)));
}

#[test]
fn bounds_ipv6_extension_walk() {
    let datagram = udp(100, 200, 0);
    let mut payload = vec![0; 8 * MAX_IPV6_EXTENSIONS];
    for extension in payload.chunks_exact_mut(8) {
        extension[0] = 60;
    }
    payload[8 * (MAX_IPV6_EXTENSIONS - 1)] = 17;
    payload.extend(&datagram);
    let frame = ethernet(0x86dd, &[], &ipv6(60, &payload));
    let mut flows = CaptureFlowAccumulator::default();
    observe_full(&mut flows, &frame, 0);
    assert_eq!(flows.finish().flows.len(), 1);

    payload[8 * (MAX_IPV6_EXTENSIONS - 1)] = 60;
    payload.truncate(8 * MAX_IPV6_EXTENSIONS);
    payload.extend([17, 0, 0, 0, 0, 0, 0, 0]);
    payload.extend(&datagram);
    assert_skipped(&ethernet(0x86dd, &[], &ipv6(60, &payload)));
}

#[test]
fn keeps_admitted_flows_and_updates_them_after_overflow() {
    let mut flows = CaptureFlowAccumulator::default();
    for port in (1..=MAX_CAPTURE_FLOWS as u16).rev() {
        let frame = ethernet(0x0800, &[], &ipv4(17, 20, 0, &udp(port, 53, 0)));
        observe_full(&mut flows, &frame, 10);
    }
    assert!(!flows.metadata.flows_omitted);
    let omitted = ethernet(0x0800, &[], &ipv4(17, 20, 0, &udp(0, 53, 0)));
    observe_full(&mut flows, &omitted, 0);
    let admitted = ethernet(0x0800, &[], &ipv4(17, 20, 0, &udp(1, 53, 2)));
    observe_full(&mut flows, &admitted, 5);
    let metadata = flows.finish();
    assert!(metadata.flows_omitted);
    assert_eq!(metadata.flows.len(), MAX_CAPTURE_FLOWS);
    assert_eq!(
        metadata.flows.last().unwrap().source.port,
        MAX_CAPTURE_FLOWS as u16
    );
    let first = &metadata.flows[0];
    assert_eq!(first.source.port, 1);
    assert_eq!(first.packet_count, 2);
    assert_eq!(first.captured_bytes, (2 * admitted.len() - 2) as u64);
    assert_eq!((first.first_timestamp_ms, first.last_timestamp_ms), (5, 10));
}

fn observe_full(flows: &mut CaptureFlowAccumulator, frame: &[u8], timestamp_ms: u64) {
    let length = frame.len() as u32;
    flows.observe(frame, length, length, timestamp_ms);
}

fn assert_skipped(frame: &[u8]) {
    let mut flows = CaptureFlowAccumulator::default();
    observe_full(&mut flows, frame, 0);
    assert_eq!(flows.finish(), CaptureFlowMetadata::default());
}

fn ethernet(ether_type: u16, tags: &[u16], packet: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 12];
    for tag in tags {
        frame.extend(tag.to_be_bytes());
        frame.extend([0, 0]);
    }
    frame.extend(ether_type.to_be_bytes());
    frame.extend(packet);
    frame
}

fn ipv4(protocol: u8, header_len: usize, fragment: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; header_len];
    packet[0] = 0x40 | (header_len / 4) as u8;
    packet[2..4].copy_from_slice(&((header_len + payload.len()) as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&fragment.to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&SOURCE_V4);
    packet[16..20].copy_from_slice(&DESTINATION_V4);
    packet.extend(payload);
    packet
}

fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = next;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&SOURCE_V6.octets());
    packet[24..40].copy_from_slice(&DESTINATION_V6.octets());
    packet.extend(payload);
    packet
}

fn fragment(next: u8, offset_flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut header = vec![0; 8];
    header[0] = next;
    header[2..4].copy_from_slice(&offset_flags.to_be_bytes());
    header.extend(payload);
    header
}

fn tcp(source: u16, destination: u16, header_len: usize) -> Vec<u8> {
    let mut header = vec![0; header_len];
    header[..2].copy_from_slice(&source.to_be_bytes());
    header[2..4].copy_from_slice(&destination.to_be_bytes());
    header[12] = ((header_len / 4) as u8) << 4;
    header
}

fn udp(source: u16, destination: u16, payload_len: usize) -> Vec<u8> {
    let datagram_len = 8 + payload_len;
    let mut datagram = vec![0; datagram_len];
    datagram[..2].copy_from_slice(&source.to_be_bytes());
    datagram[2..4].copy_from_slice(&destination.to_be_bytes());
    datagram[4..6].copy_from_slice(&(datagram_len as u16).to_be_bytes());
    datagram
}
