//! [INPUT]: Uses synthetic Darwin route messages and the neighbor snapshot parser.
//! [OUTPUT]: Verifies interface scope, cache coverage, malformed records, and bounds.
//! [POS]: Exercises the neighbor source without accessing the kernel cache.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;

const SELECTED: u16 = 7;
const OTHER: u16 = 8;
const IPV4: [u8; 4] = [192, 168, 1, 42];
const LINK: [u8; 6] = [0x02, 1, 2, 3, 4, 5];

// Build the wire layout independently of the parser's libc offsets.
const HEADER_LEN: usize = 92;
const IPV4_SOCKADDR_LEN: usize = 16;
const GATEWAY_OFFSET: usize = HEADER_LEN + IPV4_SOCKADDR_LEN;

fn ipv4_address(ipv4: [u8; 4]) -> [u8; IPV4_SOCKADDR_LEN] {
    let mut bytes = [0; IPV4_SOCKADDR_LEN];
    bytes[0] = IPV4_SOCKADDR_LEN as u8;
    bytes[1] = libc::AF_INET as u8;
    bytes[4..8].copy_from_slice(&ipv4);
    bytes
}

fn message(route_index: u16, link_index: u16, ipv4: [u8; 4], link: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER_LEN];
    bytes[2] = libc::RTM_VERSION as u8;
    bytes[3] = libc::RTM_GET as u8;
    bytes[4..6].copy_from_slice(&route_index.to_ne_bytes());
    bytes[8..12].copy_from_slice(&(libc::RTF_UP | libc::RTF_HOST | libc::RTF_LLINFO).to_ne_bytes());
    bytes[12..16].copy_from_slice(&(libc::RTA_DST | libc::RTA_GATEWAY).to_ne_bytes());
    bytes.extend_from_slice(&ipv4_address(ipv4));

    let name = b"en0";
    let link_len = 8 + name.len() + link.len();
    bytes.extend_from_slice(&[link_len as u8, libc::AF_LINK as u8]);
    bytes.extend_from_slice(&link_index.to_ne_bytes());
    bytes.extend_from_slice(&[6, name.len() as u8, link.len() as u8, 0]);
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(link);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    set_message_length(&mut bytes);
    bytes
}

fn set_message_length(bytes: &mut [u8]) {
    let length = bytes.len() as u16;
    bytes[..2].copy_from_slice(&length.to_ne_bytes());
}

#[test]
fn requires_both_interface_indexes_and_deduplicates_pairs() {
    let dump = [
        message(OTHER, OTHER, [192, 168, 1, 1], &LINK),
        message(OTHER, SELECTED, [192, 168, 1, 2], &LINK),
        message(SELECTED, OTHER, [192, 168, 1, 3], &LINK),
        message(SELECTED, 0, [192, 168, 1, 4], &LINK),
        message(SELECTED, SELECTED, IPV4, &LINK),
        message(SELECTED, SELECTED, IPV4, &LINK),
    ]
    .concat();

    let snapshot = parse_snapshot(&dump, SELECTED).unwrap();
    assert_eq!(
        snapshot.scope,
        NeighborScope::Ipv4NeighborCache {
            interface_index: u32::from(SELECTED),
        }
    );
    assert_eq!(
        snapshot.observations,
        [NeighborObservation {
            ipv4: Ipv4Addr::from(IPV4),
            link_address: LINK,
        }]
    );
    assert!(!snapshot.truncated);
}

#[test]
fn missing_non_unicast_and_unsupported_addresses_leave_empty_coverage() {
    let mut no_gateway = message(SELECTED, SELECTED, IPV4, &LINK);
    no_gateway.truncate(GATEWAY_OFFSET);
    no_gateway[12..16].copy_from_slice(&libc::RTA_DST.to_ne_bytes());
    set_message_length(&mut no_gateway);

    let mut wrong_destination_family = message(SELECTED, SELECTED, IPV4, &LINK);
    wrong_destination_family[HEADER_LEN + 1] = libc::AF_INET6 as u8;
    let mut wrong_gateway_family = message(SELECTED, SELECTED, IPV4, &LINK);
    wrong_gateway_family[GATEWAY_OFFSET + 1] = libc::AF_INET as u8;
    let mut broadcast_route = message(SELECTED, SELECTED, [192, 168, 1, 255], &LINK);
    broadcast_route[8..12]
        .copy_from_slice(&(libc::RTF_HOST | libc::RTF_LLINFO | libc::RTF_BROADCAST).to_ne_bytes());

    let dump = [
        no_gateway,
        wrong_destination_family,
        wrong_gateway_family,
        broadcast_route,
        message(SELECTED, SELECTED, IPV4, &[]),
        message(SELECTED, SELECTED, IPV4, &[0; 6]),
        message(SELECTED, SELECTED, IPV4, &[0xff; 6]),
        message(SELECTED, SELECTED, IPV4, &[1, 2, 3, 4, 5, 6]),
        message(SELECTED, SELECTED, IPV4, &[2; 8]),
        message(SELECTED, SELECTED, [224, 0, 0, 1], &LINK),
        message(SELECTED, SELECTED, [255; 4], &LINK),
    ]
    .concat();

    let empty = parse_snapshot(&[], SELECTED).unwrap();
    assert!(empty.observations.is_empty());
    assert!(!empty.truncated);
    assert_eq!(parse_snapshot(&dump, SELECTED).unwrap(), empty);
}

#[test]
fn walks_four_byte_sockaddr_padding_and_zero_length_netmask() {
    let mut record = message(SELECTED, SELECTED, IPV4, &LINK);
    let mask = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK | libc::RTA_IFA;
    record[12..16].copy_from_slice(&mask.to_ne_bytes());
    record.extend_from_slice(&[0; 4]);
    record.extend_from_slice(&ipv4_address([192, 168, 1, 10]));
    set_message_length(&mut record);

    let dump = [
        record,
        message(SELECTED, SELECTED, [192, 168, 1, 43], &LINK),
    ]
    .concat();
    let snapshot = parse_snapshot(&dump, SELECTED).unwrap();
    assert_eq!(snapshot.observations.len(), 2);
    assert_eq!(snapshot.observations[0].link_address, LINK);
    assert!(!snapshot.truncated);
}

#[test]
fn malformed_record_fails_the_snapshot_even_after_a_valid_pair() {
    let valid = message(SELECTED, SELECTED, IPV4, &LINK);
    for (offset, value) in [
        (0, 0),
        (0, valid[0] - 1),
        (2, 0),
        (3, libc::RTM_GET2 as u8),
        (HEADER_LEN, 0),
        (HEADER_LEN, 12),
        (GATEWAY_OFFSET, u8::MAX),
        (GATEWAY_OFFSET + 5, 20),
        (GATEWAY_OFFSET + 7, 20),
    ] {
        let mut malformed = valid.clone();
        malformed[offset] = value;
        let dump = [valid.clone(), malformed].concat();
        assert_eq!(
            parse_snapshot(&dump, SELECTED),
            Err(NeighborUnavailable::MalformedSnapshot),
            "changed byte at offset {offset} to {value}"
        );
    }

    for length in [1, HEADER_LEN - 1, valid.len() - 4] {
        assert_eq!(
            parse_snapshot(&valid[..length], SELECTED),
            Err(NeighborUnavailable::MalformedSnapshot)
        );
    }
}

#[test]
fn enforces_dump_and_unique_observation_bounds() {
    assert_eq!(
        parse_snapshot(&vec![0; MAX_DUMP_BYTES + 1], SELECTED),
        Err(NeighborUnavailable::DumpLimitExceeded)
    );

    let mut dump = Vec::new();
    for host in 0..MAX_OBSERVATIONS {
        let [high, low] = (host as u16).to_be_bytes();
        dump.extend(message(SELECTED, SELECTED, [10, 1, high, low], &LINK));
    }
    dump.extend(message(SELECTED, SELECTED, [10, 1, 0, 1], &LINK));
    dump.extend(message(OTHER, OTHER, IPV4, &LINK));
    let exact = parse_snapshot(&dump, SELECTED).unwrap();
    assert_eq!(exact.observations.len(), MAX_OBSERVATIONS);
    assert!(!exact.truncated);

    dump.extend(message(SELECTED, SELECTED, IPV4, &LINK));
    let truncated = parse_snapshot(&dump, SELECTED).unwrap();
    assert_eq!(truncated.observations, exact.observations);
    assert!(truncated.truncated);
}

#[test]
fn rejects_unrepresentable_interface_indexes_before_acquisition() {
    for index in [0, u32::from(u16::MAX) + 1] {
        assert_eq!(
            read_neighbors(index),
            Err(NeighborUnavailable::InvalidInterfaceIndex)
        );
    }
}
