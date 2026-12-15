//! [INPUT]: Supplies synthetic PCAPNG sections, interfaces, packets, and block framing.
//! [OUTPUT]: Specifies aggregate results, typed errors, and bounded reads for PCAPNG preview.
//! [POS]: Exercises the parser through the parent capture reader after section magic dispatch.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use std::io::{self, Cursor};

fn u16_bytes(order: ByteOrder, value: u16) -> [u8; 2] {
    match order {
        ByteOrder::Big => value.to_be_bytes(),
        ByteOrder::Little => value.to_le_bytes(),
    }
}

fn u32_bytes(order: ByteOrder, value: u32) -> [u8; 4] {
    match order {
        ByteOrder::Big => value.to_be_bytes(),
        ByteOrder::Little => value.to_le_bytes(),
    }
}

fn i64_bytes(order: ByteOrder, value: i64) -> [u8; 8] {
    match order {
        ByteOrder::Big => value.to_be_bytes(),
        ByteOrder::Little => value.to_le_bytes(),
    }
}

fn block(order: ByteOrder, kind: u32, body: &[u8]) -> Vec<u8> {
    assert_eq!(body.len() % 4, 0);
    let length = u32_bytes(order, body.len() as u32 + 12);
    let mut bytes = Vec::new();
    bytes.extend(u32_bytes(order, kind));
    bytes.extend(length);
    bytes.extend_from_slice(body);
    bytes.extend(length);
    bytes
}

fn section(order: ByteOrder, major: u16, minor: u16, length: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(u32_bytes(order, 0x1a2b_3c4d));
    body.extend(u16_bytes(order, major));
    body.extend(u16_bytes(order, minor));
    body.extend(i64_bytes(order, length));
    block(order, 0x0a0d_0d0a, &body)
}

fn option(order: ByteOrder, kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(u16_bytes(order, kind));
    bytes.extend(u16_bytes(order, value.len() as u16));
    bytes.extend_from_slice(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

fn interface(order: ByteOrder, link: u16, snaplen: u32, options: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(u16_bytes(order, link));
    body.extend([0; 2]);
    body.extend(u32_bytes(order, snaplen));
    body.extend_from_slice(options);
    block(order, INTERFACE_DESCRIPTION, &body)
}

fn packet(
    order: ByteOrder,
    interface_id: u32,
    ticks: u64,
    frame: &[u8],
    original: u32,
    options: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    for field in [
        interface_id,
        (ticks >> 32) as u32,
        ticks as u32,
        frame.len() as u32,
        original,
    ] {
        body.extend(u32_bytes(order, field));
    }
    body.extend_from_slice(frame);
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend_from_slice(options);
    block(order, ENHANCED_PACKET, &body)
}

fn parse_with(
    reader: impl Read,
    length: u64,
    mut stop: impl FnMut(u64) -> Result<bool, CapturePreviewError>,
) -> Result<Option<CaptureSummary>, CapturePreviewError> {
    let mut capture = CaptureReader {
        reader,
        length,
        bytes_read: 0,
    };
    let mut magic = [0; 4];
    capture.read_exact(&mut magic)?;
    assert_eq!(magic, SECTION_MAGIC);
    parse_pcapng(&mut capture, &mut stop)
}

fn parse(bytes: &[u8]) -> Result<CaptureSummary, CapturePreviewError> {
    parse_with(bytes, bytes.len() as u64, |_| Ok(false)).map(Option::unwrap)
}

#[test]
fn extracts_flows_using_the_packet_clock_and_excluding_block_padding() {
    let order = ByteOrder::Big;
    let mut frame = [0; 42];
    frame[12..].copy_from_slice(&[
        0x08, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 0x13,
        0x88, 0, 53, 0, 8, 0, 0,
    ]);
    let mut bytes = section(order, 1, 0, -1);
    bytes.extend(interface(
        order,
        1,
        64,
        &option(order, TIMESTAMP_RESOLUTION, &[9]),
    ));
    bytes.extend(packet(order, 0, 2_345_678_900, &frame, 42, &[]));

    let summary = parse(&bytes).unwrap();
    let [flow] = summary.flow_metadata.flows.as_slice() else {
        panic!("expected one admitted flow");
    };
    assert_eq!(flow.destination.port, 53);
    assert_eq!(flow.captured_bytes, 42);
    assert_eq!(flow.first_timestamp_ms, 2345);
    assert_eq!(flow.last_timestamp_ms, 2345);
}

#[test]
fn aggregates_packets_from_mixed_order_sections_and_interface_clocks() {
    let mut tcp = [0; 34];
    tcp[12..14].copy_from_slice(&[0x08, 0x00]);
    tcp[14] = 0x45;
    tcp[23] = 6;
    let mut arp = [0; 14];
    arp[12..].copy_from_slice(&[0x08, 0x06]);

    for (first, second) in [
        (ByteOrder::Little, ByteOrder::Big),
        (ByteOrder::Big, ByteOrder::Little),
    ] {
        let mut binary_clock = option(first, TIMESTAMP_RESOLUTION, &[0x80 | 10]);
        binary_clock.extend(option(first, TIMESTAMP_OFFSET, &i64_bytes(first, -1)));
        binary_clock.extend(option(first, 2, b"synthetic interface name"));
        binary_clock.extend(option(first, 0, &[]));
        let mut body = interface(first, 1, 64, &[]);
        body.extend(interface(first, 1, 0, &binary_clock));
        body.extend(block(first, 0x8000_0001, &[0; 16]));
        body.extend(packet(first, 0, 5_002_345_678, &tcp, 60, &[]));
        body.extend(packet(
            first,
            1,
            2_560,
            &arp,
            14,
            &option(first, 1, b"packet comment"),
        ));

        let mut bytes = section(first, 1, 0, body.len() as i64);
        bytes.extend(body);
        bytes.extend(section(second, 1, 2, -1));
        bytes.extend(interface(
            second,
            1,
            64,
            &option(second, TIMESTAMP_RESOLUTION, &[9]),
        ));
        bytes.extend(packet(second, 0, 700_123_456, &[], 0, &[]));

        assert_eq!(
            serde_json::to_value(parse(&bytes).unwrap()).unwrap(),
            serde_json::json!({
                "source": "imported_pcap",
                "format": "pcapng",
                "packet_count": 3,
                "captured_bytes": 48,
                "original_bytes": 74,
                "truncated_packets": 1,
                "first_timestamp_ms": 700,
                "last_timestamp_ms": 5_002_345,
                "protocols": [
                    {"name": "TCP", "packet_count": 1},
                    {"name": "ARP", "packet_count": 1},
                    {"name": "Other", "packet_count": 1}
                ]
            })
        );
    }
}

#[test]
fn applies_binary_resolution_and_signed_offset_to_timestamp_bounds() {
    let order = ByteOrder::Big;
    let mut options = option(order, TIMESTAMP_RESOLUTION, &[0x80 | 10]);
    options.extend(option(order, TIMESTAMP_OFFSET, &i64_bytes(order, -1)));
    let mut bytes = section(order, 1, 0, -1);
    bytes.extend(interface(order, 1, 0, &options));
    bytes.extend(packet(order, 0, 2_561, &[], 0, &[]));
    let summary = parse(&bytes).unwrap();
    assert_eq!(summary.first_timestamp_ms, Some(1_500));
    assert_eq!(summary.last_timestamp_ms, Some(1_500));
}

#[test]
fn rejects_unsupported_versions_link_types_and_packet_blocks() {
    use CapturePreviewError::*;

    let order = ByteOrder::Little;
    assert_eq!(
        parse(&section(order, 2, 0, -1)).unwrap_err(),
        UnsupportedVersion
    );
    let mut bytes = section(order, 1, 0, -1);
    bytes.extend(interface(order, 101, 64, &[]));
    assert_eq!(parse(&bytes).unwrap_err(), UnsupportedLinkType);

    for (kind, body_len) in [(OBSOLETE_PACKET, 20), (SIMPLE_PACKET, 4)] {
        let mut bytes = section(order, 1, 0, -1);
        bytes.extend(interface(order, 1, 64, &[]));
        bytes.extend(block(order, kind, &vec![0; body_len]));
        assert_eq!(parse(&bytes).unwrap_err(), UnsupportedFormat);
    }
}

#[test]
fn rejects_bad_section_and_block_framing() {
    use CapturePreviewError::*;

    let order = ByteOrder::Little;
    let header = section(order, 1, 0, -1);
    assert_eq!(parse(&header[..4]).unwrap_err(), TruncatedCapture);
    let mut bad_magic = header.clone();
    bad_magic[8] = 0;
    assert_eq!(parse(&bad_magic).unwrap_err(), InvalidPcap);
    for (declared, error) in [(24, InvalidPcap), (29, InvalidPcap), (32, TruncatedCapture)] {
        let mut bytes = header.clone();
        bytes[4..8].copy_from_slice(&u32_bytes(order, declared));
        assert_eq!(parse(&bytes).unwrap_err(), error);
    }

    assert_eq!(parse(&section(order, 1, 0, -2)).unwrap_err(), InvalidPcap);
    assert_eq!(parse(&section(order, 1, 0, 1)).unwrap_err(), InvalidPcap);
    assert_eq!(
        parse(&section(order, 1, 0, 12)).unwrap_err(),
        TruncatedCapture
    );
    let mut premature_section = section(order, 1, 0, 12);
    premature_section.extend_from_slice(&header);
    assert_eq!(parse(&premature_section).unwrap_err(), InvalidPcap);
    let mut crosses_section = section(order, 1, 0, 12);
    crosses_section.extend(interface(order, 1, 64, &[]));
    assert_eq!(parse(&crosses_section).unwrap_err(), InvalidPcap);

    let mut metadata = header;
    metadata.extend(block(order, 0x8000_0001, &[0; 4]));
    assert_eq!(parse(&metadata).unwrap().packet_count, 0);
    assert_eq!(
        parse(&metadata[..metadata.len() - 1]).unwrap_err(),
        TruncatedCapture
    );
    *metadata.last_mut().unwrap() = 1;
    assert_eq!(parse(&metadata).unwrap_err(), InvalidPcap);
}

#[test]
fn rejects_missing_interfaces_bad_packet_lengths_and_bad_options() {
    use CapturePreviewError::InvalidPcap;

    let order = ByteOrder::Little;
    let mut first_section = section(order, 1, 0, -1);
    first_section.extend(interface(order, 1, 14, &[]));

    let mut next_section = first_section.clone();
    next_section.extend(section(order, 1, 0, -1));
    next_section.extend(packet(order, 0, 0, &[], 0, &[]));
    assert_eq!(parse(&next_section).unwrap_err(), InvalidPcap);

    let mut bad_padding = packet(order, 0, 0, &[], 1, &[]);
    bad_padding[20..24].copy_from_slice(&u32_bytes(order, 1));
    let mut overflow = packet(order, 0, 0, &[], u32::MAX, &[]);
    overflow[20..24].copy_from_slice(&u32_bytes(order, u32::MAX));
    let mut bad_trailer = packet(order, 0, 0, &[], 0, &[]);
    *bad_trailer.last_mut().unwrap() = 1;
    for entry in [
        packet(order, 1, 0, &[], 0, &[]),
        packet(order, 0, 0, &[0; 15], 15, &[]),
        packet(order, 0, 0, &[0; 14], 13, &[]),
        packet(order, 0, 0, &[], 0, &[1, 0, 4, 0]),
        bad_padding,
        overflow,
        bad_trailer,
        interface(order, 1, 64, &option(order, TIMESTAMP_RESOLUTION, &[6, 9])),
        interface(order, 1, 64, &option(order, 0, &[1])),
    ] {
        let mut bytes = first_section.clone();
        bytes.extend(entry);
        assert_eq!(parse(&bytes).unwrap_err(), InvalidPcap);
    }
}

struct BoundedReads<R>(R);

impl<R: Read> Read for BoundedReads<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(buffer.len() <= READ_CHUNK_BYTES);
        self.0.read(buffer)
    }
}

#[test]
fn cancels_packet_and_metadata_reads_at_the_next_chunk() {
    let order = ByteOrder::Little;
    let mut prefix = section(order, 1, 0, -1);
    prefix.extend(interface(order, 1, 0, &[]));
    let payload = vec![0; READ_CHUNK_BYTES * 2];
    for (entry, header_size) in [
        (packet(order, 0, 0, &payload, payload.len() as u32, &[]), 28),
        (block(order, 0x8000_0001, &payload), 8),
    ] {
        let first_chunk_end = (prefix.len() + header_size + READ_CHUNK_BYTES) as u64;
        let mut bytes = prefix.clone();
        bytes.extend(entry);
        let length = bytes.len() as u64;
        let mut cursor = Cursor::new(bytes);
        let result = parse_with(BoundedReads(&mut cursor), length, |read| {
            Ok(read >= first_chunk_end)
        });
        assert!(result.unwrap().is_none());
        assert_eq!(cursor.position(), first_chunk_end);
    }
}

#[test]
fn enforces_file_and_packet_limits_with_metadata_after_the_final_packet() {
    use CapturePreviewError::*;

    let order = ByteOrder::Little;
    let mut bytes = section(order, 1, 0, -1);
    assert_eq!(
        parse_with(bytes.as_slice(), MAX_CAPTURE_BYTES + 1, |_| Ok(false)).unwrap_err(),
        FileTooLarge
    );
    bytes.extend(interface(order, 1, 64, &[]));
    let entry = packet(order, 0, 0, &[], 0, &[]);
    for _ in 0..MAX_PACKETS {
        bytes.extend_from_slice(&entry);
    }
    bytes.extend(block(order, 0x8000_0001, &[]));
    assert_eq!(parse(&bytes).unwrap().packet_count, MAX_PACKETS);
    bytes.extend(entry);
    assert_eq!(parse(&bytes).unwrap_err(), TooManyPackets);
}

#[test]
fn bounds_interface_descriptions_per_section() {
    let order = ByteOrder::Little;
    let mut bytes = section(order, 1, 0, -1);
    let record = interface(order, 1, 64, &[]);
    for _ in 0..MAX_INTERFACES_PER_SECTION {
        bytes.extend_from_slice(&record);
    }
    assert_eq!(parse(&bytes).unwrap().packet_count, 0);
    bytes.extend_from_slice(&record);
    assert_eq!(
        parse(&bytes).unwrap_err(),
        CapturePreviewError::TooManyInterfaces
    );
}
