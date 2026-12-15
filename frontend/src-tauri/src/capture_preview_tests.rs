//! [INPUT]: Supplies synthetic classic PCAP headers, records, and preview request state.
//! [OUTPUT]: Verifies bounded parsing, aggregate IPC fields, and request cancellation.
//! [POS]: Exercises the offline preview without a picker, engine, or filesystem grant.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use std::io::Cursor;

fn push_u16(bytes: &mut Vec<u8>, order: ByteOrder, number: u16) {
    bytes.extend(match order {
        ByteOrder::Big => number.to_be_bytes(),
        ByteOrder::Little => number.to_le_bytes(),
    });
}

fn push_u32(bytes: &mut Vec<u8>, order: ByteOrder, number: u32) {
    bytes.extend(match order {
        ByteOrder::Big => number.to_be_bytes(),
        ByteOrder::Little => number.to_le_bytes(),
    });
}

fn global_header(order: ByteOrder, nanoseconds: bool, snaplen: u32, link: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    push_u32(
        &mut bytes,
        order,
        if nanoseconds {
            0xa1b2_3c4d
        } else {
            0xa1b2_c3d4
        },
    );
    push_u16(&mut bytes, order, 2);
    push_u16(&mut bytes, order, 4);
    push_u32(&mut bytes, order, 0);
    push_u32(&mut bytes, order, 0);
    push_u32(&mut bytes, order, snaplen);
    push_u32(&mut bytes, order, link);
    bytes
}

fn record_header(bytes: &mut Vec<u8>, order: ByteOrder, fields: [u32; 4]) {
    for field in fields {
        push_u32(bytes, order, field);
    }
}

fn parse(bytes: &[u8]) -> Result<CaptureSummary, CapturePreviewError> {
    parse_capture(bytes, bytes.len() as u64, |_| Ok(false)).map(Option::unwrap)
}

#[test]
fn admits_only_bounded_flow_csv_aggregates() {
    let value = serde_json::json!({
        "format": "flow_csv", "row_count": 3,
        "protocols": [{"name": "TCP", "flow_count": 2}, {"name": "Unknown", "flow_count": 1}]
    });
    let summary = FlowCsvSummary::decode(value.clone()).unwrap();
    let outcome = serde_json::to_value(CapturePreviewOutcome::FlowCsv { summary }).unwrap();
    assert_eq!(
        outcome,
        serde_json::json!({"outcome": "flow_csv", "summary": value})
    );

    let mut mismatched = value.clone();
    mismatched["row_count"] = 4.into();
    let mut duplicate = value.clone();
    duplicate["protocols"][1]["name"] = "TCP".into();
    let mut raw_fields = value;
    raw_fields["protocols"][0]["address"] = "192.0.2.1".into();
    for invalid in [mismatched, duplicate, raw_fields] {
        assert!(matches!(
            FlowCsvSummary::decode(invalid),
            Err(CapturePreviewError::CsvPreviewUnavailable)
        ));
    }
}

#[test]
fn extracts_directional_flow_without_serializing_it_into_history() {
    let order = ByteOrder::Little;
    let mut frame = [0; 42];
    frame[12..].copy_from_slice(&[
        0x08, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 0x13,
        0x88, 0, 53, 0, 8, 0, 0,
    ]);
    let mut bytes = global_header(order, false, 64, 1);
    for time in [3, 1] {
        record_header(&mut bytes, order, [time, 0, 42, 42]);
        bytes.extend(frame);
    }

    let summary = parse(&bytes).unwrap();
    let serialized = serde_json::to_value(&summary).unwrap();
    assert!(serialized.get("flow_metadata").is_none());
    assert_eq!(
        serde_json::to_value(summary.flow_metadata).unwrap(),
        serde_json::json!({
            "flows": [{
                "source": {"address": "192.0.2.1", "port": 5000},
                "destination": {"address": "198.51.100.2", "port": 53},
                "protocol": "UDP", "packet_count": 2, "captured_bytes": 84,
                "first_timestamp_ms": 1000, "last_timestamp_ms": 3000
            }],
            "flows_omitted": false
        })
    );
}

#[test]
fn parses_both_byte_orders_and_timestamp_resolutions() {
    let mut tcp = [0; 34];
    tcp[12..14].copy_from_slice(&[0x08, 0x00]);
    tcp[14] = 0x45;
    tcp[23] = 6;
    let mut arp = [0; 42];
    arp[12..18].copy_from_slice(&[0x81, 0x00, 0, 0, 0x08, 0x06]);

    for order in [ByteOrder::Big, ByteOrder::Little] {
        for (nanoseconds, fraction) in [(false, 234_567), (true, 234_567_891)] {
            let mut bytes = global_header(order, nanoseconds, 64, 0x2400_0001);
            record_header(&mut bytes, order, [2, fraction, tcp.len() as u32, 60]);
            bytes.extend(tcp);
            record_header(
                &mut bytes,
                order,
                [1, 0, arp.len() as u32, arp.len() as u32],
            );
            bytes.extend(arp);

            let summary = parse(&bytes).unwrap();
            let value = serde_json::to_value(CapturePreviewOutcome::Completed {
                summary,
                preview_id: "fixture".into(),
                flow_metadata: CaptureFlowMetadata::default(),
            })
            .unwrap();
            assert_eq!(
                value,
                serde_json::json!({
                    "outcome": "completed",
                    "preview_id": "fixture",
                    "flow_metadata": {"flows": [], "flows_omitted": false},
                    "summary": {
                        "source": "imported_pcap",
                        "format": "pcap",
                        "packet_count": 2,
                        "captured_bytes": 76,
                        "original_bytes": 102,
                        "truncated_packets": 1,
                        "first_timestamp_ms": 1000,
                        "last_timestamp_ms": 2234,
                        "protocols": [
                            {"name": "TCP", "packet_count": 1},
                            {"name": "ARP", "packet_count": 1}
                        ]
                    }
                })
            );
        }
    }
}

#[test]
fn empty_capture_has_no_timestamps_or_protocols() {
    let bytes = global_header(ByteOrder::Little, false, 64, 1);
    let summary = parse(&bytes).unwrap();
    assert_eq!(summary.packet_count, 0);
    assert_eq!(summary.first_timestamp_ms, None);
    assert_eq!(summary.last_timestamp_ms, None);
    assert!(summary.protocols.is_empty());
}

#[test]
fn returns_typed_errors_for_unsupported_formats_and_link_types() {
    let pcapng = parse(&[0x0a, 0x0d, 0x0d, 0x0a]).unwrap_err();
    assert_eq!(pcapng, CapturePreviewError::TruncatedCapture);
    assert_eq!(
        serde_json::to_value(pcapng).unwrap(),
        serde_json::json!({"code": "truncated_capture"})
    );

    let raw_ip = global_header(ByteOrder::Little, false, 64, 101);
    let link_error = parse(&raw_ip).unwrap_err();
    assert_eq!(link_error, CapturePreviewError::UnsupportedLinkType);
    assert_eq!(
        serde_json::to_value(link_error).unwrap(),
        serde_json::json!({"code": "unsupported_link_type"})
    );
    assert_eq!(
        parse(b"text").unwrap_err(),
        CapturePreviewError::InvalidPcap
    );
}

#[test]
fn rejects_invalid_record_sizes_and_timestamp_fractions() {
    let order = ByteOrder::Little;
    for (nanoseconds, fields) in [
        (false, [0, 1_000_000, 0, 0]),
        (true, [0, 1_000_000_000, 0, 0]),
        (false, [0, 0, 65, 65]),
        (false, [0, 0, 21, 20]),
    ] {
        let mut bytes = global_header(order, nanoseconds, 64, 1);
        record_header(&mut bytes, order, fields);
        assert_eq!(parse(&bytes).unwrap_err(), CapturePreviewError::InvalidPcap);
    }
}

#[test]
fn rejects_incomplete_headers_and_packet_data() {
    let order = ByteOrder::Big;
    let mut bytes = global_header(order, false, 64, 1);
    assert_eq!(
        parse(&bytes[..23]).unwrap_err(),
        CapturePreviewError::TruncatedCapture
    );
    record_header(&mut bytes, order, [1, 0, 14, 60]);
    assert_eq!(
        parse(&bytes[..39]).unwrap_err(),
        CapturePreviewError::TruncatedCapture
    );
    bytes.extend([0; 13]);
    assert_eq!(
        parse(&bytes).unwrap_err(),
        CapturePreviewError::TruncatedCapture
    );
    let stale_length = bytes.len() as u64 + 1;
    assert_eq!(
        parse_capture(bytes.as_slice(), stale_length, |_| Ok(false)).unwrap_err(),
        CapturePreviewError::TruncatedCapture,
    );
}

struct BoundedReads<R>(R);

impl<R: Read> Read for BoundedReads<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(buffer.len() <= READ_CHUNK_BYTES);
        self.0.read(buffer)
    }
}

#[test]
fn enforces_file_byte_limit_and_reads_large_records_in_chunks() {
    let order = ByteOrder::Little;
    let mut bytes = global_header(order, false, MAX_CAPTURE_BYTES as u32, 1);
    let payload_size = MAX_CAPTURE_BYTES - bytes.len() as u64 - 16;
    record_header(
        &mut bytes,
        order,
        [1, 0, payload_size as u32, payload_size as u32],
    );
    let input = bytes.as_slice().chain(io::repeat(0).take(payload_size));
    let mut progress = 0;
    let summary = parse_capture(BoundedReads(input), MAX_CAPTURE_BYTES, |bytes_read| {
        progress = bytes_read;
        Ok(false)
    })
    .unwrap()
    .unwrap();
    assert_eq!(progress, MAX_CAPTURE_BYTES);
    assert_eq!(summary.packet_count, 1);
    assert_eq!(summary.captured_bytes, payload_size);

    let mut input = Cursor::new(bytes);
    assert_eq!(
        parse_capture(&mut input, MAX_CAPTURE_BYTES + 1, |_| Ok(false)).unwrap_err(),
        CapturePreviewError::FileTooLarge,
    );
    assert_eq!(input.position(), 0);
}

#[test]
fn enforces_packet_limit() {
    let order = ByteOrder::Little;
    let mut bytes = global_header(order, false, 64, 1);
    let mut frame = Vec::new();
    record_header(&mut frame, order, [1, 0, 14, 14]);
    frame.extend([0; 14]);
    for _ in 0..MAX_PACKETS {
        bytes.extend_from_slice(&frame);
    }
    assert_eq!(parse(&bytes).unwrap().packet_count, MAX_PACKETS);
    bytes.extend_from_slice(&frame);
    assert_eq!(
        parse(&bytes).unwrap_err(),
        CapturePreviewError::TooManyPackets
    );
}

#[test]
fn cancellation_stops_before_the_next_chunk_and_ignores_stale_ids() {
    let previews = CapturePreviewState::default();
    let idle = serde_json::to_value(previews.status()).unwrap();
    assert_eq!(
        idle,
        serde_json::json!({"phase": "idle", "request_id": null, "bytes_read": 0, "total_bytes": null})
    );
    let old = previews.begin().unwrap();
    assert!(matches!(previews.begin(), Err(CapturePreviewError::Busy)));
    assert_eq!(previews.status().phase, CapturePreviewPhase::Choosing);
    assert!(previews.finish(&old));

    let request = previews.begin().unwrap();
    previews.cancel(&old.id);
    assert!(!request.is_cancelled());

    let order = ByteOrder::Big;
    let payload_size = READ_CHUNK_BYTES * 2;
    let mut bytes = global_header(order, false, payload_size as u32, 1);
    record_header(
        &mut bytes,
        order,
        [1, 0, payload_size as u32, payload_size as u32],
    );
    bytes.resize(bytes.len() + payload_size, 0);
    let length = bytes.len() as u64;
    request.total_bytes.set(length).unwrap();
    let mut input = Cursor::new(bytes);
    let first_chunk_end = (40 + READ_CHUNK_BYTES) as u64;
    let summary = parse_capture(&mut input, length, |bytes_read| {
        request.bytes_read.store(bytes_read, Ordering::Relaxed);
        if bytes_read == first_chunk_end {
            previews.cancel(&request.id);
        }
        Ok(request.is_cancelled())
    })
    .unwrap();

    assert!(summary.is_none());
    assert_eq!(input.position(), first_chunk_end);
    let status = previews.status();
    assert_eq!(status.phase, CapturePreviewPhase::Reading);
    assert_eq!(status.request_id.as_deref(), Some(request.id.as_str()));
    assert_eq!(status.bytes_read, first_chunk_end);
    assert_eq!(status.total_bytes, Some(length));
    assert!(!previews.finish(&request));
    assert_eq!(previews.status().phase, CapturePreviewPhase::Idle);
    assert_eq!(
        serde_json::to_value(CapturePreviewOutcome::Cancelled).unwrap(),
        serde_json::json!({"outcome": "cancelled"})
    );
}
