//! [INPUT]: Uses the v1 codec and synthetic in-memory frame bytes.
//! [OUTPUT]: Covers wire layout, round trips, fragmented reads, and frame rejection.
//! [POS]: Exercises the enrollment framing boundary independently of transport and proof verification.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use std::io::Cursor;

struct Fragmented<'a>(&'a [u8]);

impl Read for Fragmented<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(1);
        self.0.read(&mut buffer[..length])
    }
}

#[test]
fn client_frames_round_trip_through_fragmented_reads() {
    let invitation_id = [0x11; 16];
    let secret = [0x22; 32];
    let mut peer_spki = [0x33; 91];
    let spki_prefix = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04";
    peer_spki[..spki_prefix.len()].copy_from_slice(spki_prefix);

    let mut wire = Vec::new();
    write_client_frame(
        &mut wire,
        &ClientFrame::Hello {
            invitation_id,
            secret: Zeroizing::new(secret),
            peer_spki,
        },
    )
    .unwrap();
    assert_eq!(&wire[..4], &[1, 1, 0, 139]);
    assert_eq!(&wire[4..20], &invitation_id);
    assert_eq!(&wire[20..52], &secret);
    assert_eq!(&wire[52..], &peer_spki);

    let small_signature = vec![0x30, 0x06, 0x02, 0x01, 1, 0x02, 0x01, 1];
    let mut large_signature = vec![0x80; 72];
    large_signature[..5].copy_from_slice(&[0x30, 0x46, 0x02, 0x21, 0]);
    large_signature[37..40].copy_from_slice(&[0x02, 0x21, 0]);
    for signature in [&small_signature, &large_signature] {
        let start = wire.len();
        write_client_frame(&mut wire, &ClientFrame::Signature(signature.to_vec())).unwrap();
        assert_eq!(&wire[start..start + 4], &[1, 2, 0, signature.len() as u8]);
        assert_eq!(&wire[start + 4..], signature.as_slice());
    }

    let mut reader = Fragmented(&wire);
    let ClientFrame::Hello {
        invitation_id: decoded_id,
        secret: decoded_secret,
        peer_spki: decoded_spki,
    } = read_client_frame(&mut reader).unwrap()
    else {
        panic!("expected client hello");
    };
    assert_eq!(decoded_id, invitation_id);
    assert!(*decoded_secret == secret);
    assert_eq!(decoded_spki, peer_spki);
    for expected in [small_signature, large_signature] {
        let ClientFrame::Signature(signature) = read_client_frame(&mut reader).unwrap() else {
            panic!("expected client signature");
        };
        assert_eq!(signature, expected);
    }
    assert!(reader.0.is_empty());
}

#[test]
fn server_frames_round_trip_through_fragmented_reads() {
    let mut transcript = [0x44; 160];
    let label = b"DrishtiNet endpoint enrollment proof v1\0";
    transcript[..label.len()].copy_from_slice(label);
    let endpoint_id = [0x55; 16];

    let mut wire = Vec::new();
    write_server_frame(&mut wire, &ServerFrame::Challenge(transcript)).unwrap();
    assert_eq!(&wire[..4], &[1, 17, 0, 160]);
    assert_eq!(&wire[4..], &transcript);
    write_server_frame(&mut wire, &ServerFrame::Accepted(endpoint_id)).unwrap();
    assert_eq!(&wire[164..168], &[1, 18, 0, 16]);
    assert_eq!(&wire[168..], &endpoint_id);
    write_server_frame(&mut wire, &ServerFrame::Denied).unwrap();
    assert_eq!(&wire[184..], &[1, 19, 0, 0]);

    let mut reader = Fragmented(&wire);
    let ServerFrame::Challenge(decoded_transcript) = read_server_frame(&mut reader).unwrap() else {
        panic!("expected server challenge");
    };
    assert_eq!(decoded_transcript, transcript);
    let ServerFrame::Accepted(decoded_id) = read_server_frame(&mut reader).unwrap() else {
        panic!("expected server acceptance");
    };
    assert_eq!(decoded_id, endpoint_id);
    assert!(matches!(read_server_frame(&mut reader), Ok(ServerFrame::Denied)));
    assert!(reader.0.is_empty());
}

#[test]
fn invalid_headers_leave_payload_unread() {
    use EnrollmentProtocolError::{InvalidKind, InvalidLength, InvalidVersion};

    for (header, expected) in [
        ([2, 1, 0, 139], InvalidVersion),
        ([1, 17, 0, 160], InvalidKind),
        ([1, 0, 0, 0], InvalidKind),
        ([1, 1, 0, 138], InvalidLength),
        ([1, 1, 139, 0], InvalidLength),
        ([1, 2, 0, 7], InvalidLength),
        ([1, 2, 0, 73], InvalidLength),
    ] {
        let mut reader = Cursor::new([header[0], header[1], header[2], header[3], 0xff]);
        assert_eq!(read_client_frame(&mut reader).err(), Some(expected));
        assert_eq!(reader.position(), 4);
    }

    for (header, expected) in [
        ([0, 19, 0, 0], InvalidVersion),
        ([1, 2, 0, 8], InvalidKind),
        ([1, 255, 0, 0], InvalidKind),
        ([1, 17, 0, 159], InvalidLength),
        ([1, 17, 255, 255], InvalidLength),
        ([1, 18, 0, 17], InvalidLength),
        ([1, 19, 0, 1], InvalidLength),
    ] {
        let mut reader = Cursor::new([header[0], header[1], header[2], header[3], 0xff]);
        assert_eq!(read_server_frame(&mut reader).err(), Some(expected));
        assert_eq!(reader.position(), 4);
    }
}

#[test]
fn truncated_headers_and_payloads_are_rejected() {
    let truncated = Some(EnrollmentProtocolError::Truncated);
    for (kind, length) in [(1, 139), (2, 8)] {
        let mut wire = vec![1, kind, 0, length];
        wire.resize(4 + usize::from(length), 0);
        for end in 0..wire.len() {
            assert_eq!(read_client_frame(&mut &wire[..end]).err(), truncated);
        }
    }
    for (kind, length) in [(17, 160), (18, 16), (19, 0)] {
        let mut wire = vec![1, kind, 0, length];
        wire.resize(4 + usize::from(length), 0);
        for end in 0..wire.len() {
            assert_eq!(read_server_frame(&mut &wire[..end]).err(), truncated);
        }
    }
}

#[test]
fn invalid_signature_lengths_are_rejected_before_writing() {
    let mut wire = Vec::new();
    for length in [7, 73] {
        let frame = ClientFrame::Signature(vec![0; length]);
        assert_eq!(
            write_client_frame(&mut wire, &frame),
            Err(EnrollmentProtocolError::InvalidLength)
        );
        assert!(wire.is_empty());
    }
}
