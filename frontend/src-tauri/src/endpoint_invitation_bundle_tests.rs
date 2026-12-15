//! [INPUT]: Uses the invitation codec and synthetic addresses, credentials, and UTC clock samples.
//! [OUTPUT]: Covers wire-matched public expiry, redaction, malformed fields and the document size cap.
//! [POS]: Exercises the native transfer format in memory.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use std::net::SocketAddrV6;

const FIXTURE_ROOT: &[u8] = b"\x30\x03\x02\x01\x01";
const FIXTURE_SECRET: &[u8; SECRET_BYTES] = b"synthetic invitation secret 0001";
const FIRST_FIELD: usize = MAGIC.len() + 1;
const IPV4_PORT: usize = FIRST_FIELD + 3 + 4;
const IPV4_ID: usize = IPV4_PORT + 3 + 2;
const IPV4_SECRET: usize = IPV4_ID + 3 + 16;
const IPV4_EXPIRY: usize = IPV4_SECRET + 3 + SECRET_BYTES;
const IPV4_ROOT: usize = IPV4_EXPIRY + 3 + 8;
const IPV4_PIN: usize = IPV4_ROOT + 3 + FIXTURE_ROOT.len();

fn fixture_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

fn fixture(endpoint: &str) -> InvitationBundle {
    InvitationBundle::new(
        endpoint.parse().unwrap(),
        [0x11; 16],
        FIXTURE_SECRET,
        fixture_now() + Duration::from_millis(300_345),
        FIXTURE_ROOT.to_vec(),
        [0x55; 32],
    )
}

#[test]
fn round_trips_ipv4_and_ipv6_with_exact_identity_fields() {
    for endpoint in ["192.0.2.10:42100", "[2001:db8::5]:64433"] {
        let original = fixture(endpoint);
        let encoded = original.encode(fixture_now()).unwrap();
        let decoded = InvitationBundle::decode(encoded.as_bytes(), fixture_now()).unwrap();

        assert_eq!(decoded.endpoint, original.endpoint);
        assert_eq!(decoded.invitation_id, original.invitation_id);
        assert!(decoded.secret() == original.secret());
        assert_eq!(decoded.expires_at, original.expires_at);
        assert_eq!(encoded.expires_at_ms, 1_700_000_300_345);
        assert_eq!(decoded.expires_at_ms().unwrap(), encoded.expires_at_ms);
        assert_eq!(decoded.root_der, original.root_der);
        assert_eq!(decoded.leaf_spki_sha256, original.leaf_spki_sha256);
        assert_eq!(format!("{decoded:?}"), "InvitationBundle([redacted])");
        assert_eq!(
            format!("{encoded:?}"),
            "EncodedInvitationBundle([redacted])"
        );
    }
}

#[test]
fn rejects_bad_envelopes_and_duplicate_or_unknown_fields() {
    use InvitationBundleError::*;

    let now = fixture_now();
    let encoded = fixture("192.0.2.10:42100").encode(now).unwrap();
    let wire = encoded.as_bytes();
    assert_eq!(&wire[..FIRST_FIELD], b"DNINVITE\x01");

    for (offset, value, expected) in [
        (0, 0, InvalidHeader),
        (MAGIC.len(), 2, InvalidVersion),
        (IPV4_ID, 0xff, InvalidField),
    ] {
        let mut malformed = Zeroizing::new(wire.to_vec());
        malformed[offset] = value;
        assert_eq!(
            InvitationBundle::decode(&malformed, now).err(),
            Some(expected)
        );
    }

    let mut duplicate = Zeroizing::new(Vec::with_capacity(wire.len() + IPV4_ID - IPV4_PORT));
    duplicate.extend_from_slice(&wire[..IPV4_ID]);
    duplicate.extend_from_slice(&wire[IPV4_PORT..]);
    assert_eq!(
        InvitationBundle::decode(&duplicate, now).err(),
        Some(InvalidField)
    );

    let mut trailing = Zeroizing::new(Vec::with_capacity(wire.len() + 1));
    trailing.extend_from_slice(wire);
    trailing.push(0xff);
    assert_eq!(
        InvitationBundle::decode(&trailing, now).err(),
        Some(InvalidField)
    );
}

#[test]
fn rejects_truncated_fields_and_invalid_lengths() {
    let now = fixture_now();
    let encoded = fixture("192.0.2.10:42100").encode(now).unwrap();
    let wire = encoded.as_bytes();
    for end in 0..wire.len() {
        assert!(InvitationBundle::decode(&wire[..end], now).is_err());
    }

    for (tag_offset, length) in [
        (FIRST_FIELD, 5),
        (IPV4_PORT, 1),
        (IPV4_ID, 15),
        (IPV4_SECRET, 31),
        (IPV4_EXPIRY, 7),
        (IPV4_ROOT, 0),
        (IPV4_PIN, 31),
    ] {
        let mut malformed = Zeroizing::new(wire.to_vec());
        malformed[tag_offset + 2] = length;
        assert_eq!(
            InvitationBundle::decode(&malformed, now).err(),
            Some(InvitationBundleError::InvalidLength)
        );
    }
}

#[test]
fn enforces_utc_expiry_and_numeric_socket_constraints() {
    use InvitationBundleError::*;

    let now = fixture_now();
    let mut bundle = fixture("192.0.2.10:42100");
    let encoded = bundle.encode(now).unwrap();

    for deadline in [bundle.expires_at, bundle.expires_at + Duration::from_secs(1)] {
        assert_eq!(bundle.encode(deadline).err(), Some(Expired));
        assert_eq!(
            InvitationBundle::decode(encoded.as_bytes(), deadline).err(),
            Some(Expired)
        );
    }
    let mut zero_port = Zeroizing::new(encoded.as_bytes().to_vec());
    zero_port[IPV4_PORT + 3..IPV4_ID].fill(0);
    assert_eq!(
        InvitationBundle::decode(&zero_port, now).err(),
        Some(InvalidEndpoint)
    );

    bundle.endpoint.set_port(0);
    assert_eq!(bundle.encode(now).err(), Some(InvalidEndpoint));
    bundle.endpoint = SocketAddrV6::new("fe80::1".parse().unwrap(), 42100, 0, 3).into();
    assert_eq!(bundle.encode(now).err(), Some(InvalidEndpoint));

    bundle.endpoint = "192.0.2.10:42100".parse().unwrap();
    bundle.expires_at = UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(bundle.encode(now).err(), Some(InvalidExpiry));
}

#[test]
fn enforces_the_inclusive_document_cap() {
    let now = fixture_now();
    let mut bundle = fixture("[2001:db8::5]:64433");
    let overhead = bundle.encode(now).unwrap().as_bytes().len() - bundle.root_der.len();
    bundle.root_der.resize(MAX_INVITATION_BUNDLE_BYTES - overhead, 0x42);

    let encoded = bundle.encode(now).unwrap();
    assert_eq!(encoded.as_bytes().len(), MAX_INVITATION_BUNDLE_BYTES);
    let decoded = InvitationBundle::decode(encoded.as_bytes(), now).unwrap();
    assert_eq!(decoded.root_der, bundle.root_der);

    bundle.root_der.push(0x42);
    assert_eq!(bundle.encode(now).err(), Some(InvitationBundleError::TooLarge));
    assert_eq!(
        InvitationBundle::decode(&[0; MAX_INVITATION_BUNDLE_BYTES + 1], now).err(),
        Some(InvitationBundleError::TooLarge)
    );
}
