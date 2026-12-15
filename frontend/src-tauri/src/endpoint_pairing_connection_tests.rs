//! [INPUT]: Uses disposable TLS keys, an approved synthetic loopback scope, and a registry callback.
//! [OUTPUT]: Verifies the committed registry UUID and rejection before signing if the host changes the confirmed generation.
//! [POS]: Exercises the composed transport without reading live Keychain or LAN data.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{cell::Cell, net::Ipv4Addr, thread};

use rcgen::{KeyPair, PublicKeyData};
use ring::{rand::SystemRandom, signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING}};
use time::OffsetDateTime;

use super::*;
use crate::{
    endpoint_enrollment::{EndpointEnrollment, OperatorDecision},
    endpoint_enrollment_io::begin_enrollment,
    endpoint_pairing_identity::issue,
    endpoint_pairing_listener::{EndpointPairingListener, PairingListenerScope},
};

const GENERATION: u64 = 7;
const PAIRING_CODE: &[u8; 8] = b"10293847";

#[test]
fn tls_invitation_and_proof_exchange_returns_only_the_committed_endpoint() {
    for confirmation_generation in [None, Some(GENERATION)] {
        let (result, signed) = enroll_over_tls(confirmation_generation);
        assert!(signed);
        assert_eq!(result.unwrap().registry_uuid(), "e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc");
    }
}

#[test]
fn qr_challenge_requires_the_exact_pake_generation_before_signing() {
    let (result, signed) = enroll_over_tls(Some(GENERATION + 1));
    assert!(matches!(result, Err(PairingClientError::Challenge)));
    assert!(!signed);
}

fn enroll_over_tls(
    confirmation_generation: Option<u64>,
) -> (Result<CommittedEndpointId, PairingClientError>, bool) {
    const ID: [u8; 16] = 0xe7cb4f0c102b43a9bb142d54a3eebcbcu128.to_be_bytes();
    let ip = Ipv4Addr::LOCALHOST.into();
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let invitation = enrollment.issue(GENERATION).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let identity = issue(ip, OffsetDateTime::now_utc()).unwrap();
    let tls = EndpointPairingTlsServer::from_der(&[identity.leaf_der()], identity.leaf_pkcs8()).unwrap();
    let mut listener = EndpointPairingListener::default();
    let address = listener.start(PairingListenerScope {
        interface_id: "loopback-fixture".into(),
        address: (ip, 0).into(),
        generation: GENERATION,
        expires_at: deadline,
    }, |scope| scope.generation == GENERATION).unwrap();

    let client = TcpStream::connect_timeout(&address, remaining(deadline).unwrap()).unwrap();
    let lease = loop {
        if let Some(lease) = listener.try_accept().unwrap() {
            break lease;
        }
        assert!(Instant::now() < deadline, "fixture connection was not accepted");
        thread::sleep(Duration::from_millis(5));
    };
    let bundle = InvitationBundle::new(
        address, invitation.proof_scope(tls.leaf_spki_sha256()).session_id,
        invitation.secret(), SystemTime::now() + Duration::from_secs(5),
        identity.root_der().to_vec(), tls.leaf_spki_sha256(),
    );
    let now = SystemTime::now();
    let bundle = InvitationBundle::decode(bundle.encode(now).unwrap().as_bytes(), now).unwrap();
    let key = KeyPair::generate().unwrap();
    let peer_spki: [u8; P256_SPKI_BYTES] = key.subject_public_key_info().try_into().unwrap();
    let peer_fingerprint: Fingerprint = Sha256::digest(peer_spki).into();
    let private = Zeroizing::new(key.serialize_der());
    let invitation_id = bundle.invitation_id;
    let server = thread::spawn(move || {
        let (mut stream, pin) = PairingServerStream::accept(lease, &tls, deadline).unwrap();
        if let Some(generation) = confirmation_generation {
            let code = ShortCode::parse(PAIRING_CODE).unwrap();
            stream.confirm_short_code(&code, &invitation_id, generation).unwrap();
        }
        let pending = begin_enrollment(&mut stream, pin, deadline, |frame| {
            frame.apply(&mut enrollment, GENERATION, Some(&invitation))
        });
        if confirmation_generation.is_some_and(|generation| generation != GENERATION) {
            assert!(pending.is_err());
            return;
        }
        let pending = pending.unwrap();
        let fingerprint = pending.claim().fingerprint();
        assert_eq!(fingerprint, peer_fingerprint);
        pending.finish(OperatorDecision::Accept { fingerprint }, |decision| {
            decision.apply(&mut enrollment, GENERATION, |binding, _| {
                assert_eq!(binding.public_key(), peer_spki);
                Ok(CommittedEndpointId(ID))
            })
        }).unwrap();
    });
    let random = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &private, &random).unwrap();
    let signed = Cell::new(false);
    let sign = |challenge: &[u8; TRANSCRIPT_BYTES]| {
        signed.set(true);
        key.sign(&random, challenge).map(|signature| signature.as_ref().to_vec()).map_err(|_| ())
    };
    let result = if confirmation_generation.is_some() {
        let code = ShortCode::parse(PAIRING_CODE).unwrap();
        join_with_short_code(client, &bundle, peer_spki, deadline, Some(&code), sign)
    } else {
        join(client, &bundle, peer_spki, deadline, sign)
    };
    server.join().unwrap();
    listener.stop();
    (result, signed.get())
}
