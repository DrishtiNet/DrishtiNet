//! [INPUT]: Uses disposable loopback sockets, generated pairing keys, and native callback fixtures.
//! [OUTPUT]: Covers exact receipt projection, uncertain commit, host expiry and generation retirement.
//! [POS]: Exercises the host without a native dialog, Keychain item, or sidecar registry.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{future, io::Write, net::{Ipv4Addr, TcpStream}, sync::mpsc};

use rcgen::{KeyPair, PublicKeyData};
use ring::{rand::SystemRandom, signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING}};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::*;
use crate::{endpoint_enrollment_proof::P256_SPKI_BYTES, endpoint_pairing_connection, endpoint_pairing_identity};

const GENERATION: u64 = 17;
const BIND_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(5);
const ENDPOINT_ID: [u8; 16] = 0xe7cb4f0c102b43a9bb142d54a3eebcbcu128.to_be_bytes();

#[test]
fn host_is_off_until_start_and_rejects_another_bind_ip() {
    let mut host = EndpointPairingHost::default();
    let identity = endpoint_pairing_identity::issue(BIND_IP, OffsetDateTime::now_utc()).unwrap();
    assert_eq!(host.status(), PairingHostStatus::Off);
    assert_eq!(host.start_approved(
        approval(WAIT),
        (Ipv4Addr::new(127, 0, 0, 2), 0).into(),
        GENERATION,
        &identity,
        unused_callbacks(),
    ).err(), Some(PairingHostError::InactiveScope));
    assert_eq!(host.status(), PairingHostStatus::Off);
}

#[test]
fn expiry_closes_idle_listener_and_clears_the_invitation() {
    let (host, bundle) = start(Duration::from_millis(500), unused_callbacks());
    assert_eq!(host.status(), PairingHostStatus::Listening);
    assert_closed(&host, bundle.endpoint);
    assert!(SystemTime::now() >= bundle.expires_at);
    assert_eq!(host.committed_endpoint_id(), None);
}

#[test]
fn retirement_cancels_native_decision_and_closes_the_active_stream() {
    let (reviewed, review) = mpsc::channel();
    let callbacks = PairingHostCallbacks {
        decide_peer: Box::new(move |claim, _| {
            reviewed.send(claim.fingerprint()).unwrap();
            Box::pin(future::pending())
        }),
        ..unused_callbacks()
    };
    let (host, bundle) = start(WAIT, callbacks);
    let endpoint = bundle.endpoint;
    let key = KeyPair::generate().unwrap();
    let fingerprint: Fingerprint = Sha256::digest(key.subject_public_key_info()).into();
    let client = thread::spawn(move || enroll(&bundle, key));
    assert_eq!(review.recv_timeout(WAIT).unwrap(), fingerprint);
    host.retire_generation(GENERATION - 1);
    assert_eq!(host.status(), PairingHostStatus::Enrolling);
    host.retire_generation(GENERATION);
    assert!(client.join().unwrap().is_err());
    assert_closed(&host, endpoint);
    assert_eq!(host.committed_endpoint_id(), None);
}

#[test]
fn terminal_success_commits_the_exact_key_once_and_closes_the_host() {
    let key = KeyPair::generate().unwrap();
    let spki = key.subject_public_key_info();
    let fingerprint: Fingerprint = Sha256::digest(&spki).into();
    let (committed, receipt) = mpsc::channel();
    let callbacks = PairingHostCallbacks {
        decide_peer: Box::new(move |claim, _| {
            assert_eq!(claim.fingerprint(), fingerprint);
            Box::pin(future::ready(OperatorDecision::Accept { fingerprint }))
        }),
        commit_peer: Box::new(move |scope, binding, deadline, cancellation| {
            assert!(!cancellation.is_cancelled());
            assert_eq!(scope.generation, GENERATION);
            assert_eq!(binding.public_key(), spki);
            assert_eq!(binding.fingerprint(), fingerprint);
            assert!(Instant::now() < deadline && deadline <= scope.expires_at);
            committed.send(()).unwrap();
            Ok(CommittedEndpointId(ENDPOINT_ID))
        }),
        ..unused_callbacks()
    };
    let (host, bundle) = start(WAIT, callbacks);
    assert_eq!(host.committed_endpoint_id(), None);
    assert_eq!(enroll(&bundle, key), Ok(CommittedEndpointId(ENDPOINT_ID)));
    assert_closed(&host, bundle.endpoint);
    assert_eq!(host.committed_endpoint_id(), Some(CommittedEndpointId(ENDPOINT_ID)));
    receipt.try_recv().unwrap();
    assert!(receipt.try_recv().is_err());
}

#[test]
fn uncertain_registry_commit_leaves_no_public_receipt() {
    let callbacks = PairingHostCallbacks {
        decide_peer: Box::new(|claim, _| Box::pin(future::ready(OperatorDecision::Accept {
            fingerprint: claim.fingerprint(),
        }))),
        commit_peer: Box::new(|_, _, _, _| Err(())),
        ..unused_callbacks()
    };
    let (host, bundle) = start(WAIT, callbacks);
    assert!(enroll(&bundle, KeyPair::generate().unwrap()).is_err());
    assert_closed(&host, bundle.endpoint);
    assert_eq!(host.committed_endpoint_id(), None);
}

#[test]
fn failed_tls_exchange_consumes_the_host_session() {
    let (host, bundle) = start(WAIT, unused_callbacks());
    let mut socket = TcpStream::connect_timeout(&bundle.endpoint, WAIT).unwrap();
    socket.write_all(b"invalid TLS").unwrap();
    drop(socket);
    assert_closed(&host, bundle.endpoint);
}

#[test]
fn qr_short_code_precedes_key_review_and_commit_on_pinned_tls() {
    let approved = ShortCode::parse(b"01234567").unwrap();
    for (digits, expected) in [(b"01234568", false), (b"01234567", true)] {
        let mut host = EndpointPairingHost::default();
        let identity = endpoint_pairing_identity::issue(BIND_IP, OffsetDateTime::now_utc()).unwrap();
        let callbacks = if expected {
            PairingHostCallbacks {
                decide_peer: Box::new(|claim, _| Box::pin(future::ready(OperatorDecision::Accept {
                    fingerprint: claim.fingerprint(),
                }))),
                commit_peer: Box::new(|_, _, _, _| Ok(CommittedEndpointId(ENDPOINT_ID))),
                ..unused_callbacks()
            }
        } else {
            unused_callbacks()
        };
        let encoded = host.start_session(
            approval(WAIT),
            (BIND_IP, 0).into(),
            GENERATION,
            &identity,
            callbacks,
            Some(Arc::new(ShortCode::parse(approved.as_bytes()).unwrap())),
        ).unwrap();
        let bundle = InvitationBundle::decode(encoded.as_bytes(), SystemTime::now()).unwrap();
        let key = KeyPair::generate().unwrap();
        let peer_spki = key.subject_public_key_info().try_into().unwrap();
        let private = Zeroizing::new(key.serialize_der());
        let random = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING, &private, &random,
        ).unwrap();
        let socket = TcpStream::connect_timeout(&bundle.endpoint, WAIT).unwrap();
        let code = ShortCode::parse(digits).unwrap();
        let committed = endpoint_pairing_connection::join_with_short_code(
            socket, &bundle, peer_spki, Instant::now() + WAIT, Some(&code), |challenge| {
                key.sign(&random, challenge).map(|signature| signature.as_ref().to_vec()).map_err(|_| ())
            },
        );
        assert_eq!(committed.is_ok(), expected);
        assert_closed(&host, bundle.endpoint);
        assert_eq!(host.committed_endpoint_id().is_some(), expected);
    }
}

fn unused_callbacks() -> PairingHostCallbacks {
    PairingHostCallbacks {
        check_scope: Box::new(|scope| {
            scope.generation == GENERATION && scope.interface_id == "fixture" && scope.address.ip() == BIND_IP
        }),
        decide_peer: Box::new(|_, _| panic!("unexpected native review")),
        commit_peer: Box::new(|_, _, _, _| panic!("unexpected registry commit")),
    }
}

fn approval(duration: Duration) -> (String, IpAddr, Duration) {
    ("fixture".into(), BIND_IP, duration)
}

fn start(duration: Duration, callbacks: PairingHostCallbacks) -> (EndpointPairingHost, InvitationBundle) {
    let mut host = EndpointPairingHost::default();
    let identity = endpoint_pairing_identity::issue(BIND_IP, OffsetDateTime::now_utc()).unwrap();
    let encoded = host.start_approved(
        approval(duration),
        (BIND_IP, 0).into(),
        GENERATION,
        &identity,
        callbacks,
    ).unwrap();
    let bundle = InvitationBundle::decode(encoded.as_bytes(), SystemTime::now()).unwrap();
    (host, bundle)
}

fn enroll(
    bundle: &InvitationBundle,
    key: KeyPair,
) -> Result<CommittedEndpointId, endpoint_pairing_connection::PairingClientError> {
    let peer_spki: [u8; P256_SPKI_BYTES] = key.subject_public_key_info().try_into().unwrap();
    let private = Zeroizing::new(key.serialize_der());
    let random = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &private, &random).unwrap();
    let socket = TcpStream::connect_timeout(&bundle.endpoint, WAIT).unwrap();
    endpoint_pairing_connection::join(socket, bundle, peer_spki, Instant::now() + WAIT, |challenge| {
        key.sign(&random, challenge).map(|signature| signature.as_ref().to_vec()).map_err(|_| ())
    })
}

fn assert_closed(host: &EndpointPairingHost, endpoint: SocketAddr) {
    let running = host.running.as_ref().unwrap();
    let deadline = Instant::now() + WAIT;
    while !running.worker.is_finished() {
        assert!(Instant::now() < deadline, "host worker did not exit");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(host.status(), PairingHostStatus::Off);
    assert!(running.session.enrollment.lock().unwrap().is_none());
    assert!(TcpStream::connect_timeout(&endpoint, WAIT).is_err());
}
