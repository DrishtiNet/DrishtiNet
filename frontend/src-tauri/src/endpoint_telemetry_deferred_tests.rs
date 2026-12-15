//! [INPUT]: Uses ephemeral loopback TLS, synthetic counters, and fixture or packaged brokers.
//! [OUTPUT]: Checks protocol fencing, lost acknowledgments, and exact historical recovery.
//! [POS]: Exercises counter v2 without live capture. The opt-in case opens a disposable workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    cell::{Cell, RefCell},
    net::TcpStream,
    thread,
    time::Instant,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rcgen::{KeyPair, PublicKeyData};
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair},
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    endpoint_counter_deferred_wire::{EvidenceAck, ReceiptRead},
    endpoint_counter_wire::{lowercase_hex, EndpointCounterAggregate, EndpointCounterFrame},
    endpoint_pairing_tls_client::{handshake_protocol, COUNTER_ALPN},
    endpoint_telemetry_wire::{
        CounterClockProof, CounterReceipt, HostResponse, PermissionChallenge, PermissionReceipt,
        StopReason,
    },
};

use super::{
    super::{
        host, tests::host_fixture_with_version, unix_ms, Control, HostBroker, Phase,
        SessionDescriptor, CONNECTION_TIMEOUT, DEFERRED_COUNTER_DESCRIPTOR_VERSION,
    },
    *,
};

const ID: &str = "00000000-0000-4000-8000-000000000001";
const AUTH: &str = "00000000-0000-4000-8000-000000000002";
const OLD: &str = "00000000-0000-4000-8000-000000000003";
const NEW: &str = "00000000-0000-4000-8000-000000000004";

fn scope(fingerprint: String) -> Scope {
    Scope {
        installation_id: ID.into(),
        workspace_id: ID.into(),
        organization_id: ID.into(),
        endpoint_id: ID.into(),
        fingerprint,
    }
}

fn challenge(scope: &Scope, session: &str, through: u64) -> CounterChallenge {
    let now = unix_ms().unwrap();
    CounterChallenge {
        version: 1,
        runtime_generation: 5,
        authorization_id: AUTH.into(),
        session_id: session.into(),
        scope: scope.clone(),
        nonce: "a1".repeat(32),
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
        committed_through_seq: through,
        clock: None,
    }
}

#[test]
fn deferred_descriptor_is_nonrenewing_and_counter_only() {
    use super::super::renewal::{
        RenewalPolicy, COUNTER_DESCRIPTOR_VERSION, FLOW_DESCRIPTOR_VERSION,
    };

    let mut descriptor = SessionDescriptor {
        version: DEFERRED_COUNTER_DESCRIPTOR_VERSION,
        renewal: None,
        address: "127.0.0.1:9000".parse().unwrap(),
        scope: scope("b2".repeat(32)),
        runtime_generation: 5,
        writer_generation: 7,
        root_der: String::new(),
        leaf_pin: String::new(),
        expires_at_ms: unix_ms().unwrap() + 60_000,
    };
    assert!(descriptor.monotonic_expiry().is_ok());
    assert!(matches!(
        descriptor.counter_protocol(),
        Some(CounterProtocol::Deferred)
    ));
    assert!(!crate::endpoint_flow::accepts_descriptor(
        descriptor.version
    ));
    descriptor.renewal = Some(RenewalPolicy {
        approval_id: AUTH.into(),
        lease_ms: 60_000,
    });
    assert!(descriptor.monotonic_expiry().is_err());
    assert!(descriptor.counter_protocol().is_none());
    descriptor.version = COUNTER_DESCRIPTOR_VERSION;
    assert!(matches!(
        descriptor.counter_protocol(),
        Some(CounterProtocol::Renewable)
    ));
    assert_eq!(CounterProtocol::Renewable.alpn(), COUNTER_ALPN);
    descriptor.version = FLOW_DESCRIPTOR_VERSION;
    assert!(descriptor.counter_protocol().is_none());
    descriptor.version = 1;
    descriptor.renewal = None;
    assert!(matches!(
        descriptor.counter_protocol(),
        Some(CounterProtocol::Atomic)
    ));
    assert_eq!(CounterProtocol::Atomic.alpn(), COUNTER_ALPN);
}

#[test]
fn an_unresolved_receipt_only_retries_the_original_eligible_session() {
    let scope = scope("b2".repeat(32));
    let expected = ReceiptSelector {
        authorization_id: AUTH.into(),
        session_id: OLD.into(),
        sequence: 2,
        frame_sha256: "d4".repeat(32),
    };
    let mut current = challenge(&scope, OLD, 1);
    assert!(matches!(
        recovery_policy(false, &expected, &current, false),
        Recovery::RetryExact
    ));
    let body = json!({
        "version": 2, "runtime_generation":5, "selector": expected,
        "receipt": null, "can_resample": true,
    });
    let safe = ReceiptRead::decode(&serde_json::to_vec(&body).unwrap()).unwrap();
    assert!(!receipt_matches(&safe, &expected, &current));
    current.committed_through_seq = 2;
    assert!(matches!(
        recovery_policy(false, &expected, &current, false),
        Recovery::Wait
    ));
    current.session_id = NEW.into();
    current.committed_through_seq = 1;
    assert!(receipt_matches(&safe, &expected, &current));
    assert!(matches!(
        recovery_policy(false, &expected, &current, false),
        Recovery::Wait
    ));
    assert!(matches!(
        recovery_policy(false, &expected, &current, true),
        Recovery::Rebase
    ));
    current.committed_through_seq = 2;
    assert!(!receipt_matches(&safe, &expected, &current));
    assert!(matches!(
        recovery_policy(false, &expected, &current, true),
        Recovery::Wait
    ));
    assert!(matches!(
        recovery_policy(true, &expected, &current, false),
        Recovery::Accepted
    ));
}

#[test]
fn only_the_exact_unresolved_forward_receipt_refreshes_reconnect_progress_once() {
    use super::super::{Collector, CounterHostSession, RECONNECT_WINDOW};
    let expected = ReceiptSelector {
        authorization_id: AUTH.into(),
        session_id: OLD.into(),
        sequence: 2,
        frame_sha256: "d4".repeat(32),
    };
    let different = ReceiptSelector {
        frame_sha256: "fe".repeat(32),
        ..expected.clone()
    };
    let start = Instant::now();
    let mut host = CounterHostSession::default();
    host.record_commit(1, false, start).unwrap();
    host.record_deferred_attempt(&expected);
    host.reconnecting(start);
    host.reconcile_deferred(&different, start).unwrap();
    assert_eq!(host.deadline(), Some(start + RECONNECT_WINDOW));
    host.reconcile_deferred(&expected, start).unwrap();
    assert_eq!(host.deadline(), None);
    host.reconnecting(start);
    host.reconcile_deferred(&expected, start).unwrap();
    assert_eq!(host.deadline(), Some(start + RECONNECT_WINDOW));
    let mut endpoint = Collector::default();
    assert!(endpoint.record_deferred_ack(2));
    assert!(!endpoint.record_deferred_ack(2));
    assert!(!endpoint.record_deferred_ack(1));
    assert_eq!(endpoint.acknowledged, 2);
}

#[test]
fn terminal_watermark_supports_v2_receipts_without_admitting_another_sample() {
    let scope = scope("b2".repeat(32));
    let grant = PermissionReceipt {
        version: 1,
        authorization_id: AUTH.into(),
        session_id: OLD.into(),
        endpoint_id: ID.into(),
        runtime_generation: 5,
        writer_generation: 7,
        fingerprint: scope.fingerprint.clone(),
    };
    let mut maximum = challenge(&scope, NEW, i64::MAX as u64);
    assert!(maximum.validated(&scope, &grant).is_none());
    assert!(maximum.validated_deferred(&scope, &grant).is_some());
    maximum.committed_through_seq += 1;
    assert!(maximum.validated_deferred(&scope, &grant).is_none());
}

#[test]
fn v2_reconciles_a_lost_ack_with_a_fresh_challenge_and_accepts_more_while_d_is_pending() {
    let key = KeyPair::generate().unwrap();
    let signing = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        key.serialized_der(),
        &SystemRandom::new(),
    )
    .unwrap();
    let scope = scope(lowercase_hex(&Sha256::digest(
        key.subject_public_key_info(),
    )));
    let (listener, identity, descriptor) =
        host_fixture_with_version(scope.clone(), 5, 7, DEFERRED_COUNTER_DESCRIPTOR_VERSION);
    let server_descriptor = descriptor.clone();
    let verified = signing_public_key(&signing);
    let server = thread::spawn(move || {
        let broker = FixtureBroker {
            consent_expires_at_ms: server_descriptor.expires_at_ms,
            scope,
            verified,
            permitted: Cell::new(false),
            submits: RefCell::new(Vec::new()),
            looked_up: Cell::new(false),
        };
        let control = Control::new(Phase::AwaitingEndpoint);
        host(
            listener,
            identity,
            &control,
            &server_descriptor,
            &broker,
            || true,
        )
        .unwrap();
        assert!(broker.looked_up.get());
        assert_eq!(broker.submits.borrow().len(), 2);
    });
    assert!(
        connect(&descriptor, COUNTER_ALPN).is_err(),
        "v2 listener accepted v1 ALPN"
    );
    let (mut first, first_grant, original) = open(&descriptor, &signing);
    assert_eq!(original.session_id, OLD);
    let before = pending(&signing, &descriptor.scope, &first_grant, &original, 1);
    submit(&mut first, &before);
    assert!(ack(
        &mut first,
        &before,
        original.runtime_generation,
        &descriptor.scope
    )
    .is_err());
    drop(first);

    let (mut second, second_grant, current) = open(&descriptor, &signing);
    assert_eq!(second_grant.authorization_id, first_grant.authorization_id);
    assert_eq!(current.session_id, NEW);
    assert!(matches!(
        recover(&mut second, &before, &current, &descriptor.scope).unwrap(),
        Recovery::Accepted
    ));
    let next = pending(&signing, &descriptor.scope, &second_grant, &current, 2);
    submit(&mut second, &next);
    assert!(ack(
        &mut second,
        &next,
        current.runtime_generation,
        &descriptor.scope
    )
    .unwrap());
    write(
        &mut second,
        &PeerRequest::Stop {
            reason: StopReason::Disconnected,
        },
    )
    .unwrap();
    assert!(matches!(read(&mut second).unwrap(), HostResponse::Stopped));
    server.join().unwrap();
}

fn signing_public_key(signing: &EcdsaKeyPair) -> signature::UnparsedPublicKey<Vec<u8>> {
    use ring::signature::KeyPair as _;
    signature::UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_ASN1,
        signing.public_key().as_ref().to_vec(),
    )
}

fn connect(descriptor: &SessionDescriptor, alpn: &'static [u8]) -> io::Result<ClientChannel> {
    let (root, pin) = descriptor.pins().unwrap();
    let socket = TcpStream::connect(descriptor.address)?;
    let tls = handshake_protocol(
        socket,
        descriptor.address.ip(),
        &root,
        &pin,
        Instant::now() + CONNECTION_TIMEOUT,
        alpn,
    )
    .map_err(|_| invalid())?;
    Ok(StreamOwned::new(tls.conn, DeadlineSocket::new(tls.sock)))
}

fn open(
    descriptor: &SessionDescriptor,
    signing: &EcdsaKeyPair,
) -> (ClientChannel, PermissionReceipt, CounterChallenge) {
    let mut channel = connect(descriptor, CounterProtocol::Deferred.alpn()).unwrap();
    write(
        &mut channel,
        &PeerRequest::Hello {
            version: 2,
            endpoint_id: descriptor.scope.endpoint_id.clone(),
        },
    )
    .unwrap();
    let HostResponse::PermissionChallenge(challenge) = read(&mut channel).unwrap() else {
        panic!("permission challenge missing");
    };
    let proof = signing
        .sign(&SystemRandom::new(), &challenge.transcript().unwrap())
        .unwrap();
    write(
        &mut channel,
        &PeerRequest::Proof {
            session_id: challenge.session_id,
            signature: lowercase_hex(proof.as_ref()),
        },
    )
    .unwrap();
    let HostResponse::Granted(grant) = read(&mut channel).unwrap() else {
        panic!("permission receipt missing");
    };
    write(&mut channel, &PeerRequest::NextCounter {}).unwrap();
    let HostResponse::CounterChallenge(challenge) = read(&mut channel).unwrap() else {
        panic!("counter challenge missing");
    };
    (channel, grant, challenge)
}

fn pending(
    signing: &EcdsaKeyPair,
    scope: &Scope,
    grant: &PermissionReceipt,
    challenge: &CounterChallenge,
    sequence: u64,
) -> Pending {
    let signed_challenge = challenge.validated(scope, grant).unwrap();
    let end = unix_ms().unwrap();
    let aggregate = EndpointCounterAggregate {
        sequence,
        interval_start_ms: end - 1,
        interval_end_ms: end,
        rx_packets: 1,
        tx_packets: 2,
        rx_bytes: 3,
        tx_bytes: 4,
    };
    let frame = EndpointCounterFrame::prepare(
        &signed_challenge.scope,
        &signed_challenge,
        aggregate,
        |transcript| {
            signing
                .sign(&SystemRandom::new(), transcript)
                .map(|proof| proof.as_ref().to_vec())
        },
    )
    .unwrap();
    Pending {
        session_id: challenge.session_id.clone(),
        authorization_id: grant.authorization_id.clone(),
        sequence,
        frame: STANDARD.encode(frame.as_bytes()),
    }
}

fn submit(channel: &mut ClientChannel, pending: &Pending) {
    write(
        channel,
        &PeerRequest::Counter {
            session_id: pending.session_id.clone(),
            frame: pending.frame.clone(),
            clock: None,
        },
    )
    .unwrap();
}

struct FixtureBroker {
    consent_expires_at_ms: u64,
    scope: Scope,
    verified: signature::UnparsedPublicKey<Vec<u8>>,
    permitted: Cell<bool>,
    submits: RefCell<Vec<ReceiptSelector>>,
    looked_up: Cell<bool>,
}

impl HostBroker for FixtureBroker {
    fn permission(&self) -> io::Result<PermissionChallenge> {
        let now = unix_ms()?;
        let reauth = self.permitted.get();
        Ok(PermissionChallenge {
            version: 1,
            runtime_generation: 5,
            writer_generation: 7,
            session_id: if reauth { NEW } else { OLD }.into(),
            authorization_id: reauth.then(|| AUTH.into()),
            scope: self.scope.clone(),
            nonce: if reauth { "01" } else { "02" }.repeat(32),
            issued_at_ms: now,
            expires_at_ms: now + 30_000,
        })
    }

    fn grant(
        &self,
        challenge: &PermissionChallenge,
        signature: &str,
    ) -> io::Result<PermissionReceipt> {
        let der = signature
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let nibble = |value| crate::endpoint_counter_wire::hex_digit(value).unwrap();
                (nibble(pair[0]) << 4) | nibble(pair[1])
            })
            .collect::<Vec<_>>();
        self.verified
            .verify(&challenge.transcript().unwrap(), &der)
            .map_err(|_| invalid())?;
        self.permitted.set(true);
        Ok(PermissionReceipt {
            version: 1,
            runtime_generation: 5,
            writer_generation: 7,
            session_id: challenge.session_id.clone(),
            authorization_id: AUTH.into(),
            endpoint_id: ID.into(),
            fingerprint: self.scope.fingerprint.clone(),
        })
    }

    fn challenge(&self, _: &PermissionReceipt) -> io::Result<CounterChallenge> {
        panic!("v2 used the atomic challenge")
    }

    fn counter(
        &self,
        _: &str,
        _: &str,
        _: &PermissionReceipt,
        _: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt> {
        panic!("v2 used atomic intake")
    }

    fn deferred_challenge(
        &self,
        _: &PermissionReceipt,
        consent_expires_at_ms: u64,
    ) -> io::Result<CounterChallenge> {
        assert_eq!(consent_expires_at_ms, self.consent_expires_at_ms);
        let count = self.submits.borrow().len() as u64;
        let mut challenge = challenge(&self.scope, if count == 0 { OLD } else { NEW }, count);
        challenge.expires_at_ms = challenge.expires_at_ms.min(consent_expires_at_ms);
        Ok(challenge)
    }

    fn deferred_submit(
        &self,
        session: &str,
        frame: &str,
        _: Option<&CounterClockProof>,
    ) -> io::Result<EvidenceAck> {
        let selector = ReceiptSelector::from_signed_frame(AUTH, session, ID, frame)?;
        let mut record = self.submits.borrow_mut();
        assert_eq!(selector.sequence, record.len() as u64 + 1);
        record.push(selector.clone());
        if record.len() == 1 {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        assert!(self.looked_up.get());
        Ok(EvidenceAck {
            version: 2,
            runtime_generation: 5,
            selector,
            evidence_id: "ab".repeat(32),
            duplicated: false,
        })
    }

    fn deferred_receipt(
        &self,
        current_session_id: &str,
        selector: &ReceiptSelector,
    ) -> io::Result<ReceiptRead> {
        assert_eq!(current_session_id, NEW);
        assert_eq!(selector.session_id, OLD);
        let exact = self.submits.borrow().first() == Some(selector);
        self.looked_up.set(exact);
        let body = json!({
            "version": 2, "runtime_generation": 5, "selector": selector,
            "receipt": exact.then(|| json!({"evidence_id":"12".repeat(32), "d_state":{"status":"pending"}})),
            "can_resample": false,
        });
        ReceiptRead::decode(&serde_json::to_vec(&body).unwrap())
    }

    fn retire(&self, grant: &PermissionReceipt, _: StopReason) -> io::Result<()> {
        assert_eq!(grant.authorization_id, AUTH);
        Ok(())
    }
}

#[test]
#[ignore = "requires a fresh packaged W13 engine in DRISHTINET_TEST_PACKAGED_ENGINE"]
fn packaged_v2_recovers_a_durable_ack_and_reaches_terminal_d() {
    use super::super::tests::{enroll_fixture, DisposableWorkspace};
    use crate::{endpoint_counter_deferred_wire::DState, sidecar_supervisor::RunningSidecar};
    use std::{
        path::PathBuf,
        sync::{atomic::AtomicBool, Arc, Mutex},
        time::Duration,
    };

    let executable = PathBuf::from(std::env::var_os("DRISHTINET_TEST_PACKAGED_ENGINE").unwrap())
        .canonicalize()
        .unwrap();
    let workspace = DisposableWorkspace::create();
    let generation = 5;
    let process = RunningSidecar::start(
        &executable,
        &workspace.0,
        false,
        generation,
        &AtomicBool::new(false),
        &Mutex::new(()),
        None,
    )
    .expect("deferred counter fixture engine");
    let key = KeyPair::generate().unwrap();
    let signing = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        key.serialized_der(),
        &SystemRandom::new(),
    )
    .unwrap();
    let engine = process.ready();
    let endpoint_id = enroll_fixture(&engine, &key);
    engine
        .approve_counter_host(
            &endpoint_id,
            &lowercase_hex(&Sha256::digest(key.subject_public_key_info())),
        )
        .unwrap();
    let lost = Arc::new(Mutex::new(None));
    let broker = PackagedDeferredBroker {
        engine,
        endpoint_id,
        lost: Arc::clone(&lost),
    };
    let ready = broker.permission().unwrap();
    let (listener, identity, descriptor) = host_fixture_with_version(
        ready.scope,
        generation,
        ready.writer_generation,
        DEFERRED_COUNTER_DESCRIPTOR_VERSION,
    );
    let stop_at = Instant::now() + Duration::from_secs(30);
    let server_descriptor = descriptor.clone();
    let reader = broker.clone();
    let server = thread::spawn(move || {
        let control = Control::new(Phase::AwaitingEndpoint);
        host(
            listener,
            identity,
            &control,
            &server_descriptor,
            &broker,
            || Instant::now() < stop_at,
        )
        .unwrap();
    });
    let (mut first, grant, challenge) = open(&descriptor, &signing);
    let started = unix_ms().unwrap();
    while unix_ms().unwrap() <= started {
        assert!(Instant::now() < stop_at);
        thread::yield_now();
    }
    let pending = pending(&signing, &descriptor.scope, &grant, &challenge, 1);
    submit(&mut first, &pending);
    assert!(ack(&mut first, &pending, generation, &descriptor.scope).is_err());
    drop(first);
    let expected = selector(&pending, &descriptor.scope).unwrap();
    let (mut second, current_grant, current) = open(&descriptor, &signing);
    assert_eq!(current_grant.authorization_id, grant.authorization_id);
    assert!(matches!(
        recover(&mut second, &pending, &current, &descriptor.scope).unwrap(),
        Recovery::Accepted
    ));
    let evidence_id = lost.lock().unwrap().as_ref().unwrap().evidence_id.clone();
    loop {
        assert!(
            Instant::now() < stop_at,
            "fixture did not publish terminal D"
        );
        let reply = reader
            .deferred_receipt(&current.session_id, &expected)
            .unwrap();
        assert!(reply.matches(generation, &expected));
        let retained = reply.receipt().unwrap();
        assert_eq!(retained.evidence_id, evidence_id);
        if matches!(retained.d_state, DState::Decided { .. }) {
            break;
        }
        assert!(matches!(retained.d_state, DState::Pending {}));
        thread::sleep(Duration::from_millis(25));
    }
    write(
        &mut second,
        &PeerRequest::Stop {
            reason: StopReason::Disconnected,
        },
    )
    .unwrap();
    assert!(matches!(read(&mut second).unwrap(), HostResponse::Stopped));
    server.join().unwrap();
}

#[derive(Clone)]
struct PackagedDeferredBroker {
    engine: std::sync::Arc<crate::sidecar_supervisor::ReadyEngine>,
    endpoint_id: String,
    lost: std::sync::Arc<std::sync::Mutex<Option<EvidenceAck>>>,
}

impl PackagedDeferredBroker {
    fn request(
        &self,
        path: crate::sidecar_protocol::EndpointPeerPost,
        body: serde_json::Value,
    ) -> io::Result<Vec<u8>> {
        self.engine
            .peer_telemetry(path, &serde_json::to_vec(&body).map_err(io::Error::other)?)
            .map_err(io::Error::other)
    }
}

impl HostBroker for PackagedDeferredBroker {
    fn permission(&self) -> io::Result<PermissionChallenge> {
        let bytes = self.request(
            crate::sidecar_protocol::EndpointPeerPost::PeerPermission,
            json!({"operation":"challenge", "endpoint_id":self.endpoint_id}),
        )?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    fn grant(&self, challenge: &PermissionChallenge, proof: &str) -> io::Result<PermissionReceipt> {
        let bytes = self.request(
            crate::sidecar_protocol::EndpointPeerPost::PeerPermission,
            json!({"operation":"submit", "session_id":challenge.session_id, "signature":proof}),
        )?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    fn challenge(&self, _: &PermissionReceipt) -> io::Result<CounterChallenge> {
        panic!("packaged deferred fixture used atomic challenge")
    }

    fn counter(
        &self,
        _: &str,
        _: &str,
        _: &PermissionReceipt,
        _: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt> {
        panic!("packaged deferred fixture used atomic intake")
    }

    fn deferred_challenge(
        &self,
        _: &PermissionReceipt,
        consent_expires_at_ms: u64,
    ) -> io::Result<CounterChallenge> {
        let bytes = self.request(crate::sidecar_protocol::EndpointPeerPost::DanieDeferredCounters,
            json!({"operation":"clock_challenge", "endpoint_id":self.endpoint_id, "consent_expires_at_ms":consent_expires_at_ms}))?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }

    fn deferred_submit(
        &self,
        session_id: &str,
        frame: &str,
        clock: Option<&CounterClockProof>,
    ) -> io::Result<EvidenceAck> {
        assert!(clock.is_none());
        let bytes = self.request(
            crate::sidecar_protocol::EndpointPeerPost::DanieDeferredCounters,
            json!({"operation":"submit", "session_id":session_id, "frame":frame}),
        )?;
        let ack = EvidenceAck::decode(&bytes)?;
        assert!(!ack.duplicated);
        assert!(self.lost.lock().unwrap().replace(ack).is_none());
        Err(io::ErrorKind::ConnectionReset.into())
    }

    fn deferred_receipt(
        &self,
        current_session_id: &str,
        selector: &ReceiptSelector,
    ) -> io::Result<ReceiptRead> {
        let bytes = self.request(crate::sidecar_protocol::EndpointPeerPost::DanieDeferredCounters,
            json!({"operation":"receipt", "current_session_id":current_session_id, "selector":selector}))?;
        ReceiptRead::decode(&bytes)
    }

    fn retire(&self, grant: &PermissionReceipt, reason: StopReason) -> io::Result<()> {
        let bytes = self.request(crate::sidecar_protocol::EndpointPeerPost::PeerPermission,
            json!({"operation":"retire", "endpoint_id":self.endpoint_id, "authorization_id":grant.authorization_id,
                "fingerprint":grant.fingerprint, "reason":reason}))?;
        let receipt: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        assert_eq!(receipt["retired"], true);
        Ok(())
    }
}
