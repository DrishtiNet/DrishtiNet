//! [INPUT]: Uses two native processes, ephemeral P-256 proof keys and TLS identities, and measured Darwin loopback counts.
//! [OUTPUT]: Covers native framing, exact counter retry, and retirement with controlled and packaged-engine brokers.
//! [POS]: The opt-in fixture uses two native processes and the production sidecar on a disposable workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    cell::{Cell, RefCell},
    net::{Ipv4Addr, UdpSocket},
    path::PathBuf,
    process::Command,
    sync::Arc,
};

use rcgen::PublicKeyData;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, KeyPair as _},
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    endpoint_counter_wire::EndpointCounterAggregate,
    endpoint_enrollment::{EndpointEnrollment, OperatorDecision},
    endpoint_pairing_tls_client::COUNTER_ALPN,
    endpoint_telemetry_wire::{receive, Scope},
    monitor_source,
    sidecar_protocol::EndpointPeerPost,
    sidecar_supervisor::{ReadyEngine, RunningSidecar},
};

use super::*;

const INSTALLATION: &str = "00112233-4455-4677-8899-aabbccddeeff";
const WORKSPACE: &str = "10213243-5465-4787-98a9-bacbdcedfe0f";
const ORGANIZATION: &str = "f0e1d2c3-b4a5-4697-8879-6a5b4c3d2e1f";
const ENDPOINT: &str = "76543210-fedc-4ba9-b654-3201fedcba98";
const GRANT: &str = "10213243-5465-4787-98a9-bacbdcedfe10";
const SESSION: &str = "10213243-5465-4787-98a9-bacbdcedfe11";

#[test]
fn host_rejects_counter_received_after_descriptor_expiry() {
    let key = KeyPair::generate().unwrap();
    let signing = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING, key.serialized_der(), &SystemRandom::new(),
    ).unwrap();
    let scope = Scope {
        installation_id: INSTALLATION.into(),
        workspace_id: WORKSPACE.into(),
        organization_id: ORGANIZATION.into(),
        endpoint_id: ENDPOINT.into(),
        fingerprint: lowercase_hex(&Sha256::digest(key.subject_public_key_info())),
    };
    let (listener, identity, mut descriptor) = host_fixture(scope.clone(), 5, 7);
    descriptor.expires_at_ms = unix_ms().unwrap() + 2_000;
    let server_descriptor = descriptor.clone();
    let verify = signature::UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_ASN1, signing.public_key().as_ref().to_vec(),
    );
    let server = thread::spawn(move || {
        let broker = FixtureBroker {
            scope, verify, permission_number: Cell::new(0), active: Cell::new(false),
            retired: Cell::new(false), challenge: RefCell::new(None), accepted: RefCell::new(None),
            retried: Cell::new(false),
        };
        let control = Control::new(Phase::AwaitingEndpoint);
        host(listener, identity, &control, &server_descriptor, &broker, || true).unwrap();
        assert!(broker.retired.get());
        assert!(broker.accepted.borrow().is_none());
    });
    let (root, pin) = descriptor.pins().unwrap();
    let socket = TcpStream::connect(descriptor.address).unwrap();
    let tls = handshake_protocol(
        socket, descriptor.address.ip(), &root, &pin, Instant::now() + CONNECTION_TIMEOUT,
        COUNTER_ALPN,
    ).unwrap();
    let mut channel = StreamOwned::new(tls.conn, DeadlineSocket::new(tls.sock));
    write(&mut channel, &PeerRequest::Hello { version: 1, endpoint_id: ENDPOINT.into() }).unwrap();
    let HostResponse::PermissionChallenge(challenge) = read(&mut channel).unwrap() else {
        panic!("permission challenge missing");
    };
    let proof = signing.sign(&SystemRandom::new(), &challenge.transcript().unwrap()).unwrap();
    write(&mut channel, &PeerRequest::Proof {
        session_id: challenge.session_id, signature: lowercase_hex(proof.as_ref()),
    }).unwrap();
    assert!(matches!(read(&mut channel).unwrap(), HostResponse::Granted(_)));
    write(&mut channel, &PeerRequest::NextCounter {}).unwrap();
    let HostResponse::CounterChallenge(challenge) = read(&mut channel).unwrap() else {
        panic!("counter challenge missing");
    };
    let wait_ms = descriptor.expires_at_ms.saturating_sub(unix_ms().unwrap()) + 10;
    thread::sleep(Duration::from_millis(wait_ms));
    write(&mut channel, &PeerRequest::Counter {
        session_id: challenge.session_id, frame: "expired frame".into(), clock: None,
    }).unwrap();
    assert!(read::<_, HostResponse>(&mut channel).is_err());
    server.join().unwrap();
}

#[test]
fn sample_deadline_keeps_phase_and_skips_missed_ticks() {
    let start = Instant::now();
    let middle = start + Duration::from_millis(500);
    let on_time = start + SAMPLE_INTERVAL;
    assert_eq!(next_sample_deadline(start, middle), (on_time, false));
    assert_eq!(next_sample_deadline(start, on_time), (on_time + SAMPLE_INTERVAL, true));
}

#[test]
fn collector_drops_wall_clock_jumps_and_rebases_the_next_interval() {
    let start = Instant::now();
    let mut collector = Collector::default();
    assert!(collector.measure(start, 10_000, [10; 4], 1).is_none());
    assert!(collector.measure(start + SAMPLE_INTERVAL, 30_000, [15; 4], 1).is_none());
    let window = collector.measure(start + 2 * SAMPLE_INTERVAL, 32_000, [20; 4], 1).unwrap();
    assert_eq!((window.interval_start_ms, window.interval_end_ms, window.rx_bytes), (30_000, 32_000, 5));
}

#[test]
fn reconnect_backoff_respects_the_original_deadline() {
    let start = Instant::now();
    let mut retry = Reconnect::new(start);
    let first = retry.next_attempt(start).unwrap();
    let second = retry.next_attempt(first).unwrap();
    let third = retry.next_attempt(second).unwrap();
    assert_eq!(first - start, INITIAL_RECONNECT_DELAY);
    assert_eq!(second - first, INITIAL_RECONNECT_DELAY * 2);
    assert_eq!(third - second, INITIAL_RECONNECT_DELAY * 4);
    assert_eq!(
        retry.next_attempt(third).unwrap() - third,
        MAX_RECONNECT_DELAY
    );
    assert!(retry
        .next_attempt(start + RECONNECT_WINDOW - POLL)
        .is_none());
    assert!(retry.next_attempt(start + RECONNECT_WINDOW).is_none());
}

#[test]
fn counter_host_reauthentication_and_duplicate_receipt_cannot_extend_reconnect_budget() {
    let mut host = CounterHostSession::default();
    let start = Instant::now();
    assert_eq!(host.handshake_timeout(start).unwrap(), CONNECTION_TIMEOUT);
    host.record_commit(1, false, start).unwrap();
    host.reconnecting(start);
    let deadline = start + RECONNECT_WINDOW;
    let almost_expired = deadline - Duration::from_millis(20);
    for (index, at) in [start + Duration::from_secs(1), almost_expired]
        .into_iter()
        .enumerate()
    {
        host.grant = Some(PermissionReceipt {
            version: 1,
            runtime_generation: 5,
            writer_generation: 7,
            authorization_id: GRANT.into(),
            session_id: format!("10213243-5465-4787-98a9-bacbdced{:04x}", index + 1),
            endpoint_id: ENDPOINT.into(),
            fingerprint: "bb".repeat(32),
        });
        host.record_commit(1, true, at).unwrap();
        host.reconnecting(at);
        assert_eq!(host.deadline(), Some(deadline));
    }
    assert_eq!(
        host.handshake_timeout(almost_expired).unwrap(),
        Duration::from_millis(20)
    );
    assert_eq!(
        host.handshake_timeout(deadline).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        host.record_commit(2, false, deadline).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!host.live(deadline));
}

#[test]
fn counter_host_forward_commit_resets_the_next_disconnect_budget() {
    let mut host = CounterHostSession::default();
    let start = Instant::now();
    host.record_commit(2, false, start).unwrap();
    assert!(host.deadline().is_none());
    host.reconnecting(start);
    let resumed = start + Duration::from_secs(3);
    host.record_commit(2, false, resumed).unwrap();
    assert_eq!(host.deadline(), Some(start + RECONNECT_WINDOW));
    host.record_commit(3, false, resumed).unwrap();
    assert!(host.deadline().is_none());
    assert_eq!(host.handshake_timeout(resumed).unwrap(), CONNECTION_TIMEOUT);
    let next_failure = resumed + Duration::from_secs(2);
    host.reconnecting(next_failure);
    assert_eq!(host.deadline(), Some(next_failure + RECONNECT_WINDOW));
}

#[test]
fn frames_refuse_oversize_truncation_and_extra_request_fields() {
    assert!(receive::<PeerRequest>(&mut (2049u32.to_be_bytes().as_slice())).is_err());
    assert!(receive::<PeerRequest>(&mut (16u32.to_be_bytes().as_slice())).is_err());
    let body = br#"{"operation":"next_counter","extra":true}"#;
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    assert!(receive::<PeerRequest>(&mut frame.as_slice()).is_err());
}

#[test]
fn permission_wire_matches_the_backend_flat_contract() {
    let now = 1_800_000_000_000_u64;
    let scope = Scope {
        installation_id: INSTALLATION.into(),
        workspace_id: WORKSPACE.into(),
        organization_id: ORGANIZATION.into(),
        endpoint_id: ENDPOINT.into(),
        fingerprint: "aa".repeat(32),
    };
    let wire = serde_json::json!({
        "version": 1, "runtime_generation": 5, "writer_generation": 7, "authorization_id": null,
        "session_id": SESSION, "installation_id": INSTALLATION, "workspace_id": WORKSPACE,
        "organization_id": ORGANIZATION, "endpoint_id": ENDPOINT, "fingerprint": scope.fingerprint,
        "nonce": "bb".repeat(32), "issued_at_ms": now, "expires_at_ms": now + 30_000,
    });
    let challenge: PermissionChallenge = serde_json::from_value(wire).unwrap();
    assert_eq!(challenge.scope, scope);
    let bytes = challenge.transcript().unwrap();
    let digest = lowercase_hex(&Sha256::digest(bytes));
    assert_eq!(
        digest,
        "a91a65d5fc769851e5060f65e387c22d7a883941e6e0d74a69d47e74c9c4cb3a"
    );
}

#[test]
fn child_endpoint() {
    let Ok(descriptor) = std::env::var("DRISHTINET_TEST_COUNTER_DESCRIPTOR") else {
        return;
    };
    let mut descriptor: SessionDescriptor = serde_json::from_str(&descriptor).unwrap();
    let timed = std::env::var_os("DRISHTINET_TEST_PROSPECTIVE").is_some();
    let stop = std::env::var_os("DRISHTINET_TEST_COUNTER_STOP").map(PathBuf::from);
    if timed && stop.is_none() {
        descriptor.expires_at_ms = unix_ms().unwrap() + 24_000;
    }
    let pkcs8 = STANDARD
        .decode(std::env::var("DRISHTINET_TEST_COUNTER_KEY").unwrap())
        .unwrap();
    let key = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &pkcs8,
        &SystemRandom::new(),
    )
    .unwrap();
    let interface = monitor_source::list_interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.loopback && i.label == "lo0")
        .unwrap();
    let source = LocalSource {
        interface: interface.id,
        key,
    };
    let control = Control::new(Phase::Connecting);
    endpoint(&descriptor, &control, &source, || {
        stop.as_ref().is_none_or(|stop| !stop.exists())
            && (timed || control.phase() != Phase::Monitoring)
    })
    .unwrap();
    let expected = if timed && stop.is_none() { Phase::ConsentExpired } else { Phase::Monitoring };
    assert_eq!(control.phase(), expected);
}

#[test]
fn two_native_processes_retry_identical_counter_after_the_host_loses_its_ack() {
    let endpoint_key = KeyPair::generate().unwrap();
    let proof_key = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        endpoint_key.serialized_der(),
        &SystemRandom::new(),
    )
    .unwrap();
    let scope = Scope {
        installation_id: INSTALLATION.into(),
        workspace_id: WORKSPACE.into(),
        organization_id: ORGANIZATION.into(),
        endpoint_id: ENDPOINT.into(),
        fingerprint: lowercase_hex(&Sha256::digest(endpoint_key.subject_public_key_info())),
    };
    let (listener, identity, descriptor) = host_fixture(scope, 5, 7);
    let control = Arc::new(Control::new(Phase::AwaitingEndpoint));
    let server_control = Arc::clone(&control);
    let server_descriptor = descriptor.clone();
    let server = thread::spawn(move || {
        let broker = FixtureBroker {
            scope: server_descriptor.scope.clone(),
            verify: signature::UnparsedPublicKey::new(
                &signature::ECDSA_P256_SHA256_ASN1,
                proof_key.public_key().as_ref().to_vec(),
            ),
            permission_number: Cell::new(0),
            active: Cell::new(false),
            retired: Cell::new(false),
            challenge: RefCell::new(None),
            accepted: RefCell::new(None),
            retried: Cell::new(false),
        };
        host(
            listener,
            identity,
            &server_control,
            &server_descriptor,
            &broker,
            || true,
        )
        .unwrap();
        assert!(broker.retried.get());
        assert_eq!(broker.permission_number.get(), 3);
        assert!(broker.retired.get());
        assert!(!broker.active.get());
    });
    launch_endpoint(&descriptor, &endpoint_key, &control, false, None);
    server.join().unwrap();
}

fn host_fixture(
    scope: Scope,
    runtime_generation: u64,
    writer_generation: u64,
) -> (TcpListener, EndpointPairingTlsServer, SessionDescriptor) {
    host_fixture_with_version(scope, runtime_generation, writer_generation, 1)
}

pub(super) fn host_fixture_with_version(
    scope: Scope,
    runtime_generation: u64,
    writer_generation: u64,
    version: u8,
) -> (TcpListener, EndpointPairingTlsServer, SessionDescriptor) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let mut params = CertificateParams::new(vec![addr.ip().to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let tls_key = KeyPair::generate().unwrap();
    let leaf = params.signed_by(&tls_key, &issuer).unwrap();
    let identity = EndpointPairingTlsServer::for_protocol(
        &[leaf.der().as_ref()],
        tls_key.serialized_der(),
        if version == DEFERRED_COUNTER_DESCRIPTOR_VERSION { CounterProtocol::Deferred.alpn() } else { COUNTER_ALPN },
    )
    .unwrap();
    let descriptor = SessionDescriptor {
        renewal: None,
        version,
        address: addr,
        runtime_generation,
        writer_generation,
        scope,
        root_der: STANDARD.encode(issuer.der().as_ref()),
        leaf_pin: lowercase_hex(&identity.leaf_spki_sha256()),
        expires_at_ms: unix_ms().unwrap() + 25_000,
    };
    (listener, identity, descriptor)
}

fn launch_endpoint(
    descriptor: &SessionDescriptor,
    endpoint_key: &KeyPair,
    control: &Control,
    timed: bool,
    stop: Option<&std::path::Path>,
) {
    let mut process = Command::new(std::env::current_exe().unwrap());
    if timed {
        process.env("DRISHTINET_TEST_PROSPECTIVE", "1");
    }
    if let Some(path) = stop {
        process.env("DRISHTINET_TEST_COUNTER_STOP", path);
    }
    let output = process.args([
            "--exact",
            "endpoint_telemetry::tests::child_endpoint",
            "--nocapture",
        ])
        .env(
            "DRISHTINET_TEST_COUNTER_DESCRIPTOR",
            serde_json::to_string(&descriptor).unwrap(),
        )
        .env(
            "DRISHTINET_TEST_COUNTER_KEY",
            STANDARD.encode(endpoint_key.serialized_der()),
        )
        .output()
        .unwrap();
    if !output.status.success() {
        control.retire();
        panic!(
            "isolated counter client: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

struct LocalSource {
    interface: String,
    key: EcdsaKeyPair,
}

impl LocalSource {
    fn sign(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key
            .sign(&SystemRandom::new(), transcript)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| invalid())
    }
}

impl EndpointSource for LocalSource {
    fn read(&self) -> Result<[u64; 4], monitor_source::SourceError> {
        let activity = || -> io::Result<()> {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            socket.set_read_timeout(Some(Duration::from_secs(1)))?;
            socket.send_to(&[0; 256], socket.local_addr()?)?;
            socket.recv(&mut [0; 256])?;
            Ok(())
        };
        activity().map_err(|_| monitor_source::SourceError::Unavailable)?;
        monitor_source::read_counters(&self.interface)
    }

    fn sign_permission(
        &self,
        transcript: &[u8; PERMISSION_TRANSCRIPT_BYTES],
    ) -> io::Result<Vec<u8>> {
        self.sign(transcript)
    }

    fn sign_counter(
        &self,
        transcript: &[u8; crate::endpoint_counter_wire::ENDPOINT_COUNTER_TRANSCRIPT_BYTES],
    ) -> io::Result<Vec<u8>> {
        self.sign(transcript)
    }

    fn sign_clock(&self, transcript: &[u8; CLOCK_TRANSCRIPT_BYTES]) -> io::Result<Vec<u8>> {
        self.sign(transcript)
    }

    fn renewal_scope(&self) -> io::Result<(u32, BTreeSet<IpAddr>)> {
        let (index, _) = self.interface.split_once(':').ok_or_else(invalid)?;
        // The fixture reports real loopback counters using a reserved, non-routed lease address.
        Ok((index.parse().map_err(|_| invalid())?, ["192.0.2.2".parse().unwrap()].into()))
    }

    fn sign_renewal(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.sign(transcript)
    }
}

struct FixtureBroker {
    scope: Scope,
    verify: signature::UnparsedPublicKey<Vec<u8>>,
    permission_number: Cell<u8>,
    active: Cell<bool>,
    retired: Cell<bool>,
    challenge: RefCell<Option<CounterChallenge>>,
    accepted: RefCell<Option<(String, CounterReceipt)>>,
    retried: Cell<bool>,
}

impl HostBroker for FixtureBroker {
    fn permission(&self) -> io::Result<PermissionChallenge> {
        let now = unix_ms()?;
        let sequence = self.permission_number.get() + 1;
        self.permission_number.set(sequence);
        Ok(PermissionChallenge {
            version: 1,
            runtime_generation: 5,
            writer_generation: 7,
            authorization_id: self.active.get().then(|| GRANT.into()),
            session_id: format!("10213243-5465-4787-98a9-bacbdced{:04x}", sequence),
            scope: self.scope.clone(),
            nonce: lowercase_hex(&[sequence; 32]),
            issued_at_ms: now,
            expires_at_ms: now + 30_000,
        })
    }

    fn grant(
        &self,
        challenge: &PermissionChallenge,
        signature: &str,
    ) -> io::Result<PermissionReceipt> {
        if self.permission_number.get() == 2 {
            // Model an unverified request arriving first during the reconnect window.
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let bytes = hex_signature(signature);
        self.verify
            .verify(&challenge.transcript().unwrap(), &bytes)
            .map_err(|_| invalid())?;
        self.active.set(true);
        Ok(PermissionReceipt {
            version: 1,
            runtime_generation: 5,
            writer_generation: 7,
            authorization_id: GRANT.into(),
            session_id: challenge.session_id.clone(),
            endpoint_id: ENDPOINT.into(),
            fingerprint: self.scope.fingerprint.clone(),
        })
    }

    fn challenge(&self, _: &PermissionReceipt) -> io::Result<CounterChallenge> {
        let mut slot = self.challenge.borrow_mut();
        let now = unix_ms()?;
        let challenge = slot.get_or_insert_with(|| CounterChallenge {
            version: 1,
            runtime_generation: 5,
            authorization_id: GRANT.into(),
            session_id: SESSION.into(),
            scope: self.scope.clone(),
            nonce: "ab".repeat(32),
            issued_at_ms: now,
            expires_at_ms: now + 60_000,
            committed_through_seq: 0,
            clock: None,
        });
        challenge.committed_through_seq = u64::from(self.accepted.borrow().is_some());
        Ok(challenge.clone())
    }

    fn counter(
        &self,
        session_id: &str,
        request: &str,
        grant: &PermissionReceipt,
        _: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt> {
        if let Some((prior, receipt)) = self.accepted.borrow().as_ref() {
            assert_eq!(prior, request);
            assert_eq!(session_id, receipt.session_id);
            self.retried.set(true);
            return Ok(CounterReceipt {
                duplicated: true,
                ..receipt.clone()
            });
        }
        let bytes = STANDARD.decode(request).unwrap();
        let fields: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let read = |key: &str| fields[key].as_u64().unwrap();
        let aggregate = EndpointCounterAggregate {
            sequence: read("sequence"),
            interval_start_ms: read("interval_start_ms"),
            interval_end_ms: read("interval_end_ms"),
            rx_packets: read("rx_packets"),
            tx_packets: read("tx_packets"),
            rx_bytes: read("rx_bytes"),
            tx_bytes: read("tx_bytes"),
        };
        assert_eq!(aggregate.sequence, 1);
        assert!(aggregate.rx_bytes > 0 && aggregate.tx_bytes > 0);
        let signature = hex_signature(fields["signature"].as_str().unwrap());
        let current = self.challenge.borrow();
        let challenge = current
            .as_ref()
            .unwrap()
            .validated(&self.scope, grant)
            .unwrap();
        let verified =
            EndpointCounterFrame::prepare(&challenge.scope, &challenge, aggregate, |transcript| {
                self.verify
                    .verify(transcript, &signature)
                    .map(|()| signature)
            })
            .unwrap();
        assert_eq!(verified.as_bytes(), bytes);
        let receipt = CounterReceipt {
            version: 1,
            runtime_generation: 5,
            authorization_id: GRANT.into(),
            session_id: session_id.into(),
            sequence: 1,
            evidence_id: "dd".repeat(32),
            duplicated: false,
        };
        self.accepted.replace(Some((request.to_owned(), receipt)));
        Err(io::ErrorKind::ConnectionReset.into())
    }

    fn retire(&self, grant: &PermissionReceipt, reason: StopReason) -> io::Result<()> {
        assert_eq!(grant.authorization_id, GRANT);
        assert!(matches!(reason, StopReason::Disconnected));
        self.active.set(false);
        self.retired.set(true);
        Ok(())
    }
}

fn hex_signature(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|digits| {
            (crate::endpoint_counter_wire::hex_digit(digits[0]).unwrap() << 4)
                | crate::endpoint_counter_wire::hex_digit(digits[1]).unwrap()
        })
        .collect()
}

#[path = "endpoint_packaged_counter_tests.rs"]
mod packaged;
#[path = "endpoint_packaged_renewal_tests.rs"]
mod packaged_renewal;

pub(crate) use packaged::{enroll_fixture, packaged_counter_roundtrip_in, DisposableWorkspace, FusionWarmup};
pub(crate) use packaged_renewal::{fixture_renewal_policy, RenewalFixture};
