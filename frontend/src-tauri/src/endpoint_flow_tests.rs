//! [INPUT]: Uses disposable loopback TLS identities, ephemeral P-256 keys, and synthetic approved flow metadata.
//! [OUTPUT]: Verifies transcripts, retry, retirement and independently observed packaged fusion.
//! [POS]: Tests native flow transport independently of live BPF permissions and workspace data.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    cell::{Cell, RefCell},
    net::Ipv4Addr,
    path::PathBuf,
    process::Command,
    sync::{atomic::AtomicBool, mpsc, Arc, Mutex},
};

use rcgen::{KeyPair, PublicKeyData};
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, KeyPair as _},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    capture_flow_metadata::{FlowEndpoint, FlowProtocol},
    endpoint_pairing_identity,
    endpoint_telemetry::tests::{enroll_fixture, packaged_counter_roundtrip_in, DisposableWorkspace, FusionWarmup},
    endpoint_telemetry_wire::{hex, Scope},
    live_flow_window::{
        LiveFlowSample, LiveFlowScope, LiveFlowSourceEvidence, LiveFlowWindowAccumulator,
    },
    monitor_state::MonitorState,
    sidecar_protocol::EndpointPeerPost,
    sidecar_supervisor::{ReadyEngine, RunningSidecar},
};

use super::*;

// Public UUIDs reserved for the transcript fixture. Test signing keys are generated at runtime.
const INSTALLATION: &str = "00000000-0000-4000-8000-000000000001";
const WORKSPACE: &str = "00000000-0000-4000-8000-000000000002";
const ORGANIZATION: &str = "00000000-0000-4000-8000-000000000003";
const ENDPOINT: &str = "00000000-0000-4000-8000-000000000004";
const AUTHORIZATION: &str = "00000000-0000-4000-8000-000000000005";
const SOURCE: &str = "00000000-0000-4000-8000-000000000006";

fn challenge(fingerprint: &str, number: u16, now: u64, report: bool) -> Challenge {
    serde_json::from_value(json!({
        "version": 1, "runtime_generation": 5, "writer_generation": 7,
        "authorization_id": AUTHORIZATION, "source_session_id": SOURCE,
        "installation_id": INSTALLATION, "workspace_id": WORKSPACE, "organization_id": ORGANIZATION,
        "session_id": format!("00000000-0000-4000-8000-{number:012x}"),
        "endpoint_id": ENDPOINT, "fingerprint": fingerprint, "nonce": "bb".repeat(32),
        "issued_at_ms": now, "expires_at_ms": now + 30_000, "next_sequence": report.then_some(1_u64),
        "last_end_ms": null,
    })).unwrap()
}

fn addresses() -> BTreeSet<IpAddr> {
    ["192.0.2.2".parse().unwrap(), "fd01::7".parse().unwrap()].into()
}

#[test]
fn matches_python_flow_permission_and_report_transcripts() {
    let value = challenge(&"aa".repeat(32), 0xfe11, 1_800_000_000_000, true);
    let permission = value.permission_transcript(7, &addresses()).unwrap();
    let report = value.report_transcript(1, b"{}").unwrap();
    assert_eq!(
        lowercase_hex(&Sha256::digest(permission)),
        "ad6f5381a5590536f2c3c178e419ed0e68b40093647f096f230e4d9b3132f345"
    );
    assert_eq!(
        lowercase_hex(&Sha256::digest(report)),
        "ad2edffe24c6fca3a1f81e40e885b7969e7017c0c5779fc9492695dbac33c386"
    );
    assert!(value.permission_transcript(0, &addresses()).is_err());
    assert!(value
        .permission_transcript(7, &["127.0.0.1".parse().unwrap()].into())
        .is_err());
    assert!(value.report_transcript(0, b"{}").is_err());
    assert!(receive_bounded::<PeerRequest>(
        &mut ((FLOW_MESSAGE_LIMIT + 1) as u32).to_be_bytes().as_slice(),
        FLOW_MESSAGE_LIMIT
    )
    .is_err());
}

#[test]
fn flow_tls_timeout_is_retryable_but_identity_failures_are_terminal() {
    assert_eq!(
        flow_tls_error(PairingTlsError::HandshakeTimedOut).kind(),
        io::ErrorKind::TimedOut
    );
    for error in [
        PairingTlsError::PinMismatch,
        PairingTlsError::InvalidRoot,
        PairingTlsError::AlpnMismatch,
    ] {
        assert_eq!(
            flow_tls_error(error).kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[test]
fn pinned_native_flow_retries_exact_bytes_after_commit_response_is_lost() {
    let signing_key = KeyPair::generate().unwrap();
    let fingerprint = lowercase_hex(&Sha256::digest(signing_key.subject_public_key_info()));
    let signer = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        signing_key.serialized_der(),
        &SystemRandom::new(),
    )
    .unwrap();
    let verifier = signature::UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_ASN1,
        signer.public_key().as_ref().to_vec(),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let host_key =
        endpoint_pairing_identity::issue(address.ip(), time::OffsetDateTime::now_utc()).unwrap();
    let tls = EndpointPairingTlsServer::for_protocol(
        &[host_key.leaf_der()],
        host_key.leaf_pkcs8(),
        FLOW_ALPN,
    )
    .unwrap();
    let grant = challenge(&fingerprint, 1, unix_ms().unwrap(), false);
    let descriptor = SessionDescriptor {
        renewal: None,
        version: LEGACY_DESCRIPTOR_VERSION,
        address,
        scope: Scope {
            installation_id: INSTALLATION.into(),
            workspace_id: WORKSPACE.into(),
            organization_id: ORGANIZATION.into(),
            endpoint_id: ENDPOINT.into(),
            fingerprint,
        },
        runtime_generation: 5,
        writer_generation: 7,
        root_der: STANDARD.encode(host_key.root_der()),
        leaf_pin: lowercase_hex(&tls.leaf_spki_sha256()),
        expires_at_ms: unix_ms().unwrap() + 10_000,
    };
    let peer_control = Arc::new(Control::new(Phase::Connecting));
    let server_peer_control = Arc::clone(&peer_control);
    let server_descriptor = descriptor.clone();
    let worker = thread::spawn(move || {
        let broker = TestBroker {
            fingerprint: server_descriptor.scope.fingerprint.clone(),
            control: server_peer_control,
            verifier,
            permits: Cell::new(0),
            issued: RefCell::new(None),
            committed: RefCell::new(None),
            duplicate: Cell::new(false),
            retired: Cell::new(false),
        };
        host(
            listener,
            tls,
            &Control::new(Phase::AwaitingEndpoint),
            &server_descriptor,
            grant,
            &broker,
            || true,
        )
        .unwrap();
        assert!(broker.duplicate.get());
        assert!(broker.retired.get());
        assert_eq!(broker.permits.get(), 2);
    });
    let source = TestEndpoint {
        key: signer,
        addresses: addresses(),
        observed: Cell::new(0),
        wait_for_window: false,
        complete_repeated: false,
    };
    endpoint(&descriptor, &peer_control, &source, || true).unwrap();
    assert_eq!(peer_control.phase(), Phase::Monitoring);
    assert_eq!(source.observed.get(), 1);
    worker.join().unwrap();
}

struct TestEndpoint {
    key: EcdsaKeyPair,
    addresses: BTreeSet<IpAddr>,
    observed: Cell<usize>,
    wait_for_window: bool,
    complete_repeated: bool,
}

impl EndpointSource for TestEndpoint {
    type Capture = TestWindow;

    fn interface(&self) -> (u32, &BTreeSet<IpAddr>) {
        (7, &self.addresses)
    }

    fn open(&self) -> Result<Self::Capture, LiveFlowSourceError> {
        Ok(TestWindow {
            first: true,
            wait_for_window: self.wait_for_window,
            complete_repeated: self.complete_repeated,
        })
    }

    fn sign_permission(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key
            .sign(&SystemRandom::new(), transcript)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|_| invalid())
    }

    fn sign_report(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.observed.set(self.observed.get() + 1);
        self.sign_permission(transcript)
    }

    fn sign_clock(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.sign_permission(transcript)
    }

    fn sign_renewal(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.sign_permission(transcript)
    }
}

struct TestWindow {
    first: bool,
    wait_for_window: bool,
    complete_repeated: bool,
}

impl Capture for TestWindow {
    fn next_window(
        &mut self,
        _: Option<u64>,
        active: impl Fn() -> bool,
    ) -> Result<LiveFlowWindow, LiveFlowSourceError> {
        if !active() {
            return Err(LiveFlowSourceError::Unavailable);
        }
        assert!(self.first || self.complete_repeated);
        self.first = false;
        let scope = LiveFlowScope {
            engine_generation: 5,
            interface_index: 7,
            session: MonitorState::new(true).begin_start().unwrap(),
        };
        if self.wait_for_window {
            thread::sleep(Duration::from_millis(80));
        }
        let observed_start = unix_ms().unwrap();
        if self.wait_for_window {
            let end = Instant::now() + Duration::from_millis(5001);
            while active() && Instant::now() < end {
                thread::sleep(POLL.min(end.saturating_duration_since(Instant::now())));
            }
            if !active() {
                return Err(LiveFlowSourceError::Unavailable);
            }
        }
        let now = if self.wait_for_window {
            observed_start + 5000
        } else {
            observed_start
        };
        let mut window =
            LiveFlowWindowAccumulator::new(scope, addresses(), now - 5_000, now).unwrap();
        window
            .observe(LiveFlowSample {
                scope,
                timestamp_ms: now - 1,
                source: FlowEndpoint {
                    address: "192.0.2.2".parse().unwrap(),
                    port: 8000,
                },
                destination: FlowEndpoint {
                    address: "198.51.100.8".parse().unwrap(),
                    port: 53,
                },
                protocol: FlowProtocol::Udp,
                observed_bytes: 88,
            })
            .unwrap();
        Ok(window
            .finish(
                Some(scope),
                LiveFlowSourceEvidence::Observed {
                    source_drops: !self.complete_repeated,
                    truncated: false,
                },
            )
            .unwrap())
    }
}

#[test]
fn child_flow_endpoint() {
    let Ok(raw) = std::env::var("DRISHTINET_TEST_FLOW_DESCRIPTOR") else {
        return;
    };
    let descriptor: SessionDescriptor = serde_json::from_str(&raw).unwrap();
    let stop = PathBuf::from(std::env::var_os("DRISHTINET_TEST_FLOW_STOP").unwrap());
    let key = STANDARD
        .decode(std::env::var("DRISHTINET_TEST_FLOW_KEY").unwrap())
        .unwrap();
    let endpoint_source = TestEndpoint {
        key: EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &key,
            &SystemRandom::new(),
        )
        .unwrap(),
        addresses: addresses(),
        observed: Cell::new(0),
        wait_for_window: true,
        complete_repeated: std::env::var_os("DRISHTINET_TEST_FLOW_FULL").is_some(),
    };
    let control = Control::new(Phase::Connecting);
    endpoint(&descriptor, &control, &endpoint_source, || !stop.exists()).unwrap();
    assert_eq!(control.phase(), Phase::Monitoring);
    if endpoint_source.complete_repeated {
        assert!(endpoint_source.observed.get() >= 4);
    } else {
        assert_eq!(endpoint_source.observed.get(), 1);
    }
}

#[test]
#[ignore = "requires a fresh packaged engine in DRISHTINET_TEST_PACKAGED_ENGINE"]
fn two_native_processes_commit_flow_metadata_through_packaged_engine() {
    packaged_concurrent_flow(false);
}

#[test]
#[ignore = "requires a fresh packaged engine and approximately five minutes of measured native counters"]
fn two_native_processes_commit_aligned_fusion_through_packaged_engine() {
    packaged_concurrent_flow(true);
}

fn packaged_concurrent_flow(full_fusion: bool) {
    let executable = PathBuf::from(std::env::var_os("DRISHTINET_TEST_PACKAGED_ENGINE").unwrap())
        .canonicalize()
        .unwrap();
    let workspace = DisposableWorkspace::create();
    let mut process = RunningSidecar::start(
        &executable,
        &workspace.0,
        false,
        5,
        &AtomicBool::new(false),
        &Mutex::new(()),
        None,
    )
    .expect("fresh packaged engine startup and schema readiness");
    let engine = process.ready();
    let key = KeyPair::generate().unwrap();
    let endpoint_id = enroll_fixture(&engine, &key);
    let fingerprint = lowercase_hex(&Sha256::digest(key.subject_public_key_info()));
    thread::scope(|scope| {
        let counter_engine = Arc::clone(&engine);
        let counter_endpoint = endpoint_id.clone();
        let (ready, warmed) = mpsc::channel();
        let counter_stop = workspace.0.join("counter-test-stop");
        let warmup = full_fusion.then(|| FusionWarmup { ready, stop: counter_stop.clone() });
        let counters = scope.spawn(|| {
            packaged_counter_roundtrip_in(counter_engine, counter_endpoint, &key, true, warmup);
        });
        let (key, fingerprint, workspace) = (&key, &fingerprint, &workspace);
        let flows = scope.spawn(move || {
            if full_fusion {
                warmed.recv_timeout(Duration::from_secs(260)).expect("approved measured counter reference");
            }
            run_packaged_flow_fixture(engine, endpoint_id, key, fingerprint, workspace, full_fusion);
        }).join();
        if full_fusion {
            std::fs::write(counter_stop, b"stop").unwrap();
        }
        let counters = counters.join();
        if let Err(error) = flows { std::panic::resume_unwind(error); }
        counters.unwrap();
    });
    assert!(process.is_running());
}

fn run_packaged_flow_fixture(
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
    key: &KeyPair,
    fingerprint: &str,
    workspace: &DisposableWorkspace,
    full_fusion: bool,
) {
    let stop = workspace.0.join("flow-test-stop");
    let (committed, observations) = mpsc::sync_channel(12);
    let observer_engine = Arc::clone(&engine);
    let observer_endpoint = endpoint_id.clone();
    let broker = PackagedFlowBroker {
        engine,
        endpoint_id,
        stop: stop.clone(),
        saved: RefCell::new(None),
        retired: Cell::new(false),
        clock_observations: Cell::new(0),
        committed: full_fusion.then_some(committed),
    };
    assert!(broker.challenge().is_err());
    let grant: Challenge = broker.request(json!({ "operation":"approve_host", "endpoint_id":broker.endpoint_id, "fingerprint":fingerprint })).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let identity =
        endpoint_pairing_identity::issue(address.ip(), time::OffsetDateTime::now_utc()).unwrap();
    let tls = EndpointPairingTlsServer::for_protocol(
        &[identity.leaf_der()],
        identity.leaf_pkcs8(),
        FLOW_ALPN,
    )
    .unwrap();
    let descriptor = SessionDescriptor {
        renewal: None,
        version: DESCRIPTOR_VERSION,
        address,
        scope: grant.scope(),
        runtime_generation: grant.runtime_generation,
        writer_generation: grant.writer_generation,
        root_der: STANDARD.encode(identity.root_der()),
        leaf_pin: lowercase_hex(&tls.leaf_spki_sha256()),
        expires_at_ms: unix_ms().unwrap() + if full_fusion { 48_000 } else { 20_000 },
    };
    let control = Arc::new(Control::new(Phase::AwaitingEndpoint));
    let server = Arc::clone(&control);
    let host_descriptor = descriptor.clone();
    let expiry = descriptor.monotonic_expiry().unwrap();
    thread::scope(|scope| {
        let observer = full_fusion.then(|| scope.spawn(|| {
            let outcome = PackagedFlowBroker::observe_fusion(&observer_engine, &observer_endpoint, observations, expiry);
            let stopped = std::fs::write(&stop, b"stop");
            outcome.and(stopped)
        }));
        let worker = scope.spawn(move || {
            host(listener, tls, &server, &host_descriptor, grant, &broker, || true)
                .expect("packaged flow host transport");
            assert!(broker.retired.get());
            assert!(broker.counter_is_active());
            assert!(broker.challenge().is_err());
            if full_fusion { return; }
            assert_eq!(broker.clock_observations.get(), 2);
            let (submission, receipt) = broker.saved.take().expect("committed flow report");
            let stale: io::Result<Receipt> = broker.request(submission);
            assert!(stale.is_err(), "a retired grant accepted its previous report");
            let history: Value = broker.request(json!({"operation":"history", "endpoint_id":broker.endpoint_id,"limit":4,"before":null})).unwrap();
            let rows = history["records"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            let receipt = serde_json::to_value(receipt).unwrap();
            for field in ["evidence_id", "authorization_id", "runtime_generation", "writer_generation"] {
                assert_eq!(rows[0][field], receipt[field], "history field {field}");
            }
            assert_eq!(rows[0]["credential_revision"], receipt["fingerprint"]);
            assert_eq!(rows[0]["window"]["coverage"], "partial");
            assert_eq!(rows[0]["window"]["flows"][0]["destination_port"], 53);
        });
        let child = scope.spawn(|| launch_packaged_flow_child(&descriptor, key, &stop, &control, full_fusion)).join();
        if child.is_err() { control.retire(); }
        let host = worker.join();
        let observed = observer.map(|thread| thread.join().unwrap());
        if let Some(result) = observed { result.expect("packaged aligned-fusion observer"); }
        if let Err(error) = child { std::panic::resume_unwind(error); }
        host.unwrap();
    });
}

fn launch_packaged_flow_child(
    descriptor: &SessionDescriptor,
    key: &KeyPair,
    stop: &std::path::Path,
    control: &Control,
    repeated_windows: bool,
) {
    let mut child = Command::new(std::env::current_exe().unwrap());
    if repeated_windows {
        child.env("DRISHTINET_TEST_FLOW_FULL", "1");
    }
    let output = child.args([
            "--exact",
            "endpoint_flow::tests::child_flow_endpoint",
            "--nocapture",
        ])
        .env(
            "DRISHTINET_TEST_FLOW_DESCRIPTOR",
            serde_json::to_string(&descriptor).unwrap(),
        )
        .env(
            "DRISHTINET_TEST_FLOW_KEY",
            STANDARD.encode(key.serialized_der()),
        )
        .env("DRISHTINET_TEST_FLOW_STOP", &stop)
        .output()
        .unwrap();
    if !output.status.success() {
        control.retire();
    }
    assert!(
        output.status.success(),
        "isolated flow endpoint: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[path = "endpoint_packaged_flow_renewal_tests.rs"]
mod packaged_renewal;

struct PackagedFlowBroker {
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
    stop: PathBuf,
    saved: RefCell<Option<(Value, Receipt)>>,
    retired: Cell<bool>,
    clock_observations: Cell<u8>,
    committed: Option<mpsc::SyncSender<(Value, u64)>>,
}

impl PackagedFlowBroker {
    fn request<T: DeserializeOwned>(&self, body: Value) -> io::Result<T> {
        let response = self
            .engine
            .peer_telemetry(EndpointPeerPost::PeerFlow, &serde_json::to_vec(&body)?)
            .map_err(io::Error::other)?;
        serde_json::from_slice(&response).map_err(io::Error::other)
    }

    fn observe_fusion(
        engine: &ReadyEngine, endpoint_id: &str, receipts: mpsc::Receiver<(Value, u64)>, deadline: Instant,
    ) -> io::Result<()> {
        let mut sampled = 0;
        while let Ok((evidence_id, cutoff)) = receipts.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            if let Some(wait) = cutoff.checked_sub(unix_ms()?) {
                thread::sleep(Duration::from_millis(wait.min(100) + 15));
            }
            sampled += 1;
            let prediction = |body| {
                if Instant::now() >= deadline { return Err(io::ErrorKind::TimedOut.into()); }
                engine.intelligence_post(crate::sidecar_protocol::IntelligencePost::PredictionStatus, &serde_json::to_vec(&body)?)
                    .map_err(|_| io::Error::other("packaged fusion prediction read failed"))
            };
            if Self::scored_fusion(prediction, endpoint_id, &evidence_id, cutoff)? { return Ok(()); }
        }
        Err(io::Error::other(format!("no complete aligned fusion in {sampled} committed flow windows")))
    }

    fn scored_fusion(prediction: impl Fn(Value) -> io::Result<Value>, endpoint_id: &str, flow_evidence: &Value, cutoff: u64) -> io::Result<bool> {
        let counters = prediction(json!({"operation":"counter_shadow", "endpoint_id":endpoint_id}))?;
        for row in counters["records"].as_array().ok_or_else(invalid)? {
            if row["state"] != "eligible_shadow" {
                continue;
            }
            let fused = prediction(json!({"operation":"fusion_shadow", "profile":"D+P+G", "endpoint_id":endpoint_id,
                                               "evidence_id":row["target_id"], "cutoff_ms":cutoff}))?;
            if fused["fusion"]["state"] == "scored" && fused["flow"]["target"]["evidence_id"] == *flow_evidence {
                assert_eq!(fused["components"].as_object().unwrap().len(), 3);
                assert_eq!(fused["calibration_claim"], "uncalibrated_shadow");
                assert!(fused["fusion"]["threshold"].is_null());
                let pair = prediction(json!({"operation":"fusion_shadow", "profile":"D+G", "endpoint_id":endpoint_id,
                                                   "evidence_id":row["target_id"], "cutoff_ms":cutoff}))?;
                assert_eq!(pair["fusion"]["state"], "scored");
                assert_eq!(&pair["flow"]["target"]["evidence_id"], flow_evidence);
                assert_eq!(pair["components"].as_object().unwrap().len(), 2);
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn counter_is_active(&self) -> bool {
        let counter = self.engine.read_peer_monitoring(&self.endpoint_id, Some(2)).unwrap();
        let value = serde_json::to_value(counter).unwrap();
        value["host_authorized"] == true && value["endpoint_authorized"] == true
            && value["first_interval"].is_object()
    }

}

#[test]
fn packaged_fusion_observation_requires_the_committed_flow() {
    let prediction = |request: Value| -> io::Result<Value> {
        let profile = request["profile"].as_str();
        if profile.is_none() {
            assert_eq!(request["operation"], "counter_shadow");
            return Ok(json!({"records": [{"state":"eligible_shadow", "target_id":"counter"}]}));
        }
        assert_eq!(request["evidence_id"], "counter");
        assert_eq!(request["cutoff_ms"], 700);
        let mut result = json!({
            "fusion": {"state":"scored", "threshold":null}, "calibration_claim":"uncalibrated_shadow",
            "components": {"D": 0.5, "G": 0.5}, "flow": {"target":{"evidence_id":"flow"}},
        });
        if profile == Some("D+P+G") { result["components"]["P"] = json!(0.5); }
        Ok(result)
    };
    assert!(PackagedFlowBroker::scored_fusion(prediction, ENDPOINT, &json!("flow"), 700).unwrap());
    assert!(!PackagedFlowBroker::scored_fusion(prediction, ENDPOINT, &json!("other"), 700).unwrap());
}

impl HostBroker for PackagedFlowBroker {
    fn permission(&self) -> io::Result<Challenge> {
        self.request(json!({"operation":"permission_challenge", "endpoint_id":self.endpoint_id}))
    }

    fn permit(
        &self,
        challenge: &Challenge,
        signature: &str,
        index: u32,
        addresses: &BTreeSet<IpAddr>,
    ) -> io::Result<Receipt> {
        self.request(json!({"operation":"permission_submit", "session_id":challenge.session_id,"signature":signature,
            "interface_index":index,"local_addresses":addresses}))
    }

    fn challenge(&self) -> io::Result<Challenge> {
        self.request(json!({"operation":"challenge", "endpoint_id":self.endpoint_id}))
    }

    fn clock_offer(&self, session_id: &str, stage: ClockStage) -> io::Result<ClockOffered> {
        self.request(json!({"operation":"clock_offer", "session_id":session_id, "stage":stage}))
    }

    fn clock_observe(&self, session_id: &str, proof: &ClockProof) -> io::Result<ClockObserved> {
        let observed: ClockObserved =
            self.request(json!({"operation":"clock_observe", "session_id":session_id, "proof":proof}))?;
        assert!(observed.accepted, "local packaged-clock proof abstained");
        self.clock_observations.set(self.clock_observations.get() + 1);
        Ok(observed)
    }

    fn submit(&self, session_id: &str, signature: &str, window: &str) -> io::Result<Receipt> {
        let payload = json!({"operation":"submit","session_id":session_id,"signature":signature,"window":window});
        let receipt: Receipt = self.request(payload.clone())?;
        if let Some(committed) = &self.committed {
            if let (Ok(document), Ok(now)) = (serde_json::to_value(&receipt), unix_ms()) {
                let evidence_id = document["evidence_id"].clone();
                let _ = committed.try_send((evidence_id, now + 100));
            }
            return Ok(receipt);
        }
        if let Some((prior, original)) = self.saved.borrow().as_ref() {
            assert_eq!(&payload, prior);
            assert_eq!(
                serde_json::to_value(&receipt).unwrap()["evidence_id"],
                serde_json::to_value(original).unwrap()["evidence_id"]
            );
            assert_eq!(serde_json::to_value(&receipt).unwrap()["duplicated"], true);
            std::fs::write(&self.stop, b"stop")?;
            return Ok(receipt);
        }
        assert_eq!(serde_json::to_value(&receipt).unwrap()["duplicated"], false);
        assert!(self.counter_is_active());
        let receipt_document = serde_json::to_value(&receipt)?;
        let selector = json!({"operation":"fusion_shadow", "profile":"G", "endpoint_id":self.endpoint_id,
                              "evidence_id":receipt_document["evidence_id"], "cutoff_ms":unix_ms()? + 50});
        thread::sleep(Duration::from_millis(60));
        let shadow = self.engine.intelligence_post(
            crate::sidecar_protocol::IntelligencePost::PredictionStatus, &serde_json::to_vec(&selector)?,
        ).map_err(io::Error::other)?;
        assert_eq!(shadow["target"]["evidence_id"], receipt_document["evidence_id"], "shadow response {shadow:?}");
        assert_eq!(shadow["target"]["clock_proof_ids"].as_array().unwrap().len(), 2);
        assert_eq!(shadow["eligibility"]["G"]["reason"], "incomplete_window");
        self.saved.replace(Some((payload, receipt)));
        Err(io::ErrorKind::ConnectionReset.into())
    }

    fn retire(&self, grant: &Challenge, reason: StopReason) -> io::Result<()> {
        let retired: Value = self.request(json!({"operation":"retire","endpoint_id":self.endpoint_id,
            "authorization_id":grant.authorization_id,"fingerprint":grant.scope().fingerprint,"reason":reason}))?;
        assert_eq!(retired["retired"], true);
        assert_eq!(retired["authorization_id"], grant.authorization_id);
        self.retired.set(true);
        Ok(())
    }
}

struct TestBroker {
    fingerprint: String,
    verifier: signature::UnparsedPublicKey<Vec<u8>>,
    control: Arc<Control>,
    permits: Cell<u16>,
    issued: RefCell<Option<Challenge>>,
    committed: RefCell<Option<(String, String)>>,
    duplicate: Cell<bool>,
    retired: Cell<bool>,
}

impl HostBroker for TestBroker {
    fn permission(&self) -> io::Result<Challenge> {
        Ok(challenge(
            &self.fingerprint,
            self.permits.get() + 2,
            unix_ms()?,
            false,
        ))
    }

    fn permit(
        &self,
        challenge: &Challenge,
        signature: &str,
        index: u32,
        locals: &BTreeSet<IpAddr>,
    ) -> io::Result<Receipt> {
        assert_eq!(locals, &addresses());
        self.verify(&challenge.permission_transcript(index, locals)?, signature)?;
        self.permits.set(self.permits.get() + 1);
        Ok(self.receipt(challenge, false))
    }

    fn challenge(&self) -> io::Result<Challenge> {
        assert!(self.issued.borrow().is_none());
        let issued = challenge(&self.fingerprint, 13, unix_ms()?, true);
        self.issued.replace(Some(issued.clone()));
        Ok(issued)
    }

    fn clock_offer(&self, _: &str, _: ClockStage) -> io::Result<ClockOffered> {
        panic!("legacy flow transport offered timing");
    }

    fn clock_observe(&self, _: &str, _: &ClockProof) -> io::Result<ClockObserved> {
        panic!("legacy flow transport submitted timing");
    }

    fn submit(&self, session_id: &str, signature: &str, window: &str) -> io::Result<Receipt> {
        let issued = self.issued.borrow();
        let issued = issued.as_ref().unwrap();
        assert_eq!(session_id, issued.session_id);
        let raw = STANDARD.decode(window).unwrap();
        self.verify(&issued.report_transcript(1, &raw)?, signature)?;
        let value: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["session_id"], SOURCE);
        assert_eq!(value["coverage"], "partial");
        assert_eq!(value["gaps"]["source_drops"], true);
        assert_eq!(value["flows"][0]["packets"], "1");
        if let Some(previous) = self
            .committed
            .replace(Some((signature.into(), window.into())))
        {
            assert_eq!(previous, (signature.to_owned(), window.to_owned()));
            self.duplicate.set(true);
            self.control.stop_after_exchange();
            Ok(self.receipt(issued, true))
        } else {
            Err(io::Error::other("fixture lost the committed response"))
        }
    }

    fn retire(&self, grant: &Challenge, _: StopReason) -> io::Result<()> {
        assert_eq!(grant.authorization_id, AUTHORIZATION);
        self.retired.set(true);
        Ok(())
    }
}

impl TestBroker {
    fn verify(&self, transcript: &[u8], sig: &str) -> io::Result<()> {
        let bytes: Vec<_> = sig
            .as_bytes()
            .chunks_exact(2)
            .map(|s| hex::<1>(std::str::from_utf8(s).unwrap()).unwrap()[0])
            .collect();
        self.verifier
            .verify(transcript, &bytes)
            .map_err(|_| invalid())
    }

    fn receipt(&self, challenge: &Challenge, report: bool) -> Receipt {
        let mut receipt = json!({
            "version":1, "runtime_generation":5, "writer_generation":7,
            "authorization_id":AUTHORIZATION, "source_session_id":SOURCE, "endpoint_id":ENDPOINT,
            "session_id":challenge.session_id, "fingerprint":self.fingerprint,
        });
        if report {
            receipt["sequence"] = 1.into();
            receipt["evidence_id"] = "cc".repeat(32).into();
            receipt["duplicated"] = true.into();
        }
        serde_json::from_value(receipt).unwrap()
    }
}
