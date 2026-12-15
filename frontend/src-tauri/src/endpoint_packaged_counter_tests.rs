//! [INPUT]: Uses the frozen sidecar, disposable workspaces, and measured native counter transport fixtures.
//! [OUTPUT]: Exercises broker consent, counters and exact retries, and observes prospective scores independently of the receipt path.
//! [POS]: Shares native counter verification with the packaged concurrent flow fixture.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use std::{os::unix::fs::DirBuilderExt, sync::mpsc::{self, Receiver, RecvTimeoutError, Sender}};

#[test]
#[ignore = "requires a fresh packaged engine in DRISHTINET_TEST_PACKAGED_ENGINE"]
fn two_native_processes_commit_measured_counters_through_packaged_engine() {
    packaged_counter_roundtrip(false);
}

#[test]
#[ignore = "requires a fresh packaged engine in DRISHTINET_TEST_PACKAGED_ENGINE"]
fn two_native_processes_commit_prospective_shadow_through_packaged_engine() {
    packaged_counter_roundtrip(true);
}

fn packaged_counter_roundtrip(timed: bool) {
    let executable = PathBuf::from(std::env::var_os("DRISHTINET_TEST_PACKAGED_ENGINE").unwrap())
        .canonicalize()
        .unwrap();
    let workspace = DisposableWorkspace::create();
    let generation = 5;
    let mut process = RunningSidecar::start(
        &executable,
        &workspace.0,
        false,
        generation,
        &AtomicBool::new(false),
        &Mutex::new(()),
        None,
    )
    .expect("fresh packaged engine startup and schema readiness");
    let engine = process.ready();
    let endpoint_key = KeyPair::generate().unwrap();
    let endpoint_id = enroll_fixture(&engine, &endpoint_key);
    packaged_counter_roundtrip_in(engine, endpoint_id, &endpoint_key, timed, None);
    assert!(process.is_running());
}

pub(crate) struct FusionWarmup {
    pub(crate) ready: Sender<()>,
    pub(crate) stop: PathBuf,
}

pub(crate) fn packaged_counter_roundtrip_in(
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
    endpoint_key: &KeyPair,
    timed: bool,
    warmup: Option<FusionWarmup>,
) {
    let fingerprint = lowercase_hex(&Sha256::digest(endpoint_key.subject_public_key_info()));
    engine
        .approve_counter_host(&endpoint_id, &fingerprint)
        .unwrap();
    let stop = warmup.as_ref().map(|warmup| warmup.stop.clone());
    let (boundaries, received) = mpsc::channel();
    let observer_engine = Arc::clone(&engine);
    let observer_endpoint = endpoint_id.clone();
    let broker = PackagedBroker {
        engine,
        endpoint_id,
        committed: RefCell::new(None),
        retried: Cell::new(false),
        boundaries: timed.then_some(boundaries),
        last_boundary: Cell::new(0),
        fusion_warmup: warmup.is_some(),
    };
    let challenge = broker.permission().expect("private endpoint challenge");
    let (listener, identity, mut descriptor) =
        host_fixture(challenge.scope, challenge.runtime_generation, challenge.writer_generation);
    if stop.is_some() {
        descriptor.expires_at_ms += 330_000;
    } else if timed {
        descriptor.expires_at_ms += 15_000;
    }
    let control = Arc::new(Control::new(Phase::AwaitingEndpoint));
    let server_control = Arc::clone(&control);
    let server_descriptor = descriptor.clone();
    thread::scope(|scope| {
        let observer = timed.then(|| scope.spawn(move || {
            observe_counter_shadow(&observer_engine, &observer_endpoint, received, warmup)
        }));
        let server = scope.spawn(move || {
            host(
                listener,
                identity,
                &server_control,
                &server_descriptor,
                &broker,
                || true,
            )
            .expect("packaged broker transport");
            if !timed {
                assert!(broker.retried.get());
            }
            let view = serde_json::to_value(
                broker.engine.read_peer_monitoring(&broker.endpoint_id, Some(2)).unwrap(),
            )
            .unwrap();
            assert_eq!(view["state"], "disconnected");
            assert_eq!(view["host_authorized"], false);
            assert_eq!(view["endpoint_authorized"], false);
            assert!(broker.permission().is_err());
        });
        launch_endpoint(&descriptor, endpoint_key, &control, timed, stop.as_deref());
        server.join().unwrap();
        if let Some(observer) = observer {
            observer.join().unwrap().expect("packaged prospective shadow observer");
        }
    });
}

struct ReferenceBoundary {
    authorization_id: String,
    sequence: u64,
}

const FUSION_REFERENCE_WARMUP: u64 = 120;
const REFERENCE_BATCH: u64 = 4;

fn reference_boundary(sequence: u64, fusion: bool) -> bool {
    sequence == REFERENCE_BATCH
        || (fusion && sequence >= FUSION_REFERENCE_WARMUP && sequence % REFERENCE_BATCH == 0)
}

#[test]
fn fusion_fixture_refreshes_approved_references_after_warmup() {
    assert_eq!(
        (1..=132).filter(|sequence| reference_boundary(*sequence, true)).collect::<Vec<_>>(),
        vec![4, 120, 124, 128, 132],
    );
    assert_eq!(
        (1..=132).filter(|sequence| reference_boundary(*sequence, false)).collect::<Vec<_>>(),
        vec![4],
    );
}

fn observe_counter_shadow(
    engine: &ReadyEngine,
    endpoint_id: &str,
    boundaries: Receiver<ReferenceBoundary>,
    mut warmup: Option<FusionWarmup>,
) -> io::Result<()> {
    let selector = serde_json::to_vec(&json!({"operation": "counter_shadow", "endpoint_id": endpoint_id}))?;
    let mut approved = false;
    let mut pending = false;
    let mut scored = false;
    let mut through_sequence = 0;
    loop {
        match boundaries.recv_timeout(Duration::from_millis(250)) {
            Ok(boundary) => {
                let approval = serde_json::to_vec(&json!({
                    "endpoint_id": endpoint_id, "authorization_id": boundary.authorization_id,
                    "through_sequence": boundary.sequence,
                }))?;
                let reply = engine.peer_telemetry(EndpointPeerPost::ApproveReference, &approval)
                    .map_err(|error| io::Error::other(format!("reference approval: {error}")))?;
                let accepted: Value = serde_json::from_slice(&reply)?;
                let admitted = accepted["admitted"].as_u64().ok_or_else(invalid)?;
                let submitted = boundary.sequence - through_sequence;
                if boundary.sequence <= FUSION_REFERENCE_WARMUP {
                    assert_eq!(admitted, submitted);
                } else {
                    // The broker keeps post-warm-up anomaly candidates out of reference memory.
                    assert!(admitted <= submitted);
                }
                through_sequence = boundary.sequence;
                approved = true;
                if boundary.sequence == FUSION_REFERENCE_WARMUP {
                    let Some(warmup) = warmup.take() else { return Err(io::ErrorKind::InvalidData.into()); };
                    warmup.ready.send(()).map_err(io::Error::other)?;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if approved && !(pending && scored) {
            let shadow = engine.intelligence_post(
                crate::sidecar_protocol::IntelligencePost::PredictionStatus, &selector,
            ).map_err(|error| io::Error::other(format!("counter shadow read: {error}")))?;
            for row in shadow["records"].as_array().ok_or_else(invalid)? {
                if row["state"] == "pending_target" {
                    pending = true;
                }
                if row["state"] == "eligible_shadow" {
                    assert!(row["evaluation"]["score"].as_f64().is_some());
                    scored = true;
                }
            }
        }
    }
    assert!(pending && scored, "prospective observer saw pending={pending}, scored={scored}");
    assert!(warmup.is_none(), "packaged counter reference did not reach 120 approvals");
    Ok(())
}

pub(crate) fn enroll_fixture(engine: &ReadyEngine, endpoint_key: &KeyPair) -> String {
    let generation = engine.generation();
    let public_key = endpoint_key.subject_public_key_info();
    let fingerprint: Fingerprint = Sha256::digest(&public_key).into();
    let key = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        endpoint_key.serialized_der(),
        &SystemRandom::new(),
    )
    .unwrap();
    let mut enrollment = EndpointEnrollment::new(generation);
    let invitation = enrollment.issue(generation).unwrap();
    let pin = [0xe7; 32];
    let challenge = enrollment
        .begin_proof(&invitation, invitation.secret(), pin, &public_key)
        .unwrap();
    let proof = key.sign(&SystemRandom::new(), &challenge).unwrap();
    let claim = enrollment
        .claim_with_proof(
            generation,
            pin,
            invitation.secret(),
            &public_key,
            proof.as_ref(),
        )
        .unwrap();
    let mut endpoint_id = None;
    enrollment
        .decide(
            generation,
            &claim,
            OperatorDecision::Accept { fingerprint },
            |binding| {
                endpoint_id = Some(
                    engine
                        .register_pairing_peer(binding, Instant::now() + CONNECTION_TIMEOUT)?
                        .registry_uuid(),
                );
                Ok(())
            },
        )
        .unwrap();
    endpoint_id.unwrap()
}

pub(crate) struct DisposableWorkspace(pub(crate) PathBuf);

impl DisposableWorkspace {
    pub(crate) fn create() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("drishti-native-fixture-{}", lowercase_hex(&random)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        Self(root)
    }
}

impl Drop for DisposableWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct PackagedBroker {
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
    committed: RefCell<Option<(String, CounterReceipt)>>,
    retried: Cell<bool>,
    boundaries: Option<Sender<ReferenceBoundary>>,
    last_boundary: Cell<u64>,
    fusion_warmup: bool,
}

impl PackagedBroker {
    fn request<T: DeserializeOwned>(&self, path: EndpointPeerPost, body: Value) -> io::Result<T> {
        let operation = body["operation"].as_str().unwrap_or("read");
        let bytes = self
            .engine
            .peer_telemetry(path, &serde_json::to_vec(&body).unwrap())
            .map_err(|error| {
                eprintln!("packaged counter broker {operation} failed: {error}");
                io::Error::other(error)
            })?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }
}

impl HostBroker for PackagedBroker {
    fn permission(&self) -> io::Result<PermissionChallenge> {
        self.request(
            EndpointPeerPost::PeerPermission,
            json!({
                "operation": "challenge", "endpoint_id": self.endpoint_id,
            }),
        )
    }

    fn grant(&self, challenge: &PermissionChallenge, proof: &str) -> io::Result<PermissionReceipt> {
        self.request(
            EndpointPeerPost::PeerPermission,
            json!({
                "operation": "submit", "session_id": challenge.session_id, "signature": proof,
            }),
        )
    }

    fn challenge(&self, _: &PermissionReceipt) -> io::Result<CounterChallenge> {
        self.request(
            EndpointPeerPost::PeerCounters,
            json!({
                "operation": "clock_challenge", "endpoint_id": self.endpoint_id,
            }),
        )
    }

    fn counter(
        &self,
        session_id: &str,
        frame: &str,
        grant: &PermissionReceipt,
        clock: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt> {
        let measured: Value = serde_json::from_slice(&STANDARD.decode(frame).unwrap()).unwrap();
        assert!(measured["rx_bytes"].as_u64().unwrap() > 0);
        assert!(measured["tx_bytes"].as_u64().unwrap() > 0);
        let mut payload = json!({"operation": "submit", "session_id": session_id, "frame": frame});
        if let Some(proof) = clock {
            payload["clock"] = json!(proof);
        }
        let receipt: CounterReceipt = self.request(EndpointPeerPost::PeerCounters, payload)?;
        if let Some(boundaries) = &self.boundaries {
            assert!(clock.is_some());
            let sequence = receipt.sequence;
            if reference_boundary(sequence, self.fusion_warmup) && sequence > self.last_boundary.get() {
                self.last_boundary.set(sequence);
                let _ = boundaries.send(ReferenceBoundary { authorization_id: grant.authorization_id.clone(), sequence });
            }
            return Ok(receipt);
        }
        let peer = self
            .engine
            .read_peer_monitoring(&self.endpoint_id, Some(2))
            .map_err(io::Error::other)?;
        let peer = serde_json::to_value(peer).unwrap();
        assert_eq!(peer["first_interval"]["evidence_id"], receipt.evidence_id);
        assert_eq!(peer["authorization_id"], grant.authorization_id);
        let mut committed = self.committed.borrow_mut();
        if let Some((prior, prior_receipt)) = committed.as_ref() {
            assert!(receipt.duplicated);
            assert_eq!(frame, prior);
            assert_eq!(receipt.evidence_id, prior_receipt.evidence_id);
            assert_eq!(receipt.sequence, prior_receipt.sequence);
            self.retried.set(true);
            return Ok(receipt);
        }
        assert!(!receipt.duplicated);
        *committed = Some((frame.to_owned(), receipt));
        Err(io::ErrorKind::ConnectionReset.into())
    }

    fn retire(&self, grant: &PermissionReceipt, reason: StopReason) -> io::Result<()> {
        let receipt: Value = self.request(EndpointPeerPost::PeerPermission, json!({
            "operation": "retire", "endpoint_id": self.endpoint_id, "authorization_id": grant.authorization_id,
            "fingerprint": grant.fingerprint, "reason": reason,
        }))?;
        assert_eq!(receipt["retired"], true);
        assert_eq!(receipt["authorization_id"], grant.authorization_id);
        Ok(())
    }
}
