//! [INPUT]: A frozen sidecar at the current workspace revision, enrolled endpoint key, and bounded synthetic flow windows.
//! [OUTPUT]: Confirms authenticated renewal, proof replay, continued admissions and terminal retirement.
//! [POS]: Exercises the real flow TLS transport and private broker without a physical BPF source.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use crate::endpoint_telemetry::tests::{fixture_renewal_policy, RenewalFixture};

#[test]
#[ignore = "requires a current frozen engine and about 45 seconds of synthetic flow capture"]
fn two_native_processes_renew_synthetic_flows_after_lost_receipt() {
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
    .expect("frozen engine readiness at the current workspace revision");
    let engine = process.ready();
    let key = KeyPair::generate().unwrap();
    let endpoint_id = enroll_fixture(&engine, &key);
    let fingerprint = lowercase_hex(&Sha256::digest(key.subject_public_key_info()));
    let stop = workspace.0.join("stop-renewed-flow");
    let broker = RenewableFlowBroker {
        engine,
        endpoint_id,
        stop: stop.clone(),
        renewal: RenewalFixture::default(),
        prior_payload: RefCell::new(None),
        retired: Cell::new(false),
    };
    let grant: Challenge = broker
        .request(json!({
            "operation":"approve_host", "endpoint_id":broker.endpoint_id, "fingerprint":fingerprint,
        }))
        .unwrap();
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
    let (policy, deadline) = fixture_renewal_policy();
    let descriptor = SessionDescriptor {
        renewal: Some(policy),
        version: FLOW_DESCRIPTOR_VERSION,
        address,
        scope: grant.scope(),
        runtime_generation: grant.runtime_generation,
        writer_generation: grant.writer_generation,
        root_der: STANDARD.encode(identity.root_der()),
        leaf_pin: lowercase_hex(&tls.leaf_spki_sha256()),
        expires_at_ms: deadline,
    };

    let control = Arc::new(Control::new(Phase::AwaitingEndpoint));
    let server = Arc::clone(&control);
    let host_descriptor = descriptor.clone();
    let worker = thread::spawn(move || {
        host(
            listener,
            tls,
            &server,
            &host_descriptor,
            grant,
            &broker,
            || true,
        )
        .unwrap();
        broker.renewal.assert_complete();
        assert!(broker.retired.get());
        assert!(
            broker.permission().is_err(),
            "stop must retire the flow grant"
        );
    });
    launch_packaged_flow_child(&descriptor, &key, &stop, &control, true);
    worker.join().unwrap();
    assert!(process.is_running());
}

struct RenewableFlowBroker {
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
    stop: PathBuf,
    renewal: RenewalFixture,
    prior_payload: RefCell<Option<Value>>,
    retired: Cell<bool>,
}

impl RenewableFlowBroker {
    fn request<T: DeserializeOwned>(&self, body: Value) -> io::Result<T> {
        let bytes = self
            .engine
            .peer_telemetry(EndpointPeerPost::PeerFlow, &serde_json::to_vec(&body)?)
            .map_err(io::Error::other)?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }
}

impl HostBroker for RenewableFlowBroker {
    fn permission(&self) -> io::Result<Challenge> {
        self.request(json!({"operation":"permission_challenge","endpoint_id":self.endpoint_id}))
    }

    fn permit(
        &self,
        challenge: &Challenge,
        signature: &str,
        index: u32,
        addresses: &BTreeSet<IpAddr>,
    ) -> io::Result<Receipt> {
        self.request(json!({"operation":"permission_submit","session_id":challenge.session_id,
                            "signature":signature,"interface_index":index,"local_addresses":addresses}))
    }

    fn challenge(&self) -> io::Result<Challenge> {
        panic!("renewable transport must present a flow lease");
    }

    fn submit(&self, _: &str, _: &str, _: &str) -> io::Result<Receipt> {
        panic!("renewable transport must submit flow metadata with a lease");
    }

    fn leased_challenge(&self, lease_id: Option<&str>) -> io::Result<Challenge> {
        self.request(
            json!({"operation":"challenge","endpoint_id":self.endpoint_id,
                            "lease_id":lease_id.expect("active flow lease")}),
        )
    }

    fn clock_offer(&self, session_id: &str, stage: ClockStage) -> io::Result<ClockOffered> {
        self.request(json!({"operation":"clock_offer","session_id":session_id,"stage":stage}))
    }

    fn clock_observe(&self, session_id: &str, proof: &ClockProof) -> io::Result<ClockObserved> {
        self.request(json!({"operation":"clock_observe","session_id":session_id,"proof":proof}))
    }

    fn leased_submit(
        &self,
        session_id: &str,
        signature: &str,
        window: &str,
        lease_id: Option<&str>,
    ) -> io::Result<Receipt> {
        let lease = lease_id.expect("active flow lease");
        let payload = json!({"operation":"submit","session_id":session_id,
                             "signature":signature,"window":window,"lease_id":lease});
        let receipt: Receipt = self.request(payload.clone())?;
        let stored = serde_json::to_value(&receipt)?;
        let sequence = stored["sequence"].as_u64().unwrap();
        let evidence_id = stored["evidence_id"].as_str().unwrap();
        if self.renewal.admitted(
            sequence,
            evidence_id.to_owned(),
            stored["duplicated"].as_bool().unwrap(),
            lease,
        ) {
            let history: Value = self.request(json!({"operation":"history","endpoint_id":self.endpoint_id,"limit":2,"before":null}))?;
            let rows = history["records"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["evidence_id"], evidence_id);
            assert_ne!(rows[0]["evidence_id"], rows[1]["evidence_id"]);
            std::fs::write(&self.stop, b"stop")?;
        } else {
            self.prior_payload.replace(Some(payload));
        }
        Ok(receipt)
    }

    fn renewal_offer(&self, request: &RenewalRequest) -> io::Result<RenewalOffer> {
        let mut payload = serde_json::to_value(request)?;
        payload["operation"] = json!("renewal_offer");
        self.request(payload)
    }

    fn renewal_commit(&self, proof: &RenewalProof) -> io::Result<RenewalReceipt> {
        let receipt: RenewalReceipt = self.request(json!({
            "operation":"renewal_commit","offer_id":proof.offer_id,"signature":proof.signature,
        }))?;
        for stale in [None, receipt.prior_lease_id.as_deref()] {
            let mut payload = json!({"operation":"challenge","endpoint_id":self.endpoint_id});
            if let Some(lease) = stale {
                payload["lease_id"] = json!(lease);
            }
            let rejected: io::Result<Challenge> = self.request(payload);
            assert!(
                rejected.is_err(),
                "broker issued a flow challenge outside the current lease"
            );
        }
        if receipt.prior_lease_id.is_some() {
            let payload = self
                .prior_payload
                .borrow()
                .clone()
                .expect("old signed observation");
            let rejected: io::Result<Receipt> = self.request(payload);
            assert!(
                rejected.is_err(),
                "broker accepted an observation from a retired flow lease"
            );
        }
        self.renewal.reply_after_commit(proof, receipt)
    }

    fn retire(&self, grant: &Challenge, reason: StopReason) -> io::Result<()> {
        let receipt: Value = self.request(json!({"operation":"retire","endpoint_id":self.endpoint_id,
            "authorization_id":grant.authorization_id,"fingerprint":grant.scope().fingerprint,"reason":reason}))?;
        assert_eq!(receipt["retired"], true);
        assert_eq!(receipt["authorization_id"], grant.authorization_id);
        self.retired.set(true);
        Ok(())
    }
}
