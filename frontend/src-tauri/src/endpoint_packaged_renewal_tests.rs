//! [INPUT]: A frozen broker at the current workspace revision, pinned TLS and disposable enrolled endpoints.
//! [OUTPUT]: Verifies old-lease rejection, exact acknowledgment replay and continued evidence collection.
//! [POS]: Shares renewal assertions across the measured loopback counter and synthetic flow fixtures.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::BTreeMap;

use super::*;
use crate::endpoint_telemetry::renewal::{
    RenewalOffer, RenewalPolicy, RenewalProof, RenewalReceipt, RenewalRequest,
    COUNTER_DESCRIPTOR_VERSION,
};

const RENEWAL_DEADLINE_MS: u64 = 90_000;

pub(crate) fn fixture_renewal_policy() -> (RenewalPolicy, u64) {
    (
        RenewalPolicy {
            approval_id: "65ba1472-8ce9-42b6-9faf-69d108c320e1".into(),
            lease_ms: 60_000,
        },
        unix_ms().unwrap() + RENEWAL_DEADLINE_MS,
    )
}

#[derive(Default)]
pub(crate) struct RenewalFixture {
    lost_response: RefCell<Option<(RenewalProof, RenewalReceipt)>>,
    replayed: Cell<bool>,
    first_lease: RefCell<Option<String>>,
    evidence: RefCell<BTreeMap<u64, (String, String)>>,
}

impl RenewalFixture {
    pub(crate) fn reply_after_commit(
        &self,
        proof: &RenewalProof,
        receipt: RenewalReceipt,
    ) -> io::Result<RenewalReceipt> {
        let mut lost = self.lost_response.borrow_mut();
        if receipt.renewal_generation == 0 {
            assert!(receipt.prior_lease_id.is_none());
            assert!(self
                .first_lease
                .replace(Some(receipt.lease_id.clone()))
                .is_none());
        } else {
            assert_eq!(receipt.renewal_generation, 1);
            assert_eq!(
                self.first_lease.borrow().as_ref(),
                receipt.prior_lease_id.as_ref()
            );
            assert_ne!(Some(&receipt.lease_id), receipt.prior_lease_id.as_ref());
            if let Some((original_proof, original_receipt)) = lost.as_ref() {
                assert_eq!(
                    proof, original_proof,
                    "the endpoint must replay the exact signed proof"
                );
                assert_eq!(
                    &receipt, original_receipt,
                    "an uncertain commit must return the original receipt"
                );
                assert!(!self.replayed.replace(true));
            } else {
                *lost = Some((proof.clone(), receipt));
                return Err(io::ErrorKind::ConnectionReset.into());
            }
        }
        Ok(receipt)
    }

    pub(crate) fn admitted(
        &self,
        sequence: u64,
        evidence: String,
        duplicated: bool,
        lease: &str,
    ) -> bool {
        assert!(
            !duplicated,
            "renewal must not insert or replay duplicate evidence"
        );
        let mut observed = self.evidence.borrow_mut();
        assert_eq!(sequence, observed.len() as u64 + 1);
        assert!(!observed.values().any(|(_, id)| *id == evidence));
        assert!(observed
            .insert(sequence, (lease.to_owned(), evidence))
            .is_none());
        if self
            .first_lease
            .borrow()
            .as_ref()
            .is_some_and(|first| first == lease)
        {
            return false;
        }
        assert!(self.replayed.get());
        assert_eq!(
            self.lost_response.borrow().as_ref().unwrap().1.lease_id,
            lease
        );
        true
    }

    pub(crate) fn assert_complete(&self) {
        let evidence = self.evidence.borrow();
        let first = self.first_lease.borrow();
        let original = first.as_ref().expect("initial signed lease");
        let lost = self.lost_response.borrow();
        let replacement = &lost.as_ref().expect("durably committed renewal").1.lease_id;
        assert!(
            self.replayed.get(),
            "endpoint reconnected and recovered the lost acknowledgment"
        );
        assert!(evidence.values().any(|(lease, _)| lease == original));
        assert!(evidence.values().any(|(lease, _)| lease == replacement));
    }
}

#[test]
#[ignore = "requires a current frozen engine and about 35 seconds of measured loopback counters"]
fn two_native_processes_renew_measured_counters_after_lost_receipt() {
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
    let endpoint_key = KeyPair::generate().unwrap();
    let endpoint_id = enroll_fixture(&engine, &endpoint_key);
    let fingerprint = lowercase_hex(&Sha256::digest(endpoint_key.subject_public_key_info()));
    engine
        .approve_counter_host(&endpoint_id, &fingerprint)
        .unwrap();

    let stop = workspace.0.join("stop-renewed-counter");
    let broker = RenewableCounterBroker {
        engine,
        endpoint_id,
        stop: stop.clone(),
        renewal: RenewalFixture::default(),
        prior_payload: RefCell::new(None),
    };
    let permission = broker.permission().unwrap();
    let (listener, identity, mut descriptor) = host_fixture(
        permission.scope,
        permission.runtime_generation,
        permission.writer_generation,
    );
    let (policy, deadline) = fixture_renewal_policy();
    descriptor.version = COUNTER_DESCRIPTOR_VERSION;
    descriptor.renewal = Some(policy);
    descriptor.expires_at_ms = deadline;

    let control = Arc::new(Control::new(Phase::AwaitingEndpoint));
    let server = Arc::clone(&control);
    let host_descriptor = descriptor.clone();
    let worker = thread::spawn(move || {
        host(
            listener,
            identity,
            &server,
            &host_descriptor,
            &broker,
            || true,
        )
        .unwrap();
        broker.renewal.assert_complete();
        assert!(
            broker.permission().is_err(),
            "stop must retire the counter grant"
        );
    });
    launch_endpoint(&descriptor, &endpoint_key, &control, true, Some(&stop));
    worker.join().unwrap();
    assert!(process.is_running());
}

struct RenewableCounterBroker {
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
    stop: PathBuf,
    renewal: RenewalFixture,
    prior_payload: RefCell<Option<Value>>,
}

impl RenewableCounterBroker {
    fn request<T: DeserializeOwned>(&self, path: EndpointPeerPost, body: Value) -> io::Result<T> {
        let bytes = self
            .engine
            .peer_telemetry(path, &serde_json::to_vec(&body)?)
            .map_err(io::Error::other)?;
        serde_json::from_slice(&bytes).map_err(io::Error::other)
    }
}

impl HostBroker for RenewableCounterBroker {
    fn permission(&self) -> io::Result<PermissionChallenge> {
        self.request(
            EndpointPeerPost::PeerPermission,
            json!({"operation":"challenge","endpoint_id":self.endpoint_id}),
        )
    }

    fn grant(
        &self,
        challenge: &PermissionChallenge,
        signature: &str,
    ) -> io::Result<PermissionReceipt> {
        self.request(
            EndpointPeerPost::PeerPermission,
            json!({"operation":"submit","session_id":challenge.session_id,"signature":signature}),
        )
    }

    fn challenge(&self, _: &PermissionReceipt) -> io::Result<CounterChallenge> {
        panic!("renewable transport must present a counter lease");
    }

    fn counter(
        &self,
        _: &str,
        _: &str,
        _: &PermissionReceipt,
        _: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt> {
        panic!("renewable transport must submit counters with a lease");
    }

    fn leased_challenge(
        &self,
        _: &PermissionReceipt,
        lease_id: Option<&str>,
    ) -> io::Result<CounterChallenge> {
        let lease = lease_id.expect("active counter lease");
        self.request(
            EndpointPeerPost::PeerCounters,
            json!({"operation":"clock_challenge","endpoint_id":self.endpoint_id,"lease_id":lease}),
        )
    }

    fn leased_counter(
        &self,
        session_id: &str,
        frame: &str,
        _: &PermissionReceipt,
        clock: Option<&CounterClockProof>,
        lease_id: Option<&str>,
    ) -> io::Result<CounterReceipt> {
        let lease = lease_id.expect("active counter lease");
        let measured: Value = serde_json::from_slice(&STANDARD.decode(frame).unwrap())?;
        assert!(measured["rx_bytes"].as_u64().unwrap() > 0);
        assert!(measured["tx_bytes"].as_u64().unwrap() > 0);
        let payload = json!({
            "operation":"submit","session_id":session_id,"frame":frame,"clock":clock,"lease_id":lease,
        });
        let receipt: CounterReceipt =
            self.request(EndpointPeerPost::PeerCounters, payload.clone())?;
        if self.renewal.admitted(
            receipt.sequence,
            receipt.evidence_id.clone(),
            receipt.duplicated,
            lease,
        ) {
            std::fs::write(&self.stop, b"stop")?;
        } else {
            self.prior_payload.replace(Some(payload));
        }
        Ok(receipt)
    }

    fn renewal_offer(&self, request: &RenewalRequest) -> io::Result<RenewalOffer> {
        let mut payload = serde_json::to_value(request)?;
        payload["operation"] = json!("renewal_offer");
        self.request(EndpointPeerPost::PeerPermission, payload)
    }

    fn renewal_commit(&self, proof: &RenewalProof) -> io::Result<RenewalReceipt> {
        let receipt: RenewalReceipt = self.request(
            EndpointPeerPost::PeerPermission,
            json!({
                "operation":"renewal_commit","offer_id":proof.offer_id,"signature":proof.signature,
            }),
        )?;
        for stale in [None, receipt.prior_lease_id.as_deref()] {
            let mut payload = json!({"operation":"clock_challenge","endpoint_id":self.endpoint_id});
            if let Some(lease) = stale {
                payload["lease_id"] = json!(lease);
            }
            let rejected: io::Result<CounterChallenge> =
                self.request(EndpointPeerPost::PeerCounters, payload);
            assert!(
                rejected.is_err(),
                "broker issued a counter challenge outside the current lease"
            );
        }
        if receipt.prior_lease_id.is_some() {
            let payload = self
                .prior_payload
                .borrow()
                .clone()
                .expect("old signed observation");
            let rejected: io::Result<CounterReceipt> =
                self.request(EndpointPeerPost::PeerCounters, payload);
            assert!(
                rejected.is_err(),
                "broker accepted an observation from a retired counter lease"
            );
        }
        self.renewal.reply_after_commit(proof, receipt)
    }

    fn retire(&self, grant: &PermissionReceipt, reason: StopReason) -> io::Result<()> {
        let receipt: Value = self.request(EndpointPeerPost::PeerPermission, json!({
            "operation":"retire","endpoint_id":self.endpoint_id,"authorization_id":grant.authorization_id,
            "fingerprint":grant.fingerprint,"reason":reason,
        }))?;
        assert_eq!(receipt["retired"], true);
        assert_eq!(receipt["authorization_id"], grant.authorization_id);
        Ok(())
    }
}
