//! [INPUT]: Uses the current primary workspace, native consent and file grants, and the committed enrollment's pinned identities.
//! [OUTPUT]: Exposes native counter controls, explicit deferred D consent, and bounded reconnect on backpressure.
//! [POS]: Routes native telemetry commands to bounded per-enrollment and per-source workers. Keeps consent outside the renderer.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr, TcpListener},
    sync::Arc,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tauri::{async_runtime, Manager, State, WebviewWindow};

use crate::{
    desktop_features::NativeFileActions,
    desktop_pairing::{current_engine, is_current, monitoring_identity, scope_available},
    endpoint_counter_deferred_wire::{EvidenceAck, ReceiptRead, ReceiptSelector},
    endpoint_counter_wire::{lowercase_hex, uuid_bytes, ENDPOINT_COUNTER_TRANSCRIPT_BYTES},
    endpoint_pairing_consent::confirm,
    endpoint_pairing_identity::{self, PairingIdentityScope},
    endpoint_pairing_peer_key::PairingPeerKey,
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
    endpoint_telemetry::{
        self, approve_renewal, describe_renewal,
        renewal::{RenewalOffer, RenewalProof, RenewalReceipt, RenewalRequest, COUNTER_DESCRIPTOR_VERSION},
        CounterProtocol, EndpointSource, HostBroker, Phase, SessionDescriptor, DEFERRED_COUNTER_DESCRIPTOR_VERSION,
    },
    endpoint_telemetry_wire::{
        invalid, CounterChallenge, CounterClockProof, CounterReceipt, PermissionChallenge, PermissionReceipt,
        StopReason, CLOCK_TRANSCRIPT_BYTES, PERMISSION_TRANSCRIPT_BYTES,
    },
    live_flow_source::pairing_interface_addresses,
    monitor_source::{self, SourceError},
    native_files::{pick_peer_session_destination, pick_peer_session_source, write_report_atomic, PeerSessionFile},
    runtime_status::EngineStatus,
    sidecar_protocol::{EndpointPeerPost, COUNTER_BACKPRESSURE},
    sidecar_supervisor::ReadyEngine,
};

const SESSION_LIFETIME_MS: u64 = 30 * 60 * 1_000;
const DEFERRED_CONSENT: &str = "\nSave counter evidence first and run local detection separately. This session expires and requires fresh consent.";
#[path = "desktop_endpoint_workers.rs"]
mod workers;
pub(crate) use workers::{EndpointTelemetry, PeerMode, PeerRole, WorkerScope};
use workers::WorkerSelection;

pub(crate) fn retire(window: &WebviewWindow) {
    window.state::<EndpointTelemetry>().retire_all();
}

pub(crate) fn retire_publisher(window: &WebviewWindow, generation: u64) {
    window.state::<EndpointTelemetry>().retire_publisher(generation);
}

pub(crate) fn retire_host(window: &WebviewWindow, generation: u64, endpoint: &str, credential: &str) {
    window.state::<EndpointTelemetry>().retire_host(generation, endpoint, credential);
}

#[tauri::command]
pub(crate) fn endpoint_telemetry_status(
    window: WebviewWindow,
    generation: u64,
    mode: PeerMode,
    role: Option<PeerRole>,
    endpoint_id: Option<String>,
    credential_revision: Option<String>,
) -> Result<Phase, &'static str> {
    let engine = current_engine(&window, generation)?;
    let selection = WorkerSelection::from_command(role, endpoint_id.as_deref(), credential_revision.as_deref())?;
    window.state::<EngineStatus>().while_current(&engine, || {
        window.state::<EndpointTelemetry>().status(generation, mode, selection)
    }).ok_or("peer_session_stale")?
}

#[tauri::command]
pub(crate) async fn endpoint_telemetry_stop(
    window: WebviewWindow,
    generation: u64,
    mode: PeerMode,
    role: Option<PeerRole>,
    endpoint_id: Option<String>,
    credential_revision: Option<String>,
    actions: State<'_, NativeFileActions>,
) -> Result<(), &'static str> {
    current_engine(&window, generation)?;
    let _legacy_operation = if role.is_none() && endpoint_id.is_none() && credential_revision.is_none() {
        Some(actions.0.try_lock().map_err(|_| "counter_dialog_busy")?)
    } else {
        None
    };
    async_runtime::spawn_blocking(move || {
        let selection = WorkerSelection::from_command(role, endpoint_id.as_deref(), credential_revision.as_deref())?;
        window.state::<EndpointTelemetry>().stop(generation, mode, selection)
    })
    .await
    .map_err(|_| "peer_session_unavailable")?
}

#[tauri::command]
pub(crate) async fn endpoint_telemetry_listen(
    window: WebviewWindow,
    generation: u64,
    endpoint_id: String,
    credential_revision: Option<String>,
    interface_id: String,
    address: IpAddr,
    renew: Option<bool>,
    deferred_d: Option<bool>,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    let engine = current_engine(&window, generation)?;
    let deferred_d = deferred_d.unwrap_or(false);
    if deferred_d && renew == Some(true) {
        return Err("counter_deferred_renewal_unavailable");
    }
    let _dialog = actions.0.try_lock().map_err(|_| "counter_dialog_busy")?;
    if !scope_available(&interface_id, address) || uuid_bytes(&endpoint_id).is_none() {
        return Err("counter_scope_unavailable");
    }
    window.state::<EndpointTelemetry>().check_host(generation, PeerMode::Counters, &endpoint_id)?;
    let broker = Broker {
        window: window.clone(),
        engine: Arc::clone(&engine),
        endpoint_id,
    };
    let check = broker.clone();
    let ready = async_runtime::spawn_blocking(move || check.permission())
        .await
        .map_err(|_| "counter_host_approval_required")?
        .map_err(|_| "counter_host_approval_required")?;
    if ready.authorization_id.is_some()
        || ready.runtime_generation != generation
        || ready.transcript().is_none()
    {
        return Err("counter_host_approval_required");
    }
    if credential_revision.as_ref().is_some_and(|expected| expected != &ready.scope.fingerprint) {
        return Err("peer_session_stale");
    }
    let approved_policy = approve_renewal(renew.unwrap_or(false)).map_err(|_| "counter_clock_unavailable")?;
    let consent = describe_renewal(approved_policy.as_ref().map(|(_, deadline)| *deadline))
        .map_err(|_| "counter_clock_unavailable")?;
    let mode_consent = if deferred_d { DEFERRED_CONSENT } else { "" };
    let approved = confirm(&window, "Listen for one enrolled endpoint?", format!(
        "Listen on {interface_id} at {address}. Receive aggregate interface counter metadata and retain it for 30 days under this workspace’s counter retention policy, after the endpoint operator also consents.

Endpoint {}
Key fingerprint {}

{consent}{mode_consent}",
        ready.scope.endpoint_id, ready.scope.fingerprint,
    ), "Open Counter Listener").await.map_err(|_| "counter_dialog_unavailable")?;
    if !approved {
        return Ok(false);
    }
    let Some(destination) = pick_peer_session_destination(&window, PeerSessionFile::Counter)
        .await
        .map_err(|_| "counter_descriptor_unavailable")?
    else {
        return Ok(false);
    };
    let setup = broker.clone();
    let (listener, tls, descriptor) = async_runtime::spawn_blocking(move || {
        let challenge = setup
            .permission()
            .map_err(|_| "counter_host_approval_required")?;
        if challenge.scope != ready.scope
            || challenge.runtime_generation != ready.runtime_generation
            || challenge.writer_generation != ready.writer_generation
            || challenge.authorization_id.is_some()
        {
            return Err("counter_session_stale");
        }
        let scope = PairingIdentityScope::new(&ready.scope.installation_id, address)
            .map_err(|_| "counter_host_identity_unavailable")?;
        let identity = endpoint_pairing_identity::lookup(&scope)
            .map_err(|_| "counter_host_identity_unavailable")?;
        let protocol = if deferred_d {
            CounterProtocol::Deferred
        } else if approved_policy.is_some() {
            CounterProtocol::Renewable
        } else {
            CounterProtocol::Atomic
        };
        let tls = EndpointPairingTlsServer::for_protocol(
            &[identity.leaf_der()],
            identity.leaf_pkcs8(),
            protocol.alpn(),
        )
        .map_err(|_| "counter_host_identity_unavailable")?;
        let listener = TcpListener::bind(SocketAddr::new(address, 0))
            .map_err(|_| "counter_listener_unavailable")?;
        let address = listener
            .local_addr()
            .map_err(|_| "counter_listener_unavailable")?;
        let (renewal, expires_at_ms) = match approved_policy {
            Some((policy, deadline)) => (Some(policy), deadline),
            None => (None, endpoint_telemetry::unix_ms().map_err(|_| "counter_clock_unavailable")? + SESSION_LIFETIME_MS),
        };
        let descriptor = SessionDescriptor {
            version: match protocol {
                CounterProtocol::Deferred => DEFERRED_COUNTER_DESCRIPTOR_VERSION,
                CounterProtocol::Renewable => COUNTER_DESCRIPTOR_VERSION,
                CounterProtocol::Atomic => 1,
            },
            renewal,
            address,
            scope: ready.scope,
            runtime_generation: generation,
            writer_generation: ready.writer_generation,
            root_der: STANDARD.encode(identity.root_der()),
            leaf_pin: lowercase_hex(&tls.leaf_spki_sha256()),
            expires_at_ms,
        };
        Ok::<_, &'static str>((listener, tls, descriptor))
    })
    .await
    .map_err(|_| "counter_listener_unavailable")??;
    let document = serde_json::to_vec(&descriptor).map_err(|_| "counter_descriptor_unavailable")?;
    write_report_atomic(destination, document)
        .await
        .map_err(|_| "counter_descriptor_unavailable")?;
    if !is_current(&window, &engine) || !scope_available(&interface_id, address) {
        return Err("counter_session_stale");
    }
    let worker_window = window.clone();
    let worker_engine = Arc::clone(&engine);
    window
        .state::<EngineStatus>()
        .while_current(&engine, || {
            window.state::<EndpointTelemetry>().start(
                PeerMode::Counters,
                PeerRole::Host,
                WorkerScope::new(generation, &descriptor, interface_id.clone()),
                move |control| {
                    endpoint_telemetry::host(listener, tls, control, &descriptor, &broker, || {
                        is_current(&worker_window, &worker_engine)
                            && scope_available(&interface_id, address)
                    })
                },
            )
        })
        .ok_or("counter_session_stale")??;
    Ok(true)
}

#[tauri::command]
pub(crate) async fn endpoint_telemetry_connect(
    window: WebviewWindow,
    generation: u64,
    interface_id: String,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    let engine = current_engine(&window, generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| "counter_dialog_busy")?;
    if window.state::<EndpointTelemetry>().publisher_busy(generation, PeerMode::Counters) {
        return Err("counter_session_busy");
    }
    let Some(descriptor) = pick_peer_session_source(&window, PeerSessionFile::Counter)
        .await
        .map_err(|_| "counter_descriptor_unavailable")?
    else {
        return Ok(false);
    };
    let protocol = descriptor.counter_protocol().ok_or("counter_descriptor_invalid")?;
    let (root, pin) = descriptor.pins().ok_or("counter_descriptor_invalid")?;
    let (anchor, key) = monitoring_identity::read(&window, &engine).await?;
    if !anchor.matches(&descriptor, &root, pin) {
        return Err("counter_descriptor_scope_mismatch");
    }
    let interface = monitor_source::list_interfaces()
        .map_err(|_| "counter_source_unavailable")?
        .into_iter()
        .find(|interface| interface.id == interface_id && !interface.loopback)
        .ok_or("counter_source_unavailable")?;
    let approved_scope = if descriptor.renewal.is_some() {
        Some(read_renewal_scope(&interface_id).map_err(|_| "counter_source_unavailable")?)
    } else {
        None
    };
    let addresses = approved_scope.as_ref().map_or_else(String::new, |(_, addresses)| {
        let addresses = addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        format!("
Reviewed local interface addresses {addresses}
")
    });
    let consent = describe_renewal(descriptor.renewal.as_ref().map(|_| descriptor.expires_at_ms))
        .map_err(|_| "counter_clock_unavailable")?;
    let mode_consent = if protocol == CounterProtocol::Deferred { DEFERRED_CONSENT } else { "" };
    let approved = confirm(&window, "Share this device’s interface counters?", format!(
        "Read packet and byte totals from {}. Send totals to the enrolled host at {} and allow local retention in workspace {}.

Host fingerprint {}
{addresses}
{consent}{mode_consent}

Separate approvals cover packet capture, export and learning.",
        interface.label, descriptor.address, descriptor.scope.workspace_id, descriptor.leaf_pin,
    ), "Share Counter Totals").await.map_err(|_| "counter_dialog_unavailable")?;
    if !approved {
        return Ok(false);
    }
    if !anchor.current(&window, &engine) {
        return Err("counter_session_stale");
    }
    let worker_window = window.clone();
    let worker_engine = Arc::clone(&engine);
    window
        .state::<EngineStatus>()
        .while_current(&engine, || {
            window.state::<EndpointTelemetry>().start(
                PeerMode::Counters,
                PeerRole::Endpoint,
                WorkerScope::new(generation, &descriptor, interface_id.clone()),
                move |control| {
                    let collector = DarwinCollector { interface_id, key, approved_scope };
                    endpoint_telemetry::endpoint(&descriptor, control, &collector, || anchor.current(&worker_window, &worker_engine))
                },
            )
        })
        .ok_or("counter_session_stale")??;
    Ok(true)
}

fn read_renewal_scope(interface_id: &str) -> io::Result<(u32, BTreeSet<IpAddr>)> {
    let (index, _) = interface_id.split_once(':').ok_or_else(invalid)?;
    let addresses = pairing_interface_addresses(interface_id).filter(|value| !value.is_empty()).ok_or_else(invalid)?;
    let index = index.parse().map_err(|_| invalid())?;
    Ok((index, addresses))
}

struct DarwinCollector {
    interface_id: String,
    key: PairingPeerKey,
    approved_scope: Option<(u32, BTreeSet<IpAddr>)>,
}

impl EndpointSource for DarwinCollector {
    fn read(&self) -> Result<[u64; 4], SourceError> {
        if self.approved_scope.is_some() && self.renewal_scope().is_err() {
            return Err(SourceError::Unavailable);
        }
        monitor_source::read_counters(&self.interface_id)
    }

    fn sign_permission(
        &self,
        transcript: &[u8; PERMISSION_TRANSCRIPT_BYTES],
    ) -> io::Result<Vec<u8>> {
        self.key
            .sign_permission(transcript)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    fn sign_counter(
        &self,
        transcript: &[u8; ENDPOINT_COUNTER_TRANSCRIPT_BYTES],
    ) -> io::Result<Vec<u8>> {
        self.key
            .sign_counter(transcript)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    fn sign_clock(&self, transcript: &[u8; CLOCK_TRANSCRIPT_BYTES]) -> io::Result<Vec<u8>> {
        self.key.sign_counter_clock(transcript).map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    fn renewal_scope(&self) -> io::Result<(u32, BTreeSet<IpAddr>)> {
        let current = read_renewal_scope(&self.interface_id)?;
        if self.approved_scope.as_ref() != Some(&current) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(current)
    }

    fn sign_renewal(&self, transcript: &[u8]) -> io::Result<Vec<u8>> {
        self.key.sign_monitoring_renewal(transcript).map_err(|_| io::ErrorKind::PermissionDenied.into())
    }
}

#[derive(Clone)]
struct Broker {
    window: WebviewWindow,
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
}

fn counter_request_error(error: String) -> io::Error {
    match error.as_str() {
        COUNTER_BACKPRESSURE => io::ErrorKind::WouldBlock.into(),
        "sidecar response requires HTTP 200" => io::ErrorKind::PermissionDenied.into(),
        _ => io::Error::other("private counter request was interrupted"),
    }
}

impl Broker {
    fn request_bytes(
        &self,
        operation: EndpointPeerPost,
        value: Value,
    ) -> io::Result<Vec<u8>> {
        let payload = serde_json::to_vec(&value).map_err(|_| invalid())?;
        self.engine.peer_telemetry(operation, &payload).map_err(counter_request_error)
    }

    fn request<T: DeserializeOwned>(&self, operation: EndpointPeerPost, value: Value) -> io::Result<T> {
        let bytes = self.request_bytes(operation, value)?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }

    fn fenced<T: DeserializeOwned>(&self, path: EndpointPeerPost, payload: Value) -> io::Result<T> {
        self.window.state::<EngineStatus>()
            .while_current(&self.engine, || self.request(path, payload))
            .ok_or(io::ErrorKind::PermissionDenied)?
    }
}

#[cfg(test)]
#[test]
fn counter_backpressure_keeps_grant_in_the_transient_reconnect_path() {
    assert_eq!(counter_request_error(COUNTER_BACKPRESSURE.into()).kind(), io::ErrorKind::WouldBlock);
    assert_eq!(counter_request_error("sidecar response requires HTTP 200".into()).kind(),
               io::ErrorKind::PermissionDenied);
}

impl HostBroker for Broker {
    fn permission(&self) -> io::Result<PermissionChallenge> {
        if !is_current(&self.window, &self.engine) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.request(
            EndpointPeerPost::PeerPermission,
            json!({
                "operation": "challenge", "endpoint_id": self.endpoint_id,
            }),
        )
    }

    fn grant(
        &self,
        challenge: &PermissionChallenge,
        signature: &str,
    ) -> io::Result<PermissionReceipt> {
        let payload = json!({
            "operation": "submit", "session_id": challenge.session_id, "signature": signature,
        });
        let status = self.window.state::<EngineStatus>();
        status
            .while_current(&self.engine, || {
                self.request(EndpointPeerPost::PeerPermission, payload.clone())
                    .or_else(|error| {
                        if error.kind() == io::ErrorKind::PermissionDenied {
                            Err(error)
                        } else {
                            self.request(EndpointPeerPost::PeerPermission, payload)
                        }
                    })
            })
            .ok_or(io::ErrorKind::PermissionDenied)?
    }

    fn challenge(&self, grant: &PermissionReceipt) -> io::Result<CounterChallenge> {
        self.leased_challenge(grant, None)
    }

    fn leased_challenge(&self, _: &PermissionReceipt, lease: Option<&str>) -> io::Result<CounterChallenge> {
        let mut payload = json!({"operation":"clock_challenge", "endpoint_id":self.endpoint_id});
        if let Some(lease) = lease { payload["lease_id"] = json!(lease); }
        self.fenced(EndpointPeerPost::PeerCounters, payload)
    }

    fn counter(
        &self, session_id: &str, frame: &str, grant: &PermissionReceipt, clock: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt> {
        self.leased_counter(session_id, frame, grant, clock, None)
    }

    fn leased_counter(
        &self, session_id: &str, frame: &str, _: &PermissionReceipt,
        clock: Option<&CounterClockProof>, lease: Option<&str>,
    ) -> io::Result<CounterReceipt> {
        let mut payload = json!({"operation":"submit", "session_id":session_id, "frame":frame});
        if let Some(proof) = clock { payload["clock"] = json!(proof); }
        if let Some(lease) = lease { payload["lease_id"] = json!(lease); }
        self.fenced(EndpointPeerPost::PeerCounters, payload)
    }

    fn deferred_challenge(&self, _: &PermissionReceipt, consent_expires_at_ms: u64) -> io::Result<CounterChallenge> {
        self.fenced(EndpointPeerPost::DanieDeferredCounters, json!({
            "operation":"clock_challenge", "endpoint_id":self.endpoint_id, "consent_expires_at_ms":consent_expires_at_ms,
        }))
    }

    fn deferred_submit(&self, session_id: &str, frame: &str, clock: Option<&CounterClockProof>) -> io::Result<EvidenceAck> {
        let mut request = json!({"operation":"submit", "session_id":session_id, "frame":frame});
        if let Some(clock) = clock {
            request["clock"] = json!(clock);
        }
        let response = self.window.state::<EngineStatus>()
            .while_current(&self.engine, || self.request_bytes(EndpointPeerPost::DanieDeferredCounters, request))
            .ok_or(io::ErrorKind::PermissionDenied)??;
        EvidenceAck::decode(&response)
    }

    fn deferred_receipt(&self, current_session_id: &str, selector: &ReceiptSelector) -> io::Result<ReceiptRead> {
        if !is_current(&self.window, &self.engine) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let response = self.request_bytes(EndpointPeerPost::DanieDeferredCounters, json!({
            "operation":"receipt", "current_session_id":current_session_id, "selector":selector,
        }));
        if !is_current(&self.window, &self.engine) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        ReceiptRead::decode(&response?)
    }

    fn renewal_offer(&self, request: &RenewalRequest) -> io::Result<RenewalOffer> {
        let mut payload = serde_json::to_value(request).map_err(io::Error::other)?;
        payload["operation"] = json!("renewal_offer");
        self.fenced(EndpointPeerPost::PeerPermission, payload)
    }

    fn renewal_commit(&self, proof: &RenewalProof) -> io::Result<RenewalReceipt> {
        self.fenced(EndpointPeerPost::PeerPermission, json!({
            "operation":"renewal_commit", "offer_id":proof.offer_id, "signature":proof.signature,
        }))
    }

    fn retire(&self, grant: &PermissionReceipt, reason: StopReason) -> io::Result<()> {
        let payload = json!({
            "operation": "retire", "endpoint_id": self.endpoint_id,
            "authorization_id": grant.authorization_id, "fingerprint": grant.fingerprint, "reason": reason,
        });
        let receipt: Value = self
            .request(EndpointPeerPost::PeerPermission, payload.clone())
            .or_else(|_| self.request(EndpointPeerPost::PeerPermission, payload))?;
        if receipt
            != json!({
                "version": 1, "runtime_generation": self.engine.generation(), "endpoint_id": self.endpoint_id,
                "authorization_id": grant.authorization_id, "retired": true,
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
}
