//! [INPUT]: Uses a ready primary workspace, current enrollment and native flow capture and retention decisions.
//! [OUTPUT]: Exposes macOS commands to host or join one grant-bound packet-flow session.
//! [POS]: Binds each flow worker to the native review, selected credential and exact interface.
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
    desktop_endpoint_telemetry::{EndpointTelemetry, PeerMode, PeerRole, WorkerScope},
    desktop_features::NativeFileActions,
    desktop_pairing::{current_engine, installation_id, is_current, monitoring_identity, scope_available},
    endpoint_counter_wire::{lowercase_hex, uuid_bytes},
    endpoint_flow::{self, HostBroker, DESCRIPTOR_VERSION},
    endpoint_flow_capture::NativeFlowEndpoint,
    endpoint_flow_wire::{Challenge, ClockObserved, ClockOffered, ClockProof, ClockStage, Receipt},
    endpoint_pairing_consent::confirm,
    endpoint_pairing_identity::{self, PairingIdentityScope},
    endpoint_pairing_tls_client::FLOW_ALPN,
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
    endpoint_telemetry::{
        approve_renewal, describe_renewal, unix_ms, SessionDescriptor,
        renewal::{RenewalOffer, RenewalProof, RenewalReceipt, RenewalRequest, FLOW_DESCRIPTOR_VERSION},
    },
    endpoint_telemetry_wire::{invalid, StopReason},
    live_flow_source::LiveFlowInterface,
    live_flow_window::LiveFlowScope,
    monitor_state::MonitorState,
    native_files::{
        pick_peer_session_destination, pick_peer_session_source, write_report_atomic,
        PeerSessionFile,
    },
    runtime_status::EngineStatus,
    sidecar_protocol::EndpointPeerPost,
    sidecar_supervisor::ReadyEngine,
};

const SESSION_LIFETIME_MS: u64 = 30 * 60 * 1_000;

#[tauri::command]
pub(crate) async fn endpoint_flow_listen(
    window: WebviewWindow,
    generation: u64,
    endpoint_id: String,
    credential_revision: Option<String>,
    interface_id: String,
    address: IpAddr,
    renew: Option<bool>,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    let engine = current_engine(&window, generation)?;
    let _action = actions.0.try_lock().map_err(|_| "flow_dialog_busy")?;
    if uuid_bytes(&endpoint_id).is_none() || !scope_available(&interface_id, address) {
        return Err("flow_scope_unavailable");
    }
    window.state::<EndpointTelemetry>().check_host(generation, PeerMode::Flows, &endpoint_id)?;
    let lookup_engine = Arc::clone(&engine);
    let lookup_id = endpoint_id.clone();
    let fingerprint = async_runtime::spawn_blocking(move || {
        lookup_engine
            .list_pairing_peers()
            .ok()?
            .into_iter()
            .find(|peer| peer.endpoint_id == lookup_id && peer.revoked_at_ms.is_none())
            .map(|peer| peer.fingerprint)
    })
    .await
    .map_err(|_| "flow_peer_unavailable")?
    .ok_or("flow_peer_unavailable")?;
    if credential_revision.as_ref().is_some_and(|expected| expected != &fingerprint) {
        return Err("peer_session_stale");
    }
    let approved_policy = approve_renewal(renew.unwrap_or(false)).map_err(|_| "flow_clock_unavailable")?;
    let consent = describe_renewal(approved_policy.as_ref().map(|(_, deadline)| *deadline))
        .map_err(|_| "flow_clock_unavailable")?;
    let approved = confirm(
        &window,
        "Receive and retain packet-flow metadata?",
        format!(
            "Listen on {interface_id} at {address}. Retain scoped TCP and UDP address and port pairs, observation times, and packet and byte totals for 30 days in this workspace.\n\nEndpoint {endpoint_id}\nKey fingerprint {fingerprint}\n\nThe endpoint operator must separately approve metadata capture and retention.\n\n{consent}"
        ),
        "Receive and Retain Flows",
    ).await.map_err(|_| "flow_dialog_unavailable")?;
    if !approved {
        return Ok(false);
    }
    let Some(destination) = pick_peer_session_destination(&window, PeerSessionFile::Flow)
        .await
        .map_err(|_| "flow_descriptor_unavailable")?
    else {
        return Ok(false);
    };

    let broker = FlowBroker {
        window: window.clone(),
        engine: Arc::clone(&engine),
        endpoint_id,
    };
    let setup = broker.clone();
    let reviewed_interface = interface_id.clone();
    let (listener, tls, descriptor, grant) = async_runtime::spawn_blocking(move || {
        if !setup.current() || !scope_available(&reviewed_interface, address) {
            return Err("flow_session_stale");
        }
        let scope = PairingIdentityScope::new(&installation_id(&setup.engine)?, address)
            .map_err(|_| "flow_host_identity_unavailable")?;
        let identity = endpoint_pairing_identity::lookup(&scope)
            .map_err(|_| "flow_host_identity_unavailable")?;
        let tls = EndpointPairingTlsServer::for_protocol(
            &[identity.leaf_der()],
            identity.leaf_pkcs8(),
            FLOW_ALPN,
        )
        .map_err(|_| "flow_host_identity_unavailable")?;
        let listener = TcpListener::bind(SocketAddr::new(address, 0))
            .map_err(|_| "flow_listener_unavailable")?;
        let address = listener
            .local_addr()
            .map_err(|_| "flow_listener_unavailable")?;
        let (renewal, expires_at_ms) = match approved_policy {
            Some((policy, deadline)) => (Some(policy), deadline),
            None => (None, unix_ms().map_err(|_| "flow_clock_unavailable")? + SESSION_LIFETIME_MS),
        };
        let grant = setup
            .approve(&fingerprint)
            .map_err(|_| "flow_host_approval_failed")?;
        let descriptor = SessionDescriptor {
            version: if renewal.is_some() { FLOW_DESCRIPTOR_VERSION } else { DESCRIPTOR_VERSION },
            renewal,
            address,
            scope: grant.scope(),
            runtime_generation: grant.runtime_generation,
            writer_generation: grant.writer_generation,
            root_der: STANDARD.encode(identity.root_der()),
            leaf_pin: lowercase_hex(&tls.leaf_spki_sha256()),
            expires_at_ms,
        };
        Ok::<_, &'static str>((listener, tls, descriptor, grant))
    })
    .await
    .map_err(|_| "flow_listener_unavailable")??;

    let published = match serde_json::to_vec(&descriptor) {
        Ok(document) => write_report_atomic(destination, document).await.is_ok(),
        Err(_) => false,
    };
    let result = if published && scope_available(&interface_id, address) {
        let worker = broker.clone();
        let worker_grant = grant.clone();
        window
            .state::<EngineStatus>()
            .while_current(&engine, || {
                window.state::<EndpointTelemetry>().start(
                    PeerMode::Flows,
                    PeerRole::Host,
                    WorkerScope::new(generation, &descriptor, interface_id.clone()),
                    move |control| {
                        endpoint_flow::host(
                            listener,
                            tls,
                            control,
                            &descriptor,
                            worker_grant,
                            &worker,
                            || worker.current() && scope_available(&interface_id, address),
                        )
                    },
                )
            })
            .unwrap_or(Err("flow_session_stale"))
    } else {
        Err("flow_descriptor_unavailable")
    };
    if let Err(error) = result {
        let _ =
            async_runtime::spawn_blocking(move || broker.retire(&grant, StopReason::Disconnected))
                .await;
        return Err(error);
    }
    Ok(true)
}

#[tauri::command]
pub(crate) async fn endpoint_flow_connect(
    window: WebviewWindow,
    generation: u64,
    interface_id: String,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    let engine = current_engine(&window, generation)?;
    let _action = actions.0.try_lock().map_err(|_| "flow_dialog_busy")?;
    if window.state::<EndpointTelemetry>().publisher_busy(generation, PeerMode::Flows) {
        return Err("flow_session_busy");
    }
    let Some(descriptor) = pick_peer_session_source(&window, PeerSessionFile::Flow)
        .await
        .map_err(|_| "flow_descriptor_unavailable")?
    else {
        return Ok(false);
    };
    let (root, pin) = descriptor
        .pins()
        .filter(|_| endpoint_flow::accepts_descriptor(descriptor.version))
        .ok_or("flow_descriptor_invalid")?;
    let (anchor, key) = monitoring_identity::read(&window, &engine).await?;
    if !anchor.matches(&descriptor, &root, pin) {
        return Err("flow_descriptor_scope_mismatch");
    }
    let (index, name) = interface_id
        .split_once(':')
        .ok_or("flow_interface_unavailable")?;
    let scope = LiveFlowScope {
        engine_generation: descriptor.runtime_generation,
        session: MonitorState::new(true)
            .begin_start()
            .ok_or("flow_session_unavailable")?,
        interface_index: index.parse().map_err(|_| "flow_interface_unavailable")?,
    };
    let interface =
        LiveFlowInterface::for_review(scope, name).map_err(|_| "flow_interface_unavailable")?;
    let addresses = interface
        .addresses()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let consent = describe_renewal(descriptor.renewal.as_ref().map(|_| descriptor.expires_at_ms))
        .map_err(|_| "flow_clock_unavailable")?;
    let approved = confirm(
        &window,
        "Capture packet-flow headers on this interface?",
        format!(
            "Read TCP and UDP flow metadata for {name} at these local addresses:\n{addresses}\n\nUse the system capture permission. Payloads are discarded. This approval expires with this session."
        ),
        "Capture Flow Metadata",
    ).await.map_err(|_| "flow_dialog_unavailable")?;
    if !approved {
        return Ok(false);
    }
    let approved = confirm(
        &window,
        "Share and retain this session's flow metadata?",
        format!(
            "Send address and port pairs, observation times, and packet and byte totals to enrolled host {}. The host will retain the metadata in workspace {} under its retention policy.\n\nHost fingerprint {}\n\nThis flow grant uses the displayed interface and addresses and retains metadata for 30 days.\n\n{consent}",
            descriptor.address, descriptor.scope.workspace_id, descriptor.leaf_pin,
        ),
        "Share and Retain Flows",
    ).await.map_err(|_| "flow_dialog_unavailable")?;
    if !approved {
        return Ok(false);
    }
    if !anchor.current(&window, &engine) {
        return Err("flow_session_stale");
    }
    let worker_window = window.clone();
    let worker_engine = Arc::clone(&engine);
    window
        .state::<EngineStatus>()
        .while_current(&engine, || {
            window.state::<EndpointTelemetry>().start(
                PeerMode::Flows,
                PeerRole::Endpoint,
                WorkerScope::new(generation, &descriptor, interface_id.clone()),
                move |control| {
                    let source = NativeFlowEndpoint {
                        scope,
                        interface,
                        key,
                    };
                    endpoint_flow::endpoint(&descriptor, control, &source, || anchor.current(&worker_window, &worker_engine))
                },
            )
        })
        .ok_or("flow_session_stale")??;
    Ok(true)
}

#[derive(Clone)]
struct FlowBroker {
    window: WebviewWindow,
    engine: Arc<ReadyEngine>,
    endpoint_id: String,
}

impl FlowBroker {
    fn current(&self) -> bool {
        is_current(&self.window, &self.engine)
    }

    fn request<T: DeserializeOwned>(&self, payload: Value) -> io::Result<T> {
        let bytes = serde_json::to_vec(&payload).map_err(|_| invalid())?;
        let response = self
            .engine
            .peer_telemetry(EndpointPeerPost::PeerFlow, &bytes)
            .map_err(|error| {
                if error == "sidecar response requires HTTP 200" {
                    io::ErrorKind::PermissionDenied.into()
                } else {
                    io::Error::other("private flow request was interrupted")
                }
            })?;
        serde_json::from_slice(&response).map_err(|_| invalid())
    }

    fn fenced<T: DeserializeOwned>(&self, request: Value) -> io::Result<T> {
        self.window
            .state::<EngineStatus>()
            .while_current(&self.engine, || self.request(request))
            .ok_or(io::ErrorKind::PermissionDenied)?
    }

    fn approve(&self, fingerprint: &str) -> io::Result<Challenge> {
        let grant: Challenge = self.fenced(json!({
            "operation":"approve_host", "endpoint_id":self.endpoint_id, "fingerprint":fingerprint,
        }))?;
        let scope = grant.scope();
        if !grant.valid()
            || grant.runtime_generation != self.engine.generation()
            || scope.endpoint_id != self.endpoint_id
            || scope.fingerprint != fingerprint
        {
            return Err(invalid());
        }
        Ok(grant)
    }
}

impl HostBroker for FlowBroker {
    fn permission(&self) -> io::Result<Challenge> {
        self.fenced(json!({"operation":"permission_challenge", "endpoint_id":self.endpoint_id}))
    }

    fn permit(
        &self,
        challenge: &Challenge,
        signature: &str,
        interface_index: u32,
        addresses: &BTreeSet<IpAddr>,
    ) -> io::Result<Receipt> {
        self.fenced(json!({
            "operation":"permission_submit", "session_id":challenge.session_id, "signature":signature,
            "interface_index":interface_index, "local_addresses":addresses,
        }))
    }

    fn challenge(&self) -> io::Result<Challenge> {
        self.leased_challenge(None)
    }

    fn leased_challenge(&self, lease: Option<&str>) -> io::Result<Challenge> {
        let mut payload = json!({"operation":"challenge", "endpoint_id":self.endpoint_id});
        if let Some(lease) = lease { payload["lease_id"] = json!(lease); }
        self.fenced(payload)
    }

    fn clock_offer(&self, session_id: &str, stage: ClockStage) -> io::Result<ClockOffered> {
        self.fenced(json!({"operation":"clock_offer", "session_id":session_id, "stage":stage}))
    }

    fn clock_observe(&self, session_id: &str, proof: &ClockProof) -> io::Result<ClockObserved> {
        self.fenced(json!({"operation":"clock_observe", "session_id":session_id, "proof":proof}))
    }

    fn submit(&self, session_id: &str, signature: &str, window: &str) -> io::Result<Receipt> {
        self.leased_submit(session_id, signature, window, None)
    }

    fn leased_submit(&self, session_id: &str, signature: &str, window: &str, lease: Option<&str>) -> io::Result<Receipt> {
        let mut payload = json!({
            "operation":"submit", "session_id":session_id, "signature":signature, "window":window,
        });
        if let Some(lease) = lease { payload["lease_id"] = json!(lease); }
        self.fenced(payload)
    }

    fn renewal_offer(&self, request: &RenewalRequest) -> io::Result<RenewalOffer> {
        let mut payload = serde_json::to_value(request).map_err(io::Error::other)?;
        payload["operation"] = json!("renewal_offer");
        self.fenced(payload)
    }

    fn renewal_commit(&self, proof: &RenewalProof) -> io::Result<RenewalReceipt> {
        self.fenced(json!({"operation":"renewal_commit","offer_id":proof.offer_id,"signature":proof.signature}))
    }

    fn retire(&self, grant: &Challenge, reason: StopReason) -> io::Result<()> {
        let fingerprint = grant.scope().fingerprint;
        let request = json!({
            "operation":"retire", "endpoint_id": self.endpoint_id,
            "authorization_id":grant.authorization_id, "fingerprint":fingerprint, "reason":reason,
        });
        let receipt: Value = self
            .request(request.clone())
            .or_else(|_| self.request(request))?;
        if receipt
            != json!({
                "version":1, "runtime_generation": self.engine.generation(), "endpoint_id":self.endpoint_id,
                "authorization_id":grant.authorization_id, "retired":true,
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
}
