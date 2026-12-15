//! [INPUT]: Uses the primary ready engine, native review, scoped interfaces, and trusted native invitation transfer.
//! [OUTPUT]: Projects enrollment and credential-bound revocation receipts and records host TLS pins in Keychain for rotation.
//! [POS]: Keeps secrets native, fences pending joins and registry writes, and retires listeners for a revoked credential.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    net::{IpAddr, Shutdown, SocketAddr, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::Duration,
};

use serde::Serialize;
use tauri::{async_runtime, Manager, State, WebviewWindow};

use crate::{
    danie_pake::ShortCode,
    desktop_features::NativeFileActions,
    endpoint_enrollment::OperatorDecision,
    endpoint_enrollment_exchange::CommittedEndpointId,
    endpoint_pairing_camera, endpoint_pairing_qr,
    endpoint_pairing_consent::{self, confirm_listener, confirm_peer},
    endpoint_pairing_host::{EndpointPairingHost, PairingHostCallbacks, PairingHostStatus},
    endpoint_pairing_identity::{self, PairingIdentityError, PairingIdentityScope},
    endpoint_peer_client::{EndpointPeerRevocationReceipt, EndpointPeerSummary},
    live_flow_source::pairing_interface_addresses,
    monitor_source::list_interfaces,
    native_files::{pick_invitation_destination, write_invitation_atomic},
    runtime_status::EngineStatus,
    sidecar_supervisor::ReadyEngine,
};

#[allow(dead_code)]
#[path = "danie_monitor_read.rs"]
mod danie_monitor_read;
#[path = "endpoint_monitoring_identity.rs"]
pub(crate) mod monitoring_identity;
#[path = "desktop_pairing_join.rs"]
pub(crate) mod join;

const INVITATION_LIFETIME: Duration = Duration::from_secs(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SCOPES: usize = 32;

#[derive(Default)]
pub(crate) struct DesktopPairing(Mutex<PairingSession>);

#[cfg(test)]
struct HostFixture {
    status: PairingHostStatus,
    committed: Option<CommittedEndpointId>,
}

#[derive(Default)]
struct PairingSession {
    generation: Option<u64>,
    host: EndpointPairingHost,
    host_expires_at_ms: Option<u64>,
    pending_join: Option<Arc<PendingJoin>>,
    join: Option<Arc<JoinOperation>>,
    #[cfg(test)]
    fixture: Option<HostFixture>,
}

struct PendingJoin {
    generation: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EnrollmentAnchor {
    pub(crate) endpoint_id: String,
    pub(crate) endpoint_fingerprint: [u8; 32],
    pub(crate) host_ip: IpAddr,
    pub(crate) root_digest: [u8; 32],
    pub(crate) leaf_pin: [u8; 32],
}

pub(crate) fn enrollment_anchor(window: &WebviewWindow, generation: u64) -> Option<EnrollmentAnchor> {
    let pairing = window.state::<DesktopPairing>();
    let session = lock(&pairing.0);
    if session.generation != Some(generation) {
        return None;
    }
    let joining = session.join.as_ref()?;
    let anchor = lock(&joining.anchor).clone();
    anchor
}

pub(crate) fn replace_enrollment_fingerprint(
    window: &WebviewWindow, generation: u64, endpoint: &str, before: [u8; 32], after: [u8; 32],
) {
    let pairing = window.state::<DesktopPairing>();
    let session = lock(&pairing.0);
    if session.generation == Some(generation) {
        if let Some(joining) = &session.join {
            if let Some(anchor) = lock(&joining.anchor).as_mut() {
                if anchor.endpoint_id == endpoint && anchor.endpoint_fingerprint == before {
                    anchor.endpoint_fingerprint = after;
                }
            }
        }
    }
}

struct JoinOperation {
    cancelled: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
    status: Mutex<PairingStatus>,
    anchor: Mutex<Option<EnrollmentAnchor>>,
}

impl JoinOperation {
    fn attach(&self, stream: &TcpStream) -> Result<(), &'static str> {
        let mut socket = lock(&self.socket);
        if self.cancelled.load(Ordering::Acquire) {
            return Err("pairing_stale");
        }
        *socket = Some(
            stream
                .try_clone()
                .map_err(|_| "pairing_connection_failed")?,
        );
        Ok(())
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        lock(&self.anchor).take();
        if let Some(socket) = lock(&self.socket).take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    fn finish(&self, outcome: Result<CommittedEndpointId, ()>) {
        let mut status = lock(&self.status);
        *status = match outcome {
            // The joining Mac receives its own ID in the remote host’s registry.
            Ok(_) if !self.cancelled.load(Ordering::Acquire) => {
                PairingStatus::new(PairingPhase::Paired)
            }
            _ => PairingStatus::new(PairingPhase::Failed),
        };
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PairingPhase {
    Off,
    Listening,
    Enrolling,
    Joining,
    Paired,
    Failed,
}

#[derive(Clone, Serialize)]
pub(crate) struct PairingStatus {
    phase: PairingPhase,
    fingerprint: Option<String>,
    committed_endpoint_id: Option<String>,
    expires_at_ms: Option<u64>,
}

impl PairingStatus {
    fn new(phase: PairingPhase) -> Self {
        Self {
            phase,
            fingerprint: None,
            committed_endpoint_id: None,
            expires_at_ms: None,
        }
    }

    fn paired(receipt: CommittedEndpointId) -> Self {
        Self {
            committed_endpoint_id: Some(receipt.registry_uuid()),
            ..Self::new(PairingPhase::Paired)
        }
    }
}

#[derive(Serialize)]
pub(crate) struct PairingInterface {
    interface_id: String,
    label: String,
    address: IpAddr,
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(|error| error.into_inner())
}

impl PairingSession {
    fn busy(&self) -> bool {
        self.host.status() != PairingHostStatus::Off
            || self
                .join
                .as_ref()
                .is_some_and(|join| lock(&join.status).phase == PairingPhase::Joining)
    }

    fn retire(&mut self) {
        if let Some(pending) = self.pending_join.take() {
            endpoint_pairing_camera::cancel(Some(pending.generation));
        }
        if let Some(generation) = self.generation.take() {
            self.host.retire_generation(generation);
        }
        self.host_expires_at_ms = None;
        if let Some(join) = self.join.take() {
            join.cancel();
        }
    }

    fn cancel_generation(&mut self, generation: u64) {
        match self.pending_join.as_ref() {
            Some(pending) if pending.generation == generation => {
                self.pending_join.take();
                endpoint_pairing_camera::cancel(Some(generation));
            }
            None if self.generation == Some(generation) => self.retire(),
            _ => (),
        }
    }

    fn host_observation(&self) -> (PairingHostStatus, Option<CommittedEndpointId>) {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            return (fixture.status, fixture.committed);
        }
        (self.host.status(), self.host.committed_endpoint_id())
    }

    fn status(&self, generation: u64) -> PairingStatus {
        if self.generation != Some(generation) {
            return PairingStatus::new(PairingPhase::Off);
        }
        if let Some(join) = &self.join {
            return lock(&join.status).clone();
        }
        let Some(expiry) = self.host_expires_at_ms else {
            return PairingStatus::new(PairingPhase::Off);
        };
        let (host_status, committed) = self.host_observation();
        let phase = match host_status {
            PairingHostStatus::Listening => PairingPhase::Listening,
            PairingHostStatus::Enrolling => PairingPhase::Enrolling,
            PairingHostStatus::Off => {
                return match committed {
                    Some(receipt) => PairingStatus {
                        expires_at_ms: Some(expiry),
                        ..PairingStatus::paired(receipt)
                    },
                    None => PairingStatus::new(PairingPhase::Failed),
                };
            }
        };
        PairingStatus {
            expires_at_ms: Some(expiry),
            ..PairingStatus::new(phase)
        }
    }
}

pub(crate) fn retire(window: &WebviewWindow) {
    let mut session = lock(&window.state::<DesktopPairing>().inner().0);
    session.retire();
}

pub(crate) fn current_engine(
    window: &WebviewWindow,
    generation: u64,
) -> Result<Arc<ReadyEngine>, &'static str> {
    window
        .state::<EngineStatus>()
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("pairing_workspace_unavailable")
}

pub(crate) fn is_current(window: &WebviewWindow, expected: &Arc<ReadyEngine>) -> bool {
    window
        .state::<EngineStatus>()
        .while_current(expected, || ())
        .is_some()
}

pub(crate) fn lan_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => address.is_unique_local(),
    }
}

pub(crate) fn scope_available(interface_id: &str, address: IpAddr) -> bool {
    lan_address(address)
        && pairing_interface_addresses(interface_id)
            .is_some_and(|addresses| addresses.contains(&address))
}

pub(crate) fn installation_id(engine: &ReadyEngine) -> Result<String, &'static str> {
    engine
        .monitor_identity(CONNECT_TIMEOUT)
        .ok()
        .and_then(|value| {
            value
                .get("sensor_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .ok_or("pairing_workspace_unavailable")
}

#[tauri::command]
pub(crate) async fn pairing_interfaces(
    window: WebviewWindow,
    generation: u64,
) -> Result<Vec<PairingInterface>, &'static str> {
    let engine = current_engine(&window, generation)?;
    let interfaces = async_runtime::spawn_blocking(|| {
        Ok::<_, &'static str>(
            list_interfaces()
                .map_err(|_| "pairing_interface_unavailable")?
                .into_iter()
                .filter(|interface| !interface.loopback)
                .flat_map(|interface| {
                    pairing_interface_addresses(&interface.id)
                        .into_iter()
                        .flatten()
                        .filter(|ip| lan_address(*ip))
                        .map(move |address| PairingInterface {
                            interface_id: interface.id.clone(),
                            label: interface.label.clone(),
                            address,
                        })
                })
                .take(MAX_SCOPES)
                .collect(),
        )
    })
    .await
    .map_err(|_| "pairing_interface_unavailable")??;
    if !is_current(&window, &engine) {
        return Err("pairing_stale");
    }
    Ok(interfaces)
}

#[tauri::command]
pub(crate) fn pairing_status(
    window: WebviewWindow,
    generation: u64,
) -> Result<PairingStatus, &'static str> {
    current_engine(&window, generation)?;
    let pairing = window.state::<DesktopPairing>();
    let session = lock(&pairing.0);
    Ok(session.status(generation))
}

#[tauri::command]
pub(crate) fn pairing_cancel(window: WebviewWindow, generation: u64) -> Result<(), &'static str> {
    current_engine(&window, generation)?;
    lock(&window.state::<DesktopPairing>().inner().0).cancel_generation(generation);
    Ok(())
}

#[tauri::command]
pub(crate) async fn pairing_list_peers(
    window: WebviewWindow,
    generation: u64,
) -> Result<Vec<EndpointPeerSummary>, &'static str> {
    let engine = current_engine(&window, generation)?;
    read_peers(&window, &engine).await
}

#[tauri::command]
pub(crate) async fn pairing_revoke_peer(
    window: WebviewWindow,
    generation: u64,
    endpoint_id: String,
    fingerprint: String,
    actions: State<'_, NativeFileActions>,
) -> Result<Option<EndpointPeerRevocationReceipt>, &'static str> {
    let engine = current_engine(&window, generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| "pairing_dialog_busy")?;
    let peer = read_peers(&window, &engine)
        .await?
        .into_iter()
        .find(|peer| peer.endpoint_id == endpoint_id)
        .ok_or("pairing_peer_unavailable")?;
    if peer.fingerprint != fingerprint {
        return Err(crate::sidecar_protocol::PEER_CREDENTIAL_CHANGED);
    }

    if peer.revoked_at_ms.is_none()
        && !endpoint_pairing_consent::confirm_revoke(&window, &peer.endpoint_id, &peer.fingerprint)
            .await
            .map_err(|_| "pairing_dialog_unavailable")?
    {
        return Ok(None);
    }

    async_runtime::spawn_blocking(move || {
        let receipt = window
            .state::<EngineStatus>()
            .while_current(&engine, || engine.revoke_pairing_peer(&peer.endpoint_id, &peer.fingerprint))
            .ok_or("pairing_stale")?
            .map_err(|error| {
                if error == crate::sidecar_protocol::PEER_CREDENTIAL_CHANGED {
                    crate::sidecar_protocol::PEER_CREDENTIAL_CHANGED
                } else {
                    "pairing_revocation_unconfirmed"
                }
            })?;
        crate::desktop_endpoint_telemetry::retire_host(
            &window, generation, &peer.endpoint_id, &peer.fingerprint,
        );
        Ok(Some(receipt))
    })
    .await
    .map_err(|_| "pairing_revocation_unconfirmed")?
}

async fn read_peers(
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
) -> Result<Vec<EndpointPeerSummary>, &'static str> {
    let request_engine = Arc::clone(engine);
    let result = async_runtime::spawn_blocking(move || request_engine.list_pairing_peers())
        .await
        .map_err(|_| "pairing_peer_list_unavailable")?;
    if !is_current(window, engine) {
        return Err("pairing_stale");
    }
    result.map_err(|_| "pairing_peer_list_unavailable")
}

#[tauri::command]
pub(crate) async fn pairing_host(
    window: WebviewWindow,
    generation: u64,
    interface_id: String,
    address: IpAddr,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    host(window, generation, interface_id, address, actions, InvitationPresentation::File).await
}

#[tauri::command]
pub(crate) async fn pairing_host_qr(
    window: WebviewWindow,
    generation: u64,
    interface_id: String,
    address: IpAddr,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    host(window, generation, interface_id, address, actions, InvitationPresentation::Qr).await
}

#[tauri::command]
pub(crate) async fn pairing_host_text(
    window: WebviewWindow,
    generation: u64,
    interface_id: String,
    address: IpAddr,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    host(window, generation, interface_id, address, actions, InvitationPresentation::Text).await
}

#[derive(Clone, Copy)]
enum InvitationPresentation {
    File,
    Qr,
    Text,
}

async fn host(
    window: WebviewWindow,
    generation: u64,
    interface_id: String,
    address: IpAddr,
    actions: State<'_, NativeFileActions>,
    presentation: InvitationPresentation,
) -> Result<bool, &'static str> {
    let engine = current_engine(&window, generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| "pairing_dialog_busy")?;
    if lock(&window.state::<DesktopPairing>().0).busy() {
        return Err("pairing_busy");
    }
    if !scope_available(&interface_id, address) {
        return Err("pairing_interface_unavailable");
    }
    let Some(approval) = confirm_listener(&window, &interface_id, address, INVITATION_LIFETIME)
        .await
        .map_err(|_| "pairing_dialog_unavailable")?
    else {
        return Ok(false);
    };
    let file = matches!(presentation, InvitationPresentation::File);
    let destination = if file {
        let selected = pick_invitation_destination(&window)
            .await
            .map_err(|_| "pairing_invitation_unavailable")?;
        if selected.is_none() {
            return Ok(false);
        }
        selected
    } else {
        None
    };

    let code = if !file {
        Some(Arc::new(ShortCode::generate().map_err(|_| "pairing_qr_unavailable")?))
    } else {
        None
    };
    let worker_code = code.clone();
    let host_window = window.clone();
    let host_engine = Arc::clone(&engine);
    let shared_invitation = async_runtime::spawn_blocking(move || {
        let window = host_window;
        let engine = host_engine;
        if !is_current(&window, &engine) || !scope_available(&interface_id, address) {
            return Err("pairing_stale");
        }
        let identity_scope = PairingIdentityScope::new(&installation_id(&engine)?, address)
            .map_err(|_| "pairing_identity_unavailable")?;
        let identity = match endpoint_pairing_identity::lookup(&identity_scope) {
            Err(PairingIdentityError::Missing) => {
                endpoint_pairing_identity::create(&identity_scope)
            }
            result => result,
        }
        .map_err(|_| "pairing_identity_unavailable")?;
        let pairing = window.state::<DesktopPairing>();
        let mut session = lock(&pairing.0);
        if session.busy() {
            return Err("pairing_busy");
        }
        session.retire();
        let check_window = window.clone();
        let check_engine = Arc::clone(&engine);
        let decide_window = window.clone();
        let commit_window = window.clone();
        let commit_engine = Arc::clone(&engine);
        let callbacks = PairingHostCallbacks {
            check_scope: Box::new(move |scope| {
                is_current(&check_window, &check_engine)
                    && scope_available(&scope.interface_id, scope.address.ip())
            }),
            decide_peer: Box::new(move |claim, _deadline| {
                let window = decide_window.clone();
                let fingerprint = claim.fingerprint();
                Box::pin(async move {
                    let (sender, mut receiver) = async_runtime::channel(1);
                    // Serialize sheets until the operator dismisses them, even if the connection expires.
                    async_runtime::spawn(async move {
                        let actions = window.state::<NativeFileActions>();
                        let decision = if let Ok(_dialog) = actions.0.try_lock() {
                            confirm_peer(&window, fingerprint)
                                .await
                                .unwrap_or(OperatorDecision::Decline)
                        } else {
                            OperatorDecision::Decline
                        };
                        let _ = sender.try_send(decision);
                    });
                    receiver.recv().await.unwrap_or(OperatorDecision::Decline)
                })
            }),
            commit_peer: Box::new(move |scope, binding, deadline, cancellation| {
                if !scope_available(&scope.interface_id, scope.address.ip()) {
                    return Err(());
                }
                commit_window
                    .state::<EngineStatus>()
                    .while_current(&commit_engine, || {
                        if cancellation.is_cancelled() {
                            return Err(());
                        }
                        commit_engine.register_pairing_peer(binding, deadline)
                    })
                    .ok_or(())?
            }),
        };
        let invite = session
            .host
            .start_with_code(
                approval,
                SocketAddr::new(address, 0),
                generation,
                &identity,
                callbacks,
                worker_code,
            )
            .map_err(|_| "pairing_host_unavailable")?;
        session.generation = Some(generation);
        session.host_expires_at_ms = Some(invite.expires_at_ms);
        drop(session);
        let transfer = match destination {
            Some(destination) => write_invitation_atomic(destination, invite).map(|()| None),
            None => Ok(Some(invite)),
        };
        let mut session = lock(&pairing.0);
        if session.generation != Some(generation) {
            return Err("pairing_stale");
        }
        if transfer.is_err() || !is_current(&window, &engine) {
            session.retire();
            return Err("pairing_invitation_unavailable");
        }
        transfer.map_err(|_| "pairing_invitation_unavailable")
    })
    .await
    .map_err(|_| "pairing_host_unavailable")??;

    if let (Some(invitation), Some(code)) = (shared_invitation, code) {
        let check_window = window.clone();
        let check_engine = Arc::clone(&engine);
        let displayed = async {
            let current = move || {
                is_current(&check_window, &check_engine)
                    && lock(&check_window.state::<DesktopPairing>().0).generation == Some(generation)
            };
            if matches!(presentation, InvitationPresentation::Text) {
                if !endpoint_pairing_qr::show_text(&window, invitation, current).await? {
                    return Ok(false);
                }
            } else {
                endpoint_pairing_qr::show(&window, invitation, current).await?;
            }
            if !is_current(&window, &engine)
                || lock(&window.state::<DesktopPairing>().0).generation != Some(generation)
            {
                return Err("pairing_stale");
            }
            endpoint_pairing_qr::show_short_code(&window, &code).await
        }.await;
        if !matches!(displayed, Ok(true)) {
            let pairing = window.state::<DesktopPairing>();
            let mut session = lock(&pairing.0);
            if session.generation == Some(generation) {
                session.retire();
            }
            return displayed.map(|_| false);
        }
    }
    Ok(true)
}

#[cfg(test)]
#[path = "desktop_pairing_tests.rs"]
mod tests;
