//! [INPUT]: Uses the current workspace lease, an enrolled host's pins, and approved native rotation files.
//! [OUTPUT]: Opens, connects to, and cancels a bounded macOS rotation listener. Returns verified public receipts.
//! [POS]: Keeps staged and promoted keys in Keychain and retires transport for the rotating credential.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io,
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::StreamOwned;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tauri::{async_runtime, Manager, State, WebviewWindow};

use crate::{
    desktop_features::NativeFileActions,
    desktop_pairing::{
        current_engine, enrollment_anchor, installation_id, is_current,
        replace_enrollment_fingerprint, scope_available,
    },
    endpoint_counter_wire::{lowercase_hex, uuid_bytes},
    endpoint_pairing_consent::confirm,
    endpoint_pairing_identity::{self, PairingIdentityScope},
    endpoint_pairing_peer_key::{self as keys, rotation_state, PairingPeerKeyScope},
    endpoint_pairing_tls_client::handshake_protocol,
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
    endpoint_rotation_wire::{
        invalid, Anchor, Challenge, Description, Descriptor, Proof, Receipt, Request, Response,
        ALPN, DESCRIPTOR_MS,
    },
    endpoint_telemetry::{unix_ms, DeadlineSocket},
    endpoint_telemetry_wire::{hex, receive, send},
    native_files::{pick_rotation_destination, pick_rotation_source, write_report_atomic},
    runtime_status::EngineStatus,
    sidecar_protocol::EndpointPeerPost,
    sidecar_supervisor::ReadyEngine,
};

const FAILED: &str = "endpoint_rotation_failed";
const BUSY: &str = "endpoint_rotation_busy";
const DEADLINE: Duration = Duration::from_millis(DESCRIPTOR_MS);
const CONNECT: Duration = Duration::from_secs(3);
const PROOF_LIMIT: Duration = Duration::from_secs(50);
const HANDSHAKES: usize = 8;

#[derive(Default)]
pub(crate) struct RotationService(Mutex<Option<(u64, Arc<Session>)>>);

#[derive(Default)]
struct Session {
    cancelled: AtomicBool,
    stream: Mutex<Option<TcpStream>>,
}

impl Session {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut stream) = self.stream.lock() {
            if let Some(socket) = stream.take() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }

    fn track(&self, socket: &TcpStream) -> io::Result<()> {
        let mut slot = self.stream.lock().map_err(|_| invalid())?;
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        *slot = Some(socket.try_clone()?);
        Ok(())
    }
}

struct Lease(Arc<Session>);

impl Lease {
    fn active_until(&self, deadline: Instant) -> bool {
        !self.0.cancelled.load(Ordering::Acquire) && Instant::now() < deadline
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl RotationService {
    fn open(&self, generation: u64) -> Result<Lease, &'static str> {
        let mut slot = self.0.lock().map_err(|_| FAILED)?;
        if slot
            .as_ref()
            .is_some_and(|(_, active)| !active.cancelled.load(Ordering::Acquire))
        {
            return Err(BUSY);
        }
        let active = Arc::new(Session::default());
        *slot = Some((generation, Arc::clone(&active)));
        Ok(Lease(active))
    }

    fn cancel(&self, generation: Option<u64>) {
        if let Ok(slot) = self.0.lock() {
            if let Some((owned, active)) = slot.as_ref() {
                if generation.is_none_or(|generation| *owned == generation) {
                    active.cancel();
                }
            }
        }
    }
}

pub(crate) fn retire(window: &WebviewWindow) {
    window.state::<RotationService>().cancel(None);
}

#[tauri::command]
pub(crate) fn endpoint_rotation_cancel(
    window: WebviewWindow,
    generation: u64,
) -> Result<(), &'static str> {
    current_engine(&window, generation)?;
    window.state::<RotationService>().cancel(Some(generation));
    Ok(())
}

#[tauri::command]
pub(crate) async fn endpoint_rotation_listen(
    window: WebviewWindow,
    generation: u64,
    endpoint_id: String,
    interface_id: String,
    address: IpAddr,
    actions: State<'_, NativeFileActions>,
) -> Result<Option<Receipt>, &'static str> {
    let engine = current_engine(&window, generation)?;
    if !scope_available(&interface_id, address) || uuid_bytes(&endpoint_id).is_none() {
        return Err(FAILED);
    }
    let lease = window.state::<RotationService>().open(generation)?;
    let dialog = actions.0.try_lock().map_err(|_| BUSY)?;
    let description: Description = broker(
        &engine,
        json!({"operation": "describe", "endpoint_id": endpoint_id}),
    )
    .map_err(|_| FAILED)?;
    if !description.valid(&endpoint_id, generation) {
        return Err(FAILED);
    }
    if !confirm(
        &window, "Open device rotation session?",
        format!("Open a short-lived listener on {address} for endpoint {endpoint_id}.\nCurrent fingerprint: {}.", description.fingerprint),
        "Open Rotation Session",
    ).await? {
        return Ok(None);
    }
    if !running(&window, &engine, &lease, Instant::now() + CONNECT)
        || !scope_available(&interface_id, address)
    {
        return Err(FAILED);
    }
    let Some(destination) = pick_rotation_destination(&window)
        .await
        .map_err(|_| FAILED)?
    else {
        return Ok(None);
    };
    let selected = description.scope.installation_id.clone();
    let (listener, tls, root_der) = async_runtime::spawn_blocking(move || {
        let scope = PairingIdentityScope::new(&selected, address).map_err(|_| FAILED)?;
        let identity = endpoint_pairing_identity::lookup(&scope).map_err(|_| FAILED)?;
        let tls = EndpointPairingTlsServer::for_protocol(
            &[identity.leaf_der()],
            identity.leaf_pkcs8(),
            ALPN,
        )
        .map_err(|_| FAILED)?;
        let listener = TcpListener::bind(SocketAddr::new(address, 0)).map_err(|_| FAILED)?;
        Ok::<_, &'static str>((listener, tls, STANDARD.encode(identity.root_der())))
    })
    .await
    .map_err(|_| FAILED)??;
    let descriptor = Descriptor {
        version: 1,
        description,
        address: listener.local_addr().map_err(|_| FAILED)?,
        root_der,
        leaf_pin: lowercase_hex(&tls.leaf_spki_sha256()),
        expires_at_ms: unix_ms()
            .map_err(|_| FAILED)?
            .checked_add(DESCRIPTOR_MS)
            .ok_or(FAILED)?,
    };
    let deadline = Instant::now() + DEADLINE;
    if !running(&window, &engine, &lease, deadline) || !scope_available(&interface_id, address) {
        return Err(FAILED);
    }
    write_report_atomic(
        destination,
        serde_json::to_vec(&descriptor).map_err(|_| FAILED)?,
    )
    .await
    .map_err(|_| FAILED)?;
    drop(dialog);

    async_runtime::spawn_blocking(move || {
        listener.set_nonblocking(true).map_err(|_| FAILED)?;
        let mut connections = 0;
        while running(&window, &engine, &lease, deadline)
            && scope_available(&interface_id, address)
            && connections < HANDSHAKES
        {
            match listener.accept() {
                Ok((socket, _)) => {
                    connections += 1;
                    if let Ok(receipt) = host_exchange(
                        socket,
                        &tls,
                        &window,
                        &engine,
                        &lease,
                        &descriptor,
                        deadline,
                        || scope_available(&interface_id, address),
                    ) {
                        if receipt.is_some() {
                            // The backend can reconstruct a lost receipt on a new rotation session.
                            return Ok(receipt);
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25))
                }
                Err(_) => return Err(FAILED),
            }
        }
        Ok(None)
    })
    .await
    .map_err(|_| FAILED)?
}

fn host_exchange(
    socket: TcpStream,
    tls: &EndpointPairingTlsServer,
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
    lease: &Lease,
    descriptor: &Descriptor,
    deadline: Instant,
    interface_current: impl Fn() -> bool,
) -> io::Result<Option<Receipt>> {
    lease.0.track(&socket)?;
    let (stream, _) = tls.accept(socket, CONNECT)?;
    let mut channel = StreamOwned::new(stream.conn, DeadlineSocket::new(stream.sock));
    channel
        .sock
        .refresh(CONNECT.min(deadline.saturating_duration_since(Instant::now())));
    let (before, after, receipt_only) = match receive(&mut channel)? {
        Request::Offer { before, after } => (before, after, false),
        Request::Receipt { before, after } => (before, after, true),
        Request::Prove(_) => return Err(invalid()),
    };
    let description = &descriptor.description;
    if hex::<32>(&before).is_none()
        || hex::<32>(&after).is_none()
        || before == after
        || (description.fingerprint != before && description.fingerprint != after)
        || !running(window, engine, lease, deadline)
    {
        return Err(invalid());
    }
    let scoped = |operation| {
        json!({
            "operation": operation, "endpoint_id": description.scope.endpoint_id,
            "current_fingerprint": before, "replacement_fingerprint": after,
        })
    };
    if let Ok(receipt) = broker::<Receipt>(engine, scoped("receipt")) {
        if receipt.valid(description, &before, &after)
            && running(window, engine, lease, deadline)
            && interface_current()
        {
            crate::desktop_endpoint_telemetry::retire_host(
                window, engine.generation(), &description.scope.endpoint_id, &before,
            );
            send(&mut channel, &Response::Receipt(receipt.clone()))?;
            return Ok(Some(receipt));
        }
        return Err(invalid());
    }
    if receipt_only || description.fingerprint != before {
        send(&mut channel, &Response::Denied)?;
        return Ok(None);
    }
    let challenge: Challenge = broker(engine, scoped("offer"))?;
    let transcript = challenge
        .checked(description, &before, &after)
        .ok_or_else(invalid)?;
    let nonce = challenge.nonce.clone();
    let proof_deadline = deadline.min(Instant::now() + PROOF_LIMIT);
    send(&mut channel, &Response::Challenge(challenge))?;
    channel
        .sock
        .refresh(CONNECT.min(proof_deadline.saturating_duration_since(Instant::now())));
    let Request::Prove(proof) = receive(&mut channel)? else {
        return Err(invalid());
    };
    if !proof.verifies(&transcript, &before, &after) {
        return Err(invalid());
    }
    let file_actions = window.state::<NativeFileActions>();
    let _dialog = file_actions.0.try_lock().map_err(|_| invalid())?;
    let approved = async_runtime::block_on(async {
        tokio::time::timeout(
            proof_deadline.saturating_duration_since(Instant::now()),
            confirm(
                window, "Replace this device credential?",
                format!("Endpoint {}\nOld fingerprint: {before}\nNew fingerprint: {after}\nExisting monitoring authorization will retire.", description.scope.endpoint_id),
                "Rotate Credential",
            ),
        ).await
    });
    if !matches!(approved, Ok(Ok(true)))
        || !running(window, engine, lease, proof_deadline)
        || !interface_current()
    {
        send(&mut channel, &Response::Denied)?;
        return Ok(None);
    }
    let parameters = json!({
        "operation": "commit", "endpoint_id": description.scope.endpoint_id, "nonce": nonce,
        "replacement_key": proof.replacement_key, "current_signature": proof.current_signature,
        "replacement_signature": proof.replacement_signature,
    });
    let committed = window
        .state::<EngineStatus>()
        .while_current(engine, || {
            lease
                .active_until(proof_deadline)
                .then(|| broker::<Receipt>(engine, parameters))
        })
        .flatten()
        .ok_or_else(invalid)?;
    let reply = committed.or_else(|_| broker::<Receipt>(engine, scoped("receipt")))?;
    if !reply.valid(description, &before, &after) {
        return Err(invalid());
    }
    crate::desktop_endpoint_telemetry::retire_host(
        window, engine.generation(), &description.scope.endpoint_id, &before,
    );
    if !running(window, engine, lease, deadline) {
        return Err(invalid());
    }
    // A write failure leaves the committed receipt available on the scoped broker.
    channel
        .sock
        .refresh(CONNECT.min(deadline.saturating_duration_since(Instant::now())));
    send(&mut channel, &Response::Receipt(reply.clone()))?;
    Ok(Some(reply))
}

#[tauri::command]
pub(crate) async fn endpoint_rotation_connect(
    window: WebviewWindow,
    generation: u64,
    actions: State<'_, NativeFileActions>,
) -> Result<Option<Receipt>, &'static str> {
    let engine = current_engine(&window, generation)?;
    let lease = window.state::<RotationService>().open(generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| BUSY)?;
    let Some(descriptor) = pick_rotation_source(&window).await.map_err(|_| FAILED)? else {
        return Ok(None);
    };
    let now = unix_ms().map_err(|_| FAILED)?;
    let (root, pin) = descriptor.pins(now).ok_or(FAILED)?;
    let deadline = Instant::now() + Duration::from_millis(descriptor.expires_at_ms - now);
    let installation = installation_id(&engine)?;
    let scope = PairingPeerKeyScope::new(&installation).map_err(|_| FAILED)?;
    let local = enrollment_anchor(&window, generation).map(Anchor::from);
    let cached = rotation_state::load(&scope)
        .map_err(|_| FAILED)?
        .as_deref()
        .map(serde_json::from_slice::<Anchor>)
        .transpose()
        .map_err(|_| FAILED)?;
    let mut anchor = choose_anchor(local, cached, &descriptor, &root).ok_or(FAILED)?;

    if !confirm(
        &window, "Rotate this device’s credential?",
        format!("Use the enrolled host at {} for endpoint {}.\nThe current credential is {}. An interrupted rotation can be continued with the same staged key.", descriptor.address, anchor.endpoint, anchor.before),
        "Continue Rotation",
    ).await? {
        return Ok(None);
    }
    async_runtime::spawn_blocking(move || {
        if !running(&window, &engine, &lease, deadline) {
            return Err(FAILED);
        }
        crate::desktop_endpoint_telemetry::retire_publisher(&window, generation);
        let socket = TcpStream::connect_timeout(
            &descriptor.address,
            CONNECT.min(deadline.saturating_duration_since(Instant::now())),
        )
        .map_err(|_| FAILED)?;
        lease.0.track(&socket).map_err(|_| FAILED)?;
        let stream =
            handshake_protocol(socket, descriptor.address.ip(), &root, &pin, deadline, ALPN)
                .map_err(|_| FAILED)?;
        if !running(&window, &engine, &lease, deadline) {
            return Err(FAILED);
        }
        let mut channel = StreamOwned::new(stream.conn, DeadlineSocket::new(stream.sock));
        let active = keys::lookup(&scope).map_err(|_| FAILED)?;
        let before = hex::<32>(&anchor.before).ok_or(FAILED)?;
        let (after, pending) = if active.fingerprint() == before {
            anchor.pending = true;
            rotation_state::save(&scope, &serde_json::to_vec(&anchor).map_err(|_| FAILED)?)
                .map_err(|_| FAILED)?;
            let (public, handle) = keys::prepare_replacement(&scope, before).map_err(|_| FAILED)?;
            let after = lowercase_hex(&public.fingerprint());
            if anchor.after.as_ref().is_some_and(|prior| prior != &after) {
                return Err(FAILED);
            }
            (after, Some((public, handle)))
        } else {
            let after = anchor
                .after
                .clone()
                .filter(|value| value == &lowercase_hex(&active.fingerprint()))
                .ok_or(FAILED)?;
            (after, None)
        };
        anchor.after = Some(after.clone());
        rotation_state::save(&scope, &serde_json::to_vec(&anchor).map_err(|_| FAILED)?)
            .map_err(|_| FAILED)?;
        let request = if pending.is_none() || descriptor.description.fingerprint == after {
            Request::Receipt {
                before: anchor.before.clone(),
                after: after.clone(),
            }
        } else {
            Request::Offer {
                before: anchor.before.clone(),
                after: after.clone(),
            }
        };
        channel.sock.refresh(CONNECT);
        send(&mut channel, &request).map_err(|_| FAILED)?;
        let response = receive(&mut channel).map_err(|_| FAILED)?;
        let receipt = match response {
            Response::Challenge(challenge) => {
                let (next, handle) = pending.as_ref().ok_or(FAILED)?;
                let transcript = challenge
                    .checked(&descriptor.description, &anchor.before, &after)
                    .ok_or(FAILED)?;
                if !running(&window, &engine, &lease, deadline) {
                    return Err(FAILED);
                }
                let host =
                    uuid_bytes(&descriptor.description.scope.installation_id).ok_or(FAILED)?;
                let (old_sig, next_sig) =
                    rotation_state::sign(&scope, handle, &transcript, host).map_err(|_| FAILED)?;
                let proof = Proof {
                    current_key: STANDARD.encode(active.spki()),
                    replacement_key: STANDARD.encode(next.spki()),
                    current_signature: STANDARD.encode(old_sig),
                    replacement_signature: STANDARD.encode(next_sig),
                };
                send(&mut channel, &Request::Prove(proof)).map_err(|_| FAILED)?;
                channel
                    .sock
                    .refresh(PROOF_LIMIT.min(deadline.saturating_duration_since(Instant::now())));
                match receive(&mut channel).map_err(|_| FAILED)? {
                    Response::Receipt(receipt) => receipt,
                    Response::Denied => return Ok(None),
                    Response::Challenge(_) => return Err(FAILED),
                }
            }
            Response::Receipt(receipt) => receipt,
            Response::Denied => return Ok(None),
        };
        if !receipt.valid(&descriptor.description, &anchor.before, &after)
            || !running(&window, &engine, &lease, deadline)
        {
            return Err(FAILED);
        }
        let replacement = hex::<32>(&after).ok_or(FAILED)?;
        let current = || running(&window, &engine, &lease, deadline);
        keys::activate_replacement(&scope, before, replacement, current).map_err(|_| FAILED)?;
        if !current() {
            return Err(FAILED);
        }
        replace_enrollment_fingerprint(&window, generation, &anchor.endpoint, before, replacement);
        anchor.before = after;
        anchor.pending = false;
        anchor.after = None;
        rotation_state::save(&scope, &serde_json::to_vec(&anchor).map_err(|_| FAILED)?)
            .map_err(|_| FAILED)?;
        if current() {
            Ok(Some(receipt))
        } else {
            Err(FAILED)
        }
    })
    .await
    .map_err(|_| FAILED)?
}

fn choose_anchor(
    local: Option<Anchor>,
    cached: Option<Anchor>,
    descriptor: &Descriptor,
    root: &[u8],
) -> Option<Anchor> {
    if let Some(saved) = cached {
        let same_host = local.as_ref().is_none_or(|live| {
            saved.endpoint == live.endpoint
                && saved.host == live.host
                && saved.leaf_pin == live.leaf_pin
                && saved.root_digest == live.root_digest
                && (saved.before == live.before || saved.after.as_ref() == Some(&live.before))
        });
        if same_host && saved.matches(descriptor, root) {
            return Some(saved);
        }
        if saved.pending {
            return None;
        }
    }
    local.filter(|live| live.matches(descriptor, root))
}

fn running(
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
    lease: &Lease,
    deadline: Instant,
) -> bool {
    lease.active_until(deadline) && is_current(window, engine)
}

fn broker<T: DeserializeOwned>(engine: &ReadyEngine, value: Value) -> io::Result<T> {
    let payload = serde_json::to_vec(&value).map_err(|_| invalid())?;
    let result = engine
        .peer_telemetry(EndpointPeerPost::Rotate, &payload)
        .map_err(|_| invalid())?;
    serde_json::from_slice(&result).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint_rotation_wire::Scope;
    use sha2::{Digest, Sha256};

    const ROOT: &[u8] = b"synthetic enrolled host public root";

    fn fixture() -> (Descriptor, Anchor) {
        let endpoint = "00000000-0000-4000-8000-000000000004".to_owned();
        let address: SocketAddr = "192.0.2.8:4096".parse().unwrap();
        let before = lowercase_hex(&[1; 32]);
        let pin = lowercase_hex(&[3; 32]);
        let descriptor = Descriptor {
            version: 1,
            description: Description {
                scope: Scope {
                    installation_id: "00000000-0000-4000-8000-000000000001".into(),
                    workspace_id: "00000000-0000-4000-8000-000000000002".into(),
                    organization_id: "00000000-0000-4000-8000-000000000003".into(),
                    endpoint_id: endpoint.clone(),
                },
                runtime_generation: 3,
                fingerprint: before.clone(),
            },
            address,
            root_der: STANDARD.encode(ROOT),
            leaf_pin: pin.clone(),
            expires_at_ms: DESCRIPTOR_MS,
        };
        let anchor = Anchor {
            endpoint,
            host: address.ip(),
            root_digest: lowercase_hex(&Sha256::digest(ROOT)),
            leaf_pin: pin,
            before,
            pending: false,
            after: None,
        };
        (descriptor, anchor)
    }

    #[test]
    fn first_pairing_anchor_reopens_with_no_active_pairing_session() {
        let (mut descriptor, saved) = fixture();
        let persisted = serde_json::to_vec(&saved).unwrap();
        let reopened: Anchor = serde_json::from_slice(&persisted).unwrap();
        descriptor.description.runtime_generation += 1;
        let selected = choose_anchor(None, Some(reopened.clone()), &descriptor, ROOT).unwrap();
        assert_eq!(selected.before, saved.before);
        assert!(!selected.pending);
        descriptor.description.scope.endpoint_id = "00000000-0000-4000-8000-000000000005".into();
        assert!(choose_anchor(None, Some(reopened), &descriptor, ROOT).is_none());
    }

    #[test]
    fn restart_recovers_an_interrupted_transition_only_for_its_enrolled_host() {
        let (mut descriptor, mut saved) = fixture();
        assert!(choose_anchor(None, None, &descriptor, ROOT).is_none());
        saved.pending = true;
        let serialized = serde_json::to_vec(&saved).unwrap();
        let reopened: Anchor = serde_json::from_slice(&serialized).unwrap();
        let resumed = choose_anchor(None, Some(reopened), &descriptor, ROOT).unwrap();
        assert!(resumed.pending);
        assert!(resumed.after.is_none());

        let replacement = lowercase_hex(&[2; 32]);
        saved.after = Some(replacement.clone());
        descriptor.description.fingerprint = replacement.clone();
        descriptor.description.runtime_generation += 1;
        let mut current = saved.clone();
        current.before = replacement.clone();
        current.pending = false;
        current.after = None;
        let resumed = choose_anchor(Some(current), Some(saved.clone()), &descriptor, ROOT).unwrap();
        assert!(resumed.pending);
        assert_eq!(resumed.before, saved.before);
        assert_eq!(resumed.after.as_ref(), Some(&replacement));

        assert!(choose_anchor(None, Some(saved.clone()), &descriptor, b"other root").is_none());
        descriptor.leaf_pin = lowercase_hex(&[9; 32]);
        assert!(choose_anchor(None, Some(saved), &descriptor, ROOT).is_none());
    }

    #[test]
    fn cancel_for_an_old_generation_leaves_the_replacement_session_alive() {
        let service = RotationService::default();
        let first = service.open(2).unwrap();
        assert!(matches!(service.open(3), Err(BUSY)));
        service.cancel(Some(1));
        assert!(!first.0.cancelled.load(Ordering::Acquire));
        service.cancel(Some(2));
        assert!(first.0.cancelled.load(Ordering::Acquire));

        let second = service.open(3).unwrap();
        drop(first);
        service.cancel(Some(2));
        assert!(!second.0.cancelled.load(Ordering::Acquire));
        service.cancel(None);
        assert!(second.0.cancelled.load(Ordering::Acquire));
    }
}
