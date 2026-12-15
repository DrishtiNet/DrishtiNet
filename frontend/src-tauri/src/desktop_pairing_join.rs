//! [INPUT]: Uses a native invitation source, the ready workspace and the pinned enrollment transport.
//! [OUTPUT]: Starts a join and keeps its committed endpoint identity and host pins under the native generation.
//! [POS]: Shares one cancellation identity across invitation sources and native dialogs until the pairing worker takes ownership.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime},
};

use sha2::{Digest, Sha256};
use tauri::{async_runtime, Manager, State, WebviewWindow};

use super::{
    current_engine, installation_id, is_current, lan_address, lock, DesktopPairing,
    EnrollmentAnchor, JoinOperation, PairingPhase, PairingSession, PairingStatus, PendingJoin,
    CONNECT_TIMEOUT, INVITATION_LIFETIME,
};
use crate::{
    desktop_features::NativeFileActions,
    endpoint_pairing_camera::CameraJoin,
    endpoint_pairing_connection, endpoint_pairing_consent,
    endpoint_pairing_peer_key::{self, PairingPeerKeyError, PairingPeerKeyScope},
    endpoint_pairing_qr,
    native_files::{pick_invitation_qr, pick_invitation_source},
};

#[tauri::command]
pub(crate) async fn pairing_join(
    window: WebviewWindow,
    generation: u64,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    join(window, generation, actions, InvitationSource::File).await
}

#[tauri::command]
pub(crate) async fn pairing_join_qr(
    window: WebviewWindow,
    generation: u64,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    join(window, generation, actions, InvitationSource::Png).await
}

#[tauri::command]
pub(crate) async fn pairing_join_camera(
    window: WebviewWindow,
    generation: u64,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    join(window, generation, actions, InvitationSource::Camera).await
}

#[tauri::command]
pub(crate) async fn pairing_join_text(
    window: WebviewWindow,
    generation: u64,
    actions: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    join(window, generation, actions, InvitationSource::Text).await
}

enum InvitationSource {
    File,
    Png,
    Camera,
    Text,
}

impl PairingSession {
    fn begin_join(&mut self, generation: u64) -> Result<Arc<PendingJoin>, &'static str> {
        if self.pending_join.is_some() || self.busy() {
            return Err("pairing_busy");
        }
        let request = Arc::new(PendingJoin { generation });
        self.pending_join = Some(Arc::clone(&request));
        Ok(request)
    }

    fn has_pending_join(&self, request: &Arc<PendingJoin>) -> bool {
        self.pending_join.as_ref().is_some_and(|pending| Arc::ptr_eq(pending, request))
    }

    fn clear_pending_join(&mut self, request: &Arc<PendingJoin>) -> bool {
        if !self.has_pending_join(request) {
            return false;
        }
        self.pending_join.take();
        true
    }

    fn publish_join(&mut self, request: &Arc<PendingJoin>, join: Arc<JoinOperation>) -> bool {
        if !self.clear_pending_join(request) {
            return false;
        }
        self.retire();
        self.generation = Some(request.generation);
        self.join = Some(join);
        true
    }
}

struct JoinDialog {
    window: WebviewWindow,
    request: Arc<PendingJoin>,
}

impl JoinDialog {
    fn live(&self) -> bool {
        lock(&self.window.state::<DesktopPairing>().0).has_pending_join(&self.request)
    }
}

impl Drop for JoinDialog {
    fn drop(&mut self) {
        lock(&self.window.state::<DesktopPairing>().0).clear_pending_join(&self.request);
    }
}

async fn join(
    window: WebviewWindow,
    generation: u64,
    actions: State<'_, NativeFileActions>,
    source: InvitationSource,
) -> Result<bool, &'static str> {
    let engine = current_engine(&window, generation)?;
    let _dialog = actions.0.try_lock().map_err(|_| "pairing_dialog_busy")?;
    let pending = {
        let pairing = window.state::<DesktopPairing>();
        let mut session = lock(&pairing.0);
        if !is_current(&window, &engine) {
            return Err("pairing_stale");
        }
        JoinDialog { window: window.clone(), request: session.begin_join(generation)? }
    };
    let mut camera = None;
    let selected = match source {
        InvitationSource::File => pick_invitation_source(&window)
            .await
            .map_err(|_| "pairing_invitation_unavailable"),
        InvitationSource::Png => pick_invitation_qr(&window)
            .await
            .map_err(|_| "pairing_invitation_unavailable"),
        InvitationSource::Text => endpoint_pairing_qr::request_text(&window).await,
        InvitationSource::Camera => {
            let scan = {
                let pairing = window.state::<DesktopPairing>();
                let session = lock(&pairing.0);
                if !session.has_pending_join(&pending.request) {
                    return Ok(false);
                }
                CameraJoin::new(generation)?
            };
            let selected = scan.scan(&window, || pending.live() && is_current(&window, &engine)).await;
            camera = Some(scan);
            selected
        }
    };
    if !pending.live() {
        return Ok(false);
    }
    let Some(invitation) = selected? else {
        return Ok(false);
    };
    if !lan_address(invitation.endpoint.ip()) || !is_current(&window, &engine) {
        return Err("pairing_stale");
    }
    let confirmed = endpoint_pairing_consent::confirm_join(
        &window,
        invitation.endpoint,
        invitation.leaf_spki_sha256,
    )
    .await
    .map_err(|_| "pairing_dialog_unavailable");
    if !pending.live() || !confirmed? {
        return Ok(false);
    }

    let code = if !matches!(source, InvitationSource::File) {
        let entered = endpoint_pairing_qr::request_short_code(&window).await;
        if !pending.live() {
            return Ok(false);
        }
        let Some(code) = entered? else {
            return Ok(false);
        };
        Some(code)
    } else {
        None
    };

    async_runtime::spawn_blocking(move || {
        if !pending.live() {
            return Ok(false);
        }
        if !is_current(&window, &engine) {
            return Err("pairing_stale");
        }
        let scope = PairingPeerKeyScope::new(&installation_id(&engine)?)
            .map_err(|_| "pairing_identity_unavailable")?;
        let key = match endpoint_pairing_peer_key::lookup(&scope) {
            Err(PairingPeerKeyError::Missing) => endpoint_pairing_peer_key::create(&scope),
            result => result,
        }
        .map_err(|_| "pairing_identity_unavailable")?;
        let lifetime = invitation
            .expires_at
            .duration_since(SystemTime::now())
            .map_err(|_| "pairing_stale")?;
        let deadline = Instant::now() + lifetime.min(INVITATION_LIFETIME);
        let join = Arc::new(JoinOperation {
            cancelled: AtomicBool::new(false),
            socket: Mutex::new(None),
            anchor: Mutex::new(None),
            status: Mutex::new(PairingStatus {
                fingerprint: Some(endpoint_pairing_consent::fingerprint_hex(
                    &key.fingerprint(),
                )),
                expires_at_ms: Some(invitation.expires_at_ms().map_err(|_| "pairing_stale")?),
                ..PairingStatus::new(PairingPhase::Joining)
            }),
        });
        let pairing = window.state::<DesktopPairing>();
        let mut session = lock(&pairing.0);
        if !is_current(&window, &engine) {
            return Err("pairing_stale");
        }
        if !session.publish_join(&pending.request, Arc::clone(&join)) {
            return Ok(false);
        }
        drop(camera);
        drop(session);
        drop(pending);
        let result = std::thread::Builder::new()
            .name("endpoint-pairing-join".into())
            .spawn({
                let join = Arc::clone(&join);
                move || {
                    let outcome = (|| {
                        let remaining = deadline
                            .saturating_duration_since(Instant::now())
                            .min(CONNECT_TIMEOUT);
                        if remaining.is_zero()
                            || join.cancelled.load(Ordering::Acquire)
                            || !is_current(&window, &engine)
                        {
                            return Err(());
                        }
                        let socket = TcpStream::connect_timeout(&invitation.endpoint, remaining)
                            .map_err(|_| ())?;
                        join.attach(&socket).map_err(|_| ())?;
                        if !is_current(&window, &engine) {
                            return Err(());
                        }
                        endpoint_pairing_connection::join_with_short_code(
                            socket,
                            &invitation,
                            *key.spki(),
                            deadline,
                            code.as_ref(),
                            |message| {
                                if join.cancelled.load(Ordering::Acquire)
                                    || !is_current(&window, &engine)
                                {
                                    return Err(());
                                }
                                key.sign_enrollment(message).map_err(|_| ())
                            },
                        )
                        .map_err(|_| ())
                    })();
                    lock(&join.socket).take();
                    if let Ok(receipt) = outcome {
                        let current = || {
                            !join.cancelled.load(Ordering::Acquire) && is_current(&window, &engine)
                        };
                        let anchor = EnrollmentAnchor {
                            endpoint_id: receipt.registry_uuid(),
                            endpoint_fingerprint: key.fingerprint(),
                            host_ip: invitation.endpoint.ip(),
                            root_digest: Sha256::digest(&invitation.root_der).into(),
                            leaf_pin: invitation.leaf_spki_sha256,
                        };
                        let _ = endpoint_pairing_peer_key::rotation_state::remember_enrollment(
                            &scope,
                            &anchor.clone().into(),
                            current,
                        );
                        if current() {
                            *lock(&join.anchor) = Some(anchor);
                        }
                    }
                    join.finish(outcome);
                }
            });
        if result.is_err() {
            join.finish(Err(()));
            return Err("pairing_connection_failed");
        }
        Ok(true)
    })
    .await
    .map_err(|_| "pairing_connection_failed")?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker() -> Arc<JoinOperation> {
        Arc::new(JoinOperation {
            cancelled: AtomicBool::new(false),
            socket: Mutex::new(None),
            anchor: Mutex::new(None),
            status: Mutex::new(PairingStatus::new(PairingPhase::Joining)),
        })
    }

    #[test]
    fn cancelled_dialog_cannot_publish_or_clear_a_same_generation_replacement() {
        let mut session = PairingSession::default();
        let cancelled = session.begin_join(41).unwrap();
        session.cancel_generation(41);
        assert!(!session.has_pending_join(&cancelled));

        let replacement = session.begin_join(41).unwrap();
        assert!(!session.clear_pending_join(&cancelled));
        assert!(!session.publish_join(&cancelled, worker()));
        assert!(session.has_pending_join(&replacement));
        assert!(session.join.is_none());

        let joining = worker();
        assert!(session.publish_join(&replacement, Arc::clone(&joining)));
        assert!(!session.has_pending_join(&replacement));
        assert_eq!(session.generation, Some(41));
        session.cancel_generation(41);
        assert!(joining.cancelled.load(Ordering::Acquire));
        assert!(session.join.is_none());
    }

    #[test]
    fn retirement_and_stale_generation_cancel_preserve_the_replacement() {
        let mut session = PairingSession::default();
        let retired = session.begin_join(41).unwrap();
        session.retire();

        let replacement = session.begin_join(42).unwrap();
        session.cancel_generation(41);
        assert!(!session.publish_join(&retired, worker()));
        assert!(session.has_pending_join(&replacement));
        assert!(session.publish_join(&replacement, worker()));
        assert_eq!(session.generation, Some(42));
    }
}
