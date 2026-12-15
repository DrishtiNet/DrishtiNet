//! [INPUT]: Uses native listener approval, scoped TLS identity, native lifecycle callbacks and the QR short code when present.
//! [OUTPUT]: Issues one encoded invitation and retains its verified registry receipt across final socket writes.
//! [POS]: Owns the revocable listener and fences a one-use enrollment against host shutdown.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, TryLockError,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

use tokio_util::sync::CancellationToken;

use crate::{
    danie_pake::ShortCode,
    endpoint_enrollment::{
        EndpointEnrollment, Fingerprint, Invitation, OperatorDecision, PendingClaim, PublicKeyBinding,
    },
    endpoint_enrollment_exchange::{CommittedEndpointId, EnrollmentExchangeOutcome},
    endpoint_enrollment_io::{self, EnrollmentIoError, EnrollmentStream},
    endpoint_invitation_bundle::{EncodedInvitationBundle, InvitationBundle},
    endpoint_pairing_connection::PairingServerStream,
    endpoint_pairing_consent::ListenerApproval,
    endpoint_pairing_identity::PairingIdentity,
    endpoint_pairing_listener::{EndpointPairingListener, PairingHandshake, PairingListenerScope},
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
};

const ACCEPT_POLL: Duration = Duration::from_millis(50);
const COMMIT_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) type PairingDecision<'a> = Pin<Box<dyn Future<Output = OperatorDecision> + Send + 'a>>;
type CheckScope = dyn Fn(&PairingListenerScope) -> bool + Send + Sync;
type DecidePeer = dyn for<'a> Fn(&'a PendingClaim, Instant) -> PairingDecision<'a> + Send + Sync;
type CommitPeer = dyn Fn(&PairingListenerScope, &PublicKeyBinding, Instant, &CancellationToken) -> Result<CommittedEndpointId, ()>
    + Send
    + Sync;

pub(crate) struct PairingHostCallbacks {
    /// Promptly check the approved interface/address and the live engine generation.
    pub(crate) check_scope: Box<CheckScope>,
    /// Await the native operator's decision on the verified fingerprint. The host
    /// may drop this future on cancellation or expiry.
    pub(crate) decide_peer: Box<DecidePeer>,
    /// Invoked under the host fence. Hold the engine retirement fence through the
    /// registry request, honor the deadline, and return only a verified durable receipt.
    /// Call host methods after releasing any locks acquired by these callbacks.
    pub(crate) commit_peer: Box<CommitPeer>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PairingHostStatus {
    Off,
    Listening,
    Enrolling,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PairingHostError {
    Busy,
    InactiveScope,
    Identity,
    Invitation,
    Listener,
    Worker,
}

#[derive(Default)]
pub(crate) struct EndpointPairingHost {
    running: Option<RunningHost>,
}

struct RunningHost {
    session: Arc<HostSession>,
    worker: JoinHandle<()>,
}

struct HostSession {
    invitation_id: [u8; 16],
    scope: PairingListenerScope,
    listener: Mutex<EndpointPairingListener>,
    enrollment: Mutex<Option<HostEnrollment>>,
    stop: CancellationToken,
    enrolling: AtomicBool,
    committed_endpoint_id: OnceLock<CommittedEndpointId>,
}

struct HostEnrollment {
    slot: EndpointEnrollment,
    invitation: Option<Invitation>,
}

impl EndpointPairingHost {
    /// Use the native identity previously loaded for the approved address.
    pub(crate) fn start(
        &mut self,
        approval: ListenerApproval,
        bind_address: SocketAddr,
        generation: u64,
        identity: &PairingIdentity,
        callbacks: PairingHostCallbacks,
    ) -> Result<EncodedInvitationBundle, PairingHostError> {
        self.start_with_code(approval, bind_address, generation, identity, callbacks, None)
    }

    pub(crate) fn start_with_code(
        &mut self,
        approval: ListenerApproval,
        bind_address: SocketAddr,
        generation: u64,
        identity: &PairingIdentity,
        callbacks: PairingHostCallbacks,
        short_code: Option<Arc<ShortCode>>,
    ) -> Result<EncodedInvitationBundle, PairingHostError> {
        self.start_session(approval.into_scope(), bind_address, generation, identity, callbacks, short_code)
    }

    #[cfg(test)]
    fn start_approved(
        &mut self,
        scope: (String, IpAddr, Duration),
        bind_address: SocketAddr,
        generation: u64,
        identity: &PairingIdentity,
        callbacks: PairingHostCallbacks,
    ) -> Result<EncodedInvitationBundle, PairingHostError> {
        self.start_session(scope, bind_address, generation, identity, callbacks, None)
    }

    fn start_session(
        &mut self,
        (interface_id, approved_ip, approved_duration): (String, IpAddr, Duration),
        bind_address: SocketAddr,
        generation: u64,
        identity: &PairingIdentity,
        callbacks: PairingHostCallbacks,
        short_code: Option<Arc<ShortCode>>,
    ) -> Result<EncodedInvitationBundle, PairingHostError> {
        if let Some(running) = &self.running {
            if !running.worker.is_finished() {
                return Err(PairingHostError::Busy);
            }
            self.running = None;
        }
        if generation == 0
            || bind_address.ip() != approved_ip
            || approved_duration.is_zero()
            || matches!(bind_address, SocketAddr::V6(address) if address.scope_id() != 0)
        {
            return Err(PairingHostError::InactiveScope);
        }

        let tls = EndpointPairingTlsServer::from_der(&[identity.leaf_der()], identity.leaf_pkcs8())
            .map_err(|_| PairingHostError::Identity)?;
        let mut slot = EndpointEnrollment::new(generation);
        let invitation = slot.issue(generation).map_err(|_| PairingHostError::Invitation)?;
        let wall_now = SystemTime::now();
        let monotonic_now = Instant::now();
        let lifetime = approved_duration.min(
            invitation.expires_at().saturating_duration_since(monotonic_now),
        );
        let expires_at = monotonic_now + lifetime;
        let wall_expiry = wall_now.checked_add(lifetime).ok_or(PairingHostError::Invitation)?;
        let scope = PairingListenerScope {
            interface_id,
            address: bind_address,
            generation,
            expires_at,
        };
        if !(callbacks.check_scope)(&scope) || Instant::now() >= expires_at {
            return Err(PairingHostError::InactiveScope);
        }

        let stop = CancellationToken::new();
        let mut listener = EndpointPairingListener::default();
        let listener_scope = PairingListenerScope {
            interface_id: scope.interface_id.clone(),
            ..scope
        };
        let binding_stop = stop.clone();
        let address = listener
            .start(listener_scope, move |_| !binding_stop.is_cancelled())
            .map_err(|_| PairingHostError::Listener)?;
        let pin = tls.leaf_spki_sha256();
        let invitation_id = invitation.proof_scope(pin).session_id;
        let encoded = InvitationBundle::new(
            address,
            invitation_id,
            invitation.secret(),
            wall_expiry,
            identity.root_der().to_vec(),
            pin,
        )
        .encode(SystemTime::now())
        .map_err(|_| PairingHostError::Invitation)?;
        if !(callbacks.check_scope)(&scope) || Instant::now() >= expires_at {
            return Err(PairingHostError::InactiveScope);
        }

        let session = Arc::new(HostSession {
            invitation_id,
            scope,
            listener: Mutex::new(listener),
            enrollment: Mutex::new(Some(HostEnrollment {
                slot,
                invitation: Some(invitation),
            })),
            stop,
            enrolling: AtomicBool::new(false),
            committed_endpoint_id: OnceLock::new(),
        });
        let worker_session = Arc::clone(&session);
        let worker = thread::Builder::new()
            .name("endpoint-pairing-host".into())
            .spawn(move || {
                let session = CloseOnExit(worker_session);
                session.0.run(&tls, &callbacks, short_code.as_deref());
            })
            .map_err(|_| PairingHostError::Worker)?;
        self.running = Some(RunningHost { session, worker });
        Ok(encoded)
    }

    pub(crate) fn status(&self) -> PairingHostStatus {
        let Some(running) = &self.running else {
            return PairingHostStatus::Off;
        };
        if !running.session.is_live() {
            PairingHostStatus::Off
        } else if running.session.enrolling.load(Ordering::Acquire) {
            PairingHostStatus::Enrolling
        } else {
            PairingHostStatus::Listening
        }
    }

    pub(crate) fn committed_endpoint_id(&self) -> Option<CommittedEndpointId> {
        self.running.as_ref()?.session.committed_endpoint_id.get().copied()
    }

    /// Revoke sockets immediately. The old worker retains its slot until it exits.
    pub(crate) fn cancel(&self) {
        if let Some(running) = &self.running {
            running.session.close();
            running.worker.thread().unpark();
        }
    }

    pub(crate) fn retire_generation(&self, generation: u64) {
        if self.running.as_ref().is_some_and(|running| running.session.scope.generation == generation)
        {
            self.cancel();
        }
    }
}

impl Drop for EndpointPairingHost {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct CloseOnExit(Arc<HostSession>);

impl Drop for CloseOnExit {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl HostSession {
    fn is_live(&self) -> bool {
        !self.stop.is_cancelled() && Instant::now() < self.scope.expires_at
    }

    fn is_current(&self, callbacks: &PairingHostCallbacks) -> bool {
        self.is_live() && (callbacks.check_scope)(&self.scope) && self.is_live()
    }

    fn close(&self) {
        self.stop.cancel();
        self.listener
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .stop();
        match self.enrollment.try_lock() {
            Ok(mut enrollment) => {
                enrollment.take();
            }
            Err(TryLockError::Poisoned(error)) => {
                error.into_inner().take();
            }
            // The worker clears the slot on exit after any fenced frame or commit.
            Err(TryLockError::WouldBlock) => {}
        }
    }

    fn accept(&self, callbacks: &PairingHostCallbacks) -> Option<PairingHandshake> {
        while self.is_current(callbacks) {
            let lease = self.listener.lock().ok()?.try_accept().ok()?;
            if lease.is_some() {
                return lease;
            }
            let remaining = self.scope.expires_at.saturating_duration_since(Instant::now());
            thread::park_timeout(ACCEPT_POLL.min(remaining));
        }
        None
    }

    fn run(
        &self,
        tls: &EndpointPairingTlsServer,
        callbacks: &PairingHostCallbacks,
        short_code: Option<&ShortCode>,
    ) {
        let Some(lease) = self.accept(callbacks) else {
            return;
        };
        if !self.is_current(callbacks) {
            return;
        }
        self.enrolling.store(true, Ordering::Release);
        if let Ok((mut stream, pin)) = PairingServerStream::accept(lease, tls, self.scope.expires_at) {
            if let Some(code) = short_code {
                if stream.confirm_short_code(code, &self.invitation_id, self.scope.generation).is_err() {
                    return;
                }
            }
            let _ = self.exchange(&mut stream, pin, callbacks);
        }
    }

    fn with_enrollment<T>(
        &self,
        callbacks: &PairingHostCallbacks,
        action: impl FnOnce(&mut HostEnrollment) -> Result<T, EnrollmentIoError>,
    ) -> Result<T, EnrollmentIoError> {
        if !self.is_current(callbacks) {
            return Err(EnrollmentIoError::Denied);
        }
        let mut enrollment = self.enrollment.lock().map_err(|_| EnrollmentIoError::Denied)?;
        if !self.is_live() {
            return Err(EnrollmentIoError::Denied);
        }
        action(enrollment.as_mut().ok_or(EnrollmentIoError::Denied)?)
    }

    fn exchange(
        &self,
        stream: &mut impl EnrollmentStream,
        pin: Fingerprint,
        callbacks: &PairingHostCallbacks,
    ) -> Result<(), EnrollmentIoError> {
        let generation = self.scope.generation;
        let pending = endpoint_enrollment_io::begin_enrollment(
            stream, pin, self.scope.expires_at, |frame| {
                self.with_enrollment(callbacks, |enrollment| {
                    let outcome = frame.apply(
                        &mut enrollment.slot, generation, enrollment.invitation.as_ref(),
                    )?;
                    if matches!(&outcome, EnrollmentExchangeOutcome::PendingConfirmation(_)) {
                        enrollment.invitation.take();
                    }
                    Ok(outcome)
                })
            },
        )?;

        let deadline = pending.deadline();
        let decision = tauri::async_runtime::block_on(async {
            if !self.is_current(callbacks) {
                return Err(EnrollmentIoError::Denied);
            }
            let decision = (callbacks.decide_peer)(pending.claim(), deadline);
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => Err(EnrollmentIoError::Denied),
                result = tokio::time::timeout_at(deadline.into(), decision) => {
                    result.map_err(|_| EnrollmentIoError::DeadlineExceeded)
                }
            }
        })?;
        pending.finish(decision, |decision| {
            self.with_enrollment(callbacks, |enrollment| {
                decision.apply(&mut enrollment.slot, generation, |binding, deadline| {
                    if !self.is_live() {
                        return Err(());
                    }
                    let deadline = deadline.min(Instant::now() + COMMIT_TIMEOUT);
                    let receipt = (callbacks.commit_peer)(&self.scope, binding, deadline, &self.stop)?;
                    let _ = self.committed_endpoint_id.set(receipt);
                    Ok(receipt)
                })
            })
        })
    }
}

#[cfg(test)]
#[path = "endpoint_pairing_host_tests.rs"]
mod tests;
