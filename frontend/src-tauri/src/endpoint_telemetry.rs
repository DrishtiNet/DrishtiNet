//! [INPUT]: Uses a native-approved enrolled peer, pinned TLS, monotonic sampling and the authenticated host broker.
//! [OUTPUT]: Runs atomic or explicitly negotiated deferred counter sessions with exact receipt recovery.
//! [POS]: Keeps socket state and one in-flight report in native memory until committed or retired.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Shutdown, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::StreamOwned;
use serde::Serialize;

use crate::{
    endpoint_counter_deferred_wire::{DeferredRequest, DeferredResponse, EvidenceAck, Object, ReceiptRead, ReceiptSelector},
    endpoint_counter_wire::{lowercase_hex, EndpointCounterFrame},
    endpoint_enrollment::Fingerprint,
    endpoint_pairing_tls_client::{handshake_protocol, PairingTlsError},
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
    endpoint_telemetry_wire::{
        clock_proof, invalid, CounterChallenge, CounterClockProof, CounterReceipt, HostResponse, PeerRequest,
        PermissionChallenge, PermissionReceipt, StopReason, CLOCK_TRANSCRIPT_BYTES, PERMISSION_TRANSCRIPT_BYTES,
    },
};

pub(crate) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(3);
const RECONNECT_WINDOW: Duration = Duration::from_secs(12);
const INITIAL_RECONNECT_DELAY: Duration = Duration::from_millis(350);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(2);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
const SAMPLE_CLOCK_TOLERANCE: Duration = Duration::from_millis(50);
const POLL: Duration = Duration::from_millis(100);
const MAX_PENDING: u8 = 3; // Connection attempts before the first valid permission proof.

#[path = "endpoint_telemetry_io.rs"]
mod telemetry_io;
pub(crate) use telemetry_io::DeadlineSocket;
use telemetry_io::{exchange_lease, read, write, MESSAGE_TIMEOUT};

#[path = "endpoint_monitoring_renewal.rs"]
pub(crate) mod renewal;
#[path = "endpoint_renewal_transport.rs"]
mod renewal_transport;
pub(crate) use renewal_transport::{approve_renewal, describe_renewal, EndpointRenewal, HostRenewal, LeaseReply, LeaseRequest};
use renewal::{RenewalContext, RenewalOffer, RenewalProof, RenewalReceipt, RenewalRequest, RenewalSource};

#[path = "endpoint_telemetry_session.rs"]
mod session;
pub(crate) use session::{CounterProtocol, SessionDescriptor, DEFERRED_COUNTER_DESCRIPTOR_VERSION};
use session::{next_sample_deadline, utc_sample_deadline, Collector, CounterHostSession, Pending, Reconnect};

#[path = "endpoint_telemetry_deferred.rs"]
mod deferred;
use deferred::{Recovery, Request};

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Off,
    AwaitingEndpoint,
    Connecting,
    CollectorStarting,
    Renewing,
    Monitoring,
    Reconnecting,
    Disconnected,
    SourceUnavailable,
    PermissionDenied,
    ConsentExpired,
    Retired,
}

pub(crate) struct Control {
    closed: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
    phase: Mutex<Phase>,
}

impl Control {
    pub(crate) fn new(phase: Phase) -> Self {
        Self {
            closed: AtomicBool::new(false),
            socket: Mutex::new(None),
            phase: Mutex::new(phase),
        }
    }

    pub(crate) fn phase(&self) -> Phase {
        *self.phase.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn publish(&self, phase: Phase) {
        *self.phase.lock().unwrap_or_else(|error| error.into_inner()) = phase;
    }

    pub(crate) fn record_expiry(&self, descriptor: &SessionDescriptor, deadline: Instant) {
        if self.live() && (Instant::now() >= deadline || unix_ms().is_ok_and(|now| now >= descriptor.expires_at_ms)) {
            self.publish(Phase::ConsentExpired);
        }
    }

    pub(crate) fn stop_after_exchange(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn retire(&self) {
        self.stop_after_exchange();
        if let Some(stream) = self
            .socket
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn attach(&self, stream: &TcpStream) -> io::Result<SocketLease<'_>> {
        let mut socket = self
            .socket
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !self.live() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        *socket = Some(stream.try_clone()?);
        Ok(SocketLease(self))
    }
}

pub(crate) struct SocketLease<'a>(&'a Control);

impl Drop for SocketLease<'_> {
    fn drop(&mut self) {
        self.0
            .socket
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }
}

pub(crate) trait HostBroker {
    fn permission(&self) -> io::Result<PermissionChallenge>;
    fn grant(
        &self,
        challenge: &PermissionChallenge,
        signature: &str,
    ) -> io::Result<PermissionReceipt>;
    fn challenge(&self, grant: &PermissionReceipt) -> io::Result<CounterChallenge>;
    fn counter(
        &self,
        session_id: &str,
        frame: &str,
        grant: &PermissionReceipt,
        clock: Option<&CounterClockProof>,
    ) -> io::Result<CounterReceipt>;
    fn renewal_offer(&self, _request: &RenewalRequest) -> io::Result<RenewalOffer> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn renewal_commit(&self, _proof: &RenewalProof) -> io::Result<RenewalReceipt> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn leased_challenge(&self, grant: &PermissionReceipt, lease_id: Option<&str>) -> io::Result<CounterChallenge> {
        if lease_id.is_some() { return Err(io::ErrorKind::Unsupported.into()); }
        self.challenge(grant)
    }
    fn leased_counter(
        &self, session_id: &str, frame: &str, grant: &PermissionReceipt,
        clock: Option<&CounterClockProof>, lease_id: Option<&str>,
    ) -> io::Result<CounterReceipt> {
        if lease_id.is_some() { return Err(io::ErrorKind::Unsupported.into()); }
        self.counter(session_id, frame, grant, clock)
    }
    fn deferred_challenge(&self, _grant: &PermissionReceipt, _consent_expires_at_ms: u64) -> io::Result<CounterChallenge> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn deferred_submit(&self, _session_id: &str, _frame: &str, _clock: Option<&CounterClockProof>) -> io::Result<EvidenceAck> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn deferred_receipt(&self, _current_session_id: &str, _selector: &ReceiptSelector) -> io::Result<ReceiptRead> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn retire(&self, grant: &PermissionReceipt, reason: StopReason) -> io::Result<()>;
}

pub(crate) trait EndpointSource {
    fn read(&self) -> Result<[u64; 4], crate::monitor_source::SourceError>;
    fn sign_permission(
        &self,
        transcript: &[u8; PERMISSION_TRANSCRIPT_BYTES],
    ) -> io::Result<Vec<u8>>;
    fn sign_counter(
        &self,
        transcript: &[u8; crate::endpoint_counter_wire::ENDPOINT_COUNTER_TRANSCRIPT_BYTES],
    ) -> io::Result<Vec<u8>>;
    fn sign_clock(&self, transcript: &[u8; CLOCK_TRANSCRIPT_BYTES]) -> io::Result<Vec<u8>>;
    fn renewal_scope(&self) -> io::Result<(u32, BTreeSet<IpAddr>)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn sign_renewal(&self, _transcript: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) fn host(
    listener: TcpListener,
    identity: EndpointPairingTlsServer,
    control: &Control,
    descriptor: &SessionDescriptor,
    broker: &impl HostBroker,
    current: impl Fn() -> bool,
) -> io::Result<()> {
    let protocol = descriptor.counter_protocol().ok_or_else(invalid)?;
    let expires = descriptor.monotonic_expiry()?;
    let current = || current() && Instant::now() < expires;
    listener.set_nonblocking(true)?;
    let mut session = CounterHostSession::default();
    let mut attempts = 0;
    let result = (|| {
        while control.live()
            && current()
            && unix_ms()? < descriptor.expires_at_ms
            && session.live(Instant::now())
        {
            let socket = match listener.accept() {
                Ok((socket, _)) => socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(POLL);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let result = (|| {
                socket.set_nonblocking(false)?;
                let _lease = control.attach(&socket)?;
                let (tls, _) = identity.accept(socket, session.handshake_timeout(Instant::now())?)?;
                if tls.conn.alpn_protocol() != Some(protocol.alpn()) {
                    return Err(invalid());
                }
                let mut io = DeadlineSocket::new(tls.sock);
                io.set_reconnect_deadline(session.deadline());
                exchange(
                    StreamOwned::new(tls.conn, io),
                    broker,
                    descriptor,
                    control,
                    &current,
                    &mut session, protocol,
                )
            })();
            match result {
                Ok(()) => break, // Explicit endpoint stop.
                Err(error) if session.grant.is_some() => {
                    #[cfg(test)]
                    telemetry_io::trace_counter_error("host exchange", &error);
                    if error.kind() == io::ErrorKind::PermissionDenied {
                        return Err(error);
                    }
                    control.publish(Phase::Disconnected);
                    session.reconnecting(Instant::now());
                }
                Err(error) => {
                    attempts += 1;
                    if attempts == MAX_PENDING {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    })();
    control.record_expiry(descriptor, expires);
    if let Some(grant) = session.grant {
        let retired = broker.retire(&grant, StopReason::Disconnected);
        return result.and(retired);
    }
    result
}

fn exchange(
    mut channel: StreamOwned<rustls::ServerConnection, DeadlineSocket>,
    broker: &impl HostBroker,
    descriptor: &SessionDescriptor,
    control: &Control,
    current: impl Fn() -> bool,
    session: &mut CounterHostSession,
    protocol: CounterProtocol,
) -> io::Result<()> {
    let PeerRequest::Hello {
        version,
        endpoint_id,
    } = read(&mut channel)?
    else {
        return Err(invalid());
    };
    if version != protocol.hello_version()
        || endpoint_id != descriptor.scope.endpoint_id
        || !control.live()
        || !current()
        || !descriptor.admits_collection_at(unix_ms()?)
    {
        return Err(invalid());
    }
    if descriptor.renewal.is_some() { channel.sock.enable_renewal(); }
    let challenge = broker.permission()?;
    if !descriptor.matches(&challenge)
        || challenge.transcript().is_none()
        || session.grant
            .as_ref()
            .is_some_and(|last| challenge.authorization_id.as_ref() != Some(&last.authorization_id))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    write(
        &mut channel,
        &HostResponse::PermissionChallenge(challenge.clone()),
    )?;
    let PeerRequest::Proof {
        session_id,
        signature,
    } = read(&mut channel)?
    else {
        return Err(invalid());
    };
    if session_id != challenge.session_id
        || !current()
        || !control.live()
        || !descriptor.admits_collection_at(unix_ms()?)
    {
        return Err(invalid());
    }
    let receipt = broker.grant(&challenge, &signature).map_err(|error| {
        if error.kind() == io::ErrorKind::PermissionDenied {
            // An unverified connection cannot retire the existing period by submitting a bad proof.
            invalid()
        } else {
            error
        }
    })?;
    if !receipt.matches(&challenge) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    session.grant = Some(receipt.clone());
    write(&mut channel, &HostResponse::Granted(receipt.clone()))?;
    control.publish(Phase::CollectorStarting);
    let (mut counter_challenge, mut receipt_available): (Option<CounterChallenge>, _) = (None, false);
    let mut next_challenge = Instant::now();
    while control.live() && current() && unix_ms()? < descriptor.expires_at_ms {
        match Request::read(&mut channel, protocol)? {
            Request::Common(Object(PeerRequest::NextCounter {})) => {
                if !current()
                    || !control.live()
                    || !descriptor.admits_collection_at(unix_ms()?)
                    || Instant::now() < next_challenge
                {
                    return Err(invalid());
                }
                next_challenge = Instant::now() + SAMPLE_INTERVAL / 2;
                let lease_id = session.renewal.admitted_lease(descriptor, control)?;
                let challenge = if protocol == CounterProtocol::Deferred {
                    broker.deferred_challenge(&receipt, descriptor.expires_at_ms)?
                } else {
                    broker.leased_challenge(&receipt, lease_id)?
                };
                let valid = if protocol == CounterProtocol::Deferred {
                    challenge.expires_at_ms <= descriptor.expires_at_ms
                        && challenge.validated_deferred(&descriptor.scope, &receipt).is_some()
                } else { challenge.validated(&descriptor.scope, &receipt).is_some() };
                if !valid {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                counter_challenge = Some(challenge.clone());
                receipt_available = true;
                write(&mut channel, &HostResponse::CounterChallenge(challenge))?;
            }
            Request::Extension(Object(DeferredRequest::Receipt { selector })) => {
                let challenge = counter_challenge.as_ref().ok_or_else(invalid)?;
                if !receipt_available || selector.authorization_id != receipt.authorization_id
                    || !current() || !control.live() || challenge.expires_at_ms <= unix_ms()?
                {
                    return Err(invalid());
                }
                receipt_available = false;
                let reply = broker.deferred_receipt(&challenge.session_id, &selector)?;
                if !deferred::receipt_matches(&reply, &selector, challenge) || !current() || !control.live() {
                    return Err(invalid());
                }
                if reply.receipt().is_some() {
                    session.reconcile_deferred(&selector, Instant::now())?;
                    channel.sock.set_reconnect_deadline(session.deadline());
                }
                write(&mut channel, &DeferredResponse::Receipt(reply))?;
            }
            Request::Common(Object(PeerRequest::Counter { session_id, frame, clock })) => {
                let now_ms = unix_ms()?;
                if !current()
                    || !control.live()
                    || !descriptor.admits_collection_at(now_ms)
                    || !counter_challenge.as_ref().is_some_and(|challenge| {
                        challenge.session_id == session_id
                            && challenge.expires_at_ms > now_ms
                            && challenge.committed_through_seq < i64::MAX as u64
                    })
                {
                    return Err(invalid());
                }
                counter_challenge = None;
                let lease_id = session.renewal.admitted_lease(descriptor, control)?;
                if protocol == CounterProtocol::Deferred {
                    let ack = deferred::submit(broker, session, &receipt, &session_id, &frame, clock.as_ref(), || current() && control.live())?;
                    channel.sock.set_reconnect_deadline(session.deadline());
                    write(&mut channel, &DeferredResponse::EvidenceAck(ack))?;
                } else {
                    let result = broker.leased_counter(&session_id, &frame, &receipt, clock.as_ref(), lease_id)?;
                    if !result.matches(&receipt, &session_id, result.sequence) || result.sequence == 0 {
                        return Err(invalid());
                    }
                    session.record_commit(result.sequence, result.duplicated, Instant::now())?;
                    channel.sock.set_reconnect_deadline(session.deadline());
                    write(&mut channel, &HostResponse::Committed(result))?;
                }
                control.publish(Phase::Monitoring);
            }
            Request::Common(Object(PeerRequest::RenewRequest { request })) if descriptor.renewal.is_some() && control.live() && current() => {
                control.publish(Phase::Renewing);
                let offer = session.renewal.offer(|prior| RenewalContext::from_request(
                    descriptor, RenewalSource::Counter, &receipt.authorization_id, &request, prior,
                ), &request, |request| broker.renewal_offer(request))?;
                write(&mut channel, &HostResponse::RenewOffered(offer))?;
            }
            Request::Common(Object(PeerRequest::RenewCommit { proof })) if descriptor.renewal.is_some() && control.live() && current() => {
                let result = session.renewal.commit(proof, |proof| broker.renewal_commit(proof))?;
                counter_challenge = None;
                write(&mut channel, &HostResponse::Renewed(result))?;
            }
            Request::Common(Object(PeerRequest::Stop { reason })) => {
                broker.retire(&receipt, reason)?;
                session.grant = None;
                let _ = write(&mut channel, &HostResponse::Stopped);
                return Ok(());
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

pub(crate) fn endpoint(
    descriptor: &SessionDescriptor,
    control: &Control,
    source: &impl EndpointSource,
    current: impl Fn() -> bool,
) -> io::Result<()> {
    let protocol = descriptor.counter_protocol().ok_or_else(invalid)?;
    let (root, pin) = descriptor.pins().ok_or_else(invalid)?;
    let expires = descriptor.monotonic_expiry()?;
    let current = || current() && Instant::now() < expires;
    let mut grant = None;
    let mut collector = Collector::default();
    let mut renewal = EndpointRenewal::default();
    let mut reconnect: Option<Reconnect> = None;
    while control.live() && current() && unix_ms()? < descriptor.expires_at_ms {
        let acknowledged = collector.acknowledged;
        match endpoint_exchange(
            descriptor,
            &root,
            &pin,
            control,
            source,
            &current,
            &mut grant,
            &mut collector,
            &mut renewal,
            reconnect.as_ref().map(|retry| retry.deadline),
            protocol,
        ) {
            Ok(()) => {
                control.record_expiry(descriptor, expires);
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                if !matches!(control.phase(), Phase::SourceUnavailable | Phase::ConsentExpired) {
                    control.publish(Phase::PermissionDenied);
                }
                return Err(error);
            }
            Err(_) if !control.live() => return Ok(()),
            Err(error) => {
                if collector.acknowledged != acknowledged {
                    reconnect = None;
                }
                let now = Instant::now();
                let Some(next) = reconnect
                    .get_or_insert_with(|| Reconnect::new(now))
                    .next_attempt(now)
                else {
                    return Err(error);
                };
                control.publish(Phase::Disconnected);
                collector.baseline = None;
                while control.live() && current() && Instant::now() < next {
                    thread::sleep(POLL.min(next.saturating_duration_since(Instant::now())));
                }
            }
        }
    }
    control.record_expiry(descriptor, expires);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn endpoint_exchange(
    descriptor: &SessionDescriptor,
    root: &[u8],
    pin: &Fingerprint,
    control: &Control,
    source: &impl EndpointSource,
    current: impl Fn() -> bool,
    grant: &mut Option<PermissionReceipt>,
    collector: &mut Collector,
    renewal: &mut EndpointRenewal,
    retry_deadline: Option<Instant>,
    protocol: CounterProtocol,
) -> io::Result<()> {
    let connect_deadline = Instant::now() + CONNECTION_TIMEOUT;
    let connect_deadline =
        retry_deadline.map_or(connect_deadline, |deadline| deadline.min(connect_deadline));
    let connect_timeout = connect_deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(io::ErrorKind::TimedOut)?;
    let socket = TcpStream::connect_timeout(&descriptor.address, connect_timeout)?;
    let _lease = control.attach(&socket)?;
    let tls = handshake_protocol(
        socket,
        descriptor.address.ip(),
        root,
        pin,
        connect_deadline,
        protocol.alpn(),
    )
    .map_err(|error| {
        io::Error::from(if error == PairingTlsError::HandshakeTimedOut {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::PermissionDenied
        })
    })?;
    let mut channel = StreamOwned::new(tls.conn, DeadlineSocket::new(tls.sock));
    if protocol == CounterProtocol::Deferred {
        channel.sock.set_reconnect_deadline(retry_deadline);
    }
    write(
        &mut channel,
        &PeerRequest::Hello {
            version: protocol.hello_version(),
            endpoint_id: descriptor.scope.endpoint_id.clone(),
        },
    )?;
    if descriptor.renewal.is_some() { channel.sock.enable_renewal(); }
    let HostResponse::PermissionChallenge(challenge) = read(&mut channel)? else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    if !descriptor.matches(&challenge)
        || !control.live()
        || !current()
        || !descriptor.admits_collection_at(unix_ms()?)
        || grant.as_ref().is_some_and(|prior| {
            challenge.authorization_id.as_ref() != Some(&prior.authorization_id)
        })
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if let Err(error) = read_source(source, control) {
        return Err(error);
    }
    let signature = source.sign_permission(&challenge.transcript().ok_or_else(invalid)?)?;
    write(
        &mut channel,
        &PeerRequest::Proof {
            session_id: challenge.session_id.clone(),
            signature: lowercase_hex(&signature),
        },
    )?;
    let HostResponse::Granted(receipt) = read(&mut channel)? else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    if !receipt.matches(&challenge) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    *grant = Some(receipt.clone());
    control.publish(Phase::CollectorStarting);
    let connection_start = Instant::now();
    let mut collection = [0; 16];
    let collection_ready = getrandom::fill(&mut collection).is_ok();
    let mut sample_at = utc_sample_deadline(connection_start, unix_ms()?);
    loop {
        while control.live() && current() && Instant::now() < sample_at {
            thread::sleep(POLL.min(sample_at.saturating_duration_since(Instant::now())));
        }
        if !control.live() || !current() || unix_ms()? >= descriptor.expires_at_ms {
            return stop_endpoint(&mut channel, StopReason::Disconnected);
        }
        let renewed = renewal.maintain(
            descriptor, RenewalSource::Counter, &receipt.authorization_id,
            || {
                read_source(source, control)?;
                source.renewal_scope()
            },
            |transcript| source.sign_renewal(transcript),
            |request| exchange_lease(&mut channel, request),
            control,
        )?;
        if renewed {
            collector.pending = None;
            collector.baseline = None;
        }
        write(&mut channel, &PeerRequest::NextCounter {})?;
        let HostResponse::CounterChallenge(challenge) = read(&mut channel)? else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        if !control.live() || !current() || !descriptor.admits_collection_at(unix_ms()?) {
            return stop_endpoint(&mut channel, StopReason::Disconnected);
        }
        let signed_challenge = if protocol == CounterProtocol::Deferred {
            if challenge.expires_at_ms > descriptor.expires_at_ms { return Err(invalid()); }
            challenge.validated_deferred(&descriptor.scope, &receipt)
        } else { challenge.validated(&descriptor.scope, &receipt) }.ok_or_else(invalid)?;
        if protocol == CounterProtocol::Deferred {
            if let Some(pending) = collector.pending.as_ref() {
                match deferred::recover(&mut channel, pending, &challenge, &descriptor.scope)? {
                    Recovery::Accepted => {
                        if !control.live() || !current() {
                            return stop_endpoint(&mut channel, StopReason::Disconnected);
                        }
                        let sequence = pending.sequence;
                        if collector.record_deferred_ack(sequence) {
                            channel.sock.set_reconnect_deadline(None);
                        }
                        collector.discard_deferred_pending();
                        control.publish(Phase::Monitoring);
                    }
                    Recovery::RetryExact => {}
                    Recovery::Rebase => collector.discard_deferred_pending(),
                    Recovery::Wait => return Err(io::ErrorKind::WouldBlock.into()),
                }
            }
            if challenge.committed_through_seq == i64::MAX as u64 {
                return stop_endpoint(&mut channel, StopReason::Disconnected);
            }
        }
        if protocol != CounterProtocol::Deferred && collector.pending.as_ref().is_some_and(|pending| {
            pending.authorization_id != challenge.authorization_id
                || pending.session_id != challenge.session_id
                || challenge.committed_through_seq > pending.sequence
        }) {
            // Original bytes cannot be re-signed into a new challenge. Start after
            // the confirmed host checkpoint and leave the uncovered interval absent.
            collector.pending = None;
            collector.baseline = None;
        }
        let mut clock = None;
        if collector.pending.is_none() {
            let counts = match read_source(source, control) {
                Ok(counts) => counts,
                Err(error) => {
                    let reason = match control.phase() {
                        Phase::SourceUnavailable => StopReason::SourceUnavailable,
                        _ => StopReason::PermissionRevoked,
                    };
                    let _ = stop_endpoint(&mut channel, reason);
                    return Err(error);
                }
            };
            let time = unix_ms()?;
            let sampled_at = Instant::now();
            if let Some(aggregate) = collector.measure(
                sampled_at, time, counts, challenge.committed_through_seq + 1,
            ) {
                if collection_ready {
                    clock = clock_proof(
                        &challenge, &receipt, time, sampled_at.duration_since(connection_start), &collection,
                        |transcript| source.sign_clock(transcript),
                    );
                }
                let frame = EndpointCounterFrame::prepare(
                    &signed_challenge.scope,
                    &signed_challenge,
                    aggregate,
                    |bytes| {
                        if control.live() && current() {
                            source.sign_counter(bytes)
                        } else {
                            Err(io::ErrorKind::Interrupted.into())
                        }
                    },
                )
                .map_err(|_| invalid())?;
                collector.pending = Some(Pending {
                    authorization_id: challenge.authorization_id,
                    session_id: challenge.session_id,
                    sequence: aggregate.sequence,
                    frame: STANDARD.encode(frame.as_bytes()),
                });
            }
        }
        if !control.live() || !current() || !descriptor.admits_collection_at(unix_ms()?) {
            return stop_endpoint(&mut channel, StopReason::Disconnected);
        }
        if !renewal.live(descriptor) {
            return stop_endpoint(&mut channel, StopReason::Disconnected);
        }
        if let Some(pending) = collector.pending.as_ref() {
            write(
                &mut channel,
                &PeerRequest::Counter {
                    session_id: pending.session_id.clone(),
                    frame: pending.frame.clone(),
                    clock,
                },
            )?;
            if protocol == CounterProtocol::Deferred {
                let fresh = deferred::ack(&mut channel, pending, challenge.runtime_generation, &descriptor.scope)?;
                let sequence = pending.sequence;
                if !control.live() || !current() {
                    return stop_endpoint(&mut channel, StopReason::Disconnected);
                }
                if fresh && collector.record_deferred_ack(sequence) {
                    channel.sock.set_reconnect_deadline(None);
                }
            } else {
                let HostResponse::Committed(result) = read(&mut channel)? else {
                    return Err(io::ErrorKind::PermissionDenied.into());
                };
                if !result.matches(&receipt, &pending.session_id, pending.sequence) {
                    return Err(invalid());
                }
                collector.acknowledged = result.sequence;
            }
            collector.pending = None;
            control.publish(Phase::Monitoring);
        }
        let now = Instant::now();
        let (next, missed) = next_sample_deadline(sample_at, now);
        sample_at = next;
        if missed {
            collector.baseline = None;
            sample_at = utc_sample_deadline(now + Duration::from_millis(1), unix_ms()? + 1);
        }
    }
}

fn stop_endpoint(
    channel: &mut StreamOwned<rustls::ClientConnection, DeadlineSocket>,
    reason: StopReason,
) -> io::Result<()> {
    write(channel, &PeerRequest::Stop { reason })?;
    match read::<_, HostResponse>(channel)? {
        HostResponse::Stopped => Ok(()),
        _ => Err(invalid()),
    }
}

fn read_source(source: &impl EndpointSource, control: &Control) -> io::Result<[u64; 4]> {
    source.read().map_err(|error| {
        let phase = match error {
            crate::monitor_source::SourceError::PermissionDenied => Phase::PermissionDenied,
            _ => Phase::SourceUnavailable,
        };
        control.publish(phase);
        io::Error::from(io::ErrorKind::PermissionDenied)
    })
}

pub(crate) fn unix_ms() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)
}

#[cfg(test)]
#[path = "endpoint_telemetry_tests.rs"]
pub(crate) mod tests;
