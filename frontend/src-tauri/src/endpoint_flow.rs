//! [INPUT]: Uses an approved remote-flow descriptor, pinned TLS, the enrolled endpoint signer, and the private broker.
//! [OUTPUT]: Runs a native flow session with bounded capture and receipt-driven reconnect.
//! [POS]: Serializes collection behind authorization, fences transport retirement, and retains one exact report for retry.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::StreamOwned;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    endpoint_counter_wire::{lowercase_hex, uuid_bytes},
    endpoint_enrollment::Fingerprint,
    endpoint_flow_wire::{
        Challenge, ClockObserved, ClockOffered, ClockProof, ClockReading, ClockStage, HostResponse, PeerRequest,
        Receipt, FLOW_MESSAGE_LIMIT,
    },
    endpoint_pairing_tls_client::{handshake_protocol, PairingTlsError, FLOW_ALPN},
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
    endpoint_telemetry::{
        renewal::{RenewalContext, RenewalOffer, RenewalProof, RenewalReceipt, RenewalRequest, RenewalSource, FLOW_DESCRIPTOR_VERSION},
        unix_ms, Control, DeadlineSocket, EndpointRenewal, HostRenewal, LeaseReply, LeaseRequest, Phase,
        SessionDescriptor, CONNECTION_TIMEOUT,
    },
    endpoint_telemetry_wire::{invalid, receive_bounded, send_bounded, StopReason},
    live_flow_delivery::LiveFlowBatch,
    live_flow_source::LiveFlowSourceError,
    live_flow_window::LiveFlowWindow,
};

#[path = "endpoint_flow_reconnect.rs"]
mod reconnect;
use reconnect::{advance_receipt, broker_reply, check_reconnect, handshake_budget, reconnect_live};

const LEGACY_DESCRIPTOR_VERSION: u8 = 2;
pub(crate) const DESCRIPTOR_VERSION: u8 = 3;

pub(crate) fn accepts_descriptor(version: u8) -> bool {
    matches!(version, LEGACY_DESCRIPTOR_VERSION | DESCRIPTOR_VERSION | FLOW_DESCRIPTOR_VERSION)
}

fn protocol_version(descriptor: &SessionDescriptor) -> u8 {
    match descriptor.version {
        FLOW_DESCRIPTOR_VERSION => 3,
        DESCRIPTOR_VERSION => 2,
        _ => 1,
    }
}
const WINDOW_RECEIVE_TIMEOUT: Duration = Duration::from_secs(15);
const PROTOCOL_TIMEOUT: Duration = Duration::from_secs(5);
const RECONNECT_WINDOW: Duration = Duration::from_secs(16);
const RECONNECT_DELAY: Duration = Duration::from_millis(350);
const POLL: Duration = Duration::from_millis(100);
const MAX_UNPROVEN_CONNECTIONS: u8 = 3;
const MIN_CHALLENGE_INTERVAL: Duration = Duration::from_secs(1);

pub(crate) trait HostBroker {
    fn permission(&self) -> io::Result<Challenge>;
    fn permit(
        &self,
        challenge: &Challenge,
        signature: &str,
        interface_index: u32,
        addresses: &BTreeSet<IpAddr>,
    ) -> io::Result<Receipt>;
    fn challenge(&self) -> io::Result<Challenge>;
    fn clock_offer(&self, session_id: &str, stage: ClockStage) -> io::Result<ClockOffered>;
    fn clock_observe(&self, session_id: &str, proof: &ClockProof) -> io::Result<ClockObserved>;
    fn submit(&self, session_id: &str, signature: &str, window: &str) -> io::Result<Receipt>;
    fn renewal_offer(&self, _request: &RenewalRequest) -> io::Result<RenewalOffer> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn renewal_commit(&self, _proof: &RenewalProof) -> io::Result<RenewalReceipt> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn leased_challenge(&self, lease_id: Option<&str>) -> io::Result<Challenge> {
        if lease_id.is_some() { return Err(io::ErrorKind::Unsupported.into()); }
        self.challenge()
    }
    fn leased_submit(&self, session_id: &str, signature: &str, window: &str, lease_id: Option<&str>) -> io::Result<Receipt> {
        if lease_id.is_some() { return Err(io::ErrorKind::Unsupported.into()); }
        self.submit(session_id, signature, window)
    }
    fn retire(&self, grant: &Challenge, reason: StopReason) -> io::Result<()>;
}

pub(crate) trait Capture {
    fn next_window(
        &mut self,
        last_end_ms: Option<u64>,
        active: impl Fn() -> bool,
    ) -> Result<LiveFlowWindow, LiveFlowSourceError>;
}

pub(crate) trait EndpointSource {
    type Capture: Capture;

    fn interface(&self) -> (u32, &BTreeSet<IpAddr>);
    fn open(&self) -> Result<Self::Capture, LiveFlowSourceError>;
    fn sign_permission(&self, transcript: &[u8]) -> io::Result<Vec<u8>>;
    fn sign_report(&self, transcript: &[u8]) -> io::Result<Vec<u8>>;
    fn sign_clock(&self, transcript: &[u8]) -> io::Result<Vec<u8>>;
    fn sign_renewal(&self, _transcript: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) fn host(
    listener: TcpListener,
    identity: EndpointPairingTlsServer,
    control: &Control,
    descriptor: &SessionDescriptor,
    grant: Challenge,
    broker: &impl HostBroker,
    current: impl Fn() -> bool,
) -> io::Result<()> {
    if !matches_descriptor(descriptor, &grant) {
        return Err(denied());
    }
    let mut state = HostState::default();
    let mut reconnect = None;
    let mut unproven = 0;
    let expires = descriptor.monotonic_expiry()?;
    let active = || control.live() && current() && Instant::now() < expires
        && unix_ms().is_ok_and(|now| now < descriptor.expires_at_ms);
    let result = (|| {
        listener.set_nonblocking(true)?;
        while active() && reconnect_live(reconnect, Instant::now()) {
            let socket = match listener.accept() {
                Ok((socket, _)) => socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(POLL);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let commits = state.commits;
            state.proven = false;
            let exchange = (|| {
                socket.set_nonblocking(false)?;
                socket.set_nodelay(true)?;
                let _lease = control.attach(&socket)?;
                let timeout = handshake_budget(reconnect, Instant::now(), CONNECTION_TIMEOUT)?;
                let (tls, _) = identity.accept(socket, timeout)?;
                let mut socket = DeadlineSocket::new(tls.sock);
                socket.set_reconnect_deadline(reconnect);
                host_exchange(
                    StreamOwned::new(tls.conn, socket),
                    &grant,
                    descriptor,
                    broker,
                    control,
                    &mut state,
                    active,
                )
            })();
            match exchange {
                Ok(()) => break,
                Err(error) if state.proven => {
                    if error.kind() == io::ErrorKind::PermissionDenied {
                        return Err(error);
                    }
                    control.publish(Phase::Disconnected);
                    unproven = 0;
                    if commits != state.commits || reconnect.is_none() {
                        reconnect = Some(Instant::now() + RECONNECT_WINDOW);
                    }
                }
                Err(error) => {
                    unproven += 1;
                    if reconnect.is_none() && unproven >= MAX_UNPROVEN_CONNECTIONS {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    })();
    control.record_expiry(descriptor, expires);
    if !state.retired {
        let retired = broker.retire(&grant, StopReason::Disconnected);
        return result.and(retired);
    }
    result
}

#[derive(Default)]
struct HostState {
    challenge: Option<Challenge>,
    proven: bool,
    retired: bool,
    commits: u64,
    renewal: HostRenewal,
}

fn host_exchange(
    mut channel: StreamOwned<rustls::ServerConnection, DeadlineSocket>,
    grant: &Challenge,
    descriptor: &SessionDescriptor,
    broker: &impl HostBroker,
    control: &Control,
    state: &mut HostState,
    active: impl Fn() -> bool,
) -> io::Result<()> {
    let PeerRequest::Hello {
        version,
        endpoint_id,
    } = read(&mut channel, PROTOCOL_TIMEOUT)?
    else {
        return Err(invalid());
    };
    if version != protocol_version(descriptor) || endpoint_id != grant.scope().endpoint_id || !active() {
        return Err(invalid());
    }
    let challenge = broker_reply(&channel.sock, || broker.permission())?;
    if !challenge.matches_grant(grant) {
        return Err(denied());
    }
    write(&mut channel, &HostResponse::Permission(challenge.clone()))?;
    let PeerRequest::Proof {
        session_id,
        signature,
        interface_index,
        local_addresses,
    } = read(&mut channel, PROTOCOL_TIMEOUT)?
    else {
        return Err(invalid());
    };
    if session_id != challenge.session_id || !active() {
        return Err(invalid());
    }
    let receipt = broker_reply(&channel.sock, || {
        broker.permit(&challenge, &signature, interface_index, &local_addresses)
    })?;
    if !receipt.matches(&challenge, None) {
        return Err(denied());
    }
    state.proven = true;
    write(&mut channel, &HostResponse::Granted(receipt))?;
    control.publish(Phase::CollectorStarting);
    let mut next_allowed = Instant::now();
    let mut clock_requests = 0;
    while active() {
        match read(&mut channel, WINDOW_RECEIVE_TIMEOUT)? {
            PeerRequest::NextFlow {
                acknowledged_session_id,
            } => {
                let acknowledged = state.challenge.as_ref().is_some_and(|previous| {
                    acknowledged_session_id.as_ref() == Some(&previous.session_id)
                        && previous.next_sequence == Some(state.commits)
                });
                if (!acknowledged && Instant::now() < next_allowed)
                    || acknowledged_session_id
                        .as_deref()
                        .is_some_and(|id| uuid_bytes(id).is_none())
                    || !active()
                {
                    return Err(invalid());
                }
                next_allowed = Instant::now() + MIN_CHALLENGE_INTERVAL;
                let now = unix_ms()?;
                if state
                    .challenge
                    .as_ref()
                    .is_some_and(|previous| previous.expires_at_ms <= now || acknowledged)
                {
                    state.challenge = None;
                }
                if state.challenge.is_none() {
                    let lease = state.renewal.admitted_lease(descriptor, control)?;
                    let challenge = broker_reply(&channel.sock, || broker.leased_challenge(lease))?;
                    if !challenge.matches_grant(grant) || challenge.next_sequence.is_none() {
                        return Err(denied());
                    }
                    state.challenge = Some(challenge);
                    clock_requests = 0;
                }
                write(
                    &mut channel,
                    &HostResponse::Challenge(state.challenge.clone().ok_or_else(invalid)?),
                )?;
            }
            PeerRequest::ClockOffer { session_id, stage } => {
                check_clock_request(version, &session_id, state, &mut clock_requests, &active)?;
                let offered = broker_reply(&channel.sock, || broker.clock_offer(&session_id, stage))?;
                write(&mut channel, &HostResponse::ClockOffered(offered))?;
            }
            PeerRequest::ClockObserve { session_id, proof } => {
                check_clock_request(version, &session_id, state, &mut clock_requests, &active)?;
                let observed = broker_reply(&channel.sock, || broker.clock_observe(&session_id, &proof))?;
                write(&mut channel, &HostResponse::ClockObserved(observed))?;
            }
            PeerRequest::Flow {
                session_id,
                sequence,
                signature,
                window,
            } => {
                let challenge = state
                    .challenge
                    .as_ref()
                    .filter(|item| {
                        item.session_id == session_id
                            && item.next_sequence == Some(sequence)
                            && unix_ms().is_ok_and(|now| now < item.expires_at_ms)
                    })
                    .ok_or_else(invalid)?;
                if !active() {
                    return Err(denied());
                }
                let lease = state.renewal.admitted_lease(descriptor, control)?;
                let receipt = broker_reply(&channel.sock, || {
                    broker.leased_submit(&session_id, &signature, &window, lease)
                })?;
                if !receipt.matches(challenge, Some(sequence)) {
                    return Err(invalid());
                }
                // Keep this challenge for exact retry until the endpoint acknowledges the receipt.
                advance_receipt(&mut channel.sock, &mut state.commits, sequence)?;
                write(&mut channel, &HostResponse::Committed(receipt))?;
                control.publish(Phase::Monitoring);
            }
            PeerRequest::RenewRequest { request } if version == 3 && active() => {
                control.publish(Phase::Renewing);
                let offer = state.renewal.offer(|_| RenewalContext::new(
                    descriptor, RenewalSource::Flow, &grant.authorization_id, interface_index, &local_addresses,
                ), &request, |request| broker_reply(&channel.sock, || broker.renewal_offer(request)))?;
                write(&mut channel, &HostResponse::RenewOffered(offer))?;
            }
            PeerRequest::RenewCommit { proof } if version == 3 && active() => {
                let result = state.renewal.commit(proof, |proof| {
                    broker_reply(&channel.sock, || broker.renewal_commit(proof))
                })?;
                state.challenge = None;
                clock_requests = 0;
                write(&mut channel, &HostResponse::Renewed(result))?;
            }
            PeerRequest::Stop { reason } => {
                broker.retire(grant, reason)?;
                state.retired = true;
                let _ = write(&mut channel, &HostResponse::Stopped);
                return Ok(());
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

fn check_clock_request(
    version: u8,
    session_id: &str,
    state: &HostState,
    requests: &mut u8,
    active: impl Fn() -> bool,
) -> io::Result<()> {
    if version < 2 || *requests >= 4 || !active() || !state.challenge.as_ref().is_some_and(|item| {
        item.session_id == session_id && item.next_sequence.is_some_and(|sequence| sequence > state.commits)
            && unix_ms().is_ok_and(|now| now < item.expires_at_ms)
    }) {
        return Err(invalid());
    }
    *requests += 1;
    Ok(())
}

#[derive(Default)]
struct EndpointState {
    grant: Option<Challenge>,
    acknowledged: Option<String>,
    pending: Option<Pending>,
    commits: u64,
    renewal: EndpointRenewal,
}

struct Pending {
    session_id: String,
    sequence: u64,
    request: PeerRequest,
}

pub(crate) fn endpoint(
    descriptor: &SessionDescriptor,
    control: &Control,
    source: &impl EndpointSource,
    current: impl Fn() -> bool,
) -> io::Result<()> {
    let (root, pin) = descriptor
        .pins()
        .filter(|_| accepts_descriptor(descriptor.version))
        .ok_or_else(invalid)?;
    let mut state = EndpointState::default();
    let mut reconnect = None;
    let mut delay = RECONNECT_DELAY;
    let expires = descriptor.monotonic_expiry()?;
    let active = || control.live() && current() && Instant::now() < expires
        && unix_ms().is_ok_and(|now| now < descriptor.expires_at_ms);
    while active() {
        let commits = state.commits;
        match endpoint_exchange(
            descriptor, &root, &pin, control, source, &mut state, active, reconnect,
        ) {
            Ok(()) => {
                control.record_expiry(descriptor, expires);
                return Ok(());
            }
            Err(_) if !active() => {
                control.record_expiry(descriptor, expires);
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                if !matches!(control.phase(), Phase::SourceUnavailable | Phase::ConsentExpired) {
                    control.publish(Phase::PermissionDenied);
                }
                return Err(error);
            }
            Err(error) => {
                if state.commits > commits {
                    reconnect = None;
                    delay = RECONNECT_DELAY;
                }
                let now = Instant::now();
                let deadline = *reconnect.get_or_insert(now + RECONNECT_WINDOW);
                let next_attempt = now + delay;
                if next_attempt >= deadline {
                    return Err(error);
                }
                control.publish(Phase::Disconnected);
                while active() && Instant::now() < next_attempt {
                    thread::sleep(POLL.min(next_attempt.saturating_duration_since(Instant::now())));
                }
                delay = (delay * 2).min(Duration::from_secs(2));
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
    state: &mut EndpointState,
    active: impl Fn() -> bool,
    mut retry_deadline: Option<Instant>,
) -> io::Result<()> {
    let connect_deadline = Instant::now() + CONNECTION_TIMEOUT;
    let connect_deadline =
        retry_deadline.map_or(connect_deadline, |deadline| deadline.min(connect_deadline));
    let connect_timeout = connect_deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(io::ErrorKind::TimedOut)?;
    let socket = TcpStream::connect_timeout(&descriptor.address, connect_timeout)?;
    socket.set_nodelay(true)?;
    let _lease = control.attach(&socket)?;
    let tls = handshake_protocol(
        socket,
        descriptor.address.ip(),
        root,
        pin,
        connect_deadline,
        FLOW_ALPN,
    )
    .map_err(flow_tls_error)?;
    let mut channel = StreamOwned::new(tls.conn, DeadlineSocket::new(tls.sock));
    channel.sock.set_reconnect_deadline(retry_deadline);
    write(
        &mut channel,
        &PeerRequest::Hello {
            version: protocol_version(descriptor),
            endpoint_id: descriptor.scope.endpoint_id.clone(),
        },
    )?;
    let HostResponse::Permission(challenge) = read(&mut channel, PROTOCOL_TIMEOUT)? else {
        return Err(denied());
    };
    if !matches_descriptor(descriptor, &challenge)
        || state
            .grant
            .as_ref()
            .is_some_and(|grant| !challenge.matches_grant(grant))
        || !active()
    {
        return Err(denied());
    }
    let (interface_index, addresses) = source.interface();
    channel.sock.check_reconnect_deadline()?;
    let capture = source.open();
    channel.sock.check_reconnect_deadline()?;
    let mut capture = capture.map_err(|error| {
        capture_problem(control, error);
        denied()
    })?;
    if !active() {
        return Err(denied());
    }
    let signature =
        source.sign_permission(&challenge.permission_transcript(interface_index, addresses)?)?;
    write(
        &mut channel,
        &PeerRequest::Proof {
            session_id: challenge.session_id.clone(),
            signature: lowercase_hex(&signature),
            interface_index,
            local_addresses: addresses.clone(),
        },
    )?;
    let HostResponse::Granted(receipt) = read(&mut channel, PROTOCOL_TIMEOUT)? else {
        return Err(denied());
    };
    if !receipt.matches(&challenge, None) {
        return Err(denied());
    }
    state.grant = Some(challenge.clone());
    let timing = if protocol_version(descriptor) >= 2 {
        let mut collection_id = [0; 16];
        getrandom::fill(&mut collection_id).map_err(|_| io::Error::other("clock session unavailable"))?;
        Some(CollectionClock { origin: Instant::now(), collection_id })
    } else {
        None
    };
    let mut previous_anchor = None;
    control.publish(Phase::CollectorStarting);
    loop {
        if !active() {
            return stop(&mut channel, StopReason::Disconnected);
        }
        let renewed = state.renewal.maintain(
            descriptor, RenewalSource::Flow, &challenge.authorization_id,
            || Ok((interface_index, addresses.clone())),
            |transcript| {
                check_reconnect(retry_deadline)?;
                // Reopening revalidates the exact native interface, addresses and capture permission.
                let reopened = source.open();
                check_reconnect(retry_deadline)?;
                capture = reopened.map_err(|error| {
                    capture_problem(control, error);
                    denied()
                })?;
                source.sign_renewal(transcript)
            },
            |request| exchange_lease(&mut channel, request),
            control,
        )?;
        if renewed {
            state.pending = None;
            state.acknowledged = None;
            previous_anchor = None;
        }
        write(
            &mut channel,
            &PeerRequest::NextFlow {
                acknowledged_session_id: state.acknowledged.clone(),
            },
        )?;
        let HostResponse::Challenge(report) = read(&mut channel, PROTOCOL_TIMEOUT)? else {
            return Err(denied());
        };
        let sequence = report.next_sequence.ok_or_else(invalid)?;
        if !report.matches_grant(&challenge)
            || state.acknowledged.as_ref() == Some(&report.session_id)
        {
            return Err(denied());
        }
        if state.pending.as_ref().is_some_and(|pending| {
            pending.session_id != report.session_id || pending.sequence != sequence
        }) {
            // The old challenge or its clock is unavailable. Never re-sign that observation.
            state.pending = None;
        }
        if state.pending.is_none() {
            let before = if let Some(clock) = &timing {
                observe_clock(&mut channel, &report, ClockStage::Before, &[0; 32], clock, source, &active)?
            } else {
                None
            };
            // Preserve collection cadence. A window already in progress remains eligible for retention.
            channel.sock.check_reconnect_deadline()?;
            let window = capture.next_window(report.last_end_ms, || {
                active()
                    && state.renewal.live(descriptor)
                    && reconnect_live(retry_deadline, Instant::now())
            });
            channel.sock.check_reconnect_deadline()?;
            let window = match window {
                Ok(window) => window,
                Err(_) if !active() => return stop(&mut channel, StopReason::Disconnected),
                Err(_) if !state.renewal.live(descriptor) => {
                    control.publish(Phase::ConsentExpired);
                    return stop(&mut channel, StopReason::Disconnected);
                }
                Err(error) => {
                    let reason = capture_problem(control, error);
                    let _ = stop(&mut channel, reason);
                    return Err(denied());
                }
            };
            if !active() || unix_ms()? >= report.expires_at_ms {
                return stop(&mut channel, StopReason::Disconnected);
            }
            let batch = LiveFlowBatch::prepare(&report.source_session_id, sequence as i64, &window)
                .map_err(|_| invalid())?;
            if let Some(clock) = &timing {
                if [before, previous_anchor].into_iter().flatten().any(|time| time <= window.start_ms) {
                    let digest = Sha256::digest(batch.as_bytes()).into();
                    observe_clock(&mut channel, &report, ClockStage::After, &digest, clock, source, &active)?;
                }
                previous_anchor = before;
            }
            let signature =
                source.sign_report(&report.report_transcript(sequence, batch.as_bytes())?)?;
            state.pending = Some(Pending {
                session_id: report.session_id.clone(),
                sequence,
                request: PeerRequest::Flow {
                    session_id: report.session_id.clone(),
                    sequence,
                    signature: lowercase_hex(&signature),
                    window: STANDARD.encode(batch.as_bytes()),
                },
            });
        }
        if !active() || !state.renewal.live(descriptor) {
            return stop(&mut channel, StopReason::Disconnected);
        }
        let pending = state.pending.as_ref().ok_or_else(invalid)?;
        write(&mut channel, &pending.request)?;
        let HostResponse::Committed(receipt) = read(&mut channel, PROTOCOL_TIMEOUT)? else {
            return Err(denied());
        };
        if !receipt.matches(&report, Some(sequence)) {
            return Err(invalid());
        }
        if advance_receipt(&mut channel.sock, &mut state.commits, sequence)? {
            retry_deadline = None;
        }
        state.acknowledged = Some(pending.session_id.clone());
        state.pending = None;
        control.publish(Phase::Monitoring);
    }
}

fn exchange_lease(
    channel: &mut StreamOwned<rustls::ClientConnection, DeadlineSocket>,
    request: LeaseRequest,
) -> io::Result<LeaseReply> {
    let request = match request {
        LeaseRequest::Begin(request) => PeerRequest::RenewRequest { request },
        LeaseRequest::Commit(proof) => PeerRequest::RenewCommit { proof },
    };
    write(channel, &request)?;
    match read(channel, PROTOCOL_TIMEOUT)? {
        HostResponse::RenewOffered(offer) => Ok(LeaseReply::Offered(offer)),
        HostResponse::Renewed(receipt) => Ok(LeaseReply::Committed(receipt)),
        _ => Err(invalid()),
    }
}

struct CollectionClock {
    origin: Instant,
    collection_id: [u8; 16],
}

fn observe_clock(
    channel: &mut StreamOwned<rustls::ClientConnection, DeadlineSocket>,
    report: &Challenge,
    stage: ClockStage,
    digest: &[u8; 32],
    clock: &CollectionClock,
    source: &impl EndpointSource,
    active: impl Fn() -> bool,
) -> io::Result<Option<u64>> {
    if !active() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let session_id = report.session_id.clone();
    write(channel, &PeerRequest::ClockOffer { session_id: session_id.clone(), stage })?;
    let HostResponse::ClockOffered(offered) = read(channel, PROTOCOL_TIMEOUT)? else {
        return Err(invalid());
    };
    let Some(offer) = offered.offer else {
        return Ok(None);
    };
    if !active() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let reading = ClockReading {
        endpoint_ms: unix_ms()?,
        elapsed_ms: u64::try_from(clock.origin.elapsed().as_millis()).map_err(|_| invalid())?,
        collection_id: clock.collection_id,
    };
    let transcript = report.clock_transcript(stage, &offer, reading, digest)?;
    let proof = ClockProof {
        nonce: offer.nonce, endpoint_ms: reading.endpoint_ms, elapsed_ms: reading.elapsed_ms,
        collection_id: lowercase_hex(&reading.collection_id),
        window_digest: lowercase_hex(digest),
        signature: lowercase_hex(&source.sign_clock(&transcript)?),
    };
    if !active() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    write(channel, &PeerRequest::ClockObserve { session_id, proof })?;
    let HostResponse::ClockObserved(observed) = read(channel, PROTOCOL_TIMEOUT)? else {
        return Err(invalid());
    };
    Ok(observed.accepted.then_some(reading.endpoint_ms))
}

fn flow_tls_error(error: PairingTlsError) -> io::Error {
    if error == PairingTlsError::HandshakeTimedOut {
        io::ErrorKind::TimedOut.into()
    } else {
        denied()
    }
}

fn matches_descriptor(descriptor: &SessionDescriptor, challenge: &Challenge) -> bool {
    accepts_descriptor(descriptor.version)
        && challenge.valid()
        && descriptor.scope == challenge.scope()
        && descriptor.runtime_generation == challenge.runtime_generation
        && descriptor.writer_generation == challenge.writer_generation
}

fn stop(
    channel: &mut StreamOwned<rustls::ClientConnection, DeadlineSocket>,
    reason: StopReason,
) -> io::Result<()> {
    write(channel, &PeerRequest::Stop { reason })?;
    if matches!(read(channel, PROTOCOL_TIMEOUT)?, HostResponse::Stopped) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn capture_problem(control: &Control, error: LiveFlowSourceError) -> StopReason {
    if error == LiveFlowSourceError::PermissionDenied {
        control.publish(Phase::PermissionDenied);
        StopReason::PermissionRevoked
    } else {
        control.publish(Phase::SourceUnavailable);
        StopReason::SourceUnavailable
    }
}

fn read<C, T>(stream: &mut StreamOwned<C, DeadlineSocket>, deadline: Duration) -> io::Result<T>
where
    C: std::ops::DerefMut,
    StreamOwned<C, DeadlineSocket>: Read,
    T: DeserializeOwned,
{
    stream.sock.refresh(deadline);
    stream.sock.check_reconnect_deadline()?;
    let result = receive_bounded(stream, FLOW_MESSAGE_LIMIT);
    stream.sock.check_reconnect_deadline()?;
    result
}

fn write<C: std::ops::DerefMut>(
    stream: &mut StreamOwned<C, DeadlineSocket>,
    message: &impl Serialize,
) -> io::Result<()>
where
    StreamOwned<C, DeadlineSocket>: Write,
{
    stream.sock.refresh(PROTOCOL_TIMEOUT);
    stream.sock.check_reconnect_deadline()?;
    let result = send_bounded(stream, message, FLOW_MESSAGE_LIMIT);
    stream.sock.check_reconnect_deadline()?;
    result
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[cfg(test)]
#[path = "endpoint_flow_tests.rs"]
mod tests;
