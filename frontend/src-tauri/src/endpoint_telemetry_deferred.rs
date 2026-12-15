//! [INPUT]: Uses an authenticated counter challenge, the current grant, and the original signed frame.
//! [OUTPUT]: Verifies v2 acknowledgments and resolves an exact pending frame through a bounded receipt read.
//! [POS]: Extends the negotiated counter exchange with read-only historical reconciliation.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io;

use rustls::StreamOwned;
use serde::Deserialize;

use crate::{
    endpoint_counter_deferred_wire::{DeferredRequest, DeferredResponse, Object, ReceiptSelector},
    endpoint_telemetry_wire::{invalid, CounterChallenge, PeerRequest, Scope},
};

use super::{
    read, write, CounterHostSession, CounterProtocol, DeadlineSocket, HostBroker, Pending,
};

pub(super) type ClientChannel = StreamOwned<rustls::ClientConnection, DeadlineSocket>;
pub(super) type ServerChannel = StreamOwned<rustls::ServerConnection, DeadlineSocket>;

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Request {
    Extension(Object<DeferredRequest>),
    Common(Object<PeerRequest>),
}

impl Request {
    pub(super) fn read(channel: &mut ServerChannel, protocol: CounterProtocol) -> io::Result<Self> {
        if protocol == CounterProtocol::Deferred {
            read(channel)
        } else {
            read(channel).map(|request| Self::Common(Object(request)))
        }
    }
}

pub(super) enum Recovery {
    Accepted,
    RetryExact,
    Rebase,
    Wait,
}

pub(super) fn selector(pending: &Pending, scope: &Scope) -> io::Result<ReceiptSelector> {
    let selector = ReceiptSelector::from_signed_frame(
        &pending.authorization_id,
        &pending.session_id,
        &scope.endpoint_id,
        &pending.frame,
    )?;
    if selector.sequence != pending.sequence {
        return Err(invalid());
    }
    Ok(selector)
}

pub(super) fn recover(
    channel: &mut ClientChannel,
    pending: &Pending,
    challenge: &CounterChallenge,
    scope: &Scope,
) -> io::Result<Recovery> {
    let expected = selector(pending, scope)?;
    if expected.authorization_id != challenge.authorization_id {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    write(
        channel,
        &DeferredRequest::Receipt {
            selector: expected.clone(),
        },
    )?;
    let Object(DeferredResponse::Receipt(reply)) = read(channel)? else {
        return Err(invalid());
    };
    if !receipt_matches(&reply, &expected, challenge) {
        return Err(invalid());
    }
    Ok(recovery_policy(
        reply.receipt().is_some(),
        &expected,
        challenge,
        reply.can_resample(),
    ))
}

pub(super) fn receipt_matches(
    reply: &crate::endpoint_counter_deferred_wire::ReceiptRead,
    expected: &ReceiptSelector,
    challenge: &CounterChallenge,
) -> bool {
    reply.matches(challenge.runtime_generation, expected)
        && (!reply.can_resample()
            || (challenge.session_id != expected.session_id
                && challenge.committed_through_seq < expected.sequence))
}

fn recovery_policy(
    found: bool,
    expected: &ReceiptSelector,
    challenge: &CounterChallenge,
    can_resample: bool,
) -> Recovery {
    if found {
        Recovery::Accepted
    } else if challenge.committed_through_seq >= expected.sequence {
        Recovery::Wait
    } else if challenge.session_id == expected.session_id {
        Recovery::RetryExact
    } else if can_resample {
        Recovery::Rebase
    } else {
        Recovery::Wait
    }
}

pub(super) fn ack(
    channel: &mut ClientChannel,
    pending: &Pending,
    generation: u64,
    scope: &Scope,
) -> io::Result<bool> {
    let Object(DeferredResponse::EvidenceAck(ack)) = read(channel)? else {
        return Err(invalid());
    };
    if !ack.matches(generation, &selector(pending, scope)?) {
        return Err(invalid());
    }
    Ok(!ack.duplicated)
}

pub(super) fn submit(
    broker: &impl HostBroker,
    session: &mut CounterHostSession,
    grant: &crate::endpoint_telemetry_wire::PermissionReceipt,
    session_id: &str,
    frame: &str,
    clock: Option<&crate::endpoint_telemetry_wire::CounterClockProof>,
    current: impl FnOnce() -> bool,
) -> io::Result<crate::endpoint_counter_deferred_wire::EvidenceAck> {
    let expected = ReceiptSelector::from_signed_frame(
        &grant.authorization_id,
        session_id,
        &grant.endpoint_id,
        frame,
    )?;
    session.record_deferred_attempt(&expected);
    let ack = broker.deferred_submit(session_id, frame, clock)?;
    if !ack.matches(grant.runtime_generation, &expected) || !current() {
        return Err(invalid());
    }
    session.record_commit(
        ack.selector.sequence,
        ack.duplicated,
        std::time::Instant::now(),
    )?;
    Ok(ack)
}

#[cfg(test)]
#[path = "endpoint_telemetry_deferred_tests.rs"]
mod tests;
