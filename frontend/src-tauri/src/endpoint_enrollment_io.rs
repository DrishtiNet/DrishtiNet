//! [INPUT]: Uses a caller-owned authenticated stream, its server pin, an absolute deadline, and native lifecycle callbacks.
//! [OUTPUT]: Yields the exact pending claim and writes the registry-backed decision on the same stream.
//! [POS]: Runs the enrollment codec and exchange in order, with stream I/O outside the lifecycle fence.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use crate::endpoint_enrollment::{
    EndpointEnrollment, Fingerprint, Invitation, OperatorDecision, PendingClaim, PublicKeyBinding,
};
use crate::endpoint_enrollment_exchange::{
    decide_enrollment, CommittedEndpointId, EndpointEnrollmentExchange, EnrollmentExchangeOutcome,
};
use crate::endpoint_enrollment_protocol::{
    read_client_frame, write_server_frame, ClientFrame, EnrollmentProtocolError, ServerFrame,
};

/// The owner authenticates the stream before admission. Each operation, including
/// any underlying TLS I/O, must honor the supplied absolute deadline.
pub(crate) trait EnrollmentStream {
    fn read_until(&mut self, bytes: &mut [u8], deadline: Instant) -> io::Result<usize>;
    fn write_until(&mut self, bytes: &[u8], deadline: Instant) -> io::Result<usize>;
    fn flush_until(&mut self, deadline: Instant) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentIoError {
    DeadlineExceeded,
    Protocol(EnrollmentProtocolError),
    Denied,
    InvalidOutcome,
}

pub(crate) struct ReceiveEnrollmentFrame<'a> {
    exchange: &'a mut EndpointEnrollmentExchange,
    frame: ClientFrame,
    deadline: Instant,
}

impl ReceiveEnrollmentFrame<'_> {
    /// Apply under the lifecycle fence with the current generation and invitation.
    pub(crate) fn apply(
        self,
        enrollment: &mut EndpointEnrollment,
        generation: u64,
        invitation: Option<&Invitation>,
    ) -> Result<EnrollmentExchangeOutcome, EnrollmentIoError> {
        check_deadline(self.deadline)?;
        Ok(self.exchange.receive(enrollment, generation, invitation, self.frame))
    }
}

/// The receive callback acquires and releases the lifecycle fence for each frame.
/// After any error the owner closes this stream.
pub(crate) fn begin_enrollment<'a, S: EnrollmentStream + ?Sized>(
    stream: &'a mut S,
    server_fingerprint: Fingerprint,
    deadline: Instant,
    mut receive: impl FnMut(ReceiveEnrollmentFrame<'_>)
        -> Result<EnrollmentExchangeOutcome, EnrollmentIoError>,
) -> Result<PendingEnrollment<'a, S>, EnrollmentIoError> {
    let mut io = DeadlineStream { stream, deadline };
    let mut exchange = EndpointEnrollmentExchange::new(server_fingerprint);

    let frame = read_client_frame(&mut io).map_err(protocol_error)?;
    check_deadline(deadline)?;
    let outcome = receive(ReceiveEnrollmentFrame {
        exchange: &mut exchange,
        frame,
        deadline,
    });
    check_deadline(deadline)?;
    match outcome? {
        EnrollmentExchangeOutcome::Reply(frame @ ServerFrame::Challenge(_)) => io.send(&frame)?,
        EnrollmentExchangeOutcome::Reply(ServerFrame::Denied) => return io.deny(),
        _ => return Err(EnrollmentIoError::InvalidOutcome),
    }

    let frame = read_client_frame(&mut io).map_err(protocol_error)?;
    check_deadline(deadline)?;
    let outcome = receive(ReceiveEnrollmentFrame {
        exchange: &mut exchange,
        frame,
        deadline,
    });
    check_deadline(deadline)?;
    match outcome? {
        EnrollmentExchangeOutcome::PendingConfirmation(claim) => Ok(PendingEnrollment { io, claim }),
        EnrollmentExchangeOutcome::Reply(ServerFrame::Denied) => io.deny(),
        _ => Err(EnrollmentIoError::InvalidOutcome),
    }
}

pub(crate) struct PendingEnrollment<'a, S: ?Sized> {
    io: DeadlineStream<'a, S>,
    claim: PendingClaim,
}

impl<S: EnrollmentStream + ?Sized> PendingEnrollment<'_, S> {
    pub(crate) fn claim(&self) -> &PendingClaim {
        &self.claim
    }

    /// Bound the native confirmation wait by the same deadline as the wire exchange.
    pub(crate) fn deadline(&self) -> Instant {
        self.io.deadline
    }

    /// Call after the native confirmation wait. The callback releases the lifecycle
    /// fence before returning. After any outcome the owner closes this stream.
    pub(crate) fn finish(
        mut self,
        decision: OperatorDecision,
        decide: impl FnOnce(DecidePendingEnrollment<'_>)
            -> Result<EnrollmentDecisionReply, EnrollmentIoError>,
    ) -> Result<(), EnrollmentIoError> {
        let deadline = self.deadline();
        check_deadline(deadline)?;
        let reply = decide(DecidePendingEnrollment {
            claim: &self.claim,
            decision,
            deadline,
        });
        check_deadline(deadline)?;
        let EnrollmentDecisionReply(frame) = reply?;
        if matches!(frame, ServerFrame::Denied) {
            return self.io.deny();
        }
        self.io.send(&frame)
    }
}

pub(crate) struct DecidePendingEnrollment<'a> {
    claim: &'a PendingClaim,
    decision: OperatorDecision,
    deadline: Instant,
}

pub(crate) struct EnrollmentDecisionReply(ServerFrame);

impl DecidePendingEnrollment<'_> {
    /// Apply under the current lifecycle fence. The registry callback uses the
    /// deadline and returns an ID only after verifying a durable commit receipt.
    pub(crate) fn apply(
        self,
        enrollment: &mut EndpointEnrollment,
        generation: u64,
        persist: impl FnOnce(&PublicKeyBinding, Instant) -> Result<CommittedEndpointId, ()>,
    ) -> Result<EnrollmentDecisionReply, EnrollmentIoError> {
        let deadline = self.deadline;
        check_deadline(deadline)?;
        let reply = decide_enrollment(enrollment, generation, self.claim, self.decision, |binding| {
            check_deadline(deadline).map_err(|_| ())?;
            persist(binding, deadline)
        });
        check_deadline(deadline)?;
        Ok(EnrollmentDecisionReply(reply))
    }
}

struct DeadlineStream<'a, S: ?Sized> {
    stream: &'a mut S,
    deadline: Instant,
}

impl<S: EnrollmentStream + ?Sized> DeadlineStream<'_, S> {
    fn send(&mut self, frame: &ServerFrame) -> Result<(), EnrollmentIoError> {
        write_server_frame(self, frame).map_err(protocol_error)?;
        self.flush()
            .map_err(|error| protocol_error(EnrollmentProtocolError::Io(error.kind())))
    }

    fn deny<T>(&mut self) -> Result<T, EnrollmentIoError> {
        self.send(&ServerFrame::Denied)?;
        Err(EnrollmentIoError::Denied)
    }

    fn run<T>(&mut self, operation: impl FnOnce(&mut S, Instant) -> io::Result<T>) -> io::Result<T> {
        let expired = || io::Error::from(io::ErrorKind::TimedOut);
        check_deadline(self.deadline).map_err(|_| expired())?;
        let result = operation(self.stream, self.deadline);
        check_deadline(self.deadline).map_err(|_| expired())?;
        result
    }
}

impl<S: EnrollmentStream + ?Sized> Read for DeadlineStream<'_, S> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.run(|stream, deadline| stream.read_until(bytes, deadline))
    }
}

impl<S: EnrollmentStream + ?Sized> Write for DeadlineStream<'_, S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.run(|stream, deadline| stream.write_until(bytes, deadline))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.run(|stream, deadline| stream.flush_until(deadline))
    }
}

fn check_deadline(deadline: Instant) -> Result<(), EnrollmentIoError> {
    if Instant::now() >= deadline {
        return Err(EnrollmentIoError::DeadlineExceeded);
    }
    Ok(())
}

fn protocol_error(error: EnrollmentProtocolError) -> EnrollmentIoError {
    if error == EnrollmentProtocolError::Io(io::ErrorKind::TimedOut) {
        return EnrollmentIoError::DeadlineExceeded;
    }
    EnrollmentIoError::Protocol(error)
}

#[cfg(test)]
#[path = "endpoint_enrollment_io_tests.rs"]
mod tests;
