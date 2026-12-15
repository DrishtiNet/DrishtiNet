//! [INPUT]: A native telemetry TLS stream and bounded counter wire values.
//! [OUTPUT]: Deadline-bound socket I/O with an optional absolute cap for counter and flow recovery.
//! [POS]: Shares per-operation socket deadlines across counter and flow transports.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use rustls::StreamOwned;
use serde::Serialize;

use super::{LeaseReply, LeaseRequest};
use crate::endpoint_telemetry_wire::{
    invalid, receive, receive_bounded, send, send_bounded, HostResponse, PeerRequest,
};

pub(super) const MESSAGE_TIMEOUT: Duration = Duration::from_secs(7);

#[cfg(test)]
pub(super) fn trace_counter_error(stage: &str, error: &io::Error) {
    if std::env::var_os("DRISHTINET_TEST_COUNTER_TRACE").is_some() {
        eprintln!("counter fixture {stage}: {:?}", error.kind());
    }
}

pub(crate) struct DeadlineSocket {
    tcp: TcpStream,
    deadline: Instant,
    reconnect_deadline: Option<Instant>,
    renewable: bool,
}

impl DeadlineSocket {
    pub(crate) fn new(tcp: TcpStream) -> Self {
        Self {
            tcp,
            deadline: Instant::now() + MESSAGE_TIMEOUT,
            reconnect_deadline: None,
            renewable: false,
        }
    }

    pub(super) fn enable_renewal(&mut self) {
        self.renewable = true;
    }

    pub(crate) fn refresh(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    pub(crate) fn set_reconnect_deadline(&mut self, deadline: Option<Instant>) {
        self.reconnect_deadline = deadline;
    }

    #[cfg(test)]
    pub(crate) fn reconnect_deadline_for_test(&self) -> Option<Instant> {
        self.reconnect_deadline
    }

    pub(crate) fn check_reconnect_deadline(&self) -> io::Result<()> {
        if self
            .reconnect_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.reconnect_deadline
            .map_or(self.deadline, |cap| cap.min(self.deadline))
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.remaining()?))?;
        self.tcp.read(buffer)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.remaining()?))?;
        self.tcp.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.tcp.flush()
    }
}

pub(super) fn read<C, T>(channel: &mut StreamOwned<C, DeadlineSocket>) -> io::Result<T>
where
    C: std::ops::DerefMut,
    StreamOwned<C, DeadlineSocket>: Read,
    T: serde::de::DeserializeOwned,
{
    channel.sock.refresh(MESSAGE_TIMEOUT);
    channel.sock.check_reconnect_deadline()?;
    let frame = if channel.sock.renewable {
        receive_bounded(channel, super::renewal::MAX_RENEWAL_MESSAGE)?
    } else {
        receive(channel)?
    };
    channel.sock.check_reconnect_deadline()?;
    Ok(frame)
}

pub(super) fn write<C, T>(
    channel: &mut StreamOwned<C, DeadlineSocket>,
    response: &T,
) -> io::Result<()>
where
    C: std::ops::DerefMut,
    StreamOwned<C, DeadlineSocket>: Write,
    T: Serialize,
{
    channel.sock.refresh(MESSAGE_TIMEOUT);
    channel.sock.check_reconnect_deadline()?;
    if channel.sock.renewable {
        send_bounded(channel, response, super::renewal::MAX_RENEWAL_MESSAGE)
    } else {
        send(channel, response)
    }
}

pub(super) fn exchange_lease(
    channel: &mut StreamOwned<rustls::ClientConnection, DeadlineSocket>,
    request: LeaseRequest,
) -> io::Result<LeaseReply> {
    let request = match request {
        LeaseRequest::Begin(request) => PeerRequest::RenewRequest { request },
        LeaseRequest::Commit(proof) => PeerRequest::RenewCommit { proof },
    };
    write(channel, &request)?;
    match read(channel)? {
        HostResponse::RenewOffered(offer) => Ok(LeaseReply::Offered(offer)),
        HostResponse::Renewed(receipt) => Ok(LeaseReply::Committed(receipt)),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    #[test]
    fn counter_host_reconnect_deadline_survives_frame_timeout_refresh() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let mut socket = DeadlineSocket::new(stream);
        assert!(socket.check_reconnect_deadline().is_ok());
        socket.set_reconnect_deadline(Some(Instant::now()));
        socket.refresh(MESSAGE_TIMEOUT);
        assert_eq!(
            socket.remaining().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            socket.check_reconnect_deadline().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        socket.set_reconnect_deadline(None);
        assert!(socket.remaining().is_ok());
    }
}
