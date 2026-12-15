//! [INPUT]: Uses a flow session's original reconnect deadline, exact receipt sequence, and monotonic time.
//! [OUTPUT]: Caps reauthentication and clears recovery only after forward durable evidence.
//! [POS]: Keeps flow recovery progress separate from ordinary per-frame socket timeouts.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io,
    time::{Duration, Instant},
};

use crate::endpoint_telemetry::DeadlineSocket;

pub(super) fn reconnect_live(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_none_or(|until| now < until)
}

pub(super) fn check_reconnect(deadline: Option<Instant>) -> io::Result<()> {
    if !reconnect_live(deadline, Instant::now()) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

pub(super) fn handshake_budget(
    deadline: Option<Instant>,
    now: Instant,
    limit: Duration,
) -> io::Result<Duration> {
    match deadline {
        Some(until) if now < until => Ok(limit.min(until - now)),
        Some(_) => Err(io::ErrorKind::TimedOut.into()),
        None => Ok(limit),
    }
}

pub(super) fn advance_receipt(
    socket: &mut DeadlineSocket,
    committed: &mut u64,
    sequence: u64,
) -> io::Result<bool> {
    socket.check_reconnect_deadline()?;
    if sequence <= *committed {
        return Ok(false);
    }
    *committed = sequence;
    socket.set_reconnect_deadline(None);
    Ok(true)
}

pub(super) fn broker_reply<T>(
    socket: &DeadlineSocket,
    request: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    socket.check_reconnect_deadline()?;
    let reply = request();
    socket.check_reconnect_deadline()?;
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    fn connected_pair() -> (DeadlineSocket, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (DeadlineSocket::new(listener.accept().unwrap().0), peer)
    }

    #[test]
    fn resumed_tls_and_capture_share_the_original_boundary() {
        let limit = Duration::from_secs(3);
        let start = Instant::now();
        let cap = start + Duration::from_millis(50);
        let before = cap - Duration::from_millis(1);
        assert_eq!(handshake_budget(None, start, limit).unwrap(), limit);
        assert_eq!(
            handshake_budget(Some(cap), before, limit).unwrap(),
            Duration::from_millis(1)
        );
        assert!(reconnect_live(Some(cap), before));
        assert!(!reconnect_live(Some(cap), cap));
        assert_eq!(
            handshake_budget(Some(cap), cap, limit).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            handshake_budget(Some(cap), cap + limit, limit)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn only_the_first_forward_exact_receipt_clears_the_transport_cap() {
        let (mut socket, _peer) = connected_pair();
        let mut committed = 3;
        socket.set_reconnect_deadline(Some(Instant::now() + Duration::from_secs(10)));
        assert!(!advance_receipt(&mut socket, &mut committed, 3).unwrap());
        assert!(socket.reconnect_deadline_for_test().is_some());
        assert!(advance_receipt(&mut socket, &mut committed, 4).unwrap());
        assert_eq!(committed, 4);
        assert_eq!(socket.reconnect_deadline_for_test(), None);
        socket.set_reconnect_deadline(Some(Instant::now()));
        socket.refresh(Duration::from_secs(60));
        assert_eq!(
            advance_receipt(&mut socket, &mut committed, 5)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(committed, 4);
    }

    #[test]
    fn an_expired_reconnect_does_not_start_another_private_control_or_write() {
        let (mut socket, _peer) = connected_pair();
        socket.set_reconnect_deadline(Some(Instant::now()));
        let result: io::Result<()> = broker_reply(&socket, || panic!("stale broker dispatch"));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn buffered_flow_controls_do_not_bypass_an_expired_reconnect() {
        use super::super::{read, write};
        use crate::{
            endpoint_flow_wire::PeerRequest,
            endpoint_pairing_identity,
            endpoint_pairing_tls_client::{handshake_protocol, FLOW_ALPN},
            endpoint_pairing_tls_server::EndpointPairingTlsServer,
        };
        use rustls::StreamOwned;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let cert = endpoint_pairing_identity::issue(address.ip(), time::OffsetDateTime::now_utc())
            .unwrap();
        let tls = EndpointPairingTlsServer::for_protocol(
            &[cert.leaf_der()],
            cert.leaf_pkcs8(),
            FLOW_ALPN,
        )
        .unwrap();
        let pin = tls.leaf_spki_sha256();
        let (sent, delivered) = std::sync::mpsc::channel();
        let timeout = Duration::from_secs(3);

        std::thread::scope(|scope| {
            scope.spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let (tls, _) = tls.accept(tcp, timeout).unwrap();
                let mut server = StreamOwned::new(tls.conn, DeadlineSocket::new(tls.sock));
                delivered.recv_timeout(timeout).unwrap();
                server.sock.set_reconnect_deadline(Some(Instant::now()));
                let read_kind = read::<_, PeerRequest>(&mut server, timeout)
                    .err()
                    .unwrap()
                    .kind();
                assert_eq!(read_kind, io::ErrorKind::TimedOut);
                server.sock.set_reconnect_deadline(None);
                assert!(matches!(
                    read(&mut server, timeout).unwrap(),
                    PeerRequest::NextFlow { .. }
                ));
            });

            let tcp = TcpStream::connect(address).unwrap();
            let tls = handshake_protocol(
                tcp,
                address.ip(),
                cert.root_der(),
                &pin,
                Instant::now() + timeout,
                FLOW_ALPN,
            )
            .unwrap();
            let mut peer = StreamOwned::new(tls.conn, DeadlineSocket::new(tls.sock));
            let control = PeerRequest::NextFlow {
                acknowledged_session_id: None,
            };
            write(&mut peer, &control).unwrap();
            sent.send(()).unwrap();
            peer.sock.set_reconnect_deadline(Some(Instant::now()));
            assert_eq!(
                write(&mut peer, &control).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        });
    }
}
