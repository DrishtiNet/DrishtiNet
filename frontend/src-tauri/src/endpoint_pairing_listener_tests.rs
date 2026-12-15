//! [INPUT]: Uses synthetic bindings, accepted streams, and native scope decisions.
//! [OUTPUT]: Exercises listener admission, single-handshake ownership, and shutdown.
//! [POS]: Tests the native listener lifecycle without network access.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;

const GENERATION: u64 = 17;
const INTERFACE: &str = "4:en0";

fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 9], port))
}

fn scope() -> PairingListenerScope {
    PairingListenerScope {
        interface_id: INTERFACE.into(),
        address: address(0),
        generation: GENERATION,
        expires_at: Instant::now() + Duration::from_secs(30),
    }
}

#[derive(Default)]
struct Fixture {
    owner: ListenerSlot<FakeListener>,
    socket: Arc<FakeSocketState>,
}

impl Fixture {
    fn start(
        &mut self,
        scope: PairingListenerScope,
        confirm: impl Fn(&PairingListenerScope) -> bool + Send + Sync + 'static,
    ) -> io::Result<SocketAddr> {
        let socket = Arc::clone(&self.socket);
        self.owner.start_with(scope, confirm, move |approved| {
            assert_eq!(approved, address(0));
            Ok(FakeListener {
                address: address(43117),
                socket,
            })
        })
    }

    fn queue(&self, address: SocketAddr) -> mpsc::Receiver<()> {
        let (close, closed) = mpsc::channel();
        let previous = self
            .socket
            .pending
            .lock()
            .unwrap()
            .replace(FakeStream { address, close });
        assert!(previous.is_none());
        closed
    }
}

#[derive(Default)]
struct FakeSocketState {
    pending: Mutex<Option<FakeStream>>,
    accepts: AtomicUsize,
    closed: AtomicBool,
}

struct FakeListener {
    address: SocketAddr,
    socket: Arc<FakeSocketState>,
}

impl ListeningSocket for FakeListener {
    type Stream = FakeStream;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }

    fn accept(&self) -> io::Result<Self::Stream> {
        self.socket.accepts.fetch_add(1, Ordering::SeqCst);
        self.socket
            .pending
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }
}

impl Drop for FakeListener {
    fn drop(&mut self) {
        self.socket.pending.lock().unwrap().take();
        self.socket.closed.store(true, Ordering::SeqCst);
    }
}

struct FakeStream {
    address: SocketAddr,
    close: mpsc::Sender<()>,
}

impl HandshakeSocket for FakeStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }

    fn shutdown(&self) {
        let _ = self.close.send(());
    }
}

impl Drop for FakeStream {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[test]
fn defaults_off_and_rejects_invalid_bind_addresses() {
    let mut fixture = Fixture::default();
    assert!(fixture.owner.try_accept().unwrap().is_none());

    for invalid in [
        "0.0.0.0:0",
        "224.0.0.1:0",
        "255.255.255.255:0",
        "[::]:0",
        "[ff02::1%4]:0",
        "[::ffff:192.0.2.9]:0",
        "[fe80::1]:0",
    ] {
        let mut scope = scope();
        scope.address = invalid.parse().unwrap();
        let error = fixture.start(scope, |_| panic!("invalid address reached owner"));
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::AddrNotAvailable);
    }
}

#[test]
fn bind_requires_a_live_owner_decision_and_an_exact_bound_address() {
    let mut owner = ListenerSlot::<FakeListener>::default();
    let mut expired = scope();
    expired.expires_at = Instant::now();
    let result = owner.start_with(expired, |_| panic!("expired scope reached owner"), |_| {
        panic!("expired scope reached bind")
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);

    let result = owner.start_with(scope(), |_| false, |_| panic!("denied scope reached bind"));
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

    let result = owner.start_with(scope(), |_| true, |_| {
        Ok(FakeListener {
            address: SocketAddr::from(([192, 0, 2, 10], 43117)),
            socket: Arc::default(),
        })
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrNotAvailable);
    assert!(owner.try_accept().unwrap().is_none());
}

#[test]
fn changing_owner_scope_stops_accept_or_handoff() {
    for denied_at in [2, 3] {
        let mut fixture = Fixture::default();
        let socket = Arc::clone(&fixture.socket);
        let confirmations = AtomicUsize::new(0);
        let invitation = scope();
        let deadline = invitation.expires_at;
        let bound = fixture
            .start(invitation, move |checked| {
                assert_eq!(checked.interface_id, INTERFACE);
                assert_eq!(checked.address, address(0));
                assert_eq!(checked.generation, GENERATION);
                assert_eq!(checked.expires_at, deadline);
                let call = confirmations.fetch_add(1, Ordering::SeqCst) + 1;
                assert_eq!(socket.accepts.load(Ordering::SeqCst), if call == 3 { 1 } else { 0 });
                call != denied_at
            })
            .unwrap();

        let closed = fixture.queue(bound);
        assert!(matches!(fixture.owner.try_accept(), Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
        assert_eq!(fixture.socket.accepts.load(Ordering::SeqCst), denied_at - 2);
        assert!(fixture.socket.closed.load(Ordering::SeqCst));
        assert_eq!(closed.try_recv(), Ok(()));
    }
}

#[test]
fn rejects_a_connection_with_a_different_local_endpoint() {
    let mut fixture = Fixture::default();
    let bound = fixture.start(scope(), |_| true).unwrap();
    let closed = fixture.queue(address(bound.port() + 1));
    assert!(matches!(fixture.owner.try_accept(), Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable));
    assert_eq!(closed.try_recv(), Ok(()));
    assert!(fixture.socket.closed.load(Ordering::SeqCst));
}

#[test]
fn admits_one_handshake_and_stops_only_for_the_current_generation() {
    let mut fixture = Fixture::default();
    let bound = fixture.start(scope(), |_| true).unwrap();
    assert_eq!(bound, address(43117));
    let duplicate = fixture.start(scope(), |_| panic!("second listener reached owner"));
    assert_eq!(duplicate.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    assert!(fixture.owner.try_accept().unwrap().is_none());

    let first_closed = fixture.queue(bound);
    let first = fixture.owner.try_accept().unwrap().unwrap();
    let second_closed = fixture.queue(bound);
    fixture.owner.retire_generation(GENERATION - 1);
    assert!(fixture.owner.try_accept().unwrap().is_none());
    assert_eq!(fixture.socket.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(first_closed.try_recv(), Err(mpsc::TryRecvError::Empty));

    drop(first);
    assert_eq!(first_closed.try_recv(), Ok(()));
    let _second = fixture.owner.try_accept().unwrap().unwrap();
    fixture.owner.retire_generation(GENERATION);
    assert_eq!(second_closed.try_recv(), Ok(()));
    assert!(fixture.socket.closed.load(Ordering::SeqCst));
    assert!(fixture.owner.try_accept().unwrap().is_none());
}

#[test]
fn native_stop_shuts_down_a_handed_off_stream() {
    let mut fixture = Fixture::default();
    let bound = fixture.start(scope(), |_| true).unwrap();
    let closed = fixture.queue(bound);
    let _handshake = fixture.owner.try_accept().unwrap().unwrap();
    fixture.owner.stop();
    assert_eq!(closed.try_recv(), Ok(()));
    assert!(fixture.socket.closed.load(Ordering::SeqCst));
    assert!(fixture.owner.try_accept().unwrap().is_none());
}

#[test]
fn invitation_expiry_closes_the_listener_and_stream_without_another_poll() {
    let mut fixture = Fixture::default();
    let mut scope = scope();
    scope.expires_at = Instant::now() + Duration::from_secs(1);
    let bound = fixture.start(scope, |_| true).unwrap();
    let closed = fixture.queue(bound);
    let _handshake = fixture.owner.try_accept().unwrap().unwrap();
    assert_eq!(closed.recv_timeout(Duration::from_secs(3)), Ok(()));
    assert!(fixture.socket.closed.load(Ordering::SeqCst));
    assert!(fixture.owner.try_accept().unwrap().is_none());
}
