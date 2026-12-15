//! [INPUT]: Uses native approval for one interface address, engine generation, and invitation deadline.
//! [OUTPUT]: Provides a default-off TCP listener and one revocable handshake stream.
//! [POS]: Owns socket lifetime between native approval and the caller's transport handshake.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) struct PairingListenerScope {
    pub(crate) interface_id: String,
    pub(crate) address: SocketAddr,
    pub(crate) generation: u64,
    pub(crate) expires_at: Instant,
}

pub(crate) type EndpointPairingListener = ListenerSlot<TcpListener>;

pub(crate) struct ListenerSlot<L: ListeningSocket> {
    active: Option<ActiveListener<L>>,
}

impl<L: ListeningSocket> Default for ListenerSlot<L> {
    fn default() -> Self {
        Self { active: None }
    }
}

impl ListenerSlot<TcpListener> {
    /// A zero port lets the OS choose the port for the approved numeric address.
    pub(crate) fn start(
        &mut self,
        scope: PairingListenerScope,
        confirm_scope: impl Fn(&PairingListenerScope) -> bool + Send + Sync + 'static,
    ) -> io::Result<SocketAddr> {
        self.start_with(scope, confirm_scope, |address| {
            let listener = TcpListener::bind(address)?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        })
    }
}

type ConfirmScope = Box<dyn Fn(&PairingListenerScope) -> bool + Send + Sync>;

struct ActiveListener<L: ListeningSocket> {
    scope: PairingListenerScope,
    confirm_scope: ConfirmScope,
    binding: Arc<Mutex<Option<Binding<L>>>>,
    expiry: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
}

struct Binding<L: ListeningSocket> {
    listener: L,
    address: SocketAddr,
    handshake: Weak<L::Stream>,
}

/// Keeps the handshake slot until the trusted caller drops the stream.
pub(crate) struct PairingHandshake<S = TcpStream>(Arc<S>);

impl PairingHandshake {
    /// Keep this lease alive alongside the cloned socket so retiring the listener shuts it down.
    pub(crate) fn try_clone_socket(&self) -> io::Result<TcpStream> {
        self.0.try_clone()
    }
}

impl Read for PairingHandshake {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.as_ref().read(buffer)
    }
}

impl Write for PairingHandshake {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.as_ref().write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.as_ref().flush()
    }
}

impl<L: ListeningSocket> ListenerSlot<L> {
    fn start_with(
        &mut self,
        scope: PairingListenerScope,
        confirm_scope: impl Fn(&PairingListenerScope) -> bool + Send + Sync + 'static,
        bind: impl FnOnce(SocketAddr) -> io::Result<L>,
    ) -> io::Result<SocketAddr> {
        if self.active.as_ref().is_some_and(|active| {
            Instant::now() < active.scope.expires_at && active.is_open()
        }) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "Pairing is active"));
        }
        self.stop();
        if !scope.valid_address() {
            return Err(address_error());
        }
        scope.confirm(&confirm_scope)?;
        let listener = bind(scope.address)?;
        let address = listener.local_addr()?;
        let mut expected = scope.address;
        if expected.port() == 0 {
            expected.set_port(address.port());
        }
        if address != expected || address.port() == 0 {
            return Err(address_error());
        }

        scope.remaining()?;
        let binding = Arc::new(Mutex::new(Some(Binding {
            listener,
            address,
            handshake: Weak::new(),
        })));
        let expiring = Arc::clone(&binding);
        let deadline = scope.expires_at;
        let (cancel, cancelled) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("endpoint-pairing-expiry".into())
            .spawn(move || {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if cancelled.recv_timeout(remaining) == Err(mpsc::RecvTimeoutError::Timeout) {
                    close_binding(&expiring);
                }
            })?;
        self.active = Some(ActiveListener {
            scope,
            confirm_scope: Box::new(confirm_scope),
            binding,
            expiry: Some((cancel, worker)),
        });
        Ok(address)
    }

    /// Poll from the native owner. Scope confirmation must return promptly and check the
    /// interface/address, current generation, and the current invitation's deadline.
    pub(crate) fn try_accept(&mut self) -> io::Result<Option<PairingHandshake<L::Stream>>> {
        let Some(active) = self.active.as_ref() else {
            return Ok(None);
        };
        let result = active.try_accept();
        if result.is_err() {
            self.stop();
        }
        result
    }

    pub(crate) fn stop(&mut self) {
        self.active = None;
    }

    pub(crate) fn retire_generation(&mut self, generation: u64) {
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.scope.generation == generation)
        {
            self.stop();
        }
    }
}

impl<L: ListeningSocket> ActiveListener<L> {
    fn is_open(&self) -> bool {
        self.binding.lock().unwrap().is_some()
    }

    fn try_accept(&self) -> io::Result<Option<PairingHandshake<L::Stream>>> {
        if !self.is_open() {
            return Ok(None);
        }
        self.scope.confirm(&*self.confirm_scope)?;
        let stream = {
            let mut binding = self.binding.lock().unwrap();
            let Some(binding) = binding.as_mut() else {
                return Ok(None);
            };
            self.scope.remaining()?;
            if binding.handshake.upgrade().is_some() {
                return Ok(None);
            }
            let stream = match binding.listener.accept() {
                Ok(stream) => Arc::new(stream),
                Err(error)
                    if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };
            if stream.local_addr()? != binding.address {
                return Err(address_error());
            }
            binding.handshake = Arc::downgrade(&stream);
            stream
        };
        self.scope.confirm(&*self.confirm_scope)?;
        let binding = self.binding.lock().unwrap();
        self.scope.remaining()?;
        Ok(binding.as_ref().map(|_| PairingHandshake(stream)))
    }
}

impl<L: ListeningSocket> Drop for ActiveListener<L> {
    fn drop(&mut self) {
        close_binding(&self.binding);
        if let Some((cancel, worker)) = self.expiry.take() {
            drop(cancel);
            let _ = worker.join();
        }
    }
}

fn close_binding<L: ListeningSocket>(binding: &Mutex<Option<Binding<L>>>) {
    if let Some(binding) = binding.lock().unwrap().take() {
        drop(binding.listener);
        if let Some(stream) = binding.handshake.upgrade() {
            stream.shutdown();
        }
    }
}

impl PairingListenerScope {
    fn valid_address(&self) -> bool {
        if self.interface_id.is_empty() {
            return false;
        }
        match self.address {
            SocketAddr::V4(address) => {
                let ip = address.ip();
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
            }
            SocketAddr::V6(address) => {
                let ip = address.ip();
                let link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && ip.to_ipv4_mapped().is_none()
                    && address.flowinfo() == 0
                    && link_local == (address.scope_id() != 0)
            }
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.expires_at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Pairing expired"));
        }
        Ok(remaining)
    }

    fn confirm(&self, confirm_scope: &dyn Fn(&Self) -> bool) -> io::Result<()> {
        self.remaining()?;
        if !confirm_scope(self) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Pairing scope is inactive",
            ));
        }
        self.remaining()?;
        Ok(())
    }
}

fn address_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "Pairing address is outside the approved scope",
    )
}

pub(crate) trait ListeningSocket: Send + 'static {
    type Stream: HandshakeSocket;

    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn accept(&self) -> io::Result<Self::Stream>;
}

pub(crate) trait HandshakeSocket: Send + Sync + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn shutdown(&self);
}

impl ListeningSocket for TcpListener {
    type Stream = TcpStream;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }

    fn accept(&self) -> io::Result<Self::Stream> {
        let (stream, _) = self.accept()?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(HANDSHAKE_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_IO_TIMEOUT))?;
        Ok(stream)
    }
}

impl HandshakeSocket for TcpStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }

    fn shutdown(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
#[path = "endpoint_pairing_listener_tests.rs"]
mod tests;
