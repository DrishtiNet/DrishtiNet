//! [INPUT]: Uses a connected TCP stream and the reviewed invitation's numeric IP, root DER, and leaf SPKI digest.
//! [OUTPUT]: Returns an authenticated TLS 1.3 stream for one configured native peer protocol.
//! [POS]: Authenticates the pairing transport before the enrollment protocol writes the invitation secret.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use sha2::{Digest, Sha256};

pub(crate) const ENROLLMENT_ALPN: &[u8] = b"drishtinet-enrollment/1";
pub(crate) const COUNTER_ALPN: &[u8] = b"drishtinet-counters/1";
pub(crate) const COUNTER_DEFERRED_ALPN: &[u8] = b"drishtinet-counters/2";
pub(crate) const FLOW_ALPN: &[u8] = b"drishtinet-flow/1";
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairingTlsError {
    UnexpectedPeer,
    InvalidRoot,
    HandshakeFailed,
    HandshakeTimedOut,
    AlpnMismatch,
    PinMismatch,
}

/// Consumes the caller's connected, blocking socket and restores its I/O timeouts on success.
pub(crate) fn handshake(
    socket: TcpStream,
    expected_ip: IpAddr,
    root_der: &[u8],
    leaf_spki_sha256: &[u8; 32],
) -> Result<StreamOwned<ClientConnection, TcpStream>, PairingTlsError> {
    handshake_before(
        socket,
        expected_ip,
        root_der,
        leaf_spki_sha256,
        Instant::now() + HANDSHAKE_LIMIT,
    )
}

pub(crate) fn handshake_before(
    socket: TcpStream,
    expected_ip: IpAddr,
    root_der: &[u8],
    leaf_spki_sha256: &[u8; 32],
    deadline: Instant,
) -> Result<StreamOwned<ClientConnection, TcpStream>, PairingTlsError> {
    handshake_protocol(socket, expected_ip, root_der, leaf_spki_sha256, deadline, ENROLLMENT_ALPN)
}

pub(crate) fn handshake_protocol(
    mut socket: TcpStream,
    expected_ip: IpAddr,
    root_der: &[u8],
    leaf_spki_sha256: &[u8; 32],
    deadline: Instant,
    protocol: &'static [u8],
) -> Result<StreamOwned<ClientConnection, TcpStream>, PairingTlsError> {
    let deadline = deadline.min(Instant::now() + HANDSHAKE_LIMIT);
    if !(1..=8 * 1024).contains(&root_der.len()) {
        return Err(PairingTlsError::InvalidRoot);
    }
    let peer = socket
        .peer_addr()
        .map_err(|_| PairingTlsError::UnexpectedPeer)?;
    if peer.ip() != expected_ip {
        return Err(PairingTlsError::UnexpectedPeer);
    }
    let read_timeout = socket.read_timeout().map_err(redact_io)?;
    let write_timeout = socket.write_timeout().map_err(redact_io)?;

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(root_der))
        .map_err(|_| PairingTlsError::InvalidRoot)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| PairingTlsError::HandshakeFailed)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![protocol.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;

    let server_name = ServerName::IpAddress(expected_ip.into());
    let mut connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|_| PairingTlsError::HandshakeFailed)?;
    while connection.is_handshaking() {
        write_pending(&mut connection, &mut socket, deadline)?;
        socket
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(redact_io)?;
        match connection.read_tls(&mut socket) {
            Ok(0) => return Err(PairingTlsError::HandshakeFailed),
            Ok(_) => {
                connection
                    .process_new_packets()
                    .map_err(|_| PairingTlsError::HandshakeFailed)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(redact_io(error)),
        }
    }

    if connection.alpn_protocol() != Some(protocol) {
        return Err(PairingTlsError::AlpnMismatch);
    }
    let leaf = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(PairingTlsError::HandshakeFailed)?;
    let parsed = ParsedCertificate::try_from(leaf).map_err(|_| PairingTlsError::HandshakeFailed)?;
    let actual_pin: [u8; 32] = Sha256::digest(parsed.subject_public_key_info().as_ref()).into();
    if &actual_pin != leaf_spki_sha256 {
        return Err(PairingTlsError::PinMismatch);
    }

    write_pending(&mut connection, &mut socket, deadline)?;
    socket.set_read_timeout(read_timeout).map_err(redact_io)?;
    socket.set_write_timeout(write_timeout).map_err(redact_io)?;
    remaining(deadline)?;
    Ok(StreamOwned::new(connection, socket))
}

fn write_pending(
    connection: &mut ClientConnection,
    socket: &mut TcpStream,
    deadline: Instant,
) -> Result<(), PairingTlsError> {
    while connection.wants_write() {
        socket
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(redact_io)?;
        match connection.write_tls(socket) {
            Ok(0) => return Err(PairingTlsError::HandshakeFailed),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(redact_io(error)),
        }
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration, PairingTlsError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or(PairingTlsError::HandshakeTimedOut)
}

fn redact_io(error: io::Error) -> PairingTlsError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => PairingTlsError::HandshakeTimedOut,
        _ => PairingTlsError::HandshakeFailed,
    }
}

#[cfg(test)]
#[path = "endpoint_pairing_tls_client_tests.rs"]
mod tests;
