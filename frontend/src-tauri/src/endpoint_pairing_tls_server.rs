//! [INPUT]: Uses a native-owned DER certificate chain, PKCS#8 key, and connected TCP stream.
//! [OUTPUT]: Establishes enrollment or counter TLS and returns the stream with its leaf SPKI fingerprint.
//! [POS]: Supplies the transport identity for the native endpoint enrollment exchange.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, IoSlice, Read, Write},
    net::{Shutdown, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

use rustls::{
    crypto::ring,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    version::TLS13,
    ServerConfig, ServerConnection, StreamOwned,
};
use sha2::{Digest, Sha256};
use x509_parser::{certificate::X509Certificate, prelude::FromDer};

use crate::{
    endpoint_enrollment::Fingerprint,
    endpoint_pairing_tls_client::ENROLLMENT_ALPN,
};
const MAX_CERTIFICATES: usize = 4;
const MAX_CERTIFICATE_BYTES: usize = 8 * 1024;
const MAX_KEY_BYTES: usize = 8 * 1024;
const MAX_HANDSHAKE_TIME: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairingTlsIdentityError {
    InvalidCertificateChain,
    InvalidPrivateKey,
    CertificateKeyMismatch,
    InvalidConfiguration,
}

pub(crate) struct EndpointPairingTlsServer {
    config: Arc<ServerConfig>,
    leaf_spki_sha256: Fingerprint,
    protocol: &'static [u8],
}

impl EndpointPairingTlsServer {
    pub(crate) fn leaf_spki_sha256(&self) -> Fingerprint {
        self.leaf_spki_sha256
    }

    /// Configure a single native identity from a leaf-first chain and an unencrypted PKCS#8 key.
    pub(crate) fn from_der(
        certificate_chain: &[&[u8]],
        pkcs8_key: &[u8],
    ) -> Result<Self, PairingTlsIdentityError> {
        Self::for_protocol(certificate_chain, pkcs8_key, ENROLLMENT_ALPN)
    }

    pub(crate) fn for_protocol(
        certificate_chain: &[&[u8]],
        pkcs8_key: &[u8],
        protocol: &'static [u8],
    ) -> Result<Self, PairingTlsIdentityError> {
        use PairingTlsIdentityError::{
            CertificateKeyMismatch, InvalidCertificateChain, InvalidConfiguration, InvalidPrivateKey,
        };

        let [leaf, intermediates @ ..] = certificate_chain else {
            return Err(InvalidCertificateChain);
        };
        if certificate_chain.len() > MAX_CERTIFICATES {
            return Err(InvalidCertificateChain);
        }
        let leaf_spki_sha256 = Sha256::digest(certificate_spki(leaf)?).into();
        for certificate in intermediates {
            certificate_spki(certificate)?;
        }
        if pkcs8_key.is_empty() || pkcs8_key.len() > MAX_KEY_BYTES {
            return Err(InvalidPrivateKey);
        }

        let key_der = PrivatePkcs8KeyDer::from(pkcs8_key).into();
        let signing_key = ring::sign::any_supported_type(&key_der).map_err(|_| InvalidPrivateKey)?;
        let certificates = certificate_chain
            .iter()
            .map(|der| CertificateDer::from(der.to_vec()))
            .collect();
        let identity = CertifiedKey::new(certificates, signing_key);
        identity.keys_match().map_err(|error| match error {
            rustls::Error::InconsistentKeys(_) => CertificateKeyMismatch,
            _ => InvalidCertificateChain,
        })?;

        let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| InvalidConfiguration)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(ProtocolCertificate(Arc::new(identity), protocol)));
        config.alpn_protocols = vec![protocol.to_vec()];
        // Every accepted handshake must present the configured leaf.
        config.send_tls13_tickets = 0;

        Ok(Self {
            config: Arc::new(config),
            leaf_spki_sha256,
            protocol,
        })
    }

    /// Take ownership of a connected blocking socket and restore its timeouts on success.
    pub(crate) fn accept(
        &self,
        mut socket: TcpStream,
        handshake_timeout: Duration,
    ) -> io::Result<(StreamOwned<ServerConnection, TcpStream>, Fingerprint)> {
        let deadline = Instant::now() + handshake_timeout.min(MAX_HANDSHAKE_TIME);
        match self.handshake(&mut socket, deadline) {
            Ok(connection) => Ok((StreamOwned::new(connection, socket), self.leaf_spki_sha256)),
            Err(error) => {
                let _ = socket.shutdown(Shutdown::Both);
                Err(error)
            }
        }
    }

    fn handshake(&self, socket: &mut TcpStream, deadline: Instant) -> io::Result<ServerConnection> {
        let mut connection = ServerConnection::new(self.config.clone()).map_err(io::Error::other)?;
        let read_timeout = socket.read_timeout()?;
        let write_timeout = socket.write_timeout()?;
        let mut io = HandshakeIo {
            socket,
            deadline,
            read_timeout,
            write_timeout,
        };
        connection.complete_io(&mut io)?;
        io.remaining()?;
        if connection.is_handshaking() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if connection.alpn_protocol() != Some(self.protocol) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid endpoint ALPN"));
        }
        socket.set_read_timeout(read_timeout)?;
        socket.set_write_timeout(write_timeout)?;
        Ok(connection)
    }
}

fn certificate_spki(der: &[u8]) -> Result<&[u8], PairingTlsIdentityError> {
    use PairingTlsIdentityError::InvalidCertificateChain;

    if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
        return Err(InvalidCertificateChain);
    }
    let (remaining, certificate) = X509Certificate::from_der(der).map_err(|_| InvalidCertificateChain)?;
    if !remaining.is_empty() {
        return Err(InvalidCertificateChain);
    }
    Ok(certificate.tbs_certificate.subject_pki.raw)
}

#[derive(Debug)]
struct ProtocolCertificate(Arc<CertifiedKey>, &'static [u8]);

impl ResolvesServerCert for ProtocolCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // rustls accepts an omitted ALPN extension by default.
        hello
            .alpn()?
            .any(|protocol| protocol == self.1)
            .then(|| self.0.clone())
    }
}

struct HandshakeIo<'a> {
    socket: &'a mut TcpStream,
    deadline: Instant,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl HandshakeIo<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(remaining)
    }

    fn apply_write_timeout(&self) -> io::Result<()> {
        let remaining = self.remaining()?;
        let timeout = remaining.min(self.write_timeout.unwrap_or(remaining));
        self.socket.set_write_timeout(Some(timeout))
    }
}

impl Read for HandshakeIo<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        let timeout = remaining.min(self.read_timeout.unwrap_or(remaining));
        self.socket.set_read_timeout(Some(timeout))?;
        self.socket.read(buffer)
    }
}

impl Write for HandshakeIo<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.apply_write_timeout()?;
        self.socket.write(buffer)
    }

    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        self.apply_write_timeout()?;
        self.socket.write_vectored(buffers)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(test)]
#[path = "endpoint_pairing_tls_server_tests.rs"]
mod tests;
