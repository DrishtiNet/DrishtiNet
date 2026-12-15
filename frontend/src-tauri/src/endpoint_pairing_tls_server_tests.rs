//! [INPUT]: Uses ephemeral rcgen identities, rustls clients, and loopback TCP sockets.
//! [OUTPUT]: Verifies identity admission, leaf fingerprint, protocol negotiation, and failure closure.
//! [POS]: Exercises the native pairing TLS boundary with synthetic inputs.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{net::{Ipv4Addr, TcpListener}, thread};

use rcgen::{Certificate, CertificateParams, KeyPair, PublicKeyData};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, ProtocolVersion, RootCertStore};

use super::*;

const HOST: &str = "pairing.test";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(2);

fn identity() -> (Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (certificate, key)
}

fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    (server, client)
}

fn client_connection(certificate: &Certificate, alpn: &[&[u8]]) -> ClientConnection {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    ClientConnection::new(Arc::new(config), ServerName::try_from(HOST).unwrap()).unwrap()
}

#[test]
fn negotiates_tls13_and_returns_the_presented_leaf_spki_fingerprint() {
    let (cert, key) = identity();
    let server = EndpointPairingTlsServer::from_der(&[cert.der().as_ref()], key.serialized_der())
        .unwrap();
    let (server_socket, mut client_socket) = socket_pair();
    server_socket.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
    let handshake = thread::spawn(move || server.accept(server_socket, SOCKET_TIMEOUT).unwrap());

    let mut client = client_connection(&cert, &[b"http/1.1", ENROLLMENT_ALPN]);
    while client.is_handshaking() {
        client.complete_io(&mut client_socket).unwrap();
    }
    let (mut server, fingerprint) = handshake.join().unwrap();
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(client.alpn_protocol(), Some(ENROLLMENT_ALPN));
    assert_eq!(&client.peer_certificates().unwrap()[0], cert.der());
    let expected: Fingerprint = Sha256::digest(key.subject_public_key_info()).into();
    assert_eq!(fingerprint, expected);
    assert_eq!(server.sock.read_timeout().unwrap(), Some(SOCKET_TIMEOUT));
    assert_eq!(server.sock.write_timeout().unwrap(), None);

    let mut client = StreamOwned::new(client, client_socket);
    client.write_all(b"hello").unwrap();
    let mut input = [0_u8; 5];
    server.read_exact(&mut input).unwrap();
    assert_eq!(&input, b"hello");
    server.write_all(b"reply").unwrap();
    client.read_exact(&mut input).unwrap();
    assert_eq!(&input, b"reply");
}

#[test]
fn rejects_missing_or_wrong_alpn_during_negotiation() {
    let (cert, key) = identity();
    for protocols in [&[][..], &[b"http/1.1".as_slice()][..]] {
        let server =
            EndpointPairingTlsServer::from_der(&[cert.der().as_ref()], key.serialized_der()).unwrap();
        let (server_socket, mut client_socket) = socket_pair();
        let handshake = thread::spawn(move || server.accept(server_socket, SOCKET_TIMEOUT));
        let mut client = client_connection(&cert, protocols);
        assert!(client.complete_io(&mut client_socket).is_err());
        assert!(handshake.join().unwrap().is_err());
    }
}

#[test]
fn rejects_tls12_even_with_enrollment_alpn() {
    // A TLS 1.2 ClientHello with P-256, ECDSA, and the enrollment ALPN.
    let hello = b"\x16\x03\x01\x00\x5d\x01\x00\x00\x59\x03\x03\
                  \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
                  \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
                  \x00\x00\x02\xc0\x2b\x01\x00\x00\x2e\
                  \x00\x0a\x00\x04\x00\x02\x00\x17\
                  \x00\x0d\x00\x04\x00\x02\x04\x03\
                  \x00\x10\x00\x1a\x00\x18\x17drishtinet-enrollment/1";
    let (cert, key) = identity();
    let server = EndpointPairingTlsServer::from_der(&[cert.der().as_ref()], key.serialized_der())
        .unwrap();
    let (server_socket, mut client_socket) = socket_pair();
    client_socket.write_all(hello).unwrap();
    let error = server.accept(server_socket, SOCKET_TIMEOUT).err().unwrap();
    let tls_error = error.get_ref().and_then(|cause| cause.downcast_ref::<rustls::Error>());
    assert!(matches!(
        tls_error,
        Some(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::SupportedVersionsExtensionRequired
        ))
    ));
}

#[test]
fn rejects_malformed_oversized_and_mismatched_identities() {
    let (cert, key) = identity();
    let (_, other_key) = identity();
    let der = cert.der().as_ref();
    let oversized_certificate = vec![0; MAX_CERTIFICATE_BYTES + 1];
    let mut certificate_with_trailer = der.to_vec();
    certificate_with_trailer.push(0);
    let invalid_chains: &[&[&[u8]]] = &[
        &[],
        &[b"invalid DER"],
        &[&oversized_certificate],
        &[der, b"invalid intermediate"],
        &[&certificate_with_trailer],
        &[der; MAX_CERTIFICATES + 1],
    ];
    for chain in invalid_chains {
        assert_eq!(
            EndpointPairingTlsServer::from_der(chain, key.serialized_der()).err(),
            Some(PairingTlsIdentityError::InvalidCertificateChain)
        );
    }

    let oversized_key = vec![0; MAX_KEY_BYTES + 1];
    for invalid_key in [&[][..], b"invalid PKCS#8", &oversized_key] {
        assert_eq!(
            EndpointPairingTlsServer::from_der(&[der], invalid_key).err(),
            Some(PairingTlsIdentityError::InvalidPrivateKey)
        );
    }
    assert_eq!(
        EndpointPairingTlsServer::from_der(&[der], other_key.serialized_der()).err(),
        Some(PairingTlsIdentityError::CertificateKeyMismatch)
    );
}

#[test]
fn closes_a_socket_when_the_handshake_deadline_expires() {
    let (cert, key) = identity();
    let server = EndpointPairingTlsServer::from_der(&[cert.der().as_ref()], key.serialized_der())
        .unwrap();
    let (server_socket, mut client_socket) = socket_pair();
    let server_socket_clone = server_socket.try_clone().unwrap();
    let error = server.accept(server_socket, Duration::from_millis(100)).err().unwrap();
    assert!(matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock));
    assert_eq!(client_socket.read(&mut [0]).unwrap(), 0);
    drop(server_socket_clone);
}
