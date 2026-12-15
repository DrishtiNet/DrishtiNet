//! [INPUT]: Uses the pinned client with synthetic certificate authorities and loopback peers.
//! [OUTPUT]: Exercises certificate trust, IP SAN, ALPN, leaf pin, and handshake expiry.
//! [POS]: Verifies that the enrollment transport releases a stream only after peer authentication.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::thread::{self, JoinHandle};

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, PublicKeyData,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection};

use super::*;

const SERVER_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const OTHER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const APPLICATION_BYTE: u8 = 42;

fn root() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

struct ServerFixture {
    root: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pin: [u8; 32],
}

impl ServerFixture {
    fn new(ip_san: IpAddr, expired: bool) -> Self {
        let issuer = root();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![ip_san.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if expired {
            params.not_before = date_time_ymd(1999, 1, 1);
            params.not_after = date_time_ymd(2000, 1, 1);
        }
        let leaf = params.signed_by(&key, &issuer).unwrap();
        Self {
            root: issuer.der().clone(),
            leaf: leaf.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
            pin: Sha256::digest(key.subject_public_key_info()).into(),
        }
    }

    fn start(&self, alpn: Option<&[u8]>) -> (TcpStream, JoinHandle<Option<u8>>) {
        let (client, server) = connected_sockets();
        server.set_read_timeout(Some(HANDSHAKE_LIMIT)).unwrap();
        server.set_write_timeout(Some(HANDSHAKE_LIMIT)).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![self.leaf.clone()], self.key.clone_key().into())
        .unwrap();
        config.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
        let connection = ServerConnection::new(Arc::new(config)).unwrap();
        let receiver = thread::spawn(move || {
            let mut stream = StreamOwned::new(connection, server);
            let mut data = [0];
            stream.read_exact(&mut data).ok().map(|()| data[0])
        });
        (client, receiver)
    }

    fn assert_rejected(
        &self,
        reviewed_root: &[u8],
        reviewed_pin: &[u8; 32],
        alpn: Option<&[u8]>,
        error: PairingTlsError,
    ) {
        let (client, receiver) = self.start(alpn);
        let result = handshake(client, SERVER_IP, reviewed_root, reviewed_pin);
        assert_eq!(result.err(), Some(error));
        assert_eq!(receiver.join().unwrap(), None);
    }
}

fn connected_sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((SERVER_IP, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server)
}

#[test]
fn verified_server_receives_application_data() {
    let fixture = ServerFixture::new(SERVER_IP, false);
    let (client, receiver) = fixture.start(Some(ENROLLMENT_ALPN));
    client.set_read_timeout(Some(HANDSHAKE_LIMIT)).unwrap();
    let read_timeout = client.read_timeout().unwrap();
    let write_timeout = client.write_timeout().unwrap();

    let mut stream = handshake(client, SERVER_IP, fixture.root.as_ref(), &fixture.pin).unwrap();
    assert_eq!(stream.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(stream.sock.read_timeout().unwrap(), read_timeout);
    assert_eq!(stream.sock.write_timeout().unwrap(), write_timeout);
    stream.write_all(&[APPLICATION_BYTE]).unwrap();
    stream.flush().unwrap();
    assert_eq!(receiver.join().unwrap(), Some(APPLICATION_BYTE));
}

#[test]
fn pin_does_not_override_chain_ip_or_validity() {
    let fixture = ServerFixture::new(SERVER_IP, false);
    fixture.assert_rejected(
        root().der().as_ref(),
        &fixture.pin,
        Some(ENROLLMENT_ALPN),
        PairingTlsError::HandshakeFailed,
    );

    for fixture in [
        ServerFixture::new(OTHER_IP, false),
        ServerFixture::new(SERVER_IP, true),
    ] {
        fixture.assert_rejected(
            fixture.root.as_ref(),
            &fixture.pin,
            Some(ENROLLMENT_ALPN),
            PairingTlsError::HandshakeFailed,
        );
    }
}

#[test]
fn trusted_chain_does_not_override_pin_or_alpn() {
    let fixture = ServerFixture::new(SERVER_IP, false);
    let mut wrong_pin = fixture.pin;
    wrong_pin[0] ^= 1;
    fixture.assert_rejected(
        fixture.root.as_ref(),
        &wrong_pin,
        Some(ENROLLMENT_ALPN),
        PairingTlsError::PinMismatch,
    );
    fixture.assert_rejected(
        fixture.root.as_ref(),
        &fixture.pin,
        None,
        PairingTlsError::AlpnMismatch,
    );
}

#[test]
fn rejects_socket_connected_to_a_different_ip() {
    let fixture = ServerFixture::new(OTHER_IP, false);
    let (client, _peer) = connected_sockets();
    let result = handshake(client, OTHER_IP, fixture.root.as_ref(), &fixture.pin);
    assert_eq!(result.err(), Some(PairingTlsError::UnexpectedPeer));
}

#[test]
fn silent_peer_expires_the_handshake() {
    let fixture = ServerFixture::new(SERVER_IP, false);
    let (client, _peer) = connected_sockets();
    let result = handshake_before(
        client,
        SERVER_IP,
        fixture.root.as_ref(),
        &fixture.pin,
        Instant::now() + Duration::from_millis(100),
    );
    assert_eq!(result.err(), Some(PairingTlsError::HandshakeTimedOut));
}
