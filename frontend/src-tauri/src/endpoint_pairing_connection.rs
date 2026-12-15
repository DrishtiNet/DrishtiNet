//! [INPUT]: Uses a native listener lease, a trusted invitation, and a TLS pairing identity.
//! [OUTPUT]: Runs QR code confirmation and enrollment over pinned TLS. Returns the host's committed registry ID.
//! [POS]: Preserves revocation across TLS socket cloning and verifies the challenge and confirmed QR generation before signing.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    num::NonZeroU64,
    time::{Duration, Instant, SystemTime},
};

use rustls::{ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    danie_pake::{wire as pake, ShortCode},
    endpoint_enrollment::Fingerprint,
    endpoint_enrollment_exchange::CommittedEndpointId,
    endpoint_enrollment_io::EnrollmentStream,
    endpoint_enrollment_proof::{P256_SPKI_BYTES, PROTOCOL_LABEL, TRANSCRIPT_BYTES},
    endpoint_enrollment_protocol::{read_server_frame, write_client_frame, ClientFrame, ServerFrame},
    endpoint_invitation_bundle::InvitationBundle,
    endpoint_pairing_listener::PairingHandshake,
    endpoint_pairing_tls_client,
    endpoint_pairing_tls_server::EndpointPairingTlsServer,
};

const PAKE_TIMEOUT: Duration = Duration::from_secs(6);

pub(crate) struct PairingServerStream {
    tls: StreamOwned<ServerConnection, DeadlineSocket>,
    _lease: PairingHandshake,
}

impl PairingServerStream {
    pub(crate) fn accept(
        lease: PairingHandshake,
        identity: &EndpointPairingTlsServer,
        deadline: Instant,
    ) -> io::Result<(Self, Fingerprint)> {
        let (tls, pin) = identity.accept(lease.try_clone_socket()?, remaining(deadline)?)?;
        remaining(deadline)?;
        Ok((Self {
            tls: StreamOwned::new(tls.conn, DeadlineSocket { socket: tls.sock, deadline }),
            _lease: lease,
        }, pin))
    }
    pub(crate) fn confirm_short_code(
        &mut self,
        code: &ShortCode,
        invitation: &[u8; 16],
        generation: u64,
    ) -> io::Result<()> {
        let binding = self.tls.conn.export_keying_material(
            [0u8; 32], pake::EXPORT_LABEL, Some(invitation),
        ).map_err(|_| io::ErrorKind::PermissionDenied)?;
        let enrollment_deadline = self.tls.sock.deadline;
        self.tls.sock.shortest_deadline(Instant::now() + PAKE_TIMEOUT);
        let result = pake::confirm_host(&mut self.tls, code, invitation, generation, &binding);
        self.tls.sock.deadline = enrollment_deadline;
        result
    }

}

impl EnrollmentStream for PairingServerStream {
    fn read_until(&mut self, bytes: &mut [u8], deadline: Instant) -> io::Result<usize> {
        self.tls.sock.shortest_deadline(deadline);
        self.tls.read(bytes)
    }

    fn write_until(&mut self, bytes: &[u8], deadline: Instant) -> io::Result<usize> {
        self.tls.sock.shortest_deadline(deadline);
        self.tls.write(bytes)
    }

    fn flush_until(&mut self, deadline: Instant) -> io::Result<()> {
        self.tls.sock.shortest_deadline(deadline);
        self.tls.flush()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairingClientError {
    Scope,
    Transport,
    Protocol,
    Challenge,
    Denied,
    Signing,
}

/// Only call after native review of the exact imported invitation and signing identity.
pub(crate) fn join(
    socket: TcpStream,
    invitation: &InvitationBundle,
    peer_spki: [u8; P256_SPKI_BYTES],
    deadline: Instant,
    sign: impl FnOnce(&[u8; TRANSCRIPT_BYTES]) -> Result<Vec<u8>, ()>,
) -> Result<CommittedEndpointId, PairingClientError> {
    join_with_short_code(socket, invitation, peer_spki, deadline, None, sign)
}

pub(crate) fn join_with_short_code(
    socket: TcpStream,
    invitation: &InvitationBundle,
    peer_spki: [u8; P256_SPKI_BYTES],
    deadline: Instant,
    short_code: Option<&ShortCode>,
    sign: impl FnOnce(&[u8; TRANSCRIPT_BYTES]) -> Result<Vec<u8>, ()>,
) -> Result<CommittedEndpointId, PairingClientError> {
    use PairingClientError::*;
    if socket.peer_addr().ok() != Some(invitation.endpoint) {
        return Err(Scope);
    }
    let lifetime = invitation.expires_at.duration_since(SystemTime::now()).map_err(|_| Scope)?;
    let deadline = deadline.min(Instant::now().checked_add(lifetime).ok_or(Scope)?);
    let tls = endpoint_pairing_tls_client::handshake_before(
        socket, invitation.endpoint.ip(), &invitation.root_der, &invitation.leaf_spki_sha256, deadline,
    ).map_err(|_| Transport)?;
    remaining(deadline).map_err(|_| Transport)?;
    let mut tls = StreamOwned::new(tls.conn, DeadlineSocket { socket: tls.sock, deadline });
    let confirmed_generation = if let Some(code) = short_code {
        let binding = tls.conn.export_keying_material(
            [0u8; 32], pake::EXPORT_LABEL, Some(&invitation.invitation_id),
        ).map_err(|_| Transport)?;
        tls.sock.shortest_deadline(Instant::now() + PAKE_TIMEOUT);
        let generation = pake::confirm_endpoint(&mut tls, code, &invitation.invitation_id, &binding)
            .map_err(|_| Denied)?;
        tls.sock.deadline = deadline;
        Some(generation)
    } else {
        None
    };
    write_client_frame(&mut tls, &ClientFrame::Hello {
        invitation_id: invitation.invitation_id,
        secret: Zeroizing::new(*invitation.secret()),
        peer_spki,
    }).map_err(|_| Protocol)?;
    tls.flush().map_err(|_| Transport)?;
    let challenge = match read_server_frame(&mut tls).map_err(|_| Protocol)? {
        ServerFrame::Challenge(challenge) => challenge,
        ServerFrame::Denied => return Err(Denied),
        _ => return Err(Protocol),
    };
    if !matches_challenge(&challenge, invitation, &peer_spki, confirmed_generation) {
        return Err(Challenge);
    }
    remaining(deadline).map_err(|_| Transport)?;
    let signature = sign(&challenge).map_err(|_| Signing)?;
    write_client_frame(&mut tls, &ClientFrame::Signature(signature)).map_err(|_| Protocol)?;
    tls.flush().map_err(|_| Transport)?;
    let reply = read_server_frame(&mut tls).map_err(|_| Protocol)?;
    remaining(deadline).map_err(|_| Transport)?;
    match reply {
        ServerFrame::Accepted(id) if id[8] & 0xc0 == 0x80 => Ok(CommittedEndpointId(id)),
        ServerFrame::Denied => Err(Denied),
        _ => Err(Protocol),
    }
}

fn matches_challenge(
    challenge: &[u8; TRANSCRIPT_BYTES],
    invitation: &InvitationBundle,
    peer_spki: &[u8; P256_SPKI_BYTES],
    confirmed_generation: Option<NonZeroU64>,
) -> bool {
    let Some(data) = challenge.strip_prefix(PROTOCOL_LABEL) else { return false; };
    let (generation, data) = data.split_at(8);
    let (invitation_id, data) = data.split_at(16);
    let (server, data) = data.split_at(32);
    let (peer, _) = data.split_at(32);
    let peer_hash: Fingerprint = Sha256::digest(peer_spki).into();
    generation != [0; 8]
        && confirmed_generation.is_none_or(|confirmed| generation == confirmed.get().to_be_bytes())
        && invitation_id == invitation.invitation_id
        && server == invitation.leaf_spki_sha256 && peer == peer_hash
}

struct DeadlineSocket {
    socket: TcpStream,
    deadline: Instant,
}

impl DeadlineSocket {
    fn shortest_deadline(&mut self, deadline: Instant) {
        self.deadline = self.deadline.min(deadline);
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(remaining(self.deadline)?))?;
        self.socket.read(bytes)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(remaining(self.deadline)?))?;
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        self.socket.flush()
    }
}

impl Drop for DeadlineSocket {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline.checked_duration_since(Instant::now()).filter(|time| !time.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
#[path = "endpoint_pairing_connection_tests.rs"]
mod tests;
