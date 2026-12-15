//! [INPUT]: Uses caller-owned byte streams and the wire sizes for invitation and P-256 proof data.
//! [OUTPUT]: Reads and writes v1 client and server frames with redacted errors.
//! [POS]: Frames the enrollment exchange for the native transport and passes proof bytes to the enrollment layer.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

use crate::endpoint_enrollment::SECRET_BYTES;
use crate::endpoint_enrollment_proof::{P256_SIGNATURE_BYTES, P256_SPKI_BYTES, TRANSCRIPT_BYTES};

const VERSION: u8 = 1;
const CLIENT_HELLO: u8 = 1;
const CLIENT_SIGNATURE: u8 = 2;
const SERVER_CHALLENGE: u8 = 17;
const SERVER_ACCEPTED: u8 = 18;
const SERVER_DENIED: u8 = 19;

const UUID_BYTES: usize = 16;
const HELLO_BYTES: usize = UUID_BYTES + SECRET_BYTES + P256_SPKI_BYTES;

pub(crate) enum ClientFrame {
    Hello {
        invitation_id: [u8; UUID_BYTES],
        secret: Zeroizing<[u8; SECRET_BYTES]>,
        peer_spki: [u8; P256_SPKI_BYTES],
    },
    Signature(Vec<u8>),
}

pub(crate) enum ServerFrame {
    Challenge([u8; TRANSCRIPT_BYTES]),
    Accepted([u8; UUID_BYTES]),
    Denied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentProtocolError {
    InvalidVersion,
    InvalidKind,
    InvalidLength,
    Truncated,
    Io(io::ErrorKind),
}

pub(crate) fn read_client_frame(
    reader: &mut (impl Read + ?Sized),
) -> Result<ClientFrame, EnrollmentProtocolError> {
    let (kind, length) = read_header(reader)?;
    match kind {
        CLIENT_HELLO if length == HELLO_BYTES => {
            let mut invitation_id = [0; UUID_BYTES];
            let mut secret = Zeroizing::new([0; SECRET_BYTES]);
            let mut peer_spki = [0; P256_SPKI_BYTES];
            read_bytes(reader, &mut invitation_id)?;
            read_bytes(reader, &mut secret[..])?;
            read_bytes(reader, &mut peer_spki)?;
            Ok(ClientFrame::Hello {
                invitation_id,
                secret,
                peer_spki,
            })
        }
        CLIENT_SIGNATURE if P256_SIGNATURE_BYTES.contains(&length) => {
            let mut signature = vec![0; length];
            read_bytes(reader, &mut signature)?;
            Ok(ClientFrame::Signature(signature))
        }
        CLIENT_HELLO | CLIENT_SIGNATURE => Err(EnrollmentProtocolError::InvalidLength),
        _ => Err(EnrollmentProtocolError::InvalidKind),
    }
}

pub(crate) fn write_client_frame(
    writer: &mut (impl Write + ?Sized),
    frame: &ClientFrame,
) -> Result<(), EnrollmentProtocolError> {
    match frame {
        ClientFrame::Hello {
            invitation_id,
            secret,
            peer_spki,
        } => {
            write_header(writer, CLIENT_HELLO, HELLO_BYTES)?;
            write_bytes(writer, invitation_id)?;
            write_bytes(writer, &secret[..])?;
            write_bytes(writer, peer_spki)
        }
        ClientFrame::Signature(signature) => {
            if !P256_SIGNATURE_BYTES.contains(&signature.len()) {
                return Err(EnrollmentProtocolError::InvalidLength);
            }
            write_header(writer, CLIENT_SIGNATURE, signature.len())?;
            write_bytes(writer, signature)
        }
    }
}

pub(crate) fn read_server_frame(
    reader: &mut (impl Read + ?Sized),
) -> Result<ServerFrame, EnrollmentProtocolError> {
    let (kind, length) = read_header(reader)?;
    match kind {
        SERVER_CHALLENGE if length == TRANSCRIPT_BYTES => {
            let mut transcript = [0; TRANSCRIPT_BYTES];
            read_bytes(reader, &mut transcript)?;
            Ok(ServerFrame::Challenge(transcript))
        }
        SERVER_ACCEPTED if length == UUID_BYTES => {
            let mut endpoint_id = [0; UUID_BYTES];
            read_bytes(reader, &mut endpoint_id)?;
            Ok(ServerFrame::Accepted(endpoint_id))
        }
        SERVER_DENIED if length == 0 => Ok(ServerFrame::Denied),
        SERVER_CHALLENGE | SERVER_ACCEPTED | SERVER_DENIED => {
            Err(EnrollmentProtocolError::InvalidLength)
        }
        _ => Err(EnrollmentProtocolError::InvalidKind),
    }
}

pub(crate) fn write_server_frame(
    writer: &mut (impl Write + ?Sized),
    frame: &ServerFrame,
) -> Result<(), EnrollmentProtocolError> {
    match frame {
        ServerFrame::Challenge(transcript) => {
            write_header(writer, SERVER_CHALLENGE, TRANSCRIPT_BYTES)?;
            write_bytes(writer, transcript)
        }
        ServerFrame::Accepted(endpoint_id) => {
            write_header(writer, SERVER_ACCEPTED, UUID_BYTES)?;
            write_bytes(writer, endpoint_id)
        }
        ServerFrame::Denied => write_header(writer, SERVER_DENIED, 0),
    }
}

fn read_header(
    reader: &mut (impl Read + ?Sized),
) -> Result<(u8, usize), EnrollmentProtocolError> {
    let mut header = [0; 4];
    read_bytes(reader, &mut header)?;
    let [version, kind, high, low] = header;
    if version != VERSION {
        return Err(EnrollmentProtocolError::InvalidVersion);
    }
    Ok((kind, usize::from(u16::from_be_bytes([high, low]))))
}

fn write_header(
    writer: &mut (impl Write + ?Sized),
    kind: u8,
    length: usize,
) -> Result<(), EnrollmentProtocolError> {
    let length = u16::try_from(length).map_err(|_| EnrollmentProtocolError::InvalidLength)?;
    let [high, low] = length.to_be_bytes();
    write_bytes(writer, &[VERSION, kind, high, low])
}

fn read_bytes(
    reader: &mut (impl Read + ?Sized),
    bytes: &mut [u8],
) -> Result<(), EnrollmentProtocolError> {
    reader.read_exact(bytes).map_err(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof => EnrollmentProtocolError::Truncated,
        kind => EnrollmentProtocolError::Io(kind),
    })
}

fn write_bytes(
    writer: &mut (impl Write + ?Sized),
    bytes: &[u8],
) -> Result<(), EnrollmentProtocolError> {
    writer
        .write_all(bytes)
        .map_err(|error| EnrollmentProtocolError::Io(error.kind()))
}

#[cfg(test)]
#[path = "endpoint_enrollment_protocol_tests.rs"]
mod tests;
