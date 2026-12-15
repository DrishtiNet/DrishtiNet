//! [INPUT]: Uses a numeric socket address, enrollment credentials, public TLS identity, and a UTC clock sample.
//! [OUTPUT]: Encodes and decodes capped v1 invitations and exposes their exact UTC expiry in milliseconds.
//! [POS]: Defines the native out-of-band transfer format for an issued endpoint invitation.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::endpoint_enrollment::{Fingerprint, SECRET_BYTES};

pub(crate) const MAX_INVITATION_BUNDLE_BYTES: usize = 16 * 1024;

const MAGIC: &[u8] = b"DNINVITE";
const VERSION: u8 = 1;
const ADDRESS: u8 = 1;
const PORT: u8 = 2;
const INVITATION_ID: u8 = 3;
const SECRET: u8 = 4;
const EXPIRY: u8 = 5;
const ROOT_DER: u8 = 6;
const LEAF_SPKI_SHA256: u8 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvitationBundleError {
    InvalidHeader,
    InvalidVersion,
    InvalidField,
    InvalidLength,
    InvalidEndpoint,
    InvalidExpiry,
    Expired,
    TooLarge,
}

pub(crate) struct InvitationBundle {
    pub(crate) endpoint: SocketAddr,
    pub(crate) invitation_id: [u8; 16],
    secret: Box<Zeroizing<[u8; SECRET_BYTES]>>,
    pub(crate) expires_at: SystemTime,
    pub(crate) root_der: Vec<u8>,
    pub(crate) leaf_spki_sha256: Fingerprint,
}

pub(crate) struct EncodedInvitationBundle {
    document: Zeroizing<Vec<u8>>,
    pub(crate) expires_at_ms: u64,
}

impl EncodedInvitationBundle {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.document[..]
    }
}

impl fmt::Debug for EncodedInvitationBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EncodedInvitationBundle([redacted])")
    }
}

impl fmt::Debug for InvitationBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InvitationBundle([redacted])")
    }
}

impl InvitationBundle {
    pub(crate) fn new(
        endpoint: SocketAddr,
        invitation_id: [u8; 16],
        secret: &[u8; SECRET_BYTES],
        expires_at: SystemTime,
        root_der: Vec<u8>,
        leaf_spki_sha256: Fingerprint,
    ) -> Self {
        let mut stored_secret = Box::new(Zeroizing::new([0; SECRET_BYTES]));
        stored_secret.copy_from_slice(secret);
        Self {
            endpoint,
            invitation_id,
            secret: stored_secret,
            expires_at,
            root_der,
            leaf_spki_sha256,
        }
    }

    pub(crate) fn secret(&self) -> &[u8; SECRET_BYTES] {
        &self.secret
    }

    pub(crate) fn expires_at_ms(&self) -> Result<u64, InvitationBundleError> {
        self.expires_at.duration_since(UNIX_EPOCH).ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok())
            .ok_or(InvitationBundleError::InvalidExpiry)
    }

    /// V1 uses the magic and version followed by seven ordered fields. Each field
    /// is a one-byte tag, a big-endian u16 length, and its value. The expiry is
    /// a big-endian u64 count of UTC milliseconds since the Unix epoch.
    pub(crate) fn encode(
        &self,
        now: SystemTime,
    ) -> Result<EncodedInvitationBundle, InvitationBundleError> {
        if let SocketAddr::V6(address) = self.endpoint {
            // Scope IDs are local interface indices and cannot transfer to a peer.
            if address.scope_id() != 0 || address.flowinfo() != 0 {
                return Err(InvitationBundleError::InvalidEndpoint);
            }
        }
        if self.endpoint.port() == 0 {
            return Err(InvitationBundleError::InvalidEndpoint);
        }
        if self.root_der.is_empty() {
            return Err(InvitationBundleError::InvalidLength);
        }

        let ipv4;
        let ipv6;
        let address: &[u8] = match self.endpoint.ip() {
            IpAddr::V4(ip) => {
                ipv4 = ip.octets();
                &ipv4
            }
            IpAddr::V6(ip) => {
                ipv6 = ip.octets();
                &ipv6
            }
        };
        let port = self.endpoint.port().to_be_bytes();
        let expiry_ms = self.expires_at_ms()?;
        read_expiry(expiry_ms, now)?;
        let expiry = expiry_ms.to_be_bytes();
        let fields = [
            (ADDRESS, address),
            (PORT, port.as_slice()),
            (INVITATION_ID, self.invitation_id.as_slice()),
            (SECRET, &self.secret()[..]),
            (EXPIRY, expiry.as_slice()),
            (ROOT_DER, self.root_der.as_slice()),
            (LEAF_SPKI_SHA256, self.leaf_spki_sha256.as_slice()),
        ];
        let length = MAGIC.len() + 1 + fields.iter().map(|(_, value)| 3 + value.len()).sum::<usize>();
        if length > MAX_INVITATION_BUNDLE_BYTES {
            return Err(InvitationBundleError::TooLarge);
        }

        // Reserve the complete document before writing to avoid reallocating secret bytes.
        let mut document = Zeroizing::new(Vec::with_capacity(length));
        document.extend_from_slice(MAGIC);
        document.push(VERSION);
        for (tag, value) in fields {
            document.push(tag);
            document.extend_from_slice(&(value.len() as u16).to_be_bytes());
            document.extend_from_slice(value);
        }
        Ok(EncodedInvitationBundle { document, expires_at_ms: expiry_ms })
    }

    /// The native caller retains and zeroizes the input document after import.
    pub(crate) fn decode(
        document: &[u8],
        now: SystemTime,
    ) -> Result<Self, InvitationBundleError> {
        if document.len() > MAX_INVITATION_BUNDLE_BYTES {
            return Err(InvitationBundleError::TooLarge);
        }
        let Some((&version, mut fields)) = document
            .strip_prefix(MAGIC)
            .and_then(|fields| fields.split_first())
        else {
            return Err(InvitationBundleError::InvalidHeader);
        };
        if version != VERSION {
            return Err(InvitationBundleError::InvalidVersion);
        }

        let address = match read_field(&mut fields, ADDRESS)? {
            &[a, b, c, d] => IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            bytes => IpAddr::V6(Ipv6Addr::from(*fixed_field::<16>(bytes)?)),
        };
        let port = u16::from_be_bytes(*fixed_field(read_field(&mut fields, PORT)?)?);
        if port == 0 {
            return Err(InvitationBundleError::InvalidEndpoint);
        }
        let invitation_id = *fixed_field(read_field(&mut fields, INVITATION_ID)?)?;
        let secret = fixed_field(read_field(&mut fields, SECRET)?)?;
        let expiry_ms = u64::from_be_bytes(*fixed_field(read_field(&mut fields, EXPIRY)?)?);
        let root_der = read_field(&mut fields, ROOT_DER)?;
        if root_der.is_empty() {
            return Err(InvitationBundleError::InvalidLength);
        }
        let leaf_spki_sha256 = *fixed_field(read_field(&mut fields, LEAF_SPKI_SHA256)?)?;
        if !fields.is_empty() {
            return Err(InvitationBundleError::InvalidField);
        }
        let expires_at = read_expiry(expiry_ms, now)?;

        Ok(Self::new(
            SocketAddr::new(address, port),
            invitation_id,
            secret,
            expires_at,
            root_der.to_vec(),
            leaf_spki_sha256,
        ))
    }
}

fn read_field<'a>(
    fields: &mut &'a [u8],
    expected_tag: u8,
) -> Result<&'a [u8], InvitationBundleError> {
    let [tag, high, low, payload @ ..] = *fields else {
        return Err(InvitationBundleError::InvalidLength);
    };
    if *tag != expected_tag {
        return Err(InvitationBundleError::InvalidField);
    }
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    let value = payload
        .get(..length)
        .ok_or(InvitationBundleError::InvalidLength)?;
    *fields = &payload[length..];
    Ok(value)
}

fn fixed_field<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], InvitationBundleError> {
    bytes
        .try_into()
        .map_err(|_| InvitationBundleError::InvalidLength)
}

fn read_expiry(expiry_ms: u64, now: SystemTime) -> Result<SystemTime, InvitationBundleError> {
    let expires_at = UNIX_EPOCH
        .checked_add(Duration::from_millis(expiry_ms))
        .ok_or(InvitationBundleError::InvalidExpiry)?;
    if expires_at <= now {
        return Err(InvitationBundleError::Expired);
    }
    Ok(expires_at)
}

#[cfg(test)]
#[path = "endpoint_invitation_bundle_tests.rs"]
mod tests;
