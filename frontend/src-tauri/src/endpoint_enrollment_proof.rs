//! [INPUT]: Uses an active native enrollment scope, an invitation deadline, peer SPKI, OS entropy, and macOS Security.
//! [OUTPUT]: Provides a one-attempt P-256 proof challenge and returns `VerifiedPeer` after signature verification.
//! [POS]: Verifies possession before the native transport submits an invitation claim.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::ptr;
use std::time::{Duration, Instant};

use core_foundation_sys::base::{CFRelease, CFTypeRef};
use core_foundation_sys::data::CFDataCreate;
use core_foundation_sys::dictionary::{
    kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFDictionaryCreate,
};
use security_framework_sys::item::{
    kSecAttrKeyClass, kSecAttrKeyClassPublic, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom,
};
use security_framework_sys::key::{Algorithm, SecKeyCreateWithData, SecKeyVerifySignature};
use sha2::{Digest, Sha256};

use crate::endpoint_enrollment::{Fingerprint, Invitation, VerifiedPeer};

const PROOF_TTL: Duration = Duration::from_secs(30);
pub(crate) const PROTOCOL_LABEL: &[u8] = b"DrishtiNet endpoint enrollment proof v1\0";
pub(crate) const TRANSCRIPT_BYTES: usize = PROTOCOL_LABEL.len() + 8 + 16 + 32 + 32 + 32;
const P256_POINT_BYTES: usize = 65;
// DER header for id-ecPublicKey with named curve prime256v1 and a byte-aligned BIT STRING.
const P256_SPKI_PREFIX: &[u8; 26] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
pub(crate) const P256_SPKI_BYTES: usize = P256_SPKI_PREFIX.len() + P256_POINT_BYTES;
pub(crate) const P256_SIGNATURE_BYTES: std::ops::RangeInclusive<usize> = 8..=72;

/// The native owner supplies this scope from the active authorization.
/// The session ID is independent of the invitation secret and changes on replacement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrollmentProofScope {
    pub(crate) generation: u64,
    pub(crate) session_id: [u8; 16],
    pub(crate) server_spki_fingerprint: Fingerprint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentProofError {
    Expired,
    StaleScope,
    RandomnessUnavailable,
    InvalidPublicKey,
    PeerMismatch,
    InvalidSignature,
    PlatformUnavailable,
}

pub(crate) struct EnrollmentProofChallenge {
    scope: EnrollmentProofScope,
    peer_spki_fingerprint: Fingerprint,
    nonce: [u8; 32],
    expires_at: Instant,
}

impl EnrollmentProofChallenge {
    /// Issue under the native authorization for this exact invitation and pinned server key.
    pub(crate) fn issue(
        scope: EnrollmentProofScope,
        invitation: &Invitation,
        peer_spki: &[u8],
    ) -> Result<Self, EnrollmentProofError> {
        let now = Instant::now();
        if invitation.proof_scope(scope.server_spki_fingerprint) != scope {
            return Err(EnrollmentProofError::StaleScope);
        }
        let expires_at = invitation.expires_at().min(now + PROOF_TTL);
        if now >= expires_at {
            return Err(EnrollmentProofError::Expired);
        }
        p256_point(peer_spki)?;

        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| EnrollmentProofError::RandomnessUnavailable)?;
        Ok(Self {
            scope,
            peer_spki_fingerprint: Sha256::digest(peer_spki).into(),
            nonce,
            expires_at,
        })
    }

    /// The exact message for DER ECDSA P-256 with SHA-256.
    pub(crate) fn transcript(&self) -> [u8; TRANSCRIPT_BYTES] {
        let mut transcript = [0; TRANSCRIPT_BYTES];
        let (label, rest) = transcript.split_at_mut(PROTOCOL_LABEL.len());
        let (generation, rest) = rest.split_at_mut(8);
        let (session_id, rest) = rest.split_at_mut(16);
        let (server, rest) = rest.split_at_mut(32);
        let (peer, nonce) = rest.split_at_mut(32);
        label.copy_from_slice(PROTOCOL_LABEL);
        generation.copy_from_slice(&self.scope.generation.to_be_bytes());
        session_id.copy_from_slice(&self.scope.session_id);
        server.copy_from_slice(&self.scope.server_spki_fingerprint);
        peer.copy_from_slice(&self.peer_spki_fingerprint);
        nonce.copy_from_slice(&self.nonce);
        transcript
    }

    /// Consume on every attempt. The native owner supplies current scope under its lifecycle fence.
    pub(crate) fn verify(
        self,
        current_scope: EnrollmentProofScope,
        peer_spki: &[u8],
        signature: &[u8],
    ) -> Result<VerifiedPeer, EnrollmentProofError> {
        if self.scope != current_scope {
            return Err(EnrollmentProofError::StaleScope);
        }
        if Instant::now() >= self.expires_at {
            return Err(EnrollmentProofError::Expired);
        }
        if !P256_SIGNATURE_BYTES.contains(&signature.len()) {
            return Err(EnrollmentProofError::InvalidSignature);
        }
        let point = p256_point(peer_spki)?;
        let fingerprint: Fingerprint = Sha256::digest(peer_spki).into();
        if self.peer_spki_fingerprint != fingerprint {
            return Err(EnrollmentProofError::PeerMismatch);
        }

        verify_signature(point, &self.transcript(), signature)?;
        if Instant::now() >= self.expires_at {
            return Err(EnrollmentProofError::Expired);
        }
        VerifiedPeer::after_proof_of_possession(peer_spki.to_vec())
            .map_err(|_| EnrollmentProofError::InvalidPublicKey)
    }
}

fn p256_point(spki: &[u8]) -> Result<&[u8], EnrollmentProofError> {
    match spki.strip_prefix(P256_SPKI_PREFIX.as_slice()) {
        Some(point) if point.len() == P256_POINT_BYTES && point[0] == 0x04 => Ok(point),
        _ => Err(EnrollmentProofError::InvalidPublicKey),
    }
}

fn verify_signature(
    point: &[u8],
    transcript: &[u8],
    signature: &[u8],
) -> Result<(), EnrollmentProofError> {
    let point = cf_data(point).ok_or(EnrollmentProofError::PlatformUnavailable)?;
    // SAFETY: The dictionary keys and values are immutable system CFStrings.
    let attributes = unsafe {
        cf_dictionary(
            [kSecAttrKeyType.cast(), kSecAttrKeyClass.cast()],
            [
                kSecAttrKeyTypeECSECPrimeRandom.cast(),
                kSecAttrKeyClassPublic.cast(),
            ],
        )
    }
    .ok_or(EnrollmentProofError::PlatformUnavailable)?;
    // SAFETY: Both objects remain live, and Security imports the X9.63 point as a public key.
    let key = CfObject::new(unsafe {
        SecKeyCreateWithData(point.0.cast(), attributes.0.cast(), ptr::null_mut()).cast()
    })
    .ok_or(EnrollmentProofError::InvalidPublicKey)?;

    let message = cf_data(transcript).ok_or(EnrollmentProofError::PlatformUnavailable)?;
    let signature = cf_data(signature).ok_or(EnrollmentProofError::PlatformUnavailable)?;
    // SAFETY: The SecKey and both CFData objects remain live for this synchronous call.
    let valid = unsafe {
        SecKeyVerifySignature(
            key.0.cast_mut().cast(),
            Algorithm::ECDSASignatureMessageX962SHA256.into(),
            message.0.cast(),
            signature.0.cast(),
            ptr::null_mut(),
        )
    };
    if valid == 0 {
        return Err(EnrollmentProofError::InvalidSignature);
    }
    Ok(())
}

fn cf_data(bytes: &[u8]) -> Option<CfObject> {
    // SAFETY: CFDataCreate copies the supplied bytes during the call.
    CfObject::new(unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), bytes.len() as isize).cast() })
}

// The keys and values must be live Core Foundation objects until CFDictionaryCreate retains them.
unsafe fn cf_dictionary<const N: usize>(
    keys: [CFTypeRef; N],
    values: [CFTypeRef; N],
) -> Option<CfObject> {
    CfObject::new(unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            N as isize,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        )
        .cast()
    })
}

struct CfObject(CFTypeRef);

impl CfObject {
    fn new(object: CFTypeRef) -> Option<Self> {
        if object.is_null() {
            return None;
        }
        Some(Self(object))
    }
}

impl Drop for CfObject {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns one retained reference to a non-null object.
        unsafe { CFRelease(self.0) };
    }
}

#[cfg(test)]
#[path = "endpoint_enrollment_proof_tests.rs"]
mod tests;
