//! [INPUT]: Uses the active workspace generation, a transport-verified public key, and native operator consent. Uses getrandom for invitation entropy, SHA-256 and Darwin timingsafe_bcmp for verification, and zeroize for the delivery secret.
//! [OUTPUT]: Provides one-use invitations, one proof challenge per invitation, and a durable peer binding.
//! [POS]: Owns the macOS in-process enrollment slot between transport verification and native persistence.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::ffi::{c_int, c_void};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::endpoint_enrollment_proof::{EnrollmentProofChallenge, EnrollmentProofScope, TRANSCRIPT_BYTES};

pub(crate) const SECRET_BYTES: usize = 32;
const MAX_PUBLIC_KEY_BYTES: usize = 4096;
const INVITATION_TTL: Duration = Duration::from_secs(5 * 60);
pub(crate) type Fingerprint = [u8; 32];

extern "C" {
    fn timingsafe_bcmp(left: *const c_void, right: *const c_void, length: usize) -> c_int;
}

pub(crate) struct Invitation {
    secret: Box<Zeroizing<[u8; SECRET_BYTES]>>,
    expires_at: Instant,
    generation: u64,
    session_id: [u8; 16],
}

impl Invitation {
    /// Borrow only for native delivery through the operator-controlled channel.
    pub(crate) fn secret(&self) -> &[u8; SECRET_BYTES] {
        &self.secret
    }

    pub(crate) fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub(crate) fn proof_scope(&self, server_spki_fingerprint: Fingerprint) -> EnrollmentProofScope {
        EnrollmentProofScope {
            generation: self.generation,
            session_id: self.session_id,
            server_spki_fingerprint,
        }
    }
}

pub(crate) struct VerifiedPeer(PublicKeyBinding);

impl VerifiedPeer {
    /// The transport calls this only with the canonical DER SubjectPublicKeyInfo
    /// whose private-key possession it verified for this claim.
    pub(crate) fn after_proof_of_possession(public_key: Vec<u8>) -> Result<Self, EnrollmentError> {
        if public_key.is_empty() || public_key.len() > MAX_PUBLIC_KEY_BYTES {
            return Err(EnrollmentError::InvalidPublicKey);
        }
        Ok(Self(PublicKeyBinding {
            fingerprint: Sha256::digest(&public_key).into(),
            public_key,
        }))
    }
}

pub(crate) struct PublicKeyBinding {
    fingerprint: Fingerprint,
    public_key: Vec<u8>,
}

impl PublicKeyBinding {
    pub(crate) fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

pub(crate) struct PendingClaim(Arc<PublicKeyBinding>);

impl PendingClaim {
    pub(crate) fn fingerprint(&self) -> Fingerprint {
        self.0.fingerprint()
    }
}

pub(crate) enum OperatorDecision {
    Accept { fingerprint: Fingerprint },
    Decline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentError {
    StaleScope,
    RandomnessUnavailable,
    NoInvitation,
    Expired,
    InvalidPublicKey,
    InvalidSecret,
    InvalidProof,
    ProofAlreadyIssued,
    AlreadyClaimed,
    ClaimMismatch,
    FingerprintMismatch,
    Declined,
    PersistenceFailed,
}

enum InvitationState {
    Open([u8; 32]),
    Claimed(Arc<PublicKeyBinding>),
}

struct PendingInvitation {
    expires_at: Instant,
    session_id: [u8; 16],
    state: InvitationState,
    proof_issued: bool,
    proof: Option<EnrollmentProofChallenge>,
}

/// The native owner creates one slot per active workspace generation and
/// serializes lifecycle changes, claims, and persistence against that scope.
pub(crate) struct EndpointEnrollment {
    generation: Option<u64>,
    pending: Option<PendingInvitation>,
}

impl EndpointEnrollment {
    pub(crate) fn new(generation: u64) -> Self {
        Self {
            generation: Some(generation),
            pending: None,
        }
    }

    pub(crate) fn issue(&mut self, generation: u64) -> Result<Invitation, EnrollmentError> {
        self.cancel(generation)?;
        let mut secret = Box::new(Zeroizing::new([0; SECRET_BYTES]));
        getrandom::fill(&mut secret[..]).map_err(|_| EnrollmentError::RandomnessUnavailable)?;
        let mut session_id = [0; 16];
        getrandom::fill(&mut session_id).map_err(|_| EnrollmentError::RandomnessUnavailable)?;

        let expires_at = Instant::now() + INVITATION_TTL;
        self.pending = Some(PendingInvitation {
            expires_at,
            session_id,
            state: InvitationState::Open(Sha256::digest(&secret[..]).into()),
            proof_issued: false,
            proof: None,
        });
        Ok(Invitation {
            secret,
            expires_at,
            generation,
            session_id,
        })
    }

    /// The transport supplies the invitation secret after establishing its pinned TLS session.
    pub(crate) fn begin_proof(
        &mut self,
        invitation: &Invitation,
        secret: &[u8; SECRET_BYTES],
        server_fingerprint: Fingerprint,
        peer_spki: &[u8],
    ) -> Result<[u8; TRANSCRIPT_BYTES], EnrollmentError> {
        let scope = invitation.proof_scope(server_fingerprint);
        let pending = self.live_invitation(scope.generation)?;
        if pending.session_id != scope.session_id {
            return Err(EnrollmentError::StaleScope);
        }
        Self::require_secret(pending, secret)?;
        if pending.proof_issued {
            return Err(EnrollmentError::ProofAlreadyIssued);
        }
        let proof = EnrollmentProofChallenge::issue(scope, invitation, peer_spki)
            .map_err(|_| EnrollmentError::InvalidProof)?;
        let message = proof.transcript();
        pending.proof = Some(proof);
        pending.proof_issued = true;
        Ok(message)
    }

    /// The native owner supplies the current server pin under its generation fence.
    pub(crate) fn claim_with_proof(
        &mut self,
        generation: u64,
        server_fingerprint: Fingerprint,
        secret: &[u8; SECRET_BYTES],
        peer_spki: &[u8],
        signature: &[u8],
    ) -> Result<PendingClaim, EnrollmentError> {
        let pending = self.live_invitation(generation)?;
        // Only the holder of the current invitation can consume its proof attempt.
        Self::require_secret(pending, secret)?;
        let proof = pending.proof.take().ok_or(EnrollmentError::InvalidProof)?;
        let scope = EnrollmentProofScope {
            generation,
            session_id: pending.session_id,
            server_spki_fingerprint: server_fingerprint,
        };
        let peer = proof
            .verify(scope, peer_spki, signature)
            .map_err(|_| EnrollmentError::InvalidProof)?;
        self.claim(generation, secret, peer)
    }

    fn claim(
        &mut self,
        generation: u64,
        secret: &[u8; SECRET_BYTES],
        peer: VerifiedPeer,
    ) -> Result<PendingClaim, EnrollmentError> {
        let pending = self.live_invitation(generation)?;
        Self::require_secret(pending, secret)?;
        let binding = Arc::new(peer.0);
        pending.state = InvitationState::Claimed(Arc::clone(&binding));
        Ok(PendingClaim(binding))
    }

    fn require_secret(
        pending: &PendingInvitation,
        secret: &[u8; SECRET_BYTES],
    ) -> Result<(), EnrollmentError> {
        let InvitationState::Open(expected) = &pending.state else {
            return Err(EnrollmentError::AlreadyClaimed);
        };
        let submitted: [u8; 32] = Sha256::digest(secret).into();
        // SAFETY: Both pointers address readable arrays of exactly this length.
        let difference = unsafe {
            timingsafe_bcmp(
                expected.as_ptr().cast(),
                submitted.as_ptr().cast(),
                submitted.len(),
            )
        };
        if difference != 0 {
            return Err(EnrollmentError::InvalidSecret);
        }

        Ok(())
    }

    /// Apply the decision from trusted native UI under the workspace lifecycle fence.
    /// The persistence callback returns success only after a durable commit.
    pub(crate) fn decide(
        &mut self,
        generation: u64,
        claim: &PendingClaim,
        decision: OperatorDecision,
        persist: impl FnOnce(&PublicKeyBinding) -> Result<(), ()>,
    ) -> Result<Arc<PublicKeyBinding>, EnrollmentError> {
        let pending = self.live_invitation(generation)?;
        let InvitationState::Claimed(binding) = &pending.state else {
            return Err(EnrollmentError::ClaimMismatch);
        };
        if !Arc::ptr_eq(binding, &claim.0) {
            return Err(EnrollmentError::ClaimMismatch);
        }

        let binding = Arc::clone(binding);
        self.pending = None;
        let OperatorDecision::Accept { fingerprint } = decision else {
            return Err(EnrollmentError::Declined);
        };
        if fingerprint != binding.fingerprint() {
            return Err(EnrollmentError::FingerprintMismatch);
        }
        persist(&binding).map_err(|()| EnrollmentError::PersistenceFailed)?;
        Ok(binding)
    }

    pub(crate) fn cancel(&mut self, generation: u64) -> Result<(), EnrollmentError> {
        self.require_scope(generation)?;
        self.pending = None;
        Ok(())
    }

    pub(crate) fn retire_scope(&mut self, generation: u64) -> Result<(), EnrollmentError> {
        self.require_scope(generation)?;
        self.shutdown();
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) {
        self.pending = None;
        self.generation = None;
    }

    fn require_scope(&self, generation: u64) -> Result<(), EnrollmentError> {
        if self.generation == Some(generation) {
            Ok(())
        } else {
            Err(EnrollmentError::StaleScope)
        }
    }

    fn live_invitation(
        &mut self,
        generation: u64,
    ) -> Result<&mut PendingInvitation, EnrollmentError> {
        self.require_scope(generation)?;
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| Instant::now() >= pending.expires_at)
        {
            self.pending = None;
            return Err(EnrollmentError::Expired);
        }
        self.pending.as_mut().ok_or(EnrollmentError::NoInvitation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERATION: u64 = 7;
    const KEY: &[u8] = b"synthetic verified public key";

    fn peer() -> VerifiedPeer {
        VerifiedPeer::after_proof_of_possession(KEY.to_vec()).unwrap()
    }

    fn issue_and_claim(state: &mut EndpointEnrollment) -> (Invitation, PendingClaim) {
        let invitation = state.issue(GENERATION).unwrap();
        let claim = state
            .claim(GENERATION, invitation.secret(), peer())
            .unwrap();
        (invitation, claim)
    }

    fn approve(claim: &PendingClaim) -> OperatorDecision {
        OperatorDecision::Accept {
            fingerprint: claim.fingerprint(),
        }
    }

    #[test]
    fn expiry_invalidates_open_invitations_and_pending_claims() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let before = Instant::now();
        let invitation = state.issue(GENERATION).unwrap();
        assert!(invitation.expires_at() >= before + INVITATION_TTL);
        assert!(invitation.expires_at() <= Instant::now() + INVITATION_TTL);
        state.pending.as_mut().unwrap().expires_at = Instant::now();
        assert_eq!(
            state.claim(GENERATION, invitation.secret(), peer()).err(),
            Some(EnrollmentError::Expired)
        );
        assert!(state.pending.is_none());

        let (_, claim) = issue_and_claim(&mut state);
        state.pending.as_mut().unwrap().expires_at = Instant::now();
        assert_eq!(
            state
                .decide(GENERATION, &claim, approve(&claim), |_| panic!())
                .err(),
            Some(EnrollmentError::Expired)
        );
        assert!(state.pending.is_none());
    }

    #[test]
    fn accepted_claim_commits_the_verified_binding_once() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let (invitation, claim) = issue_and_claim(&mut state);
        let binding = state
            .decide(GENERATION, &claim, approve(&claim), |binding| {
                assert_eq!(binding.public_key(), KEY);
                assert_eq!(binding.fingerprint(), claim.fingerprint());
                Ok(())
            })
            .unwrap();
        assert_eq!(binding.public_key(), KEY);
        assert_eq!(
            state.claim(GENERATION, invitation.secret(), peer()).err(),
            Some(EnrollmentError::NoInvitation)
        );
        assert_eq!(
            state
                .decide(GENERATION, &claim, approve(&claim), |_| panic!())
                .err(),
            Some(EnrollmentError::NoInvitation)
        );
    }

    #[test]
    fn invalid_secret_and_duplicate_claims_cannot_replace_the_binding() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let invitation = state.issue(GENERATION).unwrap();
        let mut wrong_secret = Zeroizing::new(*invitation.secret());
        wrong_secret[0] ^= 1;
        assert_eq!(
            state.claim(GENERATION, &wrong_secret, peer()).err(),
            Some(EnrollmentError::InvalidSecret)
        );
        let claim = state
            .claim(GENERATION, invitation.secret(), peer())
            .unwrap();
        let other_peer = VerifiedPeer::after_proof_of_possession(b"second key".to_vec()).unwrap();
        assert_eq!(
            state
                .claim(GENERATION, invitation.secret(), other_peer)
                .err(),
            Some(EnrollmentError::AlreadyClaimed)
        );
        assert_eq!(
            state.claim(GENERATION, invitation.secret(), peer()).err(),
            Some(EnrollmentError::AlreadyClaimed)
        );
        assert!(state
            .decide(GENERATION, &claim, approve(&claim), |_| Ok(()))
            .is_ok());
    }

    #[test]
    fn rejects_empty_or_oversized_transport_keys() {
        for key in [Vec::new(), vec![0; MAX_PUBLIC_KEY_BYTES + 1]] {
            assert_eq!(
                VerifiedPeer::after_proof_of_possession(key).err(),
                Some(EnrollmentError::InvalidPublicKey),
            );
        }
    }

    #[test]
    fn mismatched_fingerprint_consumes_the_acceptance_attempt() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let (invitation, claim) = issue_and_claim(&mut state);
        let mut fingerprint = claim.fingerprint();
        fingerprint[0] ^= 1;
        assert_eq!(
            state
                .decide(
                    GENERATION,
                    &claim,
                    OperatorDecision::Accept { fingerprint },
                    |_| panic!(),
                )
                .err(),
            Some(EnrollmentError::FingerprintMismatch)
        );
        assert_eq!(
            state.claim(GENERATION, invitation.secret(), peer()).err(),
            Some(EnrollmentError::NoInvitation)
        );
    }

    #[test]
    fn cancelled_replaced_and_declined_claims_lose_authority() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let (invitation, cancelled) = issue_and_claim(&mut state);
        state.cancel(GENERATION).unwrap();
        assert_eq!(
            state.claim(GENERATION, invitation.secret(), peer()).err(),
            Some(EnrollmentError::NoInvitation)
        );
        assert_eq!(
            state
                .decide(GENERATION, &cancelled, approve(&cancelled), |_| panic!())
                .err(),
            Some(EnrollmentError::NoInvitation)
        );

        let (old_invitation, replaced) = issue_and_claim(&mut state);
        let invitation = state.issue(GENERATION).unwrap();
        assert_eq!(
            state
                .claim(GENERATION, old_invitation.secret(), peer())
                .err(),
            Some(EnrollmentError::InvalidSecret)
        );
        let claim = state
            .claim(GENERATION, invitation.secret(), peer())
            .unwrap();
        assert_eq!(claim.fingerprint(), replaced.fingerprint());
        assert_eq!(
            state
                .decide(GENERATION, &replaced, approve(&replaced), |_| panic!())
                .err(),
            Some(EnrollmentError::ClaimMismatch)
        );
        assert_eq!(
            state
                .decide(GENERATION, &claim, OperatorDecision::Decline, |_| panic!())
                .err(),
            Some(EnrollmentError::Declined)
        );
        assert!(state.pending.is_none());
    }

    #[test]
    fn stale_and_retired_generations_cannot_enroll() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let invitation = state.issue(GENERATION).unwrap();
        assert_eq!(
            state
                .claim(GENERATION + 1, invitation.secret(), peer())
                .err(),
            Some(EnrollmentError::StaleScope)
        );
        let claim = state
            .claim(GENERATION, invitation.secret(), peer())
            .unwrap();
        assert_eq!(
            state
                .decide(GENERATION + 1, &claim, approve(&claim), |_| panic!())
                .err(),
            Some(EnrollmentError::StaleScope)
        );
        state.retire_scope(GENERATION).unwrap();
        assert!(state.pending.is_none());
        assert_eq!(
            state
                .decide(GENERATION, &claim, approve(&claim), |_| panic!())
                .err(),
            Some(EnrollmentError::StaleScope)
        );
        assert_eq!(
            state.issue(GENERATION).err(),
            Some(EnrollmentError::StaleScope)
        );

        let mut next = EndpointEnrollment::new(GENERATION + 1);
        next.issue(GENERATION + 1).unwrap();
        next.shutdown();
        assert!(next.pending.is_none());
        assert_eq!(
            next.issue(GENERATION + 1).err(),
            Some(EnrollmentError::StaleScope)
        );
    }

    #[test]
    fn failed_or_uncertain_persistence_consumes_the_invitation() {
        let mut state = EndpointEnrollment::new(GENERATION);
        let (invitation, claim) = issue_and_claim(&mut state);
        assert_eq!(
            state
                .decide(GENERATION, &claim, approve(&claim), |_| Err(()))
                .err(),
            Some(EnrollmentError::PersistenceFailed)
        );
        assert_eq!(
            state.claim(GENERATION, invitation.secret(), peer()).err(),
            Some(EnrollmentError::NoInvitation)
        );
        assert_eq!(
            state
                .decide(GENERATION, &claim, approve(&claim), |_| panic!())
                .err(),
            Some(EnrollmentError::NoInvitation)
        );
    }
}
