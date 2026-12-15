//! [INPUT]: Uses synthetic native enrollment state and ephemeral macOS Security keys.
//! [OUTPUT]: Exercises transcript encoding, proof verification, scope, expiry, and replay rejection.
//! [POS]: Tests the native proof boundary before transport or operator confirmation.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use crate::endpoint_enrollment::EndpointEnrollment;
use core_foundation_sys::data::{CFDataGetBytePtr, CFDataGetLength};
use core_foundation_sys::number::{kCFNumberSInt32Type, CFNumberCreate};
use security_framework_sys::item::kSecAttrKeySizeInBits;
use security_framework_sys::key::{
    SecKeyCopyExternalRepresentation, SecKeyCopyPublicKey, SecKeyCreateRandomKey,
    SecKeyCreateSignature,
};

const GENERATION: u64 = 0x0102_0304_0506_0708;
const SERVER_PIN: Fingerprint = [0x26; 32];

struct FixtureKey {
    private_key: CfObject,
    spki: Vec<u8>,
}

impl FixtureKey {
    fn generate() -> Self {
        let bits = 256_i32;
        // SAFETY: CFNumberCreate copies the i32 while it is live.
        let size = CfObject::new(unsafe {
            CFNumberCreate(
                ptr::null(),
                kCFNumberSInt32Type,
                ptr::from_ref(&bits).cast(),
            )
            .cast()
        })
        .unwrap();
        // SAFETY: Both keys and values are live CF objects. No persistence attribute is set.
        let attributes = unsafe {
            cf_dictionary(
                [kSecAttrKeyType.cast(), kSecAttrKeySizeInBits.cast()],
                [kSecAttrKeyTypeECSECPrimeRandom.cast(), size.0],
            )
        }
        .unwrap();
        // SAFETY: The dictionary stays live while Security creates an ephemeral key.
        let private_key = CfObject::new(unsafe {
            SecKeyCreateRandomKey(attributes.0.cast(), ptr::null_mut()).cast()
        })
        .unwrap();
        // SAFETY: Security returned a live SecKey.
        let public_key =
            CfObject::new(unsafe { SecKeyCopyPublicKey(private_key.0.cast_mut().cast()).cast() })
                .unwrap();
        // SAFETY: The key is a live public SecKey.
        let point = CfObject::new(unsafe {
            SecKeyCopyExternalRepresentation(public_key.0.cast_mut().cast(), ptr::null_mut()).cast()
        })
        .unwrap();
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&data_bytes(&point));
        Self { private_key, spki }
    }

    fn sign(&self, transcript: &[u8]) -> Vec<u8> {
        let data = cf_data(transcript).unwrap();
        // SAFETY: The private SecKey and message CFData are live throughout signing.
        let signature = CfObject::new(unsafe {
            SecKeyCreateSignature(
                self.private_key.0.cast_mut().cast(),
                Algorithm::ECDSASignatureMessageX962SHA256.into(),
                data.0.cast(),
                ptr::null_mut(),
            )
            .cast()
        })
        .unwrap();
        data_bytes(&signature)
    }
}

fn data_bytes(data: &CfObject) -> Vec<u8> {
    // SAFETY: Callers pass CFData returned by Security. It remains live during the copy.
    unsafe {
        let length = CFDataGetLength(data.0.cast());
        assert!(length > 0);
        std::slice::from_raw_parts(CFDataGetBytePtr(data.0.cast()), length as usize).to_vec()
    }
}

fn invitation() -> Invitation {
    EndpointEnrollment::new(GENERATION)
        .issue(GENERATION)
        .unwrap()
}

fn issue(invitation: &Invitation, key: &FixtureKey) -> EnrollmentProofChallenge {
    EnrollmentProofChallenge::issue(invitation.proof_scope(SERVER_PIN), invitation, &key.spki)
        .unwrap()
}

#[test]
fn valid_proof_yields_an_enrollment_peer() {
    let key = FixtureKey::generate();
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let invitation = enrollment.issue(GENERATION).unwrap();
    let mut challenge = issue(&invitation, &key);
    challenge.nonce = [0x37; 32];

    let fingerprint: Fingerprint = Sha256::digest(&key.spki).into();
    let mut expected = b"DrishtiNet endpoint enrollment proof v1\0".to_vec();
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    expected.extend_from_slice(&invitation.proof_scope(SERVER_PIN).session_id);
    expected.extend_from_slice(&[0x26; 32]);
    expected.extend_from_slice(&fingerprint);
    expected.extend_from_slice(&[0x37; 32]);
    assert_eq!(challenge.transcript().as_slice(), expected.as_slice());

    assert!(challenge
        .verify(
            invitation.proof_scope(SERVER_PIN),
            &key.spki,
            &key.sign(&expected)
        )
        .is_ok());
    let transcript = enrollment
        .begin_proof(&invitation, invitation.secret(), SERVER_PIN, &key.spki)
        .unwrap();
    use crate::endpoint_enrollment_protocol::{read_server_frame, write_server_frame, ServerFrame};
    let mut wire = Vec::new();
    write_server_frame(&mut wire, &ServerFrame::Challenge(transcript)).unwrap();
    let ServerFrame::Challenge(transcript) = read_server_frame(&mut wire.as_slice()).unwrap() else {
        panic!("expected enrollment challenge");
    };
    let signature = key.sign(&transcript);
    let claim = enrollment
        .claim_with_proof(
            GENERATION,
            SERVER_PIN,
            invitation.secret(),
            &key.spki,
            &signature,
        )
        .unwrap();
    assert_eq!(claim.fingerprint(), fingerprint);
}

#[test]
fn rejects_a_substituted_spki_or_a_signature_from_another_key() {
    let key = FixtureKey::generate();
    let other_key = FixtureKey::generate();
    let invitation = invitation();

    let challenge = issue(&invitation, &key);
    let signature = other_key.sign(&challenge.transcript());
    assert_eq!(
        challenge
            .verify(
                invitation.proof_scope(SERVER_PIN),
                &other_key.spki,
                &signature
            )
            .err(),
        Some(EnrollmentProofError::PeerMismatch)
    );

    let challenge = issue(&invitation, &key);
    let signature = other_key.sign(&challenge.transcript());
    assert_eq!(
        challenge
            .verify(invitation.proof_scope(SERVER_PIN), &key.spki, &signature)
            .err(),
        Some(EnrollmentProofError::InvalidSignature)
    );
}

#[test]
fn rejects_a_signature_for_another_server_pin() {
    let key = FixtureKey::generate();
    let invitation = invitation();
    let mut challenge = issue(&invitation, &key);
    let original_scope = challenge.scope;
    challenge.scope.server_spki_fingerprint[0] ^= 1;
    let signature = key.sign(&challenge.transcript());
    challenge.scope = original_scope;

    assert_eq!(
        challenge
            .verify(invitation.proof_scope(SERVER_PIN), &key.spki, &signature)
            .err(),
        Some(EnrollmentProofError::InvalidSignature)
    );
}

#[test]
fn rejects_expiry_and_stale_native_scope() {
    let key = FixtureKey::generate();
    let invitation = invitation();
    let before = Instant::now();
    let mut challenge = issue(&invitation, &key);
    assert!(challenge.expires_at >= before + PROOF_TTL);
    assert!(challenge.expires_at <= (Instant::now() + PROOF_TTL).min(invitation.expires_at()));
    let signature = key.sign(&challenge.transcript());
    challenge.expires_at = Instant::now();
    assert_eq!(
        challenge
            .verify(invitation.proof_scope(SERVER_PIN), &key.spki, &signature)
            .err(),
        Some(EnrollmentProofError::Expired)
    );

    let stale_scopes = [
        EnrollmentProofScope {
            generation: GENERATION + 1,
            ..invitation.proof_scope(SERVER_PIN)
        },
        EnrollmentProofScope {
            session_id: [0x45; 16],
            ..invitation.proof_scope(SERVER_PIN)
        },
        EnrollmentProofScope {
            server_spki_fingerprint: [0x56; 32],
            ..invitation.proof_scope(SERVER_PIN)
        },
    ];
    for scope in stale_scopes {
        let challenge = issue(&invitation, &key);
        let signature = key.sign(&challenge.transcript());
        assert_eq!(
            challenge.verify(scope, &key.spki, &signature).err(),
            Some(EnrollmentProofError::StaleScope)
        );
    }
}

#[test]
fn rejects_malformed_spki_and_signatures() {
    let key = FixtureKey::generate();
    let invitation = invitation();
    let mut wrong_curve = key.spki.clone();
    wrong_curve[22] ^= 1;
    let mut trailing_bytes = key.spki.clone();
    trailing_bytes.push(0);
    let mut wrong_point_format = key.spki.clone();
    wrong_point_format[P256_SPKI_PREFIX.len()] = 0x02;
    for spki in [
        &[][..],
        wrong_curve.as_slice(),
        trailing_bytes.as_slice(),
        wrong_point_format.as_slice(),
    ] {
        assert_eq!(
            EnrollmentProofChallenge::issue(invitation.proof_scope(SERVER_PIN), &invitation, spki)
                .err(),
            Some(EnrollmentProofError::InvalidPublicKey)
        );
        let challenge = issue(&invitation, &key);
        let signature = key.sign(&challenge.transcript());
        assert_eq!(
            challenge
                .verify(invitation.proof_scope(SERVER_PIN), spki, &signature)
                .err(),
            Some(EnrollmentProofError::InvalidPublicKey)
        );
    }

    for signature in [&[][..], &[0; 8][..], &[0; 73][..]] {
        let challenge = issue(&invitation, &key);
        assert_eq!(
            challenge
                .verify(invitation.proof_scope(SERVER_PIN), &key.spki, signature)
                .err(),
            Some(EnrollmentProofError::InvalidSignature)
        );
    }

    let mut off_curve = key.spki.clone();
    off_curve[P256_SPKI_PREFIX.len() + 1..].fill(0);
    let challenge = EnrollmentProofChallenge::issue(
        invitation.proof_scope(SERVER_PIN),
        &invitation,
        &off_curve,
    )
    .unwrap();
    let signature = key.sign(&challenge.transcript());
    assert!(matches!(
        challenge
            .verify(invitation.proof_scope(SERVER_PIN), &off_curve, &signature)
            .err(),
        Some(EnrollmentProofError::InvalidPublicKey | EnrollmentProofError::InvalidSignature)
    ));
}

#[test]
fn rejects_replaying_a_successful_proof_on_a_fresh_challenge() {
    let key = FixtureKey::generate();
    let invitation = invitation();
    let challenge = issue(&invitation, &key);
    let nonce = challenge.nonce;
    let signature = key.sign(&challenge.transcript());
    assert!(challenge
        .verify(invitation.proof_scope(SERVER_PIN), &key.spki, &signature)
        .is_ok());

    let mut fresh = issue(&invitation, &key);
    fresh.nonce = nonce;
    fresh.nonce[0] ^= 1;
    assert_eq!(
        fresh
            .verify(invitation.proof_scope(SERVER_PIN), &key.spki, &signature)
            .err(),
        Some(EnrollmentProofError::InvalidSignature)
    );
}

#[test]
fn enrollment_owns_the_single_attempt_and_discards_it_on_replacement() {
    let key = FixtureKey::generate();
    let mut state = EndpointEnrollment::new(GENERATION);
    let invitation = state.issue(GENERATION).unwrap();
    let first = state.begin_proof(&invitation, invitation.secret(), SERVER_PIN, &key.spki).unwrap();
    assert_eq!(
        state.begin_proof(&invitation, invitation.secret(), SERVER_PIN, &key.spki).err(),
        Some(crate::endpoint_enrollment::EnrollmentError::ProofAlreadyIssued),
    );
    assert!(state
        .claim_with_proof(GENERATION, SERVER_PIN, invitation.secret(), &key.spki, &[0; 8])
        .is_err());
    assert!(state
        .claim_with_proof(GENERATION, SERVER_PIN, invitation.secret(), &key.spki, &key.sign(&first))
        .is_err());

    let replacement = state.issue(GENERATION).unwrap();
    assert!(state.begin_proof(&invitation, invitation.secret(), SERVER_PIN, &key.spki).is_err());
    let new = state.begin_proof(&replacement, replacement.secret(), SERVER_PIN, &key.spki).unwrap();
    assert_ne!(first, new);
    assert!(state
        .claim_with_proof(GENERATION, SERVER_PIN, replacement.secret(), &key.spki, &key.sign(&first))
        .is_err());
}

#[test]
fn old_invitation_secret_cannot_consume_replacement_challenge() {
    let key = FixtureKey::generate();
    let mut state = EndpointEnrollment::new(GENERATION);
    let old = state.issue(GENERATION).unwrap();
    let old_proof = state.begin_proof(&old, old.secret(), SERVER_PIN, &key.spki).unwrap();
    let current = state.issue(GENERATION).unwrap();
    let current_proof = state.begin_proof(&current, current.secret(), SERVER_PIN, &key.spki).unwrap();

    assert_eq!(
        state.claim_with_proof(GENERATION, SERVER_PIN, old.secret(), &key.spki, &key.sign(&old_proof)).err(),
        Some(crate::endpoint_enrollment::EnrollmentError::InvalidSecret),
    );
    assert!(state.claim_with_proof(
        GENERATION, SERVER_PIN, current.secret(), &key.spki, &key.sign(&current_proof),
    ).is_ok());
}
