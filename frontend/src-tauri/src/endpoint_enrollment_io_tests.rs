//! [INPUT]: Uses in-memory fragmented streams, ephemeral P-256 keys, and synthetic lifecycle state.
//! [OUTPUT]: Exercises claim handoff, durable decisions, truncation, stale scope, and expiry.
//! [POS]: Covers the driver through the existing wire codec and enrollment state machine.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{io::Cursor, ptr, time::Duration};

use core_foundation_sys::base::{CFRelease, CFTypeRef};
use core_foundation_sys::data::{CFDataCreate, CFDataGetBytePtr, CFDataGetLength};
use core_foundation_sys::dictionary::{
    kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFDictionaryCreate,
};
use core_foundation_sys::number::{kCFNumberSInt32Type, CFNumberCreate};
use security_framework_sys::item::{
    kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom,
};
use security_framework_sys::key::{
    Algorithm, SecKeyCopyExternalRepresentation, SecKeyCopyPublicKey, SecKeyCreateRandomKey,
    SecKeyCreateSignature,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::endpoint_enrollment_proof::P256_SPKI_BYTES;
use crate::endpoint_enrollment_protocol::{read_server_frame, write_client_frame};

const GENERATION: u64 = 7;
const SERVER_PIN: Fingerprint = [0x26; 32];
const ENDPOINT_ID: [u8; 16] = [0x32; 16];
const P256_SPKI_PREFIX: &[u8] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";

#[test]
fn fragmented_exchange_yields_the_verified_claim_then_sends_the_committed_id() {
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let invitation = enrollment.issue(GENERATION).unwrap();
    let key = FixtureKey::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = FragmentedStream::new(hello(&invitation, &key), deadline);
    stream.signing_key = Some(&key);

    let pending = begin_enrollment(&mut stream, SERVER_PIN, deadline, |frame| {
        frame.apply(&mut enrollment, GENERATION, Some(&invitation))
    })
    .unwrap();
    let fingerprint: Fingerprint = Sha256::digest(key.spki).into();
    assert_eq!(pending.claim().fingerprint(), fingerprint);
    assert_eq!(pending.deadline(), deadline);
    let mut wire = pending.io.stream.output.as_slice();
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Challenge(_))));
    assert!(wire.is_empty());

    let mut committed = false;
    pending.finish(OperatorDecision::Accept { fingerprint }, |decision| {
        decision.apply(&mut enrollment, GENERATION, |binding, commit_deadline| {
            assert_eq!(binding.public_key(), key.spki.as_slice());
            assert_eq!(binding.fingerprint(), fingerprint);
            assert_eq!(commit_deadline, deadline);
            committed = true;
            Ok(CommittedEndpointId(ENDPOINT_ID))
        })
    })
    .unwrap();

    assert!(committed);
    assert_eq!(stream.flushes, 2);
    let mut wire = stream.output.as_slice();
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Challenge(_))));
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Accepted(id)) if id == ENDPOINT_ID));
    assert!(wire.is_empty());
}

#[test]
fn truncated_signature_stops_before_a_second_scope_access() {
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let invitation = enrollment.issue(GENERATION).unwrap();
    let key = FixtureKey::new();
    let mut input = hello(&invitation, &key);
    write_client_frame(&mut input, &ClientFrame::Signature(vec![0; 8])).unwrap();
    input.truncate(input.len() - 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = FragmentedStream::new(input, deadline);
    let mut receives = 0;

    let error = begin_enrollment(&mut stream, SERVER_PIN, deadline, |frame| {
        receives += 1;
        frame.apply(&mut enrollment, GENERATION, Some(&invitation))
    })
    .err();
    assert_eq!(error, Some(EnrollmentIoError::Protocol(EnrollmentProtocolError::Truncated)));
    assert_eq!(receives, 1);
    assert_eq!(stream.flushes, 1);
    let mut wire = stream.output.as_slice();
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Challenge(_))));
    assert!(wire.is_empty());
}

#[test]
fn replaced_invitation_denies_the_signature_from_the_previous_scope() {
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let mut invitation = enrollment.issue(GENERATION).unwrap();
    let key = FixtureKey::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = FragmentedStream::new(hello(&invitation, &key), deadline);
    stream.signing_key = Some(&key);
    let mut receives = 0;

    let error = begin_enrollment(&mut stream, SERVER_PIN, deadline, |frame| {
        if receives == 1 {
            invitation = enrollment.issue(GENERATION).unwrap();
        }
        receives += 1;
        frame.apply(&mut enrollment, GENERATION, Some(&invitation))
    })
    .err();
    assert_eq!(error, Some(EnrollmentIoError::Denied));
    assert_eq!(receives, 2);
    assert_eq!(stream.flushes, 2);
    let mut wire = stream.output.as_slice();
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Challenge(_))));
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Denied)));
    assert!(wire.is_empty());
}

#[test]
fn uncommitted_decision_sends_denial() {
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let invitation = enrollment.issue(GENERATION).unwrap();
    let key = FixtureKey::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = FragmentedStream::new(hello(&invitation, &key), deadline);
    stream.signing_key = Some(&key);
    let pending = begin_enrollment(&mut stream, SERVER_PIN, deadline, |frame| {
        frame.apply(&mut enrollment, GENERATION, Some(&invitation))
    })
    .unwrap();
    let fingerprint = pending.claim().fingerprint();

    let result = pending.finish(OperatorDecision::Accept { fingerprint }, |decision| {
        decision.apply(&mut enrollment, GENERATION, |_, _| Err(()))
    });
    assert_eq!(result, Err(EnrollmentIoError::Denied));
    let mut wire = stream.output.as_slice();
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Challenge(_))));
    assert!(matches!(read_server_frame(&mut wire), Ok(ServerFrame::Denied)));
    assert!(wire.is_empty());
}

#[test]
fn expired_confirmation_stops_before_the_decision_callback() {
    let mut enrollment = EndpointEnrollment::new(GENERATION);
    let invitation = enrollment.issue(GENERATION).unwrap();
    let key = FixtureKey::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = FragmentedStream::new(hello(&invitation, &key), deadline);
    stream.signing_key = Some(&key);
    let mut pending = begin_enrollment(&mut stream, SERVER_PIN, deadline, |frame| {
        frame.apply(&mut enrollment, GENERATION, Some(&invitation))
    })
    .unwrap();
    let fingerprint = pending.claim().fingerprint();
    pending.io.deadline = Instant::now();

    let result = pending.finish(OperatorDecision::Accept { fingerprint }, |_| {
        panic!("expired confirmation reached the lifecycle callback")
    });
    assert_eq!(result, Err(EnrollmentIoError::DeadlineExceeded));
    assert_eq!(stream.flushes, 1);
}

fn hello(invitation: &Invitation, key: &FixtureKey) -> Vec<u8> {
    let mut input = Vec::new();
    write_client_frame(&mut input, &ClientFrame::Hello {
        invitation_id: invitation.proof_scope(SERVER_PIN).session_id,
        secret: Zeroizing::new(*invitation.secret()),
        peer_spki: key.spki,
    })
    .unwrap();
    input
}

struct FragmentedStream<'a> {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    deadline: Instant,
    flushes: usize,
    signing_key: Option<&'a FixtureKey>,
}

impl<'a> FragmentedStream<'a> {
    fn new(input: Vec<u8>, deadline: Instant) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
            deadline,
            flushes: 0,
            signing_key: None,
        }
    }
}

impl EnrollmentStream for FragmentedStream<'_> {
    fn read_until(&mut self, bytes: &mut [u8], deadline: Instant) -> io::Result<usize> {
        assert_eq!(deadline, self.deadline);
        if self.input.position() as usize == self.input.get_ref().len() {
            if let Some(key) = self.signing_key.take() {
                assert_eq!(self.flushes, 1);
                let mut output = self.output.as_slice();
                let ServerFrame::Challenge(transcript) = read_server_frame(&mut output).unwrap() else {
                    panic!("expected a complete challenge before signature input");
                };
                assert!(output.is_empty());
                let mut input = Vec::new();
                write_client_frame(&mut input, &ClientFrame::Signature(key.sign(&transcript)))
                    .unwrap();
                self.input = Cursor::new(input);
            }
        }
        let length = bytes.len().min(3);
        self.input.read(&mut bytes[..length])
    }

    fn write_until(&mut self, bytes: &[u8], deadline: Instant) -> io::Result<usize> {
        assert_eq!(deadline, self.deadline);
        self.output.write(&bytes[..bytes.len().min(2)])
    }

    fn flush_until(&mut self, deadline: Instant) -> io::Result<()> {
        assert_eq!(deadline, self.deadline);
        self.flushes += 1;
        Ok(())
    }
}

struct FixtureKey {
    private: CfObject,
    spki: [u8; P256_SPKI_BYTES],
}

impl FixtureKey {
    fn new() -> Self {
        let bits = 256_i32;
        // SAFETY: Core Foundation copies the size and retains the live attributes.
        let (private, point) = unsafe {
            let size = CfObject::new(CFNumberCreate(
                ptr::null(), kCFNumberSInt32Type, ptr::from_ref(&bits).cast(),
            ).cast());
            let keys: [CFTypeRef; 2] = [kSecAttrKeyType.cast(), kSecAttrKeySizeInBits.cast()];
            let values: [CFTypeRef; 2] = [kSecAttrKeyTypeECSECPrimeRandom.cast(), size.0];
            let attributes = CfObject::new(CFDictionaryCreate(
                ptr::null(), keys.as_ptr(), values.as_ptr(), keys.len() as isize,
                &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks,
            ).cast());
            let private = CfObject::new(SecKeyCreateRandomKey(attributes.0.cast(), ptr::null_mut()).cast());
            let public = CfObject::new(SecKeyCopyPublicKey(private.0.cast_mut().cast()).cast());
            let point = CfObject::new(SecKeyCopyExternalRepresentation(
                public.0.cast_mut().cast(), ptr::null_mut(),
            ).cast());
            (private, point)
        };
        let mut spki = [0; P256_SPKI_BYTES];
        let (prefix, body) = spki.split_at_mut(P256_SPKI_PREFIX.len());
        prefix.copy_from_slice(P256_SPKI_PREFIX);
        body.copy_from_slice(&point.data_bytes());
        Self { private, spki }
    }

    fn sign(&self, transcript: &[u8]) -> Vec<u8> {
        // SAFETY: Core Foundation copies the transcript. Security borrows the live key and message.
        let signature = unsafe {
            let message = CfObject::new(CFDataCreate(
                ptr::null(), transcript.as_ptr(), transcript.len() as isize,
            ).cast());
            CfObject::new(SecKeyCreateSignature(
                self.private.0.cast_mut().cast(),
                Algorithm::ECDSASignatureMessageX962SHA256.into(),
                message.0.cast(), ptr::null_mut(),
            ).cast())
        };
        signature.data_bytes()
    }
}

struct CfObject(CFTypeRef);

impl CfObject {
    fn new(object: CFTypeRef) -> Self {
        assert!(!object.is_null());
        Self(object)
    }

    fn data_bytes(&self) -> Vec<u8> {
        // SAFETY: Callers supply retained CFData. The copy finishes before release.
        unsafe {
            let length = CFDataGetLength(self.0.cast());
            assert!(length > 0);
            std::slice::from_raw_parts(CFDataGetBytePtr(self.0.cast()), length as usize).to_vec()
        }
    }
}

impl Drop for CfObject {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the retained reference.
        unsafe { CFRelease(self.0) };
    }
}
