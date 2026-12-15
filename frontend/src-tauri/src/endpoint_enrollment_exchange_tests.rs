//! [INPUT]: Uses synthetic invitations, ephemeral macOS Security keys, and registry callbacks.
//! [OUTPUT]: Exercises frame order, invitation replacement, and confirmation outcomes.
//! [POS]: Tests the native exchange through decoded frames and operator decisions.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::ptr;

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

use super::*;
use crate::endpoint_enrollment_proof::TRANSCRIPT_BYTES;

const GENERATION: u64 = 7;
const SERVER_PIN: Fingerprint = [0x26; 32];
const ENDPOINT_ID: [u8; 16] = [0x32; 16];
const P256_SPKI_PREFIX: &[u8] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";

#[test]
fn valid_exchange_accepts_the_committed_id_for_the_verified_binding() {
    let mut fixture = Fixture::new();
    let claim = fixture.claim();
    let fingerprint: Fingerprint = Sha256::digest(fixture.key.spki).into();
    assert_eq!(claim.fingerprint(), fingerprint);
    let frame = decide_enrollment(
        &mut fixture.enrollment,
        GENERATION,
        &claim,
        OperatorDecision::Accept { fingerprint },
        |binding| {
            assert_eq!(binding.fingerprint(), fingerprint);
            assert_eq!(binding.public_key(), fixture.key.spki.as_slice());
            Ok(CommittedEndpointId(ENDPOINT_ID))
        },
    );
    assert!(matches!(frame, ServerFrame::Accepted(id) if id == ENDPOINT_ID));
}

#[test]
fn registry_acceptance_requires_the_authenticated_committed_receipt() {
    use std::{io::{BufRead, BufReader, Read, Write}, net::{Ipv4Addr, TcpListener}, thread};

    const ID: &str = "e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc";
    let mut fixture = Fixture::new();
    let claim = fixture.claim();
    let fingerprint = claim.fingerprint();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected_fingerprint = format!("{:x}", Sha256::digest(fixture.key.spki));
    let expected_spki = fixture.key.spki;
    let server = thread::spawn(move || {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut request = BufReader::new(&stream);
        let mut header = String::new();
        loop {
            let mut line = String::new();
            assert!(request.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" { break; }
            header.push_str(&line);
        }
        assert!(header.starts_with("POST /desktop/v1/endpoint-peers/register HTTP/1.1\r\n"));
        assert!(header.contains("\r\nAuthorization: Bearer "));
        assert!(header.contains(&format!("\r\nX-Drishti-Generation: {GENERATION}\r\n")));
        let length = header.lines().find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap().parse::<usize>().unwrap();
        assert!(length <= 8192);
        let mut body = vec![0; length];
        request.read_exact(&mut body).unwrap();
        let submitted: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(submitted, serde_json::json!({
            "fingerprint": expected_fingerprint, "public_key_der": STANDARD.encode(expected_spki),
        }));
        let receipt = serde_json::json!({
            "endpoint_id": ID, "fingerprint": expected_fingerprint, "enrolled_at_ms": 7,
        }).to_string();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{receipt}", receipt.len()).unwrap();
    });
    let engine = EngineSession::new(GENERATION).unwrap();
    let frame = decide_with_registry(
        &mut fixture.enrollment, port, &engine, &claim, OperatorDecision::Accept { fingerprint },
    );
    server.join().unwrap();
    assert!(matches!(frame, ServerFrame::Accepted(id) if id == 0xe7cb4f0c102b43a9bb142d54a3eebcbcu128.to_be_bytes()));
}

#[test]
fn signature_before_hello_closes_the_exchange() {
    let mut fixture = Fixture::new();
    assert_denied(fixture.receive(ClientFrame::Signature(vec![0; 8])));
    let hello = fixture.hello();
    assert_denied(fixture.receive(hello));
}

#[test]
fn failed_signature_consumes_the_exchange_attempt() {
    let mut fixture = Fixture::new();
    let transcript = fixture.challenge();
    assert_denied(fixture.receive(ClientFrame::Signature(vec![0; 8])));
    let signature = fixture.key.signature(&transcript);
    assert_denied(fixture.receive(signature));
}

#[test]
fn mismatched_hello_id_leaves_the_current_invitation_available() {
    let mut fixture = Fixture::new();
    let mut wrong_id = fixture.invitation.proof_scope(SERVER_PIN).session_id;
    wrong_id[0] ^= 1;
    let hello = ClientFrame::Hello {
        invitation_id: wrong_id,
        secret: Zeroizing::new(*fixture.invitation.secret()),
        peer_spki: fixture.key.spki,
    };
    assert_denied(fixture.receive(hello));

    fixture.exchange = EndpointEnrollmentExchange::new(SERVER_PIN);
    fixture.claim();
}

#[test]
fn signature_for_a_replaced_invitation_is_denied() {
    let mut fixture = Fixture::new();
    let transcript = fixture.challenge();
    fixture.invitation = fixture.enrollment.issue(GENERATION).unwrap();
    let signature = fixture.key.signature(&transcript);
    assert_denied(fixture.receive(signature));

    fixture.exchange = EndpointEnrollmentExchange::new(SERVER_PIN);
    fixture.claim();
}

#[test]
fn stale_generation_closes_the_exchange() {
    let mut fixture = Fixture::new();
    let transcript = fixture.challenge();
    let signature = fixture.key.signature(&transcript);
    assert_denied(fixture.exchange.receive(
        &mut fixture.enrollment,
        GENERATION + 1,
        Some(&fixture.invitation),
        signature,
    ));
    let signature = fixture.key.signature(&transcript);
    assert_denied(fixture.receive(signature));
}

#[test]
fn declined_confirmation_denies_without_persistence() {
    let mut fixture = Fixture::new();
    let claim = fixture.claim();
    let frame = decide_enrollment(
        &mut fixture.enrollment,
        GENERATION,
        &claim,
        OperatorDecision::Decline,
        |_| panic!("decline reached persistence"),
    );
    assert!(matches!(frame, ServerFrame::Denied));
}

#[test]
fn mismatched_approval_fingerprint_denies_without_persistence() {
    let mut fixture = Fixture::new();
    let claim = fixture.claim();
    let mut fingerprint = claim.fingerprint();
    fingerprint[0] ^= 1;
    let frame = decide_enrollment(
        &mut fixture.enrollment,
        GENERATION,
        &claim,
        OperatorDecision::Accept { fingerprint },
        |_| panic!("mismatched approval reached persistence"),
    );
    assert!(matches!(frame, ServerFrame::Denied));
}

#[test]
fn uncertain_persistence_denies_and_consumes_the_decision() {
    let mut fixture = Fixture::new();
    let claim = fixture.claim();
    let fingerprint = claim.fingerprint();
    let mut attempted = false;
    let frame = decide_enrollment(
        &mut fixture.enrollment,
        GENERATION,
        &claim,
        OperatorDecision::Accept { fingerprint },
        |_| {
            attempted = true;
            Err(())
        },
    );
    assert!(attempted);
    assert!(matches!(frame, ServerFrame::Denied));
    let retry = decide_enrollment(
        &mut fixture.enrollment,
        GENERATION,
        &claim,
        OperatorDecision::Accept { fingerprint },
        |_| panic!("retry reached persistence"),
    );
    assert!(matches!(retry, ServerFrame::Denied));
}

fn assert_denied(outcome: EnrollmentExchangeOutcome) {
    assert!(matches!(
        outcome,
        EnrollmentExchangeOutcome::Reply(ServerFrame::Denied)
    ));
}

struct Fixture {
    enrollment: EndpointEnrollment,
    invitation: Invitation,
    exchange: EndpointEnrollmentExchange,
    key: FixtureKey,
}

impl Fixture {
    fn new() -> Self {
        let mut enrollment = EndpointEnrollment::new(GENERATION);
        let invitation = enrollment.issue(GENERATION).unwrap();
        Self {
            enrollment,
            invitation,
            exchange: EndpointEnrollmentExchange::new(SERVER_PIN),
            key: FixtureKey::generate(),
        }
    }

    fn hello(&self) -> ClientFrame {
        ClientFrame::Hello {
            invitation_id: self.invitation.proof_scope(SERVER_PIN).session_id,
            secret: Zeroizing::new(*self.invitation.secret()),
            peer_spki: self.key.spki,
        }
    }

    fn receive(&mut self, frame: ClientFrame) -> EnrollmentExchangeOutcome {
        self.exchange.receive(
            &mut self.enrollment,
            GENERATION,
            Some(&self.invitation),
            frame,
        )
    }

    fn challenge(&mut self) -> [u8; TRANSCRIPT_BYTES] {
        let hello = self.hello();
        let EnrollmentExchangeOutcome::Reply(ServerFrame::Challenge(transcript)) =
            self.receive(hello)
        else {
            panic!("expected a challenge");
        };
        let server_pin_start = TRANSCRIPT_BYTES - 3 * SERVER_PIN.len();
        assert_eq!(
            &transcript[server_pin_start..server_pin_start + SERVER_PIN.len()],
            &SERVER_PIN
        );
        transcript
    }

    fn claim(&mut self) -> PendingClaim {
        let transcript = self.challenge();
        let signature = self.key.signature(&transcript);
        let EnrollmentExchangeOutcome::PendingConfirmation(claim) = self.receive(signature) else {
            panic!("expected a pending native claim");
        };
        claim
    }
}

struct FixtureKey {
    private_key: CfObject,
    spki: [u8; P256_SPKI_BYTES],
}

impl FixtureKey {
    fn generate() -> Self {
        let bits = 256_i32;
        // SAFETY: Core Foundation copies the live i32.
        let size = CfObject::new(unsafe {
            CFNumberCreate(
                ptr::null(),
                kCFNumberSInt32Type,
                ptr::from_ref(&bits).cast(),
            )
            .cast()
        });
        // SAFETY: The system keys, curve identifier, and retained size are live.
        let attributes = CfObject::new(unsafe {
            let keys: [CFTypeRef; 2] = [kSecAttrKeyType.cast(), kSecAttrKeySizeInBits.cast()];
            let values: [CFTypeRef; 2] = [kSecAttrKeyTypeECSECPrimeRandom.cast(), size.0];
            CFDictionaryCreate(
                ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                keys.len() as isize,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
            .cast()
        });
        // SAFETY: Security receives live attributes and returns an ephemeral key.
        let private_key = CfObject::new(unsafe {
            SecKeyCreateRandomKey(attributes.0.cast(), ptr::null_mut()).cast()
        });
        // SAFETY: Security receives a live private key and returns a public key.
        let public_key = CfObject::new(unsafe {
            SecKeyCopyPublicKey(private_key.0.cast_mut().cast()).cast()
        });
        // SAFETY: The public key stays live while Security copies its X9.63 point.
        let point = CfObject::new(unsafe {
            SecKeyCopyExternalRepresentation(public_key.0.cast_mut().cast(), ptr::null_mut()).cast()
        });
        let mut spki = [0; P256_SPKI_BYTES];
        let (prefix, body) = spki.split_at_mut(P256_SPKI_PREFIX.len());
        prefix.copy_from_slice(P256_SPKI_PREFIX);
        body.copy_from_slice(&data_bytes(&point));
        Self { private_key, spki }
    }

    fn signature(&self, transcript: &[u8]) -> ClientFrame {
        // SAFETY: Core Foundation copies bytes from the live transcript.
        let message = CfObject::new(unsafe {
            CFDataCreate(ptr::null(), transcript.as_ptr(), transcript.len() as isize).cast()
        });
        // SAFETY: The private key and the message stay live during signing.
        let signature = CfObject::new(unsafe {
            SecKeyCreateSignature(
                self.private_key.0.cast_mut().cast(),
                Algorithm::ECDSASignatureMessageX962SHA256.into(),
                message.0.cast(),
                ptr::null_mut(),
            )
            .cast()
        });
        ClientFrame::Signature(data_bytes(&signature))
    }
}

fn data_bytes(data: &CfObject) -> Vec<u8> {
    // SAFETY: Callers supply a retained CFData from Security. The bytes stay live during the copy.
    unsafe {
        let length = CFDataGetLength(data.0.cast());
        assert!(length > 0);
        std::slice::from_raw_parts(CFDataGetBytePtr(data.0.cast()), length as usize).to_vec()
    }
}

struct CfObject(CFTypeRef);

impl CfObject {
    fn new(object: CFTypeRef) -> Self {
        assert!(!object.is_null());
        Self(object)
    }
}

impl Drop for CfObject {
    fn drop(&mut self) {
        // SAFETY: The wrapper owns one retained reference.
        unsafe { CFRelease(self.0) };
    }
}
