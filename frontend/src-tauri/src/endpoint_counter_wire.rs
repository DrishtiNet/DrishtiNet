//! [INPUT]: Takes the current native enrollment binding, the authenticated server challenge, a native aggregate, and a P-256 signer.
//! [OUTPUT]: Produces an immutable v1 JSON frame and fixed error codes.
//! [POS]: Binds the counter transcript before native delivery. The caller owns challenge admission and frame retention.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::Serialize;

pub(crate) const DOMAIN: &[u8] = b"DrishtiNet/endpoint-counter-report/v1\0";
const UUID_BYTES: usize = 16;
const DIGEST_BYTES: usize = 32;
const NONCE_BYTES: usize = 32;
const MAX_INTEGER: u64 = i64::MAX as u64;
const MAX_TIMESTAMP_MS: u64 = (1 << 53) - 1;
const P256_DER_SIGNATURE_BYTES: std::ops::RangeInclusive<usize> = 8..=72;

pub(crate) const MAX_ENDPOINT_COUNTER_REPORT_BYTES: usize = 1024;
pub(crate) const ENDPOINT_COUNTER_TRANSCRIPT_BYTES: usize =
    DOMAIN.len() + 4 * UUID_BYTES + DIGEST_BYTES + NONCE_BYTES + 9 * 8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct EndpointCounterScope<'a> {
    pub(crate) installation_id: &'a str,
    pub(crate) workspace_id: &'a str,
    pub(crate) organization_id: &'a str,
    pub(crate) endpoint_id: &'a str,
    pub(crate) key_fingerprint: [u8; DIGEST_BYTES],
}

#[derive(Clone, Copy)]
pub(crate) struct EndpointCounterChallenge<'a> {
    pub(crate) scope: EndpointCounterScope<'a>,
    pub(crate) nonce: [u8; NONCE_BYTES],
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct EndpointCounterAggregate {
    pub(crate) sequence: u64,
    pub(crate) interval_start_ms: u64,
    pub(crate) interval_end_ms: u64,
    pub(crate) rx_packets: u64,
    pub(crate) tx_packets: u64,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EndpointCounterWireError {
    InvalidScope,
    ChallengeScopeMismatch,
    InvalidChallenge,
    InvalidAggregate,
    SigningFailed,
    InvalidSignature,
    InvalidFrame,
}

pub(crate) struct EndpointCounterFrame(Vec<u8>);

impl EndpointCounterFrame {
    /// Supply the current native enrollment and its SHA-256 digest of canonical P-256 SPKI DER.
    /// Admit the exact authenticated server challenge and assign the sequence under native policy.
    /// The signer uses the current enrolled key and signs the raw transcript with P-256/SHA-256.
    pub(crate) fn prepare<E>(
        scope: &EndpointCounterScope<'_>,
        challenge: &EndpointCounterChallenge<'_>,
        aggregate: EndpointCounterAggregate,
        sign: impl FnOnce(&[u8; ENDPOINT_COUNTER_TRANSCRIPT_BYTES]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, EndpointCounterWireError> {
        let transcript = signing_transcript(scope, challenge, aggregate)?;
        let signature = sign(&transcript).map_err(|_| EndpointCounterWireError::SigningFailed)?;
        if !is_p256_der_signature(&signature) {
            return Err(EndpointCounterWireError::InvalidSignature);
        }

        let bytes = serde_json::to_vec(&Report {
            version: 1,
            evidence: "aggregate_counters",
            endpoint_id: scope.endpoint_id,
            aggregate,
            signature: lowercase_hex(&signature),
        })
        .map_err(|_| EndpointCounterWireError::InvalidFrame)?;
        if bytes.is_empty() || bytes.len() > MAX_ENDPOINT_COUNTER_REPORT_BYTES {
            return Err(EndpointCounterWireError::InvalidFrame);
        }
        Ok(Self(bytes))
    }

    /// Retain this frame and reuse its exact bytes only while the original challenge remains eligible.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Serialize)]
struct Report<'a> {
    version: u8,
    evidence: &'static str,
    endpoint_id: &'a str,
    #[serde(flatten)]
    aggregate: EndpointCounterAggregate,
    signature: String,
}

fn signing_transcript(
    scope: &EndpointCounterScope<'_>,
    challenge: &EndpointCounterChallenge<'_>,
    aggregate: EndpointCounterAggregate,
) -> Result<[u8; ENDPOINT_COUNTER_TRANSCRIPT_BYTES], EndpointCounterWireError> {
    if challenge.scope != *scope {
        return Err(EndpointCounterWireError::ChallengeScopeMismatch);
    }
    if challenge.issued_at_ms >= challenge.expires_at_ms || challenge.expires_at_ms > MAX_TIMESTAMP_MS {
        return Err(EndpointCounterWireError::InvalidChallenge);
    }
    let counters = [aggregate.rx_packets, aggregate.tx_packets, aggregate.rx_bytes, aggregate.tx_bytes];
    if !(1..=MAX_INTEGER).contains(&aggregate.sequence)
        || aggregate.interval_start_ms >= aggregate.interval_end_ms
        || aggregate.interval_end_ms > MAX_TIMESTAMP_MS
        || counters.iter().any(|&value| value > MAX_INTEGER)
    {
        return Err(EndpointCounterWireError::InvalidAggregate);
    }

    let mut transcript = [0; ENDPOINT_COUNTER_TRANSCRIPT_BYTES];
    let mut remaining = transcript.as_mut_slice();
    let (domain, rest) = remaining.split_at_mut(DOMAIN.len());
    domain.copy_from_slice(DOMAIN);
    remaining = rest;
    for id in [scope.installation_id, scope.workspace_id, scope.organization_id, scope.endpoint_id] {
        let uuid = uuid_bytes(id).ok_or(EndpointCounterWireError::InvalidScope)?;
        let (field, rest) = remaining.split_at_mut(UUID_BYTES);
        field.copy_from_slice(&uuid);
        remaining = rest;
    }
    let (fingerprint, remaining) = remaining.split_at_mut(DIGEST_BYTES);
    fingerprint.copy_from_slice(&scope.key_fingerprint);
    let (nonce, integers) = remaining.split_at_mut(NONCE_BYTES);
    nonce.copy_from_slice(&challenge.nonce);

    let values = [
        challenge.issued_at_ms,
        challenge.expires_at_ms,
        aggregate.sequence,
        aggregate.interval_start_ms,
        aggregate.interval_end_ms,
    ];
    for (field, value) in integers.chunks_exact_mut(8).zip(values.into_iter().chain(counters)) {
        field.copy_from_slice(&value.to_be_bytes());
    }
    Ok(transcript)
}

pub(crate) fn uuid_bytes(value: &str) -> Option<[u8; UUID_BYTES]> {
    let text: &[u8; 36] = value.as_bytes().try_into().ok()?;
    if [8, 13, 18, 23].into_iter().any(|index| text[index] != b'-') {
        return None;
    }
    let mut uuid = [0; UUID_BYTES];
    let mut digits = text.iter().copied().filter(|&byte| byte != b'-');
    for byte in &mut uuid {
        *byte = (hex_digit(digits.next()?)? << 4) | hex_digit(digits.next()?)?;
    }
    (uuid[8] & 0xc0 == 0x80).then_some(uuid)
}

pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn is_p256_der_signature(signature: &[u8]) -> bool {
    let [0x30, length, body @ ..] = signature else {
        return false;
    };
    P256_DER_SIGNATURE_BYTES.contains(&signature.len())
        && usize::from(*length) == body.len()
        && after_der_scalar(body).and_then(after_der_scalar).is_some_and(<[u8]>::is_empty)
}

fn after_der_scalar(input: &[u8]) -> Option<&[u8]> {
    let [0x02, length, body @ ..] = input else {
        return None;
    };
    let (scalar, rest) = body.split_at_checked(usize::from(*length))?;
    match scalar {
        [0, first, ..] if *first >= 0x80 && scalar.len() <= 33 => Some(rest),
        [first, ..] if (1..=0x7f).contains(first) && scalar.len() <= 32 => Some(rest),
        _ => None,
    }
}

pub(crate) fn lowercase_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

#[cfg(test)]
#[path = "endpoint_counter_wire_tests.rs"]
mod tests;
