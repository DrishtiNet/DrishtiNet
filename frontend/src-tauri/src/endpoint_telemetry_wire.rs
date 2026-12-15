//! [INPUT]: Uses broker-owned permission and counter challenges over pinned TLS, and the enrolled native signing key.
//! [OUTPUT]: Provides bounded peer messages and exact permission and optional clock transcripts. The counter payload stays v1.
//! [POS]: Separates the LAN protocol from the private broker transport and denies mismatched authorization scopes.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io::{self, Read, Write};
use std::time::Duration;

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::endpoint_telemetry::renewal::{RenewalOffer, RenewalProof, RenewalReceipt, RenewalRequest};

use crate::endpoint_counter_wire::{
    hex_digit, uuid_bytes, EndpointCounterChallenge, EndpointCounterScope,
};

pub(crate) const PERMISSION_DOMAIN: &[u8] = b"DrishtiNet/endpoint-counter-permission/v1\0";
pub(crate) const PERMISSION_TRANSCRIPT_BYTES: usize =
    PERMISSION_DOMAIN.len() + 6 * 16 + 64 + 4 * 8 + 1;
pub(crate) const CLOCK_DOMAIN: &[u8] = b"DrishtiNet/counter-clock/v1\0";
pub(crate) const CLOCK_TRANSCRIPT_BYTES: usize = CLOCK_DOMAIN.len() + 7 * 16 + 64 + 5 * 8;
const MAX_MESSAGE: usize = 2048;
const MAX_TIME_MS: u64 = (1 << 53) - 1;
const COUNTER_AND_RETENTION: u8 = 0x05;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub(crate) installation_id: String,
    pub(crate) workspace_id: String,
    pub(crate) organization_id: String,
    pub(crate) endpoint_id: String,
    pub(crate) fingerprint: String,
}

impl Scope {
    pub(crate) fn valid(&self) -> bool {
        self.ids().iter().all(|id| uuid_bytes(id).is_some())
            && hex::<32>(&self.fingerprint).is_some()
    }

    fn ids(&self) -> [&str; 4] {
        [
            &self.installation_id,
            &self.workspace_id,
            &self.organization_id,
            &self.endpoint_id,
        ]
    }

    fn counter(&self) -> Option<EndpointCounterScope<'_>> {
        Some(EndpointCounterScope {
            installation_id: &self.installation_id,
            workspace_id: &self.workspace_id,
            organization_id: &self.organization_id,
            endpoint_id: &self.endpoint_id,
            key_fingerprint: hex(&self.fingerprint)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct PermissionChallenge {
    pub(crate) version: u8,
    pub(crate) runtime_generation: u64,
    pub(crate) writer_generation: u64,
    pub(crate) authorization_id: Option<String>,
    pub(crate) session_id: String,
    #[serde(flatten)]
    pub(crate) scope: Scope,
    pub(crate) nonce: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
}

impl PermissionChallenge {
    pub(crate) fn transcript(&self) -> Option<[u8; PERMISSION_TRANSCRIPT_BYTES]> {
        if self.version != 1
            || !self.scope.valid()
            || self.runtime_generation == 0
            || self.writer_generation == 0
            || self.issued_at_ms >= self.expires_at_ms
            || self.expires_at_ms > MAX_TIME_MS
            || self.expires_at_ms - self.issued_at_ms != 30_000
        {
            return None;
        }
        let mut transcript = [0; PERMISSION_TRANSCRIPT_BYTES];
        let (domain, rest) = transcript.split_at_mut(PERMISSION_DOMAIN.len());
        domain.copy_from_slice(PERMISSION_DOMAIN);
        let (ids, rest) = rest.split_at_mut(6 * 16);
        let authorization_id = match self.authorization_id.as_deref() {
            Some(id) => uuid_bytes(id)?,
            None => [0; 16],
        };
        for (field, id) in ids.chunks_exact_mut(16).zip(
            self.scope
                .ids()
                .into_iter()
                .chain([self.session_id.as_str()])
                .map(uuid_bytes)
                .chain([Some(authorization_id)]),
        ) {
            field.copy_from_slice(&id?);
        }
        let (fingerprint, rest) = rest.split_at_mut(32);
        fingerprint.copy_from_slice(&hex::<32>(&self.scope.fingerprint)?);
        let (nonce, rest) = rest.split_at_mut(32);
        nonce.copy_from_slice(&hex::<32>(&self.nonce)?);
        let (integers, cap) = rest.split_at_mut(4 * 8);
        for (field, value) in integers.chunks_exact_mut(8).zip([
            self.runtime_generation,
            self.writer_generation,
            self.issued_at_ms,
            self.expires_at_ms,
        ]) {
            field.copy_from_slice(&value.to_be_bytes());
        }
        cap[0] = COUNTER_AND_RETENTION;
        Some(transcript)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PermissionReceipt {
    pub(crate) version: u8,
    pub(crate) runtime_generation: u64,
    pub(crate) writer_generation: u64,
    pub(crate) authorization_id: String,
    pub(crate) session_id: String,
    pub(crate) endpoint_id: String,
    pub(crate) fingerprint: String,
}

impl PermissionReceipt {
    pub(crate) fn matches(&self, challenge: &PermissionChallenge) -> bool {
        self.version == 1
            && self.runtime_generation == challenge.runtime_generation
            && self.writer_generation == challenge.writer_generation
            && self.session_id == challenge.session_id
            && self.endpoint_id == challenge.scope.endpoint_id
            && self.fingerprint == challenge.scope.fingerprint
            && uuid_bytes(&self.authorization_id).is_some()
            && challenge
                .authorization_id
                .as_ref()
                .is_none_or(|id| id == &self.authorization_id)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct CounterChallenge {
    pub(crate) version: u8,
    pub(crate) runtime_generation: u64,
    pub(crate) authorization_id: String,
    pub(crate) session_id: String,
    #[serde(flatten)]
    pub(crate) scope: Scope,
    pub(crate) nonce: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) committed_through_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) clock: Option<CounterClockChallenge>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterClockChallenge {
    pub(crate) version: u8,
    pub(crate) nonce: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) writer_generation: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterClockProof {
    pub(crate) nonce: String,
    pub(crate) collection_session_id: String,
    pub(crate) endpoint_ms: u64,
    pub(crate) elapsed_ms: u64,
    pub(crate) signature: String,
}

impl CounterClockChallenge {
    pub(crate) fn transcript(
        &self, counter: &CounterChallenge, grant: &PermissionReceipt, endpoint_ms: u64, elapsed_ms: u64,
        collection: &[u8; 16],
    ) -> Option<[u8; CLOCK_TRANSCRIPT_BYTES]> {
        if self.version != 1 || self.writer_generation != grant.writer_generation
            || self.issued_at_ms < counter.issued_at_ms || self.issued_at_ms >= counter.expires_at_ms
            || endpoint_ms > MAX_TIME_MS || elapsed_ms > MAX_TIME_MS
        {
            return None;
        }
        let mut transcript = [0; CLOCK_TRANSCRIPT_BYTES];
        let (domain, rest) = transcript.split_at_mut(CLOCK_DOMAIN.len());
        domain.copy_from_slice(CLOCK_DOMAIN);
        let (ids, rest) = rest.split_at_mut(6 * 16);
        let scope = counter.scope.ids().into_iter().chain([
            counter.authorization_id.as_str(), counter.session_id.as_str(),
        ]);
        for (field, id) in ids.chunks_exact_mut(16).zip(scope) {
            field.copy_from_slice(&uuid_bytes(id)?);
        }
        let (fingerprint, rest) = rest.split_at_mut(32);
        fingerprint.copy_from_slice(&hex::<32>(&counter.scope.fingerprint)?);
        let (nonce, rest) = rest.split_at_mut(32);
        nonce.copy_from_slice(&hex::<32>(&self.nonce)?);
        let (collection_field, integers) = rest.split_at_mut(16);
        collection_field.copy_from_slice(collection);
        for (field, value) in integers.chunks_exact_mut(8).zip([
            counter.runtime_generation, self.writer_generation, self.issued_at_ms, endpoint_ms, elapsed_ms,
        ]) {
            field.copy_from_slice(&value.to_be_bytes());
        }
        Some(transcript)
    }
}

pub(crate) fn clock_proof(
    counter: &CounterChallenge, grant: &PermissionReceipt, endpoint_ms: u64, elapsed: Duration,
    collection: &[u8; 16],
    sign: impl FnOnce(&[u8; CLOCK_TRANSCRIPT_BYTES]) -> io::Result<Vec<u8>>,
) -> Option<CounterClockProof> {
    let offer = counter.clock.as_ref()?;
    let elapsed_ms = u64::try_from(elapsed.as_millis()).ok()?;
    let transcript = offer.transcript(counter, grant, endpoint_ms, elapsed_ms, collection)?;
    Some(CounterClockProof { nonce: offer.nonce.clone(), endpoint_ms, elapsed_ms,
        collection_session_id: crate::endpoint_counter_wire::lowercase_hex(collection),
        signature: crate::endpoint_counter_wire::lowercase_hex(&sign(&transcript).ok()?) })
}

impl CounterChallenge {
    pub(crate) fn validated(
        &self,
        scope: &Scope,
        grant: &PermissionReceipt,
    ) -> Option<EndpointCounterChallenge<'_>> {
        if self.committed_through_seq == i64::MAX as u64 {
            return None;
        }
        self.validated_deferred(scope, grant)
    }

    pub(crate) fn validated_deferred(
        &self,
        scope: &Scope,
        grant: &PermissionReceipt,
    ) -> Option<EndpointCounterChallenge<'_>> {
        if self.version != 1
            || &self.scope != scope
            || self.runtime_generation != grant.runtime_generation
            || self.authorization_id != grant.authorization_id
            || uuid_bytes(&self.session_id).is_none()
            || self.issued_at_ms >= self.expires_at_ms
            || self.expires_at_ms > MAX_TIME_MS
            || self.committed_through_seq > i64::MAX as u64
        {
            return None;
        }
        Some(EndpointCounterChallenge {
            scope: self.scope.counter()?,
            nonce: hex(&self.nonce)?,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterReceipt {
    pub(crate) version: u8,
    pub(crate) runtime_generation: u64,
    pub(crate) authorization_id: String,
    pub(crate) session_id: String,
    pub(crate) sequence: u64,
    pub(crate) evidence_id: String,
    pub(crate) duplicated: bool,
}

impl CounterReceipt {
    pub(crate) fn matches(
        &self,
        grant: &PermissionReceipt,
        session_id: &str,
        sequence: u64,
    ) -> bool {
        self.version == 1
            && self.runtime_generation == grant.runtime_generation
            && self.authorization_id == grant.authorization_id
            && self.session_id == session_id
            && self.sequence == sequence
            && hex::<32>(&self.evidence_id).is_some()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum PeerRequest {
    Hello {
        version: u8,
        endpoint_id: String,
    },
    Proof {
        session_id: String,
        signature: String,
    },
    NextCounter {},
    Counter {
        session_id: String,
        frame: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clock: Option<CounterClockProof>,
    },
    RenewRequest { request: RenewalRequest },
    RenewCommit { proof: RenewalProof },
    Stop {
        reason: StopReason,
    },
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StopReason {
    Disconnected,
    SourceUnavailable,
    PermissionRevoked,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "result",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum HostResponse {
    PermissionChallenge(PermissionChallenge),
    Granted(PermissionReceipt),
    CounterChallenge(CounterChallenge),
    Committed(CounterReceipt),
    RenewOffered(RenewalOffer),
    Renewed(RenewalReceipt),
    Stopped,
    Denied,
}

pub(crate) fn send(stream: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    send_bounded(stream, message, MAX_MESSAGE)
}

pub(crate) fn send_bounded(
    stream: &mut impl Write,
    message: &impl Serialize,
    limit: usize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(message).map_err(io::Error::other)?;
    if !(1..=limit).contains(&bytes.len()) {
        return Err(invalid());
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

pub(crate) fn receive<T: DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    receive_bounded(stream, MAX_MESSAGE)
}

pub(crate) fn receive_bounded<T: DeserializeOwned>(
    stream: &mut impl Read,
    limit: usize,
) -> io::Result<T> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header) as usize;
    if !(1..=limit).contains(&size) {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    stream.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|_| invalid())
}

pub(crate) fn hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != 2 * N {
        return None;
    }
    let mut bytes = [0; N];
    for (slot, digits) in bytes.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        *slot = (hex_digit(digits[0])? << 4) | hex_digit(digits[1])?;
    }
    Some(bytes)
}

pub(crate) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid endpoint telemetry message",
    )
}
