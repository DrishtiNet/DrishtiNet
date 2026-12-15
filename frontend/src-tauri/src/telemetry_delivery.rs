//! [INPUT]: Receives approved session UUIDs, observation times, sampler deltas, lifecycle outcomes, and ACK bodies.
//! [OUTPUT]: Provides a session encoder, prepared envelopes, and session-scoped ACK ranges.
//! [POS]: Converts admitted native monitor events into spool payloads and bounds the records an ACK can retire.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{fmt, ops::RangeInclusive};

use serde::{Deserialize, Serialize};

pub(crate) const MAX_DELIVERY_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum DeliveryEvent {
    Start,
    Sample {
        rx_bytes: u64,
        tx_bytes: u64,
        rx_packets: u64,
        tx_packets: u64,
    },
    Pause,
    Revoke,
    Unavailable,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeliveryError {
    InvalidSessionId,
    InvalidTransition,
    SequenceOverflow,
    ObservationOverflow,
    DeltaOverflow,
    PayloadTooLarge,
    Encode,
    InvalidSubmittedRange,
    InvalidAck,
    AckSessionMismatch,
    AckOutOfRange,
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidSessionId => "invalid telemetry session UUID",
            Self::InvalidTransition => "invalid telemetry session transition",
            Self::SequenceOverflow => "telemetry sequence exceeds i64",
            Self::ObservationOverflow => "telemetry observation time exceeds i64",
            Self::DeltaOverflow => "telemetry interval delta exceeds i64",
            Self::PayloadTooLarge => "telemetry payload exceeds the byte limit",
            Self::Encode => "telemetry envelope encoding failed",
            Self::InvalidSubmittedRange => "invalid submitted telemetry sequence range",
            Self::InvalidAck => "invalid telemetry ACK",
            Self::AckSessionMismatch => "telemetry ACK belongs to another session",
            Self::AckOutOfRange => "telemetry ACK is outside the submitted sequence range",
        })
    }
}

impl std::error::Error for DeliveryError {}

#[derive(Serialize)]
struct Envelope<'a> {
    version: u8,
    session_id: &'a str,
    records: [Record; 1],
}

#[derive(Serialize)]
struct Record {
    seq: i64,
    observed_at_ms: i64,
    #[serde(flatten)]
    event: DeliveryEvent,
}

pub(crate) struct SessionEncoder {
    session_id: String,
    last_seq: i64,
    terminated: bool,
}

impl SessionEncoder {
    pub(crate) fn new(session_id: &str) -> Result<Self, DeliveryError> {
        if !is_uuid(session_id) {
            return Err(DeliveryError::InvalidSessionId);
        }
        Ok(Self {
            session_id: session_id.to_ascii_lowercase(),
            last_seq: 0,
            terminated: false,
        })
    }

    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn prepare(
        &mut self,
        observed_at_ms: u128,
        event: DeliveryEvent,
    ) -> Result<PreparedDelivery<'_>, DeliveryError> {
        let is_start = matches!(event, DeliveryEvent::Start);
        if self.terminated || is_start != (self.last_seq == 0) {
            return Err(DeliveryError::InvalidTransition);
        }
        let seq = self
            .last_seq
            .checked_add(1)
            .ok_or(DeliveryError::SequenceOverflow)?;
        let observed_at_ms =
            i64::try_from(observed_at_ms).map_err(|_| DeliveryError::ObservationOverflow)?;
        if let DeliveryEvent::Sample {
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
        } = event
        {
            if [rx_bytes, tx_bytes, rx_packets, tx_packets]
                .into_iter()
                .any(|delta| i64::try_from(delta).is_err())
            {
                return Err(DeliveryError::DeltaOverflow);
            }
        }
        let terminal = matches!(
            event,
            DeliveryEvent::Pause
                | DeliveryEvent::Revoke
                | DeliveryEvent::Unavailable
                | DeliveryEvent::Quit
        );
        let bytes = serde_json::to_vec(&Envelope {
            version: 1,
            session_id: &self.session_id,
            records: [Record {
                seq,
                observed_at_ms,
                event,
            }],
        })
        .map_err(|_| DeliveryError::Encode)?;
        if bytes.len() > MAX_DELIVERY_BYTES {
            return Err(DeliveryError::PayloadTooLarge);
        }
        Ok(PreparedDelivery {
            encoder: self,
            seq,
            terminal,
            bytes,
        })
    }
}

pub(crate) struct PreparedDelivery<'a> {
    encoder: &'a mut SessionEncoder,
    seq: i64,
    terminal: bool,
    bytes: Vec<u8>,
}

impl PreparedDelivery<'_> {
    pub(crate) fn session_id(&self) -> &str {
        self.encoder.session_id()
    }

    pub(crate) fn seq(&self) -> i64 {
        self.seq
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Call after durable enqueue. Dropping the prepared delivery leaves the sequence available.
    pub(crate) fn commit(self) {
        self.encoder.last_seq = self.seq;
        self.encoder.terminated = self.terminal;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    session_id: String,
    committed_through_seq: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ValidatedAck<'a> {
    session_id: &'a str,
    committed: RangeInclusive<i64>,
}

impl<'a> ValidatedAck<'a> {
    pub(crate) fn into_parts(self) -> (&'a str, RangeInclusive<i64>) {
        (self.session_id, self.committed)
    }
}

/// The submitted range must contain exactly the contiguous sequences sent in this request.
pub(crate) fn validate_ack<'a>(
    session_id: &'a str,
    submitted: RangeInclusive<i64>,
    response: &[u8],
) -> Result<ValidatedAck<'a>, DeliveryError> {
    if !is_uuid(session_id) {
        return Err(DeliveryError::InvalidSessionId);
    }
    if *submitted.start() < 1 || submitted.is_empty() {
        return Err(DeliveryError::InvalidSubmittedRange);
    }
    if response.len() > MAX_DELIVERY_BYTES {
        return Err(DeliveryError::PayloadTooLarge);
    }
    if response.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(DeliveryError::InvalidAck);
    }
    let ack: Ack = serde_json::from_slice(response).map_err(|_| DeliveryError::InvalidAck)?;
    if ack.session_id != session_id {
        return Err(DeliveryError::AckSessionMismatch);
    }
    if !submitted.contains(&ack.committed_through_seq) {
        return Err(DeliveryError::AckOutOfRange);
    }
    Ok(ValidatedAck {
        session_id,
        committed: *submitted.start()..=ack.committed_through_seq,
    })
}

pub(crate) fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}
