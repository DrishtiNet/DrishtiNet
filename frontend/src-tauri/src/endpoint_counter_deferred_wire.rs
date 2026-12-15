//! [INPUT]: Uses the current counter authorization, the exact signed v1 frame, and bounded v2 receipt bytes.
//! [OUTPUT]: Projects a durable evidence acknowledgment and a read-only receipt with an exclusive D outcome.
//! [POS]: Defines the deferred counter exchange after v2 negotiation. The counter signature and permission proofs stay v1.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{fmt, io, marker::PhantomData};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{
    de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use sha2::{Digest, Sha256};

use crate::{
    endpoint_counter_wire::{lowercase_hex, uuid_bytes, MAX_ENDPOINT_COUNTER_REPORT_BYTES},
    endpoint_telemetry_wire::{hex, invalid},
};

pub(crate) const COUNTER_DEFERRED_VERSION: u8 = 2;
pub(crate) const MAX_COUNTER_DEFERRED_MESSAGE_BYTES: usize = 2048;
const MAX_ENCODED_FRAME_BYTES: usize = 4 * MAX_ENDPOINT_COUNTER_REPORT_BYTES.div_ceil(3);
const MAX_SEQUENCE: u64 = i64::MAX as u64;
const MAX_TIMESTAMP_MS: u64 = (1 << 53) - 1;

/// Session ID identifies the original signing challenge. Authorization ID identifies the current grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptSelector {
    #[serde(deserialize_with = "deserialize_uuid")]
    pub(crate) authorization_id: String,
    #[serde(deserialize_with = "deserialize_uuid")]
    pub(crate) session_id: String,
    #[serde(deserialize_with = "deserialize_positive")]
    pub(crate) sequence: u64,
    #[serde(deserialize_with = "deserialize_digest")]
    pub(crate) frame_sha256: String,
}

impl ReceiptSelector {
    /// The caller verifies the frame signature with the original challenge before admitting evidence.
    pub(crate) fn from_signed_frame(
        authorization_id: &str,
        session_id: &str,
        endpoint_id: &str,
        frame: &str,
    ) -> io::Result<Self> {
        if uuid_bytes(authorization_id).is_none()
            || uuid_bytes(session_id).is_none()
            || uuid_bytes(endpoint_id).is_none()
            || !(1..=MAX_ENCODED_FRAME_BYTES).contains(&frame.len())
        {
            return Err(invalid());
        }
        let raw = STANDARD.decode(frame).map_err(|_| invalid())?;
        if !(1..=MAX_ENDPOINT_COUNTER_REPORT_BYTES).contains(&raw.len())
            || STANDARD.encode(&raw) != frame
        {
            return Err(invalid());
        }
        let Object(report): Object<SignedFrameIdentity<'_>> =
            serde_json::from_slice(&raw).map_err(|_| invalid())?;
        if report.version != 1
            || report.evidence != "aggregate_counters"
            || report.endpoint_id != endpoint_id
        {
            return Err(invalid());
        }
        Ok(Self {
            authorization_id: authorization_id.into(),
            session_id: session_id.into(),
            sequence: report.sequence,
            frame_sha256: lowercase_hex(&Sha256::digest(&raw)),
        })
    }
}

#[derive(Deserialize)]
struct SignedFrameIdentity<'a> {
    version: u8,
    evidence: &'a str,
    endpoint_id: &'a str,
    #[serde(deserialize_with = "deserialize_positive")]
    sequence: u64,
}

/// Issued after evidence and its deferred job are durable. D completion is read separately.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceAck {
    #[serde(deserialize_with = "deserialize_version")]
    pub(crate) version: u8,
    #[serde(deserialize_with = "deserialize_positive")]
    pub(crate) runtime_generation: u64,
    #[serde(deserialize_with = "deserialize_object")]
    pub(crate) selector: ReceiptSelector,
    #[serde(deserialize_with = "deserialize_digest")]
    pub(crate) evidence_id: String,
    pub(crate) duplicated: bool,
}

impl EvidenceAck {
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        decode(bytes)
    }

    pub(crate) fn matches(&self, generation: u64, expected: &ReceiptSelector) -> bool {
        self.version == COUNTER_DEFERRED_VERSION
            && self.runtime_generation == generation
            && self.selector == *expected
    }
}

/// Missing evidence remains distinct from a durable receipt whose D work is pending.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "ReceiptReadFields")]
pub(crate) struct ReceiptRead(ReceiptReadFields);

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiptReadFields {
    #[serde(deserialize_with = "deserialize_version")]
    version: u8,
    #[serde(deserialize_with = "deserialize_positive")]
    runtime_generation: u64,
    #[serde(deserialize_with = "deserialize_object")]
    selector: ReceiptSelector,
    #[serde(deserialize_with = "deserialize_receipt")]
    receipt: Option<RetainedReceipt>,
    can_resample: bool,
}

impl TryFrom<ReceiptReadFields> for ReceiptRead {
    type Error = &'static str;

    fn try_from(fields: ReceiptReadFields) -> Result<Self, Self::Error> {
        if fields.can_resample && fields.receipt.is_some() {
            return Err("a retained receipt cannot allow resampling");
        }
        Ok(Self(fields))
    }
}

impl ReceiptRead {
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        decode(bytes)
    }

    pub(crate) fn matches(&self, generation: u64, expected: &ReceiptSelector) -> bool {
        self.0.version == COUNTER_DEFERRED_VERSION
            && self.0.runtime_generation == generation
            && self.0.selector == *expected
    }

    pub(crate) fn receipt(&self) -> Option<&RetainedReceipt> {
        self.0.receipt.as_ref()
    }

    pub(crate) fn can_resample(&self) -> bool {
        self.0.can_resample
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedReceipt {
    #[serde(deserialize_with = "deserialize_digest")]
    pub(crate) evidence_id: String,
    #[serde(deserialize_with = "deserialize_object")]
    pub(crate) d_state: DState,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DState {
    Pending {},
    Decided {
        #[serde(deserialize_with = "deserialize_timestamp")]
        finished_at_ms: u64,
        #[serde(deserialize_with = "deserialize_digest")]
        decision_id: String,
    },
    Unavailable {
        #[serde(deserialize_with = "deserialize_timestamp")]
        finished_at_ms: u64,
        reason: UnavailableReason,
    },
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnavailableReason {
    AuthorityChanged,
    ModelChanged,
    ReferenceChanged,
    PredecessorMissing,
}

/// Read after permission proof. The host supplies the authenticated peer scope to its broker.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DeferredRequest {
    Receipt {
        #[serde(deserialize_with = "deserialize_object")]
        selector: ReceiptSelector,
    },
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "result",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum DeferredResponse {
    EvidenceAck(#[serde(deserialize_with = "deserialize_object")] EvidenceAck),
    Receipt(#[serde(deserialize_with = "deserialize_object")] ReceiptRead),
}

impl DeferredRequest {
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        decode(bytes)
    }
}

impl DeferredResponse {
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        decode(bytes)
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    if !(1..=MAX_COUNTER_DEFERRED_MESSAGE_BYTES).contains(&bytes.len()) {
        return Err(invalid());
    }
    serde_json::from_slice::<Object<T>>(bytes)
        .map(|object| object.0)
        .map_err(|_| invalid())
}

pub(crate) struct Object<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_object(deserializer).map(Self)
    }
}

// Serde also accepts positional arrays for derived structs and tagged enums.
fn deserialize_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            output.write_str("a deferred counter JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, access: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(access))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

fn deserialize_receipt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RetainedReceipt>, D::Error> {
    Option::<Object<RetainedReceipt>>::deserialize(deserializer)
        .map(|receipt| receipt.map(|object| object.0))
}

fn deserialize_version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
    let version = u8::deserialize(deserializer)?;
    if version != COUNTER_DEFERRED_VERSION {
        return Err(serde::de::Error::custom(
            "invalid deferred counter protocol version",
        ));
    }
    Ok(version)
}

fn deserialize_uuid<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if uuid_bytes(&value).is_none() {
        return Err(serde::de::Error::custom(
            "invalid deferred counter identifier",
        ));
    }
    Ok(value)
}

fn deserialize_digest<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if hex::<32>(&value).is_none() {
        return Err(serde::de::Error::custom("invalid deferred counter digest"));
    }
    Ok(value)
}

fn deserialize_positive<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = u64::deserialize(deserializer)?;
    if !(1..=MAX_SEQUENCE).contains(&value) {
        return Err(serde::de::Error::custom(
            "invalid deferred counter sequence or generation",
        ));
    }
    Ok(value)
}

fn deserialize_timestamp<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = u64::deserialize(deserializer)?;
    if value > MAX_TIMESTAMP_MS {
        return Err(serde::de::Error::custom(
            "invalid deferred counter timestamp",
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const AUTHORIZATION: &str = "00000000-0000-4000-8000-000000000001";
    const SESSION: &str = "00000000-0000-4000-8000-000000000002";
    const ENDPOINT: &str = "00000000-0000-4000-8000-000000000003";
    const OTHER: &str = "00000000-0000-4000-8000-000000000004";

    fn selector() -> Value {
        json!({
            "authorization_id": AUTHORIZATION,
            "session_id": SESSION,
            "sequence": i64::MAX,
            "frame_sha256": "a".repeat(64),
        })
    }

    fn ack() -> Value {
        json!({
            "version": 2, "runtime_generation": 7, "selector": selector(),
            "evidence_id": "b".repeat(64), "duplicated": false,
        })
    }

    fn receipt(d_state: Value) -> Value {
        json!({
            "version": 2, "runtime_generation": 7, "selector": selector(),
            "receipt": {"evidence_id": "b".repeat(64), "d_state": d_state}, "can_resample": false,
        })
    }

    fn bytes(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn hashes_the_original_frame_bytes_and_binds_the_peer_and_sequence() {
        // Only the report identity is projected here. The broker verifies the signature.
        let report = json!({
            "version": 1, "evidence": "aggregate_counters", "endpoint_id": ENDPOINT,
            "sequence": i64::MAX, "interval_start_ms": 1, "interval_end_ms": 2,
            "rx_packets": 1, "tx_packets": 2, "rx_bytes": 3, "tx_bytes": 4,
            "signature": "3006020101020101",
        });
        let raw = bytes(report.clone());
        let framed = STANDARD.encode(&raw);
        let read = |frame: &str| {
            ReceiptSelector::from_signed_frame(AUTHORIZATION, SESSION, ENDPOINT, frame)
        };
        let binding = read(&framed).unwrap();
        assert_eq!(binding.authorization_id, AUTHORIZATION);
        assert_eq!(binding.session_id, SESSION);
        assert_eq!(binding.sequence, i64::MAX as u64);
        assert_eq!(binding.frame_sha256, lowercase_hex(&Sha256::digest(&raw)));
        let reformatted = STANDARD.encode(serde_json::to_vec_pretty(&report).unwrap());
        assert_ne!(
            binding.frame_sha256,
            read(&reformatted).unwrap().frame_sha256
        );
        assert!(
            ReceiptSelector::from_signed_frame(AUTHORIZATION, SESSION, OTHER, &framed).is_err()
        );
        let unsupported = STANDARD.encode(bytes(json!({
            "version": 2, "evidence": "aggregate_counters", "endpoint_id": ENDPOINT, "sequence": 1,
        })));
        for bad in [
            "".to_string(),
            format!("{framed}\n"),
            format!("{framed}="),
            STANDARD.encode([b' '; MAX_ENDPOINT_COUNTER_REPORT_BYTES + 1]),
            STANDARD.encode(bytes(json!([1, "aggregate_counters", ENDPOINT, 1]))),
            unsupported,
        ] {
            assert!(read(&bad).is_err());
        }
    }

    #[test]
    fn rejects_malformed_selectors_and_binds_a_historical_session_exactly() {
        let valid = json!({"operation":"receipt", "selector":selector()});
        let DeferredRequest::Receipt { selector: expected } =
            DeferredRequest::decode(&bytes(valid.clone())).unwrap();
        for (field, bad) in [
            (
                "authorization_id",
                json!("00000000-0000-4000-0000-000000000001"),
            ),
            ("session_id", json!("00000000-0000-4000-A000-000000000002")),
            ("sequence", json!(0)),
            ("sequence", json!(false)),
            ("sequence", json!("1")),
            ("sequence", json!(i64::MAX as u64 + 1)),
            ("frame_sha256", json!("g".repeat(64))),
            ("frame_sha256", json!("A".repeat(64))),
            ("frame_sha256", json!("a".repeat(63))),
        ] {
            let mut message = valid.clone();
            message["selector"][field] = bad;
            assert!(DeferredRequest::decode(&bytes(message)).is_err(), "{field}");
        }
        let read = ReceiptRead::decode(&bytes(receipt(json!({"status":"pending"})))).unwrap();
        assert!(read.matches(7, &expected));
        assert!(!read.matches(8, &expected));
        assert!(!read.matches(
            7,
            &ReceiptSelector {
                session_id: OTHER.into(),
                ..expected.clone()
            }
        ));
        assert!(!read.matches(
            7,
            &ReceiptSelector {
                authorization_id: OTHER.into(),
                ..expected
            }
        ));
        let mut extra = valid.clone();
        extra["selector"]["endpoint_id"] = json!(ENDPOINT);
        assert!(DeferredRequest::decode(&bytes(extra)).is_err());
        assert!(DeferredRequest::decode(&bytes(json!({
            "operation":"receipt", "selector":[AUTHORIZATION, SESSION, 1, "a".repeat(64)],
        })))
        .is_err());
        assert!(DeferredRequest::decode(&bytes(json!(["receipt", selector()]))).is_err());
    }

    #[test]
    fn distinguishes_null_pending_and_terminal_states() {
        let mut missing = receipt(json!({"status":"pending"}));
        missing["receipt"] = Value::Null;
        missing["can_resample"] = json!(true);
        assert!(ReceiptRead::decode(&bytes(missing.clone()))
            .unwrap()
            .can_resample());
        assert!(ReceiptRead::decode(&bytes(missing.clone()))
            .unwrap()
            .receipt()
            .is_none());
        missing.as_object_mut().unwrap().remove("receipt");
        assert!(ReceiptRead::decode(&bytes(missing)).is_err());
        let mut conflicting = receipt(json!({"status":"pending"}));
        conflicting["can_resample"] = json!(true);
        assert!(ReceiptRead::decode(&bytes(conflicting.clone())).is_err());
        assert!(DeferredResponse::decode(&bytes(json!({
            "result":"receipt", "value":conflicting,
        })))
        .is_err());
        conflicting.as_object_mut().unwrap().remove("can_resample");
        assert!(ReceiptRead::decode(&bytes(conflicting)).is_err());
        for state in [
            json!({"status":"pending"}),
            json!({"status":"decided","finished_at_ms":MAX_TIMESTAMP_MS,"decision_id":"e".repeat(64)}),
            json!({"status":"unavailable","finished_at_ms":1,"reason":"authority_changed"}),
            json!({"status":"unavailable","finished_at_ms":1,"reason":"model_changed"}),
            json!({"status":"unavailable","finished_at_ms":1,"reason":"reference_changed"}),
            json!({"status":"unavailable","finished_at_ms":1,"reason":"predecessor_missing"}),
        ] {
            let value = receipt(state);
            let response = json!({"result":"receipt","value":value});
            let decoded = DeferredResponse::decode(&bytes(response.clone())).unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), response);
        }
        for invalid_state in [
            json!({"status":"pending","finished_at_ms":null}),
            json!({"status":"pending","decision_id":"e".repeat(64)}),
            json!({"status":"decided","finished_at_ms":1}),
            json!({"status":"decided","finished_at_ms":1,"decision_id":"e".repeat(64),"reason":"model_changed"}),
            json!({"status":"decided","finished_at_ms":MAX_TIMESTAMP_MS + 1,"decision_id":"e".repeat(64)}),
            json!({"status":"unavailable","finished_at_ms":1,"reason":"other"}),
            json!({"status":"unavailable","finished_at_ms":1,"reason":"authority_changed","decision_id":"e".repeat(64)}),
            json!({"status":"unavailable","reason":"authority_changed"}),
            json!(["pending"]),
            json!("pending"),
        ] {
            assert!(ReceiptRead::decode(&bytes(receipt(invalid_state))).is_err());
        }
    }

    #[test]
    fn rejects_v1_aliases_positional_values_and_unbounded_messages() {
        let value = ack();
        let decoded = EvidenceAck::decode(&bytes(value.clone())).unwrap();
        let expected = serde_json::from_value(selector()).unwrap();
        assert!(decoded.matches(7, &expected));
        assert!(!decoded.matches(
            7,
            &ReceiptSelector {
                frame_sha256: "0".repeat(64),
                ..expected
            }
        ));
        let wrapped = json!({"result":"evidence_ack","value":value});
        assert!(DeferredResponse::decode(&bytes(wrapped.clone())).is_ok());
        for rejected in [
            json!({"result":"committed","value":value}),
            json!({"result":"evidence_ack","value":value,"extra":true}),
            json!(["evidence_ack", value]),
            json!({"result":"evidence_ack","value":[2,7,selector(),"b".repeat(64),false]}),
        ] {
            assert!(DeferredResponse::decode(&bytes(rejected)).is_err());
        }
        for (field, bad) in [
            ("version", json!(1)),
            ("runtime_generation", json!(0)),
            ("runtime_generation", json!(i64::MAX as u64 + 1)),
            ("evidence_id", json!("B".repeat(64))),
            ("duplicated", json!(1)),
        ] {
            let mut bad_ack = value.clone();
            bad_ack[field] = bad;
            assert!(EvidenceAck::decode(&bytes(bad_ack)).is_err(), "{field}");
        }
        let mut body = bytes(wrapped);
        body.resize(MAX_COUNTER_DEFERRED_MESSAGE_BYTES, b' ');
        assert!(DeferredResponse::decode(&body).is_ok());
        body.push(b' ');
        assert!(DeferredResponse::decode(&body).is_err());
        assert!(DeferredResponse::decode(b"").is_err());
        let duplicate_status = br#"{"status":"pending","status":"pending"}"#;
        assert!(decode::<DState>(duplicate_status).is_err());
        let duplicate_version = serde_json::to_string(&value).unwrap().replacen(
            r#""version":2"#,
            r#""version":2,"version":2"#,
            1,
        );
        assert!(EvidenceAck::decode(duplicate_version.as_bytes()).is_err());
    }
}
