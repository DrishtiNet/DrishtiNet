//! [INPUT]: Uses a ready EngineSession, native-verified DER public keys, and scoped peer selectors.
//! [OUTPUT]: Reads scoped peer summaries and validates fingerprint-bound registration, resolution and revocation receipts.
//! [POS]: Binds private sidecar responses to the exact identity submitted by the macOS caller.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#![cfg(target_os = "macos")]

use std::{collections::HashSet, fmt::Write, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::sidecar_protocol::{request_endpoint_peer_post, EndpointPeerPost, EngineSession};

const MAX_PUBLIC_KEY_DER_BYTES: usize = 4096;
const MAX_ENDPOINT_PEERS: usize = 256;
const MAX_TIMESTAMP_MS: u64 = (1 << 53) - 1;
const INVALID_REQUEST: &str = "sidecar endpoint peer request is invalid";
const INVALID_RECEIPT: &str = "sidecar endpoint peer receipt is invalid";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointPeerReceipt {
    pub(crate) endpoint_id: String,
    pub(crate) fingerprint: String,
    pub(crate) enrolled_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointPeerRevocationReceipt {
    pub(crate) endpoint_id: String,
    pub(crate) fingerprint: String,
    pub(crate) revoked_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointPeerSummary {
    pub(crate) endpoint_id: String,
    pub(crate) fingerprint: String,
    pub(crate) enrolled_at_ms: u64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) revoked_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointPeerList {
    peers: Vec<EndpointPeerSummary>,
}

pub(crate) fn list_peers(
    port: u16,
    session: &EngineSession,
    timeout: Duration,
) -> Result<Vec<EndpointPeerSummary>, String> {
    let response =
        request_endpoint_peer_post(port, session, EndpointPeerPost::List, b"{}", timeout)?;
    peer_list(&response)
}

pub(crate) fn register_peer(
    port: u16,
    session: &EngineSession,
    public_key_der: &[u8],
    fingerprint: [u8; 32],
    timeout: Duration,
) -> Result<EndpointPeerReceipt, String> {
    let (payload, expected) = register_payload(public_key_der, fingerprint)?;
    let response =
        request_endpoint_peer_post(port, session, EndpointPeerPost::Register, &payload, timeout)?;
    peer_receipt(&response, &expected)
}

pub(crate) fn resolve_peer(
    port: u16,
    session: &EngineSession,
    fingerprint: [u8; 32],
    timeout: Duration,
) -> Result<EndpointPeerReceipt, String> {
    let expected = fingerprint_hex(fingerprint);
    let payload = encode(&json!({ "fingerprint": expected }))?;
    let response =
        request_endpoint_peer_post(port, session, EndpointPeerPost::Resolve, &payload, timeout)?;
    peer_receipt(&response, &expected)
}

pub(crate) fn revoke_peer(
    port: u16,
    session: &EngineSession,
    endpoint_id: &str,
    fingerprint: &str,
    timeout: Duration,
) -> Result<EndpointPeerRevocationReceipt, String> {
    if !is_canonical_uuid(endpoint_id) || !is_fingerprint(fingerprint) {
        return Err(INVALID_REQUEST.into());
    }
    let payload = encode(&json!({ "endpoint_id": endpoint_id, "fingerprint": fingerprint }))?;
    let response =
        request_endpoint_peer_post(port, session, EndpointPeerPost::Revoke, &payload, timeout)?;
    revocation_receipt(&response, endpoint_id, fingerprint)
}

fn register_payload(
    public_key_der: &[u8],
    fingerprint: [u8; 32],
) -> Result<(Vec<u8>, String), String> {
    if !(1..=MAX_PUBLIC_KEY_DER_BYTES).contains(&public_key_der.len()) {
        return Err(INVALID_REQUEST.into());
    }
    let key_fingerprint: [u8; 32] = Sha256::digest(public_key_der).into();
    if fingerprint != key_fingerprint {
        return Err(INVALID_REQUEST.into());
    }
    let fingerprint = fingerprint_hex(fingerprint);
    let payload = encode(&json!({
        "public_key_der": STANDARD.encode(public_key_der),
        "fingerprint": fingerprint,
    }))?;
    Ok((payload, fingerprint))
}

fn encode(request: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(request).map_err(|_| INVALID_REQUEST.into())
}

fn decode_receipt<T: DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    // Serde structs also accept positional arrays unless the object shape is required here.
    if body
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(b'{')
    {
        return Err(INVALID_RECEIPT.into());
    }
    serde_json::from_slice(body).map_err(|_| INVALID_RECEIPT.into())
}

fn peer_list(body: &[u8]) -> Result<Vec<EndpointPeerSummary>, String> {
    let shape: Value = decode_receipt(body)?;
    if !shape
        .get("peers")
        .and_then(Value::as_array)
        .is_some_and(|peers| {
            peers.len() <= MAX_ENDPOINT_PEERS && peers.iter().all(Value::is_object)
        })
    {
        return Err(INVALID_RECEIPT.into());
    }
    let list: EndpointPeerList = decode_receipt(body)?;
    let mut ids = HashSet::with_capacity(list.peers.len());
    let mut fingerprints = HashSet::with_capacity(list.peers.len());
    for peer in &list.peers {
        if !is_canonical_uuid(&peer.endpoint_id)
            || peer.endpoint_id.as_bytes()[14] != b'4'
            || !is_fingerprint(&peer.fingerprint)
            || peer.enrolled_at_ms > MAX_TIMESTAMP_MS
            || peer
                .revoked_at_ms
                .is_some_and(|time| time > MAX_TIMESTAMP_MS)
            || !ids.insert(&peer.endpoint_id)
            || !fingerprints.insert(&peer.fingerprint)
        {
            return Err(INVALID_RECEIPT.into());
        }
    }
    Ok(list.peers)
}

fn peer_receipt(body: &[u8], expected_fingerprint: &str) -> Result<EndpointPeerReceipt, String> {
    let receipt: EndpointPeerReceipt = decode_receipt(body)?;
    if receipt.fingerprint != expected_fingerprint
        || !is_canonical_uuid(&receipt.endpoint_id)
        || receipt.enrolled_at_ms > MAX_TIMESTAMP_MS
    {
        return Err(INVALID_RECEIPT.into());
    }
    Ok(receipt)
}

fn revocation_receipt(
    body: &[u8],
    expected_endpoint_id: &str,
    expected_fingerprint: &str,
) -> Result<EndpointPeerRevocationReceipt, String> {
    let receipt: EndpointPeerRevocationReceipt = decode_receipt(body)?;
    if receipt.endpoint_id != expected_endpoint_id
        || receipt.fingerprint != expected_fingerprint
        || receipt.revoked_at_ms > MAX_TIMESTAMP_MS
    {
        return Err(INVALID_RECEIPT.into());
    }
    Ok(receipt)
}

fn is_fingerprint(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn fingerprint_hex(fingerprint: [u8; 32]) -> String {
    let mut encoded = String::with_capacity(2 * fingerprint.len());
    for byte in fingerprint {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT_ID: &str = "e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc";

    #[test]
    fn list_requires_bounded_unique_summaries_with_explicit_revocation_state() {
        assert!(peer_list(br#"{"peers":[]}"#).unwrap().is_empty());
        let fingerprint = "ab".repeat(32);
        let row = format!(
            r#"{{"endpoint_id":"{ENDPOINT_ID}","fingerprint":"{fingerprint}","enrolled_at_ms":7,"revoked_at_ms":null}}"#
        );
        let list = format!(r#"{{"peers":[{row}]}}"#);
        let summary = peer_list(list.as_bytes()).unwrap();
        assert_eq!(summary[0].endpoint_id, ENDPOINT_ID);
        assert_eq!(summary[0].revoked_at_ms, None);
        let revoked = list.replace("null", "19");
        assert_eq!(
            peer_list(revoked.as_bytes()).unwrap()[0].revoked_at_ms,
            Some(19)
        );
        for invalid in [
            list.replace(r#","revoked_at_ms":null"#, ""),
            list.replace("null", "9007199254740992"),
            list.replace(&fingerprint, &fingerprint.to_ascii_uppercase()),
            format!(r#"{{"peers":[["{ENDPOINT_ID}","{fingerprint}",7,null]]}}"#),
            format!(r#"{{"peers":[{row},{row}]}}"#),
            list.replace("null", r#"null,"public_key_der":"MAA=""#),
        ] {
            assert_eq!(
                peer_list(invalid.as_bytes()).err().as_deref(),
                Some(INVALID_RECEIPT)
            );
        }
        let rows: Vec<Value> = (0..=MAX_ENDPOINT_PEERS)
            .map(|index| {
                json!({
                    "endpoint_id": format!("e7cb4f0c-102b-43a9-bb14-{index:012x}"),
                    "fingerprint": format!("{index:064x}"),
                    "enrolled_at_ms": 7,
                    "revoked_at_ms": null,
                })
            })
            .collect();
        let at_limit = json!({"peers": rows[..MAX_ENDPOINT_PEERS]}).to_string();
        assert_eq!(
            peer_list(at_limit.as_bytes()).unwrap().len(),
            MAX_ENDPOINT_PEERS
        );
        let oversized = json!({"peers": rows}).to_string();
        assert_eq!(
            peer_list(oversized.as_bytes()).err().as_deref(),
            Some(INVALID_RECEIPT)
        );
    }

    #[test]
    fn registration_encodes_base64_with_padding_and_checks_the_digest() {
        let der = b"\x30\x00";
        let digest = Sha256::digest(der);
        let expected = format!("{digest:x}");
        let (payload, fingerprint) = register_payload(der, digest.into()).unwrap();
        assert_eq!(fingerprint, expected);
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap(),
            json!({ "public_key_der": "MAA=", "fingerprint": fingerprint }),
        );
        assert_eq!(register_payload(der, [0; 32]), Err(INVALID_REQUEST.into()));
    }

    #[test]
    fn peer_receipt_requires_exact_fingerprint_and_strict_object_fields() {
        let fingerprint = "ab".repeat(32);
        let body = format!(
            r#"{{"endpoint_id":"{ENDPOINT_ID}","fingerprint":"{fingerprint}","enrolled_at_ms":7}}"#
        );
        let receipt = peer_receipt(body.as_bytes(), &fingerprint).unwrap();
        assert_eq!(receipt.endpoint_id, ENDPOINT_ID);
        assert_eq!(receipt.fingerprint, fingerprint);
        assert_eq!(receipt.enrolled_at_ms, 7);
        for invalid in [
            body.replace(&fingerprint, &"cd".repeat(32)),
            body.replace(&fingerprint, &fingerprint.to_ascii_uppercase()),
            body.replace(ENDPOINT_ID, &ENDPOINT_ID.to_ascii_uppercase()),
            body.replace("-bb14-", "-cb14-"),
            body.replace(r#","enrolled_at_ms":7"#, ""),
            body.replace(r#""enrolled_at_ms":7"#, r#""enrolled_at_ms":"7""#),
            body.replace(
                r#""enrolled_at_ms":7"#,
                r#""enrolled_at_ms":9007199254740992"#,
            ),
            body.replace(r#""enrolled_at_ms":7"#, r#""enrolled_at_ms":7,"unknown":0"#),
            body.replace(
                r#""enrolled_at_ms":7"#,
                r#""enrolled_at_ms":7,"enrolled_at_ms":7"#,
            ),
            format!(r#"["{ENDPOINT_ID}","{fingerprint}",7]"#),
            format!("{body}{{}}"),
        ] {
            assert_eq!(
                peer_receipt(invalid.as_bytes(), &fingerprint)
                    .err()
                    .as_deref(),
                Some(INVALID_RECEIPT),
            );
        }
    }

    #[test]
    fn revocation_receipt_requires_exact_endpoint_and_fingerprint() {
        let fingerprint = "ab".repeat(32);
        let body = format!(
            r#"{{"endpoint_id":"{ENDPOINT_ID}","fingerprint":"{fingerprint}","revoked_at_ms":9}}"#
        );
        let receipt = revocation_receipt(body.as_bytes(), ENDPOINT_ID, &fingerprint).unwrap();
        assert_eq!(receipt.endpoint_id, ENDPOINT_ID);
        assert_eq!(receipt.fingerprint, fingerprint);
        assert_eq!(receipt.revoked_at_ms, 9);
        for invalid in [
            body.replace("e7cb4f0c", "f7cb4f0c"),
            body.replace(&fingerprint, &"cd".repeat(32)),
            body.replace(&format!(r#","fingerprint":"{fingerprint}""#), ""),
            body.replace(r#","revoked_at_ms":9"#, ""),
            body.replace(r#""revoked_at_ms":9"#, r#""revoked_at_ms":null"#),
            body.replace(
                r#""revoked_at_ms":9"#,
                r#""revoked_at_ms":9,"revoked_at_ms":9"#,
            ),
            body.replace(r#""revoked_at_ms":9"#, r#""revoked_at_ms":9,"unknown":0"#),
            format!(r#"["{ENDPOINT_ID}","{fingerprint}",9]"#),
        ] {
            assert_eq!(
                revocation_receipt(invalid.as_bytes(), ENDPOINT_ID, &fingerprint)
                    .err()
                    .as_deref(),
                Some(INVALID_RECEIPT),
            );
        }
    }
}
