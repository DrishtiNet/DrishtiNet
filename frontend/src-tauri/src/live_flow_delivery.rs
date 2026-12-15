//! [INPUT]: Uses reviewed interface addresses, native flow windows, and a ready EngineSession.
//! [OUTPUT]: Approves storage, encodes shared bounded flow windows, commits local batches, and reads history pages.
//! [POS]: Encodes v10 broker requests and binds commit receipts to the exact submitted session and sequence.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::BTreeSet, net::IpAddr, time::Duration};

use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};

use crate::{
    live_flow_window::{
        is_unicast, LiveFlowCoverage, LiveFlowDirection, LiveFlowSource, LiveFlowWindow,
        MAX_LOCAL_ADDRESSES,
    },
    sidecar_protocol::{
        request_live_flow_post, EngineSession, LiveFlowPost, MAX_LIVE_FLOW_COMMIT_BYTES,
    },
    telemetry_delivery::is_uuid,
};

const MAX_HISTORY_PAGE: u8 = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionReceipt {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitReceipt {
    session_id: String,
    committed_through_seq: i64,
}

pub(crate) struct LiveFlowBatch {
    session_id: String,
    generation: u64,
    seq: i64,
    payload: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LiveFlowHistoryPage {
    pub(crate) windows: Vec<Value>,
    pub(crate) next_cursor: Option<i64>,
}

pub(crate) fn approve(
    port: u16,
    engine: &EngineSession,
    interface_index: u32,
    local_addresses: &BTreeSet<IpAddr>,
    timeout: Duration,
) -> Result<String, String> {
    if interface_index == 0
        || !(1..=MAX_LOCAL_ADDRESSES).contains(&local_addresses.len())
        || !local_addresses.iter().copied().all(is_unicast)
    {
        return Err("sidecar live flow approval scope is invalid".into());
    }
    let payload = encode(&json!({
        "interface_index": interface_index,
        "local_addresses": local_addresses,
    }))?;
    let body = request_live_flow_post(port, engine, LiveFlowPost::Approve, &payload, timeout)?;
    let receipt: SessionReceipt = decode(&body)?;
    require_session_id(&receipt.session_id)?;
    Ok(receipt.session_id)
}

impl LiveFlowBatch {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub(crate) fn prepare(
        session_id: &str,
        seq: i64,
        window: &LiveFlowWindow,
    ) -> Result<Self, String> {
        require_session_id(session_id)?;
        if seq < 1 || window.flows.len() > 256 {
            return Err("sidecar live flow batch is invalid".into());
        }
        let source = match window.source {
            LiveFlowSource::MacosPcapBpf => "macos_pcap_bpf",
        };
        let (coverage, gaps) = match window.coverage {
            LiveFlowCoverage::Unavailable => ("unavailable", Value::Null),
            LiveFlowCoverage::Complete => ("complete", Value::Null),
            LiveFlowCoverage::Partial(gaps) => (
                "partial",
                json!({
                    "source_unconfirmed": gaps.source_unconfirmed,
                    "source_drops": gaps.source_drops,
                    "truncated": gaps.truncated,
                    "capacity_loss": gaps.capacity_loss,
                    "counter_overflow": gaps.counter_overflow,
                }),
            ),
        };
        let flows: Vec<_> = window
            .flows
            .iter()
            .map(|flow| {
                let direction = match flow.direction {
                    LiveFlowDirection::Inbound => "inbound",
                    LiveFlowDirection::Outbound => "outbound",
                };
                json!({
                    "source_address": flow.source.address,
                    "source_port": flow.source.port,
                    "destination_address": flow.destination.address,
                    "destination_port": flow.destination.port,
                    "protocol": flow.protocol,
                    "direction": direction,
                    "packets": flow.packet_count.to_string(),
                    "captured_bytes": flow.observed_bytes.to_string(),
                    "first_timestamp_ms": flow.first_timestamp_ms,
                    "last_timestamp_ms": flow.last_timestamp_ms,
                })
            })
            .collect();
        let generation = window.scope.engine_generation;
        let payload = encode(&json!({
            "version": window.version,
            "source": source,
            "session_id": session_id,
            "generation": generation,
            "interface_index": window.scope.interface_index,
            "seq": seq,
            "start_ms": window.start_ms,
            "end_ms": window.end_ms,
            "coverage": coverage,
            "gaps": gaps,
            "flows": flows,
        }))?;
        if payload.len() > MAX_LIVE_FLOW_COMMIT_BYTES {
            return Err("sidecar live flow request size is invalid".into());
        }
        Ok(Self {
            session_id: session_id.into(),
            generation,
            seq,
            payload,
        })
    }

    pub(crate) fn commit(
        &self,
        port: u16,
        engine: &EngineSession,
        timeout: Duration,
    ) -> Result<(), String> {
        if engine.generation() != self.generation {
            return Err("sidecar live flow batch belongs to another generation".into());
        }
        let body =
            request_live_flow_post(port, engine, LiveFlowPost::Commit, &self.payload, timeout)?;
        self.validate_receipt(&body)
    }

    fn validate_receipt(&self, body: &[u8]) -> Result<(), String> {
        let receipt: CommitReceipt = decode(body)?;
        if receipt.session_id != self.session_id || receipt.committed_through_seq != self.seq {
            return Err("sidecar live flow receipt does not match the batch".into());
        }
        Ok(())
    }
}

pub(crate) fn retire(
    port: u16,
    engine: &EngineSession,
    session_id: &str,
    timeout: Duration,
) -> Result<(), String> {
    require_session_id(session_id)?;
    let payload = encode(&json!({"session_id": session_id}))?;
    let body = request_live_flow_post(port, engine, LiveFlowPost::Retire, &payload, timeout)?;
    let receipt: SessionReceipt = decode(&body)?;
    if receipt.session_id != session_id {
        return Err("sidecar live flow retirement receipt does not match the session".into());
    }
    Ok(())
}

pub(crate) fn history(
    port: u16,
    engine: &EngineSession,
    session_id: Option<&str>,
    before: Option<i64>,
    limit: u8,
    timeout: Duration,
) -> Result<LiveFlowHistoryPage, String> {
    if let Some(id) = session_id {
        require_session_id(id)?;
    }
    if !(1..=MAX_HISTORY_PAGE).contains(&limit) || before.is_some_and(|cursor| cursor < 1) {
        return Err("sidecar live flow history page is invalid".into());
    }
    let payload = encode(&json!({
        "session_id": session_id,
        "before": before,
        "limit": limit,
    }))?;
    let body = request_live_flow_post(port, engine, LiveFlowPost::History, &payload, timeout)?;
    let page: LiveFlowHistoryPage = decode(&body)?;
    if page.windows.len() > usize::from(limit)
        || page.next_cursor.is_some_and(|cursor| {
            cursor < 1 || before.is_some_and(|previous| cursor >= previous)
                || page.windows.len() != usize::from(limit)
        })
        || page.windows.iter().any(|window| {
            !window
                .get("session_id")
                .and_then(Value::as_str)
                .is_some_and(|id| {
                    is_canonical_session_id(id) && session_id.is_none_or(|expected| id == expected)
                })
        })
    {
        return Err("sidecar live flow history response is invalid".into());
    }
    Ok(page)
}

fn is_canonical_session_id(id: &str) -> bool {
    is_uuid(id)
        && !id.bytes().any(|byte| byte.is_ascii_uppercase())
        && matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
}

fn require_session_id(id: &str) -> Result<(), String> {
    if !is_canonical_session_id(id) {
        return Err("sidecar live flow session UUID is invalid".into());
    }
    Ok(())
}

fn encode(body: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(body).map_err(|_| "sidecar live flow request encoding failed".into())
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    const INVALID: &str = "sidecar live flow response is invalid";
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INVALID.into());
    }
    serde_json::from_slice(body).map_err(|_| INVALID.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_receipt_requires_the_exact_session_and_sequence() {
        const SESSION: &str = "8b0a3282-3c64-42bb-830e-c73ecaa1ff02";
        let batch = LiveFlowBatch {
            session_id: SESSION.into(),
            generation: 1,
            seq: 3,
            payload: Vec::new(),
        };
        let receipt = |session, seq| {
            encode(&json!({"session_id": session, "committed_through_seq": seq})).unwrap()
        };
        assert_eq!(batch.validate_receipt(&receipt(SESSION, 3)), Ok(()));
        for (session, seq) in [
            ("8b0a3282-3c64-42bb-830e-c73ecaa1ff03", 3),
            ("8B0A3282-3C64-42BB-830E-C73ECAA1FF02", 3),
            (SESSION, 2),
            (SESSION, 4),
        ] {
            assert_eq!(
                batch.validate_receipt(&receipt(session, seq)),
                Err("sidecar live flow receipt does not match the batch".into()),
            );
        }
        let duplicate = format!(
            r#"{{"session_id":"{SESSION}","committed_through_seq":4,"committed_through_seq":3}}"#,
        );
        assert_eq!(
            batch.validate_receipt(duplicate.as_bytes()),
            Err("sidecar live flow response is invalid".into()),
        );
    }
}
