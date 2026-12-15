//! [INPUT]: One workspace generation, enrolled endpoint UUID and optional positive evidence cursor.
//! [OUTPUT]: A validated page of retained counter aggregates and original authorization.
//! [POS]: Uses a fixed private read. Counters and cursors remain exact decimals across renderer IPC.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::State;

use crate::{
    danie_peer_flow::{digest, read, uuid},
    runtime_status::EngineStatus,
    sidecar_protocol::EndpointPeerPost,
};

const PAGE_SIZE: usize = 4;
const MAX_TIME: u64 = (1 << 53) - 1;
const INVALID: &str = "invalid_counter_history_reply";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterHistory {
    version: u8,
    runtime_generation: u64,
    writer_generation: u64,
    endpoint_id: String,
    cutoff_ms: u64,
    records: Vec<Observation>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_before: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    evidence_id: String,
    authorization_id: String,
    credential_revision: String,
    source_session_id: String,
    policy_revision: String,
    runtime_generation: u64,
    writer_generation: u64,
    sequence: String,
    start_ms: u64,
    end_ms: u64,
    available_at_ms: u64,
    coverage: String,
    counts: Counts,
    continuity: Continuity,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Counts {
    rx_bytes: String,
    tx_bytes: String,
    rx_packets: String,
    tx_packets: String,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Continuity {
    Contiguous,
    Gap,
    AuthorizationChanged,
    NoOlderRetained,
}

fn unsigned(value: &str) -> Option<u64> {
    if value.len() > 20
        || !value.bytes().all(|ch| ch.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

fn positive(value: &str) -> Option<u64> {
    unsigned(value).filter(|count| (1..=i64::MAX as u64).contains(count))
}

impl Observation {
    fn valid(&self, cutoff: u64) -> bool {
        digest(&self.evidence_id)
            && digest(&self.credential_revision)
            && uuid(&self.authorization_id)
            && uuid(&self.source_session_id)
            && (1..=64).contains(&self.policy_revision.len())
            && self.policy_revision.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
            })
            && (1..=MAX_TIME).contains(&self.runtime_generation)
            && (1..=MAX_TIME).contains(&self.writer_generation)
            && positive(&self.sequence).is_some()
            && self.start_ms < self.end_ms
            && self.end_ms <= self.available_at_ms
            && self.available_at_ms <= cutoff
            && self.coverage == "observed_complete"
            && [
                &self.counts.rx_bytes,
                &self.counts.tx_bytes,
                &self.counts.rx_packets,
                &self.counts.tx_packets,
            ]
            .into_iter()
            .all(|value| unsigned(value).is_some())
    }

    fn relation_to(&self, older: &Self) -> Continuity {
        if self.authorization_id != older.authorization_id {
            Continuity::AuthorizationChanged
        } else if self.start_ms == older.end_ms
            && positive(&older.sequence).and_then(|seq| seq.checked_add(1))
                == positive(&self.sequence)
        {
            Continuity::Contiguous
        } else {
            Continuity::Gap
        }
    }
}

impl CounterHistory {
    fn checked(
        self,
        generation: u64,
        endpoint_id: &str,
        before: Option<u64>,
    ) -> Result<Self, String> {
        let mut evidence_ids = HashSet::new();
        let next = self.next_before.as_deref();
        if self.version != 1
            || self.runtime_generation != generation
            || self.endpoint_id != endpoint_id
            || !(1..=MAX_TIME).contains(&self.writer_generation)
            || self.cutoff_ms > MAX_TIME
            || self.records.len() > PAGE_SIZE
            || !self.records.iter().all(|record| {
                record.valid(self.cutoff_ms)
                    && record.writer_generation <= self.writer_generation
                    && evidence_ids.insert(&record.evidence_id)
            })
            || next.is_some_and(|cursor| {
                self.records.len() != PAGE_SIZE
                    || !positive(cursor)
                        .is_some_and(|value| before.is_none_or(|prior| value < prior))
            })
            || !self
                .records
                .windows(2)
                .all(|rows| rows[0].continuity == rows[0].relation_to(&rows[1]))
            || !self.records.last().is_none_or(|last| {
                (last.continuity == Continuity::NoOlderRetained) == next.is_none()
            })
        {
            return Err(INVALID.into());
        }
        Ok(self)
    }
}

#[tauri::command]
pub(crate) async fn danie_peer_counter_history(
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    before: Option<String>,
) -> Result<CounterHistory, String> {
    let before = before
        .as_deref()
        .map(|value| positive(value).ok_or("invalid_counter_history_cursor"))
        .transpose()?;
    let reply: CounterHistory = read(
        &state,
        generation,
        &endpoint_id,
        EndpointPeerPost::PeerCounterHistory,
        json!({"operation": "counter_history", "endpoint_id": endpoint_id, "before": before}),
    )
    .await?;
    reply.checked(generation, &endpoint_id, before)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "047acb26-4753-4117-955b-b1b5277de381";

    fn reply() -> serde_json::Value {
        json!({"version":1, "runtime_generation":9, "writer_generation":3, "endpoint_id":ENDPOINT, "cutoff_ms":4000, "next_before":null,
            "records":[{"evidence_id":"a".repeat(64), "authorization_id":ENDPOINT, "credential_revision":"b".repeat(64),
                "source_session_id":ENDPOINT, "policy_revision":"lab-v1", "runtime_generation":8, "writer_generation":2,
                "sequence":"9223372036854775807", "start_ms":1000, "end_ms":3000, "available_at_ms":3500,
                "coverage":"observed_complete", "counts":{"rx_bytes":"18446744073709551615", "tx_bytes":"0",
                    "rx_packets":"1", "tx_packets":"0"}, "continuity":"no_older_retained"}]})
    }

    #[test]
    fn preserves_historical_generation_and_wide_counts_after_scope_validation() {
        let history: CounterHistory = serde_json::from_value(reply()).unwrap();
        let result = serde_json::to_value(history.checked(9, ENDPOINT, None).unwrap()).unwrap();
        assert_eq!(result, reply());
    }

    #[test]
    fn rejects_future_evidence_invalid_decimals_or_inconsistent_page_metadata() {
        for (pointer, value) in [
            ("/records/0/available_at_ms", json!(4001)),
            ("/records/0/counts/rx_bytes", json!("18446744073709551616")),
            ("/records/0/continuity", json!("gap")),
            ("/next_before", json!("1")),
            ("/endpoint_id", json!("wrong")),
        ] {
            let mut malformed = reply();
            *malformed.pointer_mut(pointer).unwrap() = value;
            let history: CounterHistory = serde_json::from_value(malformed).unwrap();
            assert!(
                history.checked(9, ENDPOINT, None).is_err(),
                "accepted {pointer}"
            );
        }
    }
}
