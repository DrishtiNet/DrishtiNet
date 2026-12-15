//! [INPUT]: Uses current broker challenges, an approved interface, native flow windows, and enrolled P-256 signatures.
//! [OUTPUT]: Encodes bounded versioned flow messages and nonce-bound clock transcripts and verifies exact permission and evidence receipts.
//! [POS]: Keeps remote flow distinct from aggregate counters while sharing their length-prefixed binary framing.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::BTreeSet, io, net::IpAddr};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::endpoint_telemetry::renewal::{RenewalOffer, RenewalProof, RenewalReceipt, RenewalRequest};

use crate::{
    endpoint_counter_wire::uuid_bytes,
    endpoint_telemetry_wire::{hex, invalid, Scope, StopReason},
    live_flow_window::{is_unicast, MAX_LOCAL_ADDRESSES},
};

pub(crate) const FLOW_PERMISSION_DOMAIN: &[u8] = b"DrishtiNet/endpoint-flow-permission/v1\0";
pub(crate) const FLOW_CLOCK_DOMAIN: &[u8] = b"DrishtiNet/endpoint-flow-clock/v1\0";
pub(crate) const FLOW_REPORT_DOMAIN: &[u8] = b"DrishtiNet/endpoint-flow-report/v1\0";
pub(crate) const FLOW_MESSAGE_LIMIT: usize = 176 * 1024;
const FLOW_AND_RETENTION: u8 = 0x06;
const MAX_TIME_MS: u64 = (1 << 53) - 1;
const MAX_CHALLENGE_MS: u64 = 30_000;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Challenge {
    version: u8,
    pub(crate) runtime_generation: u64,
    pub(crate) writer_generation: u64,
    pub(crate) authorization_id: String,
    pub(crate) session_id: String,
    pub(crate) source_session_id: String,
    endpoint_id: String,
    fingerprint: String,
    installation_id: String,
    workspace_id: String,
    organization_id: String,
    nonce: String,
    issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) next_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_end_ms: Option<u64>,
}

impl Challenge {
    pub(crate) fn scope(&self) -> Scope {
        Scope {
            installation_id: self.installation_id.clone(),
            workspace_id: self.workspace_id.clone(),
            organization_id: self.organization_id.clone(),
            endpoint_id: self.endpoint_id.clone(),
            fingerprint: self.fingerprint.clone(),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        self.version == 1
            && self.runtime_generation > 0
            && self.writer_generation > 0
            && self.scope().valid()
            && self.ids().into_iter().all(|id| uuid_bytes(id).is_some())
            && hex::<32>(&self.nonce).is_some()
            && self.expires_at_ms <= MAX_TIME_MS
            && self
                .expires_at_ms
                .checked_sub(self.issued_at_ms)
                .is_some_and(|lifetime| (1..=MAX_CHALLENGE_MS).contains(&lifetime))
            && self
                .next_sequence
                .is_none_or(|seq| (1..=i64::MAX as u64).contains(&seq))
            && self.last_end_ms.is_none_or(|end| end <= MAX_TIME_MS)
    }

    pub(crate) fn matches_grant(&self, grant: &Challenge) -> bool {
        self.valid()
            && self.runtime_generation == grant.runtime_generation
            && self.writer_generation == grant.writer_generation
            && self.scope() == grant.scope()
            && self.authorization_id == grant.authorization_id
            && self.source_session_id == grant.source_session_id
    }

    fn ids(&self) -> [&str; 7] {
        [
            &self.installation_id,
            &self.workspace_id,
            &self.organization_id,
            &self.endpoint_id,
            &self.session_id,
            &self.authorization_id,
            &self.source_session_id,
        ]
    }

    fn prefix(&self, domain: &[u8], ids: &[&str]) -> io::Result<Vec<u8>> {
        if !self.valid() {
            return Err(invalid());
        }
        let mut transcript = Vec::with_capacity(domain.len() + 7 * 16 + 104);
        transcript.extend_from_slice(domain);
        for id in ids {
            transcript.extend_from_slice(&uuid_bytes(id).ok_or_else(invalid)?);
        }
        transcript.extend_from_slice(&hex::<32>(&self.fingerprint).ok_or_else(invalid)?);
        transcript.extend_from_slice(&hex::<32>(&self.nonce).ok_or_else(invalid)?);
        for field in [
            self.runtime_generation,
            self.writer_generation,
            self.issued_at_ms,
            self.expires_at_ms,
        ] {
            transcript.extend_from_slice(&field.to_be_bytes());
        }
        Ok(transcript)
    }

    pub(crate) fn permission_transcript(
        &self,
        interface_index: u32,
        addresses: &BTreeSet<IpAddr>,
    ) -> io::Result<Vec<u8>> {
        if interface_index == 0
            || addresses.is_empty()
            || addresses.len() > MAX_LOCAL_ADDRESSES
            || !addresses.iter().copied().all(is_unicast)
        {
            return Err(invalid());
        }
        let ids = self.ids();
        let mut transcript = self.prefix(FLOW_PERMISSION_DOMAIN, &ids[..6])?;
        transcript.push(FLOW_AND_RETENTION);
        transcript.extend_from_slice(&uuid_bytes(&self.source_session_id).ok_or_else(invalid)?);
        transcript.extend_from_slice(&interface_index.to_be_bytes());
        transcript.push(addresses.len() as u8);
        let ordered = addresses
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        for address in ordered {
            transcript.push(address.len() as u8);
            transcript.extend_from_slice(address.as_bytes());
        }
        Ok(transcript)
    }

    pub(crate) fn report_transcript(&self, sequence: u64, raw: &[u8]) -> io::Result<Vec<u8>> {
        if sequence == 0 || sequence > i64::MAX as u64 {
            return Err(invalid());
        }
        let mut transcript = self.prefix(FLOW_REPORT_DOMAIN, &self.ids())?;
        transcript.extend_from_slice(&sequence.to_be_bytes());
        transcript.extend_from_slice(&Sha256::digest(raw));
        Ok(transcript)
    }

    pub(crate) fn clock_transcript(
        &self,
        stage: ClockStage,
        offer: &ClockOffer,
        reading: ClockReading,
        digest: &[u8; 32],
    ) -> io::Result<Vec<u8>> {
        let sequence = self.next_sequence.ok_or_else(invalid)?;
        if offer.issued_at_ms < self.issued_at_ms || offer.issued_at_ms >= self.expires_at_ms
            || reading.endpoint_ms > MAX_TIME_MS || reading.elapsed_ms > MAX_TIME_MS
            || (stage == ClockStage::After) == (*digest == [0; 32])
        {
            return Err(invalid());
        }
        let mut transcript = self.prefix(FLOW_CLOCK_DOMAIN, &self.ids())?;
        transcript.extend_from_slice(&sequence.to_be_bytes());
        transcript.push(u8::from(stage == ClockStage::After));
        transcript.extend_from_slice(&hex::<32>(&offer.nonce).ok_or_else(invalid)?);
        for field in [offer.issued_at_ms, reading.endpoint_ms, reading.elapsed_ms] {
            transcript.extend_from_slice(&field.to_be_bytes());
        }
        transcript.extend_from_slice(&reading.collection_id);
        transcript.extend_from_slice(digest);
        Ok(transcript)
    }

}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    version: u8,
    runtime_generation: u64,
    writer_generation: u64,
    authorization_id: String,
    session_id: String,
    source_session_id: String,
    endpoint_id: String,
    fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    duplicated: Option<bool>,
}

impl Receipt {
    pub(crate) fn matches(&self, challenge: &Challenge, sequence: Option<u64>) -> bool {
        self.version == 1
            && self.runtime_generation == challenge.runtime_generation
            && self.writer_generation == challenge.writer_generation
            && self.authorization_id == challenge.authorization_id
            && self.session_id == challenge.session_id
            && self.source_session_id == challenge.source_session_id
            && self.endpoint_id == challenge.endpoint_id
            && self.fingerprint == challenge.fingerprint
            && self.sequence == sequence
            && match sequence {
                Some(_) => {
                    self.evidence_id.as_deref().and_then(hex::<32>).is_some()
                        && self.duplicated.is_some()
                }
                None => self.evidence_id.is_none() && self.duplicated.is_none(),
            }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClockStage {
    Before,
    After,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockOffer {
    pub(crate) nonce: String,
    pub(crate) issued_at_ms: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct ClockReading {
    pub(crate) endpoint_ms: u64,
    pub(crate) elapsed_ms: u64,
    pub(crate) collection_id: [u8; 16],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockProof {
    pub(crate) nonce: String,
    pub(crate) endpoint_ms: u64,
    pub(crate) elapsed_ms: u64,
    pub(crate) collection_id: String,
    pub(crate) window_digest: String,
    pub(crate) signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockOffered {
    pub(crate) offer: Option<ClockOffer>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClockObserved {
    pub(crate) accepted: bool,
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
        interface_index: u32,
        local_addresses: BTreeSet<IpAddr>,
    },
    NextFlow {
        acknowledged_session_id: Option<String>,
    },
    ClockOffer {
        session_id: String,
        stage: ClockStage,
    },
    ClockObserve {
        session_id: String,
        proof: ClockProof,
    },
    Flow {
        session_id: String,
        sequence: u64,
        signature: String,
        window: String,
    },
    RenewRequest { request: RenewalRequest },
    RenewCommit { proof: RenewalProof },
    Stop {
        reason: StopReason,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "result",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum HostResponse {
    Permission(Challenge),
    Granted(Receipt),
    Challenge(Challenge),
    ClockOffered(ClockOffered),
    ClockObserved(ClockObserved),
    Committed(Receipt),
    RenewOffered(RenewalOffer),
    Renewed(RenewalReceipt),
    Stopped,
    Denied,
}
