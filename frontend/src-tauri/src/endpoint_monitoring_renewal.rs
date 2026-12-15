//! [INPUT]: Native-reviewed source scope, a pinned monitoring descriptor and a broker-issued lease offer.
//! [OUTPUT]: Bounded renewal requests, exact endpoint signing transcripts and monotonic lease admission.
//! [POS]: Shares versioned monitoring lease validation across counter and flow transports.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    endpoint_counter_wire::{hex_digit, uuid_bytes},
    endpoint_telemetry_wire::{hex, invalid, Scope},
    live_flow_window::{is_unicast, MAX_LOCAL_ADDRESSES},
};

use super::{unix_ms, SessionDescriptor};

pub(crate) const DOMAIN: &[u8] = b"DrishtiNet/monitoring-lease/v1\0";
pub(crate) const COUNTER_DESCRIPTOR_VERSION: u8 = 4;
pub(crate) const FLOW_DESCRIPTOR_VERSION: u8 = 5;
pub(crate) const MAX_APPROVAL_MS: u64 = 2 * 60 * 60 * 1000;
pub(crate) const MAX_RENEWAL_MESSAGE: usize = 4096;
const MIN_LEASE_MS: u64 = 60_000;
const MAX_LEASE_MS: u64 = 30 * 60 * 1000;
const MAX_PROOF_MS: u64 = 20_000;
const MAX_TIME_MS: u64 = (1 << 53) - 1;
const MAX_RENEWAL_LEAD_MS: u64 = 60_000;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalPolicy {
    pub(crate) approval_id: String,
    pub(crate) lease_ms: u64,
}

impl RenewalPolicy {
    pub(crate) fn valid(&self) -> bool {
        uuid_bytes(&self.approval_id).is_some()
            && (MIN_LEASE_MS..=MAX_LEASE_MS).contains(&self.lease_ms)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RenewalSource {
    Counter,
    Flow,
}

impl RenewalSource {
    pub(crate) fn descriptor_version(self) -> u8 {
        match self {
            Self::Counter => COUNTER_DESCRIPTOR_VERSION,
            Self::Flow => FLOW_DESCRIPTOR_VERSION,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Counter => 1,
            Self::Flow => 2,
        }
    }

    fn policy(self) -> &'static str {
        match self {
            Self::Counter => "lab-counter-retention-v2",
            Self::Flow => "endpoint-flow-retention-v1",
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalRequest {
    pub(crate) source: RenewalSource,
    pub(crate) endpoint_id: String,
    pub(crate) authorization_id: String,
    pub(crate) prior_lease_id: Option<String>,
    pub(crate) approval_id: String,
    pub(crate) absolute_deadline_ms: u64,
    pub(crate) lease_ms: u64,
    pub(crate) interface_index: u32,
    pub(crate) local_addresses: Vec<String>,
    pub(crate) host_address: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalOffer {
    pub(crate) version: u8,
    pub(crate) source: RenewalSource,
    pub(crate) installation_id: String,
    pub(crate) workspace_id: String,
    pub(crate) organization_id: String,
    pub(crate) endpoint_id: String,
    pub(crate) authorization_id: String,
    pub(crate) prior_lease_id: Option<String>,
    pub(crate) approval_id: String,
    pub(crate) absolute_deadline_ms: u64,
    pub(crate) lease_ms: u64,
    pub(crate) interface_index: u32,
    pub(crate) local_addresses: Vec<String>,
    pub(crate) host_address: String,
    pub(crate) fingerprint: String,
    pub(crate) runtime_generation: u64,
    pub(crate) writer_generation: u64,
    pub(crate) policy_revision: String,
    pub(crate) offer_id: String,
    pub(crate) lease_id: String,
    pub(crate) renewal_generation: u64,
    pub(crate) nonce: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) proof_expires_at_ms: u64,
    pub(crate) prior_lease_expires_at_ms: u64,
    pub(crate) lease_expires_at_ms: u64,
}

impl RenewalOffer {
    fn request(&self) -> RenewalRequest {
        RenewalRequest {
            source: self.source,
            endpoint_id: self.endpoint_id.clone(),
            authorization_id: self.authorization_id.clone(),
            prior_lease_id: self.prior_lease_id.clone(),
            approval_id: self.approval_id.clone(),
            absolute_deadline_ms: self.absolute_deadline_ms,
            lease_ms: self.lease_ms,
            interface_index: self.interface_index,
            local_addresses: self.local_addresses.clone(),
            host_address: self.host_address.clone(),
        }
    }

    fn receipt(&self) -> RenewalReceipt {
        RenewalReceipt {
            version: self.version,
            source: self.source,
            endpoint_id: self.endpoint_id.clone(),
            authorization_id: self.authorization_id.clone(),
            prior_lease_id: self.prior_lease_id.clone(),
            approval_id: self.approval_id.clone(),
            offer_id: self.offer_id.clone(),
            lease_id: self.lease_id.clone(),
            renewal_generation: self.renewal_generation,
            lease_expires_at_ms: self.lease_expires_at_ms,
            runtime_generation: self.runtime_generation,
            writer_generation: self.writer_generation,
            fingerprint: self.fingerprint.clone(),
        }
    }

    fn transcript(&self) -> io::Result<Vec<u8>> {
        let mut output = Vec::with_capacity(352);
        output.extend_from_slice(DOMAIN);
        for id in [
            Some(self.installation_id.as_str()),
            Some(self.workspace_id.as_str()),
            Some(self.organization_id.as_str()),
            Some(self.endpoint_id.as_str()),
            Some(self.authorization_id.as_str()),
            Some(self.approval_id.as_str()),
            self.prior_lease_id.as_deref(),
            Some(self.offer_id.as_str()),
            Some(self.lease_id.as_str()),
        ] {
            let bytes = match id {
                Some(value) => uuid_bytes(value).ok_or_else(invalid)?,
                None => [0; 16],
            };
            output.extend_from_slice(&bytes);
        }
        output.extend_from_slice(&hex::<32>(&self.fingerprint).ok_or_else(invalid)?);
        output.extend_from_slice(&hex::<32>(&self.nonce).ok_or_else(invalid)?);
        output.push(self.source.code());
        for value in [
            self.runtime_generation,
            self.writer_generation,
            self.renewal_generation,
            self.issued_at_ms,
            self.proof_expires_at_ms,
            self.prior_lease_expires_at_ms,
            self.lease_expires_at_ms,
            self.absolute_deadline_ms,
            self.lease_ms,
        ] {
            output.extend_from_slice(&value.to_be_bytes());
        }
        output.extend_from_slice(&self.interface_index.to_be_bytes());
        push_field(&mut output, &self.host_address)?;
        output.push(u8::try_from(self.local_addresses.len()).map_err(|_| invalid())?);
        for address in &self.local_addresses {
            push_field(&mut output, address)?;
        }
        push_field(&mut output, &self.policy_revision)?;
        Ok(output)
    }
}

fn push_field(output: &mut Vec<u8>, value: &str) -> io::Result<()> {
    if value.is_empty() || !value.is_ascii() {
        return Err(invalid());
    }
    output.push(u8::try_from(value.len()).map_err(|_| invalid())?);
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalProof {
    pub(crate) offer_id: String,
    pub(crate) signature: String,
}

impl RenewalProof {
    pub(crate) fn matches(&self, offer_id: &str) -> bool {
        self.offer_id == offer_id
            && (16..=144).contains(&self.signature.len())
            && self.signature.len() % 2 == 0
            && self.signature.bytes().all(|byte| hex_digit(byte).is_some())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenewalReceipt {
    pub(crate) version: u8,
    pub(crate) source: RenewalSource,
    pub(crate) endpoint_id: String,
    pub(crate) authorization_id: String,
    pub(crate) prior_lease_id: Option<String>,
    pub(crate) approval_id: String,
    pub(crate) offer_id: String,
    pub(crate) lease_id: String,
    pub(crate) renewal_generation: u64,
    pub(crate) lease_expires_at_ms: u64,
    pub(crate) runtime_generation: u64,
    pub(crate) writer_generation: u64,
    pub(crate) fingerprint: String,
}

#[derive(Clone, Debug)]
pub(crate) struct RenewalContext {
    initial: RenewalRequest,
    scope: Scope,
    runtime_generation: u64,
    writer_generation: u64,
    deadline: Instant,
}

impl RenewalContext {
    pub(crate) fn new(
        descriptor: &SessionDescriptor,
        source: RenewalSource,
        authorization_id: &str,
        interface_index: u32,
        local_addresses: &BTreeSet<IpAddr>,
    ) -> io::Result<Self> {
        if descriptor.version != source.descriptor_version()
            || !descriptor.scope.valid()
            || descriptor.runtime_generation == 0
            || descriptor.writer_generation == 0
            || descriptor.expires_at_ms > MAX_TIME_MS
            || uuid_bytes(authorization_id).is_none()
            || interface_index == 0
            || descriptor.address.ip().is_unspecified()
            || descriptor.address.ip().is_multicast()
            || matches!(descriptor.address.ip(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            || !(1..=MAX_LOCAL_ADDRESSES).contains(&local_addresses.len())
            || !local_addresses.iter().copied().all(is_unicast)
        {
            return Err(invalid());
        }
        let policy = descriptor.renewal.as_ref().ok_or_else(invalid)?;
        let mut local_addresses: Vec<_> = local_addresses.iter().map(ToString::to_string).collect();
        local_addresses.sort_unstable();
        Ok(Self {
            initial: RenewalRequest {
                source,
                endpoint_id: descriptor.scope.endpoint_id.clone(),
                authorization_id: authorization_id.to_owned(),
                prior_lease_id: None,
                approval_id: policy.approval_id.clone(),
                absolute_deadline_ms: descriptor.expires_at_ms,
                lease_ms: policy.lease_ms,
                interface_index,
                local_addresses,
                host_address: descriptor.address.ip().to_string(),
            },
            scope: descriptor.scope.clone(),
            runtime_generation: descriptor.runtime_generation,
            writer_generation: descriptor.writer_generation,
            deadline: descriptor.monotonic_expiry()?,
        })
    }

    pub(crate) fn from_request(
        descriptor: &SessionDescriptor,
        source: RenewalSource,
        authorization_id: &str,
        request: &RenewalRequest,
        prior: Option<&RenewalReceipt>,
    ) -> io::Result<Self> {
        if !(1..=MAX_LOCAL_ADDRESSES).contains(&request.local_addresses.len()) {
            return Err(invalid());
        }
        let addresses = request
            .local_addresses
            .iter()
            .map(|address| address.parse::<IpAddr>().map_err(|_| invalid()))
            .collect::<io::Result<BTreeSet<_>>>()?;
        let context = Self::new(
            descriptor,
            source,
            authorization_id,
            request.interface_index,
            &addresses,
        )?;
        if context.request(prior) != *request {
            return Err(invalid());
        }
        Ok(context)
    }

    pub(crate) fn request(&self, prior: Option<&RenewalReceipt>) -> RenewalRequest {
        RenewalRequest {
            prior_lease_id: prior.map(|receipt| receipt.lease_id.clone()),
            ..self.initial.clone()
        }
    }

    pub(crate) fn accept_offer(
        &self,
        offer: RenewalOffer,
        prior: Option<&RenewalReceipt>,
    ) -> io::Result<PendingRenewal> {
        self.accept_at(offer, prior, unix_ms()?, Instant::now())
    }

    fn accept_at(
        &self,
        offer: RenewalOffer,
        prior: Option<&RenewalReceipt>,
        wall_ms: u64,
        monotonic: Instant,
    ) -> io::Result<PendingRenewal> {
        if offer.version != 1
            || offer.request() != self.request(prior)
            || offer.installation_id != self.scope.installation_id
            || offer.workspace_id != self.scope.workspace_id
            || offer.organization_id != self.scope.organization_id
            || offer.fingerprint != self.scope.fingerprint
            || offer.runtime_generation != self.runtime_generation
            || offer.writer_generation != self.writer_generation
            || offer.policy_revision != self.initial.source.policy()
            || offer.offer_id == offer.lease_id
            || offer
                .prior_lease_id
                .as_ref()
                .is_some_and(|prior| prior == &offer.lease_id)
            || offer.issued_at_ms >= offer.proof_expires_at_ms
            || offer.proof_expires_at_ms - offer.issued_at_ms > MAX_PROOF_MS
            || offer.proof_expires_at_ms > offer.lease_expires_at_ms
            || wall_ms >= offer.proof_expires_at_ms
            || offer.lease_expires_at_ms
                != offer
                    .issued_at_ms
                    .saturating_add(offer.lease_ms)
                    .min(offer.absolute_deadline_ms)
        {
            return Err(invalid());
        }

        let follows = match prior {
            None => offer.renewal_generation == 0 && offer.prior_lease_expires_at_ms == 0,
            Some(prior) => {
                prior.version == 1
                    && prior.source == offer.source
                    && prior.endpoint_id == offer.endpoint_id
                    && prior.authorization_id == offer.authorization_id
                    && prior.approval_id == offer.approval_id
                    && prior.runtime_generation == offer.runtime_generation
                    && prior.writer_generation == offer.writer_generation
                    && prior.fingerprint == offer.fingerprint
                    && prior.renewal_generation.checked_add(1) == Some(offer.renewal_generation)
                    && offer.prior_lease_expires_at_ms == prior.lease_expires_at_ms
                    && offer.issued_at_ms < prior.lease_expires_at_ms
                    && prior.lease_expires_at_ms - offer.issued_at_ms
                        <= renewal_lead_ms(offer.lease_ms)
                    && offer.proof_expires_at_ms <= prior.lease_expires_at_ms
                    && offer.lease_expires_at_ms > prior.lease_expires_at_ms
            }
        };
        if !follows {
            return Err(invalid());
        }

        let signed_duration = offer.lease_expires_at_ms - offer.issued_at_ms;
        let remaining = (offer.lease_expires_at_ms - wall_ms).min(signed_duration);
        let deadline = monotonic
            .checked_add(Duration::from_millis(remaining))
            .ok_or_else(invalid)?
            .min(self.deadline);
        if deadline <= monotonic {
            return Err(invalid());
        }
        let transcript = offer.transcript()?;
        Ok(PendingRenewal {
            offer,
            transcript,
            deadline,
        })
    }
}

#[derive(Debug)]
pub(crate) struct PendingRenewal {
    pub(crate) offer: RenewalOffer,
    transcript: Vec<u8>,
    deadline: Instant,
}

impl PendingRenewal {
    pub(crate) fn offer_id(&self) -> &str {
        &self.offer.offer_id
    }

    pub(crate) fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    pub(crate) fn accept_receipt(&self, receipt: RenewalReceipt) -> io::Result<RenewalLease> {
        self.receipt_at(receipt, unix_ms()?, Instant::now())
    }

    fn receipt_at(
        &self,
        receipt: RenewalReceipt,
        wall_ms: u64,
        monotonic: Instant,
    ) -> io::Result<RenewalLease> {
        if self.offer.receipt() != receipt
            || monotonic >= self.deadline
            || wall_ms >= receipt.lease_expires_at_ms
        {
            return Err(invalid());
        }
        Ok(RenewalLease {
            signed: receipt,
            absolute_deadline_ms: self.offer.absolute_deadline_ms,
            lease_ms: self.offer.lease_ms,
            deadline: self.deadline,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RenewalLease {
    signed: RenewalReceipt,
    absolute_deadline_ms: u64,
    lease_ms: u64,
    deadline: Instant,
}

impl RenewalLease {
    pub(crate) fn receipt(&self) -> &RenewalReceipt {
        &self.signed
    }

    pub(crate) fn live(&self) -> bool {
        self.live_at(unix_ms().unwrap_or(u64::MAX), Instant::now())
    }

    pub(crate) fn due(&self) -> bool {
        self.due_at(unix_ms().unwrap_or(u64::MAX), Instant::now())
    }

    fn live_at(&self, wall_ms: u64, monotonic: Instant) -> bool {
        wall_ms < self.signed.lease_expires_at_ms && monotonic < self.deadline
    }

    fn due_at(&self, wall_ms: u64, monotonic: Instant) -> bool {
        self.live_at(wall_ms, monotonic)
            && self.signed.lease_expires_at_ms < self.absolute_deadline_ms
            && self.signed.lease_expires_at_ms - wall_ms <= renewal_lead_ms(self.lease_ms)
    }
}

fn renewal_lead_ms(lease_ms: u64) -> u64 {
    (lease_ms / 2).min(MAX_RENEWAL_LEAD_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    use crate::endpoint_counter_wire::lowercase_hex;

    const NOW: u64 = 1_800_000_000_000;

    fn id(value: u8) -> String {
        format!("00000000-0000-4000-8000-{value:012}")
    }

    fn context(now: Instant) -> RenewalContext {
        RenewalContext {
            initial: RenewalRequest {
                source: RenewalSource::Counter,
                endpoint_id: id(6),
                authorization_id: id(7),
                prior_lease_id: None,
                approval_id: id(8),
                absolute_deadline_ms: NOW + 180_000,
                lease_ms: 60_000,
                interface_index: 7,
                local_addresses: vec!["192.0.2.2".into(), "fd00::1".into()],
                host_address: "192.0.2.1".into(),
            },
            scope: Scope {
                installation_id: id(1),
                workspace_id: id(4),
                organization_id: id(5),
                endpoint_id: id(6),
                fingerprint: "a1".repeat(32),
            },
            runtime_generation: 5,
            writer_generation: 7,
            deadline: now + Duration::from_secs(180),
        }
    }

    fn offer(
        context: &RenewalContext,
        prior: Option<&RenewalReceipt>,
        issued: u64,
    ) -> RenewalOffer {
        let request = context.request(prior);
        let expires = (issued + request.lease_ms).min(request.absolute_deadline_ms);
        let prior_expiry = prior.map_or(0, |value| value.lease_expires_at_ms);
        let epoch = prior.map_or(0, |value| (value.renewal_generation + 1) as u8);
        let proof_expiry = if prior.is_some() {
            (issued + MAX_PROOF_MS).min(prior_expiry)
        } else {
            issued + MAX_PROOF_MS
        };
        RenewalOffer {
            version: 1,
            source: request.source,
            installation_id: context.scope.installation_id.clone(),
            workspace_id: context.scope.workspace_id.clone(),
            organization_id: context.scope.organization_id.clone(),
            endpoint_id: request.endpoint_id,
            authorization_id: request.authorization_id,
            prior_lease_id: request.prior_lease_id,
            approval_id: request.approval_id,
            absolute_deadline_ms: request.absolute_deadline_ms,
            lease_ms: request.lease_ms,
            interface_index: request.interface_index,
            local_addresses: request.local_addresses,
            host_address: request.host_address,
            fingerprint: context.scope.fingerprint.clone(),
            runtime_generation: context.runtime_generation,
            writer_generation: context.writer_generation,
            policy_revision: request.source.policy().into(),
            offer_id: id(9 + epoch * 2),
            lease_id: id(10 + epoch * 2),
            renewal_generation: epoch.into(),
            nonce: "b2".repeat(32),
            issued_at_ms: issued,
            proof_expires_at_ms: proof_expiry,
            prior_lease_expires_at_ms: prior_expiry,
            lease_expires_at_ms: expires,
        }
    }

    #[test]
    fn matches_python_renewal_transcript() {
        let now = Instant::now();
        let context = context(now);
        let offered = offer(&context, None, NOW);
        let pending = context.accept_at(offered, None, NOW + 100, now).unwrap();
        assert_eq!(pending.transcript().len(), 370);
        assert_eq!(
            lowercase_hex(&Sha256::digest(pending.transcript())),
            "62104c9936a2f363b5883ce8ebc80229fbd765475ced328c27812ac8d18605aa",
        );
    }

    #[test]
    fn rejects_scope_expansion_and_stale_leases() {
        let now = Instant::now();
        let context = context(now);
        let original = offer(&context, None, NOW);
        let mut changed = original.clone();
        changed.local_addresses.push("192.0.2.9".into());
        assert!(context.accept_at(changed, None, NOW, now).is_err());
        let mut changed = original.clone();
        changed.writer_generation += 1;
        assert!(context.accept_at(changed, None, NOW, now).is_err());
        let mut changed = original.clone();
        changed.interface_index += 1;
        assert!(context.accept_at(changed, None, NOW, now).is_err());
        let mut changed = original.clone();
        changed.policy_revision = RenewalSource::Flow.policy().into();
        assert!(context.accept_at(changed, None, NOW, now).is_err());

        let prior = original.receipt();
        let early = offer(&context, Some(&prior), NOW + 29_999);
        assert!(context
            .accept_at(early, Some(&prior), NOW + 30_000, now)
            .is_err());
        let expired = offer(&context, Some(&prior), NOW + 60_000);
        assert!(context
            .accept_at(expired, Some(&prior), NOW + 60_000, now)
            .is_err());
        let intended = offer(&context, Some(&prior), NOW + 31_000);
        assert!(context
            .accept_at(intended.clone(), None, NOW + 31_000, now)
            .is_err());
        let mut foreign = prior.clone();
        foreign.fingerprint = "c3".repeat(32);
        assert!(context
            .accept_at(intended.clone(), Some(&foreign), NOW + 31_000, now)
            .is_err());
        assert!(context
            .accept_at(intended, Some(&prior), NOW + 31_000, now)
            .is_ok());
    }

    #[test]
    fn exact_receipt_can_reconcile_uncertain_commit_without_moving_deadline() {
        let now = Instant::now();
        let context = context(now);
        let offered = offer(&context, None, NOW);
        let expected = offered.receipt();
        let pending = context.accept_at(offered, None, NOW + 100, now).unwrap();
        let mut changed = expected.clone();
        changed.lease_expires_at_ms += 1;
        assert!(pending
            .receipt_at(changed, NOW + 10_000, now + Duration::from_secs(10))
            .is_err());
        let lease = pending
            .receipt_at(
                expected.clone(),
                NOW + MAX_PROOF_MS + 100,
                now + Duration::from_secs(21),
            )
            .unwrap();
        assert_eq!(lease.receipt(), &expected);
        assert!(lease.due_at(NOW + 30_000, now + Duration::from_secs(30)));
        assert!(!lease.live_at(NOW + 4_000, now + Duration::from_secs(60)));
        assert!(pending
            .receipt_at(expected, NOW + 4_000, now + Duration::from_secs(60))
            .is_err());
    }

    #[test]
    fn largest_reviewed_address_set_fits_the_negotiated_wire_bound() {
        let now = Instant::now();
        let mut context = context(now);
        context.initial.local_addresses = (0..MAX_LOCAL_ADDRESSES)
            .map(|address| {
                format!(
                    "fd00:aaaa:bbbb:cccc:dddd:eeee:ffff:{:04x}",
                    0x7a00 + address
                )
            })
            .collect();
        let offered = offer(&context, None, NOW);
        let document = serde_json::json!({"result":"renew_offered", "value":offered});
        let bytes = serde_json::to_vec(&document).unwrap();
        assert!(bytes.len() > 2048 && bytes.len() <= MAX_RENEWAL_MESSAGE);
    }
}
