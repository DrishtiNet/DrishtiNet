//! [INPUT]: Pinned telemetry streams, an exact native consent descriptor, and verified broker lease messages.
//! [OUTPUT]: Shared host and endpoint lease state, including exact proof retry after uncertain acknowledgment.
//! [POS]: Counter and flow transports call this state machine before issuing or collecting evidence.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::BTreeSet, io, net::IpAddr};

use crate::{
    endpoint_counter_wire::lowercase_hex,
    endpoint_telemetry_wire::invalid,
};

use super::{
    unix_ms,
    renewal::{
        PendingRenewal, RenewalContext, RenewalLease, RenewalOffer, RenewalPolicy, RenewalProof, RenewalReceipt,
        RenewalRequest, RenewalSource,
    },
    Control, Phase, SessionDescriptor,
};

const STANDARD_LEASE_MS: u64 = 30 * 60 * 1_000;

pub(crate) fn approve_renewal(enabled: bool) -> io::Result<Option<(RenewalPolicy, u64)>> {
    if !enabled { return Ok(None); }
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("renewal approval unavailable"))?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let id = lowercase_hex(&id);
    let approval_id = format!("{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]);
    let deadline = unix_ms()?.checked_add(super::renewal::MAX_APPROVAL_MS).ok_or_else(invalid)?;
    Ok(Some((RenewalPolicy { approval_id, lease_ms: STANDARD_LEASE_MS }, deadline)))
}

pub(crate) fn describe_renewal(deadline: Option<u64>) -> io::Result<String> {
    let Some(deadline) = deadline else { return Ok("Collection expires with the 30-minute session.".into()); };
    let deadline = time::OffsetDateTime::from_unix_timestamp((deadline / 1000) as i64)
        .map_err(io::Error::other)?
        .format(&time::format_description::well_known::Rfc3339).map_err(io::Error::other)?;
    Ok(format!("A signed lease lasts at most 30 minutes and may renew only within this approval. Collection ends by {deadline} UTC. Stop, permission loss, credential revocation, and app exit end the authorization."))
}

pub(crate) enum LeaseRequest {
    Begin(RenewalRequest),
    Commit(RenewalProof),
}

pub(crate) enum LeaseReply {
    Offered(RenewalOffer),
    Committed(RenewalReceipt),
}

#[derive(Default)]
pub(crate) struct HostRenewal {
    lease: Option<RenewalLease>,
    pending: Option<PendingRenewal>,
}

impl HostRenewal {
    pub(crate) fn admitted_lease<'a>(
        &'a self,
        descriptor: &SessionDescriptor,
        control: &Control,
    ) -> io::Result<Option<&'a str>> {
        if descriptor.renewal.is_none() {
            return Ok(None);
        }
        match self.lease.as_ref() {
            Some(lease) if lease.live() => Ok(Some(&lease.receipt().lease_id)),
            Some(_) => {
                control.publish(Phase::ConsentExpired);
                Err(denied())
            }
            None => Err(denied()),
        }
    }

    pub(crate) fn offer(
        &mut self,
        context: impl FnOnce(Option<&RenewalReceipt>) -> io::Result<RenewalContext>,
        request: &RenewalRequest,
        issue: impl FnOnce(&RenewalRequest) -> io::Result<RenewalOffer>,
    ) -> io::Result<RenewalOffer> {
        let previous = self.lease.as_ref().map(RenewalLease::receipt);
        let context = context(previous)?;
        if *request != context.request(previous) {
            return Err(denied());
        }
        let offer = issue(request)?;
        self.pending = Some(context.accept_offer(offer.clone(), previous)?);
        Ok(offer)
    }

    pub(crate) fn commit(
        &mut self,
        proof: RenewalProof,
        commit: impl FnOnce(&RenewalProof) -> io::Result<RenewalReceipt>,
    ) -> io::Result<RenewalReceipt> {
        let pending = self.pending.as_ref().filter(|pending| proof.matches(pending.offer_id()))
            .ok_or_else(invalid)?;
        let receipt = commit(&proof)?;
        self.lease = Some(pending.accept_receipt(receipt.clone())?);
        Ok(receipt)
    }
}

#[derive(Default)]
pub(crate) struct EndpointRenewal {
    lease: Option<RenewalLease>,
    pending: Option<(PendingRenewal, RenewalProof)>,
}

impl EndpointRenewal {
    pub(crate) fn live(&self, descriptor: &SessionDescriptor) -> bool {
        descriptor.renewal.is_none() || self.lease.as_ref().is_some_and(RenewalLease::live)
    }

    pub(crate) fn maintain(
        &mut self,
        descriptor: &SessionDescriptor,
        source: RenewalSource,
        authorization_id: &str,
        interface: impl FnOnce() -> io::Result<(u32, BTreeSet<IpAddr>)>,
        sign: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
        mut channel: impl FnMut(LeaseRequest) -> io::Result<LeaseReply>,
        control: &Control,
    ) -> io::Result<bool> {
        if descriptor.renewal.is_none() {
            return Ok(false);
        }
        if self.pending.is_none() {
            if let Some(lease) = &self.lease {
                if !lease.live() {
                    control.publish(Phase::ConsentExpired);
                    return Err(denied());
                }
                if !lease.due() {
                    return Ok(false);
                }
            }
            let (index, addresses) = interface()?;
            let context = RenewalContext::new(descriptor, source, authorization_id, index, &addresses)?;
            let previous = self.lease.as_ref().map(RenewalLease::receipt);
            control.publish(Phase::Renewing);
            let LeaseReply::Offered(offer) = channel(LeaseRequest::Begin(context.request(previous)))? else {
                return Err(invalid());
            };
            let pending = context.accept_offer(offer, previous)?;
            if !control.live() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let proof = RenewalProof {
                offer_id: pending.offer_id().to_owned(),
                signature: lowercase_hex(&sign(pending.transcript())?),
            };
            self.pending = Some((pending, proof));
        }
        let (pending, proof) = self.pending.as_ref().ok_or_else(invalid)?;
        if !control.live() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let LeaseReply::Committed(receipt) = channel(LeaseRequest::Commit(proof.clone()))? else {
            return Err(invalid());
        };
        self.lease = Some(pending.accept_receipt(receipt)?);
        self.pending = None;
        control.publish(Phase::CollectorStarting);
        Ok(true)
    }
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
