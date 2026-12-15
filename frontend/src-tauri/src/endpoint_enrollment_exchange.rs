//! [INPUT]: Uses decoded client frames, the current native invitation scope, and a trusted server fingerprint.
//! [OUTPUT]: Returns challenge or denial frames, a pending claim, and the committed registry UUID in wire or public form.
//! [POS]: Connects enrollment framing to native proof and operator consent.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::mem;
#[cfg(test)]
use std::time::Duration;

use zeroize::Zeroizing;

use crate::endpoint_enrollment::{
    EndpointEnrollment, Fingerprint, Invitation, OperatorDecision, PendingClaim, PublicKeyBinding,
    SECRET_BYTES,
};
use crate::endpoint_enrollment_proof::{EnrollmentProofScope, P256_SPKI_BYTES};
use crate::endpoint_enrollment_protocol::{ClientFrame, ServerFrame};
#[cfg(test)]
use crate::{endpoint_peer_client::register_peer, sidecar_protocol::EngineSession};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommittedEndpointId(pub(crate) [u8; 16]);

impl CommittedEndpointId {
    pub(crate) fn registry_uuid(self) -> String {
        let hex = format!("{:032x}", u128::from_be_bytes(self.0));
        format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
    }

    /// Convert the canonical UUID in a validated registry receipt to the wire ID.
    pub(crate) fn from_registry_uuid(value: &str) -> Option<Self> {
        let hex: String = value.chars().filter(|character| *character != '-').collect();
        u128::from_str_radix(&hex, 16).ok().map(|id| Self(id.to_be_bytes()))
    }
}

pub(crate) enum EnrollmentExchangeOutcome {
    Reply(ServerFrame),
    PendingConfirmation(PendingClaim),
}

enum Phase {
    AwaitingHello,
    AwaitingSignature {
        scope: EnrollmentProofScope,
        secret: Zeroizing<[u8; SECRET_BYTES]>,
        peer_spki: [u8; P256_SPKI_BYTES],
    },
    Closed,
}

pub(crate) struct EndpointEnrollmentExchange {
    server_fingerprint: Fingerprint,
    phase: Phase,
}

impl EndpointEnrollmentExchange {
    /// The native TLS caller supplies the fingerprint of the server key used on this connection.
    pub(crate) fn new(server_fingerprint: Fingerprint) -> Self {
        Self {
            server_fingerprint,
            phase: Phase::AwaitingHello,
        }
    }

    /// The caller supplies current generation and invitation under the native lifecycle fence.
    pub(crate) fn receive(
        &mut self,
        enrollment: &mut EndpointEnrollment,
        current_generation: u64,
        current_invitation: Option<&Invitation>,
        frame: ClientFrame,
    ) -> EnrollmentExchangeOutcome {
        let phase = mem::replace(&mut self.phase, Phase::Closed);
        let Some(invitation) = current_invitation else {
            return EnrollmentExchangeOutcome::Reply(ServerFrame::Denied);
        };
        let current_scope = invitation.proof_scope(self.server_fingerprint);
        if current_scope.generation != current_generation {
            return EnrollmentExchangeOutcome::Reply(ServerFrame::Denied);
        }

        match (phase, frame) {
            (
                Phase::AwaitingHello,
                ClientFrame::Hello {
                    invitation_id,
                    secret,
                    peer_spki,
                },
            ) if invitation_id == current_scope.session_id => {
                if let Ok(transcript) =
                    enrollment.begin_proof(invitation, &secret, self.server_fingerprint, &peer_spki)
                {
                    self.phase = Phase::AwaitingSignature {
                        scope: current_scope,
                        secret,
                        peer_spki,
                    };
                    return EnrollmentExchangeOutcome::Reply(ServerFrame::Challenge(transcript));
                }
            }
            (
                Phase::AwaitingSignature {
                    scope,
                    secret,
                    peer_spki,
                },
                ClientFrame::Signature(signature),
            ) if scope == current_scope => {
                if let Ok(claim) = enrollment.claim_with_proof(
                    current_generation,
                    self.server_fingerprint,
                    &secret,
                    &peer_spki,
                    &signature,
                ) {
                    return EnrollmentExchangeOutcome::PendingConfirmation(claim);
                }
            }
            _ => {}
        }

        EnrollmentExchangeOutcome::Reply(ServerFrame::Denied)
    }
}

/// Apply the native confirmation to the returned claim under the current lifecycle fence.
/// The registry callback returns an endpoint ID only after validating a durable commit receipt.
pub(crate) fn decide_enrollment(
    enrollment: &mut EndpointEnrollment,
    current_generation: u64,
    claim: &PendingClaim,
    decision: OperatorDecision,
    persist: impl FnOnce(&PublicKeyBinding) -> Result<CommittedEndpointId, ()>,
) -> ServerFrame {
    let mut committed = None;
    let result = enrollment.decide(current_generation, claim, decision, |binding| {
        committed = Some(persist(binding)?);
        Ok(())
    });
    match (result, committed) {
        (Ok(_), Some(CommittedEndpointId(endpoint_id))) => ServerFrame::Accepted(endpoint_id),
        _ => ServerFrame::Denied,
    }
}

/// The caller holds the current native lifecycle fence through confirmation and commit.
#[cfg(test)]
pub(crate) fn decide_with_registry(
    enrollment: &mut EndpointEnrollment,
    port: u16,
    engine: &EngineSession,
    claim: &PendingClaim,
    decision: OperatorDecision,
) -> ServerFrame {
    decide_enrollment(enrollment, engine.generation(), claim, decision, |binding| {
        let receipt = register_peer(
            port, engine, binding.public_key(), binding.fingerprint(), Duration::from_secs(2),
        ).map_err(|_| ())?;
        CommittedEndpointId::from_registry_uuid(&receipt.endpoint_id).ok_or(())
    })
}

#[cfg(test)]
#[path = "endpoint_enrollment_exchange_tests.rs"]
mod tests;
