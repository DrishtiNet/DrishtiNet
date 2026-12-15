//! [INPUT]: Uses the pinned rotation listener, a trusted enrollment anchor, and the host broker's scoped proofs.
//! [OUTPUT]: Decodes bounded rotation requests, challenges and committed receipts.
//! [POS]: Binds native rotation signing to the exact private broker transcript and TLS enrollment.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    endpoint_counter_wire::{lowercase_hex, uuid_bytes},
    endpoint_pairing_peer_key::{ROTATION_LABEL, ROTATION_TRANSCRIPT_BYTES},
    endpoint_telemetry_wire::hex,
};

pub(crate) const ALPN: &[u8] = b"drishtinet-rotation/1";
pub(crate) const OFFER_MS: u64 = 60_000;
pub(crate) const DESCRIPTOR_MS: u64 = 180_000;
const MAX_SAFE_INT: u64 = (1 << 53) - 1;
const SPKI_PREFIX: &[u8] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub(crate) installation_id: String,
    pub(crate) workspace_id: String,
    pub(crate) organization_id: String,
    pub(crate) endpoint_id: String,
}

impl Scope {
    fn ids(&self) -> [&str; 4] {
        [
            &self.installation_id,
            &self.workspace_id,
            &self.organization_id,
            &self.endpoint_id,
        ]
    }

    pub(crate) fn valid(&self) -> bool {
        self.ids().iter().all(|id| uuid_bytes(id).is_some())
            && self.endpoint_id.as_bytes().get(14) == Some(&b'4')
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Description {
    pub(crate) scope: Scope,
    pub(crate) runtime_generation: u64,
    pub(crate) fingerprint: String,
}

impl Description {
    pub(crate) fn valid(&self, endpoint: &str, generation: u64) -> bool {
        self.scope.valid()
            && self.scope.endpoint_id == endpoint
            && generation != 0
            && self.runtime_generation == generation
            && hex::<32>(&self.fingerprint).is_some()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Descriptor {
    pub(crate) version: u8,
    pub(crate) description: Description,
    pub(crate) address: SocketAddr,
    pub(crate) root_der: String,
    pub(crate) leaf_pin: String,
    pub(crate) expires_at_ms: u64,
}

impl Descriptor {
    pub(crate) fn pins(&self, now: u64) -> Option<(Vec<u8>, [u8; 32])> {
        if self.version != 1
            || !self.description.valid(
                &self.description.scope.endpoint_id,
                self.description.runtime_generation,
            )
            || self.address.port() == 0
            || !crate::desktop_pairing::lan_address(self.address.ip())
            || matches!(self.address, SocketAddr::V6(ref value) if value.scope_id() != 0 || value.flowinfo() != 0)
            || !(1..=DESCRIPTOR_MS + 10_000).contains(&self.expires_at_ms.checked_sub(now)?)
        {
            return None;
        }
        let root = decode(&self.root_der, 1, 8 * 1024)?;
        Some((root, hex(&self.leaf_pin)?))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Anchor {
    pub(crate) endpoint: String,
    pub(crate) host: IpAddr,
    pub(crate) root_digest: String,
    pub(crate) leaf_pin: String,
    pub(crate) before: String,
    pub(crate) pending: bool,
    pub(crate) after: Option<String>,
}

impl Anchor {
    pub(crate) fn matches(&self, descriptor: &Descriptor, root: &[u8]) -> bool {
        self.endpoint == descriptor.description.scope.endpoint_id
            && self.host == descriptor.address.ip()
            && self.root_digest == lowercase_hex(Sha256::digest(root).as_slice())
            && self.leaf_pin == descriptor.leaf_pin
            && hex::<32>(&self.before).is_some()
            && (self.pending || self.after.is_none())
            && self
                .after
                .as_ref()
                .is_none_or(|after| hex::<32>(after).is_some() && after != &self.before)
            && (descriptor.description.fingerprint == self.before
                || self.after.as_ref() == Some(&descriptor.description.fingerprint))
    }
}

impl From<crate::desktop_pairing::EnrollmentAnchor> for Anchor {
    fn from(value: crate::desktop_pairing::EnrollmentAnchor) -> Self {
        Self {
            endpoint: value.endpoint_id,
            host: value.host_ip,
            root_digest: lowercase_hex(&value.root_digest),
            leaf_pin: lowercase_hex(&value.leaf_pin),
            before: lowercase_hex(&value.endpoint_fingerprint),
            pending: false,
            after: None,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Challenge {
    pub(crate) scope: Scope,
    pub(crate) runtime_generation: u64,
    pub(crate) current_fingerprint: String,
    pub(crate) replacement_fingerprint: String,
    pub(crate) nonce: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) transcript: String,
}

impl Challenge {
    pub(crate) fn checked(
        &self,
        description: &Description,
        before: &str,
        after: &str,
    ) -> Option<[u8; ROTATION_TRANSCRIPT_BYTES]> {
        if self.scope != description.scope
            || self.runtime_generation != description.runtime_generation
            || self.current_fingerprint != before
            || self.replacement_fingerprint != after
            || description.fingerprint != before
            || before == after
            || self.expires_at_ms.checked_sub(self.issued_at_ms) != Some(OFFER_MS)
            || self.expires_at_ms > MAX_SAFE_INT
        {
            return None;
        }
        let mut transcript = Vec::with_capacity(ROTATION_TRANSCRIPT_BYTES);
        transcript.extend_from_slice(ROTATION_LABEL);
        for id in self.scope.ids() {
            transcript.extend_from_slice(&uuid_bytes(id)?);
        }
        transcript.extend_from_slice(&hex::<32>(before)?);
        transcript.extend_from_slice(&hex::<32>(after)?);
        transcript.extend_from_slice(&self.runtime_generation.to_be_bytes());
        transcript.extend_from_slice(&hex::<32>(&self.nonce)?);
        transcript.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        transcript.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        if STANDARD.encode(&transcript) != self.transcript {
            return None;
        }
        transcript.try_into().ok()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    pub(crate) scope: Scope,
    pub(crate) runtime_generation: u64,
    pub(crate) current_fingerprint: String,
    pub(crate) replacement_fingerprint: String,
    pub(crate) rotated_at_ms: u64,
}

impl Receipt {
    pub(crate) fn valid(&self, description: &Description, before: &str, after: &str) -> bool {
        self.scope == description.scope
            && self.runtime_generation == description.runtime_generation
            && self.current_fingerprint == before
            && self.replacement_fingerprint == after
            && before != after
            && (1..=MAX_SAFE_INT).contains(&self.rotated_at_ms)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Offer { before: String, after: String },
    Prove(Proof),
    Receipt { before: String, after: String },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Response {
    Challenge(Challenge),
    Receipt(Receipt),
    Denied,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    pub(crate) current_key: String,
    pub(crate) replacement_key: String,
    pub(crate) current_signature: String,
    pub(crate) replacement_signature: String,
}

impl Proof {
    pub(crate) fn verifies(&self, transcript: &[u8], before: &str, after: &str) -> bool {
        verify_one(
            &self.current_key,
            &self.current_signature,
            transcript,
            before,
        ) && verify_one(
            &self.replacement_key,
            &self.replacement_signature,
            transcript,
            after,
        )
    }
}

fn verify_one(key_der: &str, sig_der: &str, transcript: &[u8], digest: &str) -> bool {
    let Some(der) = decode(key_der, 91, 91) else {
        return false;
    };
    let Some(point) = der.strip_prefix(SPKI_PREFIX) else {
        return false;
    };
    let Some(sig) = decode(sig_der, 8, 72) else {
        return false;
    };
    lowercase_hex(Sha256::digest(&der).as_slice()) == digest
        && signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, point)
            .verify(transcript, &sig)
            .is_ok()
}

fn decode(encoded: &str, min: usize, max: usize) -> Option<Vec<u8>> {
    if encoded.len() > max.div_ceil(3) * 4 {
        return None;
    }
    let decoded = STANDARD.decode(encoded).ok()?;
    ((min..=max).contains(&decoded.len()) && STANDARD.encode(&decoded) == encoded)
        .then_some(decoded)
}

pub(crate) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid endpoint rotation message",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint_telemetry_wire::{receive, send};

    fn scope() -> Scope {
        Scope {
            installation_id: "a1aa1438-7154-4302-9360-2fdefab08573".into(),
            workspace_id: "816cac07-c4cb-4959-a145-30732621faaa".into(),
            organization_id: "73ea3488-6a00-44c7-b9f8-16094977361f".into(),
            endpoint_id: "1058e982-8291-49aa-9a2f-e366e3d59230".into(),
        }
    }

    #[test]
    fn rejects_substituted_challenge_binding_and_expiry() {
        let old = [11; 32];
        let next = [12; 32];
        let nonce = [13; 32];
        let description = Description {
            scope: scope(),
            runtime_generation: 7,
            fingerprint: lowercase_hex(&old),
        };
        let mut bytes = ROTATION_LABEL.to_vec();
        for id in description.scope.ids() {
            bytes.extend_from_slice(&uuid_bytes(id).unwrap());
        }
        bytes.extend_from_slice(&old);
        bytes.extend_from_slice(&next);
        bytes.extend_from_slice(&7u64.to_be_bytes());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&5_000u64.to_be_bytes());
        bytes.extend_from_slice(&(5_000u64 + OFFER_MS).to_be_bytes());
        let mut challenge = Challenge {
            scope: description.scope.clone(),
            runtime_generation: 7,
            current_fingerprint: lowercase_hex(&old),
            replacement_fingerprint: lowercase_hex(&next),
            nonce: lowercase_hex(&nonce),
            issued_at_ms: 5_000,
            expires_at_ms: 5_000 + OFFER_MS,
            transcript: STANDARD.encode(&bytes),
        };
        let mut frame = Vec::new();
        send(&mut frame, &Response::Challenge(challenge.clone())).unwrap();
        let Response::Challenge(received) = receive(&mut frame.as_slice()).unwrap() else {
            panic!("wrong reply");
        };
        assert_eq!(
            received
                .checked(&description, &lowercase_hex(&old), &lowercase_hex(&next))
                .unwrap()
                .as_slice(),
            bytes
        );
        assert!(received
            .checked(&description, &lowercase_hex(&old), &lowercase_hex(&nonce))
            .is_none());
        challenge.scope.workspace_id = description.scope.organization_id.clone();
        assert!(challenge
            .checked(&description, &lowercase_hex(&old), &lowercase_hex(&next))
            .is_none());
        challenge.scope = description.scope.clone();
        challenge.expires_at_ms += 1;
        assert!(challenge
            .checked(&description, &lowercase_hex(&old), &lowercase_hex(&next))
            .is_none());
    }

    #[test]
    fn verifies_the_rotation_descriptor_and_receipt_against_exact_pins_and_generation() {
        let old = lowercase_hex(&[11; 32]);
        let next = lowercase_hex(&[12; 32]);
        let root = [20; 128];
        let pin = lowercase_hex(&[21; 32]);
        let address: SocketAddr = "192.168.42.9:9090".parse().unwrap();
        let mut descriptor = Descriptor {
            version: 1,
            description: Description {
                scope: scope(),
                runtime_generation: 4,
                fingerprint: next.clone(),
            },
            address,
            root_der: STANDARD.encode(root),
            leaf_pin: pin.clone(),
            expires_at_ms: DESCRIPTOR_MS + 100,
        };
        let anchor = Anchor {
            endpoint: scope().endpoint_id,
            host: address.ip(),
            root_digest: lowercase_hex(Sha256::digest(root).as_slice()),
            leaf_pin: pin,
            before: old.clone(),
            pending: true,
            after: Some(next.clone()),
        };
        assert!(anchor.matches(&descriptor, &root));
        assert!(descriptor.pins(100).is_some());
        assert!(descriptor.pins(descriptor.expires_at_ms).is_none());
        assert!(!anchor.matches(&descriptor, &[0; 128]));
        let receipt = Receipt {
            scope: scope(),
            runtime_generation: 4,
            current_fingerprint: old.clone(),
            replacement_fingerprint: next.clone(),
            rotated_at_ms: 99,
        };
        assert!(receipt.valid(&descriptor.description, &old, &next));
        descriptor.description.runtime_generation = 5;
        assert!(!receipt.valid(&descriptor.description, &old, &next));
    }
}
