//! [INPUT]: Uses a ready engine and the selected release's independently provisioned pack roots.
//! [OUTPUT]: Returns the leased source principal for replay, or the principal, schema and verified current packs for capture.
//! [POS]: Reads rollback consent evidence through the private generation-bound broker transport.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::BTreeMap, time::Instant};

use serde::Deserialize;

use crate::{
    paired_capture::{CaptureError, PackFingerprint, Scope},
    sidecar_supervisor::ReadyEngine,
};

pub(crate) type PackRoots<'a> = BTreeMap<&'a str, String>;

pub(crate) struct LiveEvidence {
    pub(crate) scope: Scope,
    pub(crate) schema_version: u32,
    pub(crate) active_pack: Option<PackFingerprint>,
    pub(crate) prior_pack: Option<PackFingerprint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u8,
    scope: Scope,
    schema_version: u32,
    packs: Vec<Pack>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Active,
    Prior,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    role: Role,
    pack_id: String,
    revision: u64,
    signing_key_id: String,
    byte_count: u64,
    sha256: String,
}

impl From<Pack> for PackFingerprint {
    fn from(pack: Pack) -> Self {
        Self {
            pack_id: pack.pack_id,
            revision: pack.revision,
            signing_key_id: pack.signing_key_id,
            byte_count: pack.byte_count,
            sha256: pack.sha256,
        }
    }
}

pub(crate) fn read(
    engine: &ReadyEngine,
    roots: &PackRoots<'_>,
) -> Result<LiveEvidence, CaptureError> {
    let payload = serde_json::to_vec(&serde_json::json!({"version": 1, "pack_roots": roots}))
        .map_err(|_| CaptureError::InvalidEvidence)?;
    let reply = engine
        .rollback_evidence(&payload)
        .map_err(|_| CaptureError::MissingEvidence)?;
    decode(&reply)
}

pub(crate) fn replay_scope(engine: &ReadyEngine) -> Result<Scope, CaptureError> {
    let bytes = engine
        .rollback_evidence(br#"{"version":2}"#)
        .map_err(|_| CaptureError::MissingEvidence)?;
    decode_scope(&bytes)
}

pub(crate) fn replay_scope_before(
    engine: &ReadyEngine, deadline: Instant, cancelled: &dyn Fn() -> bool,
) -> Result<Scope, CaptureError> {
    let bytes = engine
        .rollback_evidence_before(br#"{"version":2}"#, deadline, cancelled)
        .map_err(|_| CaptureError::MissingEvidence)?;
    decode_scope(&bytes)
}

fn decode_scope(bytes: &[u8]) -> Result<Scope, CaptureError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PrincipalReceipt {
        version: u8,
        scope: Scope,
    }

    let receipt: PrincipalReceipt = serde_json::from_slice(bytes)
        .map_err(|_| CaptureError::InvalidEvidence)?;
    if receipt.version != 2 {
        return Err(CaptureError::InvalidEvidence);
    }
    Ok(receipt.scope)
}

fn decode(payload: &[u8]) -> Result<LiveEvidence, CaptureError> {
    let receipt: Receipt =
        serde_json::from_slice(payload).map_err(|_| CaptureError::InvalidEvidence)?;
    if receipt.version != 1 || receipt.schema_version < 2 {
        return Err(CaptureError::InvalidEvidence);
    }
    let mut packs = receipt.packs.into_iter();
    let (active_pack, prior_pack) = match (packs.next(), packs.next(), packs.next()) {
        (None, None, None) => (None, None),
        (
            Some(
                active @ Pack {
                    role: Role::Active, ..
                },
            ),
            None,
            None,
        ) => (Some(active.into()), None),
        (
            Some(
                active @ Pack {
                    role: Role::Active, ..
                },
            ),
            Some(
                prior @ Pack {
                    role: Role::Prior, ..
                },
            ),
            None,
        ) => (Some(active.into()), Some(prior.into())),
        _ => return Err(CaptureError::InvalidEvidence),
    };
    Ok(LiveEvidence {
        scope: receipt.scope,
        schema_version: receipt.schema_version,
        active_pack,
        prior_pack,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_requires_exactly_one_of_each_pack_role_in_order() {
        let pack = serde_json::json!({
            "role": "active", "pack_id": "fixture", "revision": 2,
            "signing_key_id": "fixture-key", "byte_count": 42, "sha256": "a".repeat(64)
        });
        let mut prior = pack.clone();
        prior["role"] = "prior".into();
        prior["revision"] = 1.into();
        let body = |packs| {
            serde_json::json!({
                "version": 1, "schema_version": 3, "scope": {
                    "installation_id": "installation", "organization_id": "organization",
                    "workspace_id": "workspace"
                }, "packs": packs
            })
            .to_string()
        };
        let reply = decode(body(vec![pack.clone(), prior.clone()]).as_bytes()).unwrap();
        assert_eq!(reply.active_pack.unwrap().revision, 2);
        assert_eq!(reply.prior_pack.unwrap().revision, 1);
        for roles in [
            vec![prior.clone()],
            vec![prior, pack.clone()],
            vec![pack.clone(), pack],
        ] {
            assert!(matches!(
                decode(body(roles).as_bytes()),
                Err(CaptureError::InvalidEvidence)
            ));
        }
        let empty = decode(body(Vec::new()).as_bytes()).unwrap();
        assert!(empty.active_pack.is_none() && empty.prior_pack.is_none());
    }
}
