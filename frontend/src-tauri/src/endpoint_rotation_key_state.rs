//! [INPUT]: Uses the current installation key scope and a native-verified pairing anchor.
//! [OUTPUT]: Remembers a committed enrollment, preserves pending rotation, and signs a challenge bound to the pinned host.
//! [POS]: Keeps recovery metadata alongside Keychain key slots without granting monitoring permission.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::{
    lookup_in, sign_bound_rotation_in, with_keychain_mutation, KeySlot, PairingPeerKeyError,
    PairingPeerKey, PairingPeerKeyScope, PeerKeyResult, PeerKeyStore, PendingPairingPeerKey, INSTALLATION_ID_BYTES,
    ROTATION_TRANSCRIPT_BYTES,
};
use crate::{endpoint_counter_wire::lowercase_hex, endpoint_rotation_wire::Anchor};

const RECORD_VERSION: u8 = 1;
const HEADER: usize = 1 + INSTALLATION_ID_BYTES;
const MAX_PAYLOAD: usize = 512;

pub(crate) fn load(scope: &PairingPeerKeyScope) -> PeerKeyResult<Option<Vec<u8>>> {
    with_keychain_mutation(|store| load_in(store, scope))
}

pub(crate) fn save(scope: &PairingPeerKeyScope, payload: &[u8]) -> PeerKeyResult<()> {
    with_keychain_mutation(|store| save_in(store, scope, payload))
}

pub(crate) fn monitoring_identity(scope: &PairingPeerKeyScope) -> PeerKeyResult<(PairingPeerKey, Option<Anchor>)> {
    with_keychain_mutation(|store| monitoring_identity_in(store, scope))
}

pub(super) fn monitoring_identity_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
) -> PeerKeyResult<(PairingPeerKey, Option<Anchor>)> {
    let key = lookup_in(store, scope)?;
    let saved = load_in(store, scope)?
        .as_deref()
        .map(serde_json::from_slice::<Anchor>)
        .transpose()
        .map_err(|_| PairingPeerKeyError::InvalidMaterial)?;
    if saved.as_ref().is_some_and(|anchor| anchor.pending || anchor.after.is_some()) {
        return Err(PairingPeerKeyError::StaleOperation);
    }
    Ok((key, saved))
}

pub(crate) fn remember_enrollment(
    scope: &PairingPeerKeyScope,
    anchor: &Anchor,
    current: impl FnOnce() -> bool,
) -> PeerKeyResult<()> {
    with_keychain_mutation(|store| remember_enrollment_in(store, scope, anchor, current))
}

pub(super) fn remember_enrollment_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    anchor: &Anchor,
    current: impl FnOnce() -> bool,
) -> PeerKeyResult<()> {
    if anchor.pending || anchor.after.is_some() {
        return Err(PairingPeerKeyError::InvalidMaterial);
    }
    let key = lookup_in(store, scope)?;
    if anchor.before != lowercase_hex(&key.fingerprint()) {
        return Err(PairingPeerKeyError::KeyChanged);
    }
    if let Some(raw) = load_in(store, scope)? {
        let prior: Anchor = serde_json::from_slice(&raw).map_err(|_| PairingPeerKeyError::InvalidMaterial)?;
        if prior.pending || prior.after.is_some() {
            return Err(PairingPeerKeyError::StaleOperation);
        }
    }
    let bytes = serde_json::to_vec(anchor).map_err(|_| PairingPeerKeyError::InvalidMaterial)?;
    if !current() {
        return Err(PairingPeerKeyError::StaleOperation);
    }
    save_in(store, scope, &bytes)
}

pub(crate) fn sign(
    scope: &PairingPeerKeyScope,
    handle: &PendingPairingPeerKey,
    transcript: &[u8; ROTATION_TRANSCRIPT_BYTES],
    host_installation: [u8; 16],
) -> PeerKeyResult<(Vec<u8>, Vec<u8>)> {
    with_keychain_mutation(|store| {
        sign_bound_rotation_in(store, scope, handle, transcript, host_installation)
    })
}

pub(super) fn load_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
) -> PeerKeyResult<Option<Vec<u8>>> {
    match store.find(KeySlot::RotationAnchor) {
        Ok(item) => decode(&store.read(&item)?, scope).map(|payload| Some(payload.to_vec())),
        Err(PairingPeerKeyError::Missing) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn save_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    payload: &[u8],
) -> PeerKeyResult<()> {
    if !(1..=MAX_PAYLOAD).contains(&payload.len()) {
        return Err(PairingPeerKeyError::InvalidMaterial);
    }
    let mut record = Vec::with_capacity(HEADER + payload.len());
    record.push(RECORD_VERSION);
    record.extend_from_slice(&scope.0);
    record.extend_from_slice(payload);
    match store.find(KeySlot::RotationAnchor) {
        Ok(item) => {
            decode(&store.read(&item)?, scope)?;
            store.replace(&item, &record)
        }
        Err(PairingPeerKeyError::Missing) => store.insert(KeySlot::RotationAnchor, &record),
        Err(error) => Err(error),
    }
}

pub(super) fn retire_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
) -> PeerKeyResult<()> {
    match store.find(KeySlot::RotationAnchor) {
        Ok(item) => {
            decode(&store.read(&item)?, scope)?;
            store.delete(item)
        }
        Err(PairingPeerKeyError::Missing) => Ok(()),
        Err(error) => Err(error),
    }
}

fn decode<'a>(record: &'a [u8], scope: &PairingPeerKeyScope) -> PeerKeyResult<&'a [u8]> {
    if record.first() != Some(&RECORD_VERSION)
        || !(HEADER + 1..=HEADER + MAX_PAYLOAD).contains(&record.len())
    {
        return Err(PairingPeerKeyError::InvalidMaterial);
    }
    if record[1..HEADER] != scope.0 {
        return Err(PairingPeerKeyError::ScopeMismatch);
    }
    Ok(&record[HEADER..])
}
