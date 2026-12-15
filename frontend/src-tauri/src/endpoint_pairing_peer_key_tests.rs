//! [INPUT]: Uses an in-memory key store and synthetic native enrollment and rotation challenges.
//! [OUTPUT]: Covers both proof formats, scope, stale handles, cancellation, interrupted rotation, and retirement.
//! [POS]: Exercises the enrolling-device key lifecycle without Keychain access.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::cell::{Cell, RefCell};

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

use super::{PairingPeerKeyError::*, *};
use crate::{
    endpoint_enrollment::EndpointEnrollment,
    endpoint_enrollment_proof::{EnrollmentProofChallenge, EnrollmentProofScope},
};

const INSTALLATION: &str = "a1aa1438-7154-4302-9360-2fdefab08573";
const OTHER_INSTALLATION: &str = "409dab25-80a6-4349-aaf3-9ca4c05bd38e";
const GENERATION: u64 = 7;
const SERVER_PIN: Fingerprint = [0x26; 32];

#[derive(Default)]
struct MemoryStore {
    record: RefCell<Option<Zeroizing<Vec<u8>>>>,
    pending: RefCell<Option<Zeroizing<Vec<u8>>>>,
    anchor: RefCell<Option<Zeroizing<Vec<u8>>>>,
    find_error: Cell<Option<PairingPeerKeyError>>,
    read_error: Cell<Option<PairingPeerKeyError>>,
    interrupt_pending_insert: Cell<bool>,
    interrupt_replace: Cell<bool>,
    interrupt_pending_delete: Cell<bool>,
    interrupt_active_delete: Cell<bool>,
    interrupt_anchor_delete: Cell<bool>,
}

impl MemoryStore {
    fn slot(&self, slot: KeySlot) -> &RefCell<Option<Zeroizing<Vec<u8>>>> {
        match slot {
            KeySlot::Active => &self.record,
            KeySlot::Pending => &self.pending,
            KeySlot::RotationAnchor => &self.anchor,
        }
    }
}

impl PeerKeyStore for MemoryStore {
    type Item = KeySlot;

    fn find(&self, slot: KeySlot) -> PeerKeyResult<Self::Item> {
        if let Some(error) = self.find_error.get() {
            return Err(error);
        }
        self.slot(slot).borrow().as_ref().map(|_| slot).ok_or(Missing)
    }

    fn read(&self, item: &Self::Item) -> PeerKeyResult<Zeroizing<Vec<u8>>> {
        if let Some(error) = self.read_error.get() {
            return Err(error);
        }
        self.slot(*item).borrow().clone().ok_or(Missing)
    }

    fn insert(&self, slot: KeySlot, bytes: &[u8]) -> PeerKeyResult<()> {
        if matches!(slot, KeySlot::Pending) && self.interrupt_pending_insert.replace(false) {
            return Err(KeychainUnavailable);
        }
        let mut record = self.slot(slot).borrow_mut();
        if record.is_some() {
            return Err(AlreadyExists);
        }
        *record = Some(Zeroizing::new(bytes.to_vec()));
        Ok(())
    }

    fn replace(&self, item: &Self::Item, bytes: &[u8]) -> PeerKeyResult<()> {
        if self.interrupt_replace.replace(false) {
            return Err(KeychainUnavailable);
        }
        let mut record = self.slot(*item).borrow_mut();
        *record.as_mut().ok_or(Missing)? = Zeroizing::new(bytes.to_vec());
        Ok(())
    }

    fn delete(&self, item: Self::Item) -> PeerKeyResult<()> {
        let interrupt = match item {
            KeySlot::Active => &self.interrupt_active_delete,
            KeySlot::Pending => &self.interrupt_pending_delete,
            KeySlot::RotationAnchor => &self.interrupt_anchor_delete,
        };
        if interrupt.replace(false) {
            return Err(KeychainUnavailable);
        }
        self.slot(item).borrow_mut().take().map(drop).ok_or(Missing)
    }
}

fn challenge(key: &PairingPeerKey) -> (EnrollmentProofScope, EnrollmentProofChallenge) {
    let invitation = EndpointEnrollment::new(GENERATION).issue(GENERATION).unwrap();
    let proof_scope = invitation.proof_scope(SERVER_PIN);
    let proof = EnrollmentProofChallenge::issue(proof_scope, &invitation, key.spki()).unwrap();
    (proof_scope, proof)
}

fn activate_replacement_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    expected_old: Fingerprint,
    expected_pending: Fingerprint,
) -> PeerKeyResult<PairingPeerKey> {
    super::activate_replacement_in(store, scope, expected_old, expected_pending, || true)
}

fn rotation_transcript(current: Fingerprint, replacement: Fingerprint) -> [u8; 222] {
    [
        b"DrishtiNet/endpoint-rotation-proof/v1\0".as_slice(),
        &0xa1aa1438_7154_4302_9360_2fdefab08573_u128.to_be_bytes(),
        &0x816cac07_c4cb_4959_a145_30732621faaa_u128.to_be_bytes(),
        &0x73ea3488_6a00_44c7_b9f8_16094977361f_u128.to_be_bytes(),
        &0x1058e982_8291_49aa_9a2f_e366e3d59230_u128.to_be_bytes(),
        &current,
        &replacement,
        &GENERATION.to_be_bytes(),
        &[0x17; 32],
        &1_000_u64.to_be_bytes(),
        &2_000_u64.to_be_bytes(),
    ]
    .concat()
    .try_into()
    .unwrap()
}

#[test]
fn reopens_the_installation_key_and_requires_explicit_retirement() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let other = PairingPeerKeyScope::new(OTHER_INSTALLATION).unwrap();
    assert!(matches!(PairingPeerKeyScope::new("not-a-native-id"), Err(InvalidScope)));
    assert!(matches!(PairingPeerKeyScope::new(&INSTALLATION.to_uppercase()), Err(InvalidScope)));
    assert!(matches!(lookup_in(&store, &scope), Err(Missing)));

    let created = create_in(&store, &scope).unwrap();
    let reopened = lookup_in(&store, &scope).unwrap();
    assert_eq!(reopened.spki(), created.spki());
    assert_eq!(reopened.fingerprint(), created.fingerprint());
    assert!(matches!(lookup_in(&store, &other), Err(ScopeMismatch)));
    assert!(matches!(create_in(&store, &other), Err(AlreadyExists)));
    assert_eq!(retire_in(&store, &other), Err(ScopeMismatch));

    let (_, proof) = challenge(&reopened);
    retire_in(&store, &scope).unwrap();
    assert!(matches!(lookup_in(&store, &scope), Err(Missing)));
    assert_eq!(reopened.sign_in(&store, &proof.transcript()), Err(Missing));
    let replacement = create_in(&store, &scope).unwrap();
    assert_ne!(replacement.fingerprint(), reopened.fingerprint());
    assert_eq!(reopened.sign_in(&store, &proof.transcript()), Err(KeyChanged));
}

#[test]
fn signs_only_the_enrollment_format_bound_to_its_own_fingerprint() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let key = create_in(&store, &scope).unwrap();
    let (proof_scope, proof) = challenge(&key);
    let transcript = proof.transcript();
    let peer_offset = PROTOCOL_LABEL.len() + 8 + 16 + 32;
    let fingerprint: Fingerprint = Sha256::digest(key.spki()).into();
    assert_eq!(key.spki().len(), 91);
    assert_eq!(key.fingerprint(), fingerprint);

    let mut wrong_label = transcript;
    wrong_label[0] ^= 1;
    let mut zero_generation = transcript;
    zero_generation[PROTOCOL_LABEL.len()..PROTOCOL_LABEL.len() + 8].fill(0);
    let mut wrong_peer = transcript;
    wrong_peer[peer_offset] ^= 1;
    for invalid in [wrong_label, zero_generation, wrong_peer] {
        assert_eq!(key.sign_in(&store, &invalid), Err(InvalidTranscript));
    }

    let signature = key.sign_in(&store, &transcript).unwrap();
    assert!(P256_SIGNATURE_BYTES.contains(&signature.len()));
    assert!(proof.verify(proof_scope, key.spki(), &signature).is_ok());
}

#[test]
fn rejects_unavailable_unreadable_and_inconsistent_items() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    store.find_error.set(Some(KeychainLocked));
    assert!(matches!(create_in(&store, &scope), Err(KeychainLocked)));
    assert!(store.record.borrow().is_none());
    store.find_error.set(None);

    let key = create_in(&store, &scope).unwrap();
    let (_, proof) = challenge(&key);
    let transcript = proof.transcript();
    store.read_error.set(Some(KeychainAccessDenied));
    assert!(matches!(lookup_in(&store, &scope), Err(KeychainAccessDenied)));
    assert_eq!(key.sign_in(&store, &transcript), Err(KeychainAccessDenied));
    assert_eq!(retire_in(&store, &scope), Err(KeychainAccessDenied));
    assert!(matches!(create_in(&store, &scope), Err(AlreadyExists)));
    store.read_error.set(None);

    // A concurrent insert can win after the absence check.
    store.find_error.set(Some(Missing));
    assert!(matches!(create_in(&store, &scope), Err(AlreadyExists)));
    store.find_error.set(None);
    assert_eq!(lookup_in(&store, &scope).unwrap().spki(), key.spki());

    let original = store.read(&KeySlot::Active).unwrap();
    for offset in [0, 1 + INSTALLATION_ID_BYTES, RECORD_HEADER_BYTES] {
        let mut corrupt = original.clone();
        corrupt[offset] ^= 1;
        *store.record.borrow_mut() = Some(corrupt.clone());
        assert!(matches!(lookup_in(&store, &scope), Err(InvalidMaterial)));
        assert_eq!(key.sign_in(&store, &transcript), Err(InvalidMaterial));
        assert_eq!(retire_in(&store, &scope), Err(InvalidMaterial));
        assert!(matches!(create_in(&store, &scope), Err(AlreadyExists)));
        assert!(store.read(&KeySlot::Active).unwrap().as_slice() == corrupt.as_slice());
    }
}

#[test]
fn stages_and_reopens_one_replacement_while_the_active_key_signs() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    assert!(matches!(prepare_replacement_in(&store, &scope, [0; 32]), Err(Missing)));
    let active = create_in(&store, &scope).unwrap();
    assert!(matches!(prepare_replacement_in(&store, &scope, [0; 32]), Err(KeyChanged)));
    let old = active.fingerprint();
    let (pending, _) = prepare_replacement_in(&store, &scope, old).unwrap();
    let (reopened, _) = prepare_replacement_in(&store, &scope, old).unwrap();
    let pending_fingerprint: Fingerprint = Sha256::digest(pending.spki()).into();
    assert_eq!(pending.fingerprint(), pending_fingerprint);
    assert_eq!(reopened.spki(), pending.spki());
    assert_ne!(pending.spki(), active.spki());
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), old);

    let (proof_scope, proof) = challenge(&active);
    let transcript = proof.transcript();
    let signature = active.sign_in(&store, &transcript).unwrap();
    assert!(proof.verify(proof_scope, active.spki(), &signature).is_ok());
    let wrong_scope = PairingPeerKeyScope::new(OTHER_INSTALLATION).unwrap();
    assert!(matches!(prepare_replacement_in(&store, &wrong_scope, old), Err(ScopeMismatch)));
    assert!(matches!(activate_replacement_in(&store, &wrong_scope, old, pending_fingerprint), Err(ScopeMismatch)));
    assert!(matches!(activate_replacement_in(&store, &scope, [0; 32], pending_fingerprint), Err(KeyChanged)));
    assert!(matches!(activate_replacement_in(&store, &scope, old, [0; 32]), Err(KeyChanged)));

    let installed = activate_replacement_in(&store, &scope, old, pending_fingerprint).unwrap();
    assert_eq!(installed.spki(), pending.spki());
    assert!(store.pending.borrow().is_none());
    assert_eq!(active.sign_in(&store, &transcript), Err(KeyChanged));
    let (proof_scope, proof) = challenge(&installed);
    let signature = installed.sign_in(&store, &proof.transcript()).unwrap();
    assert!(proof.verify(proof_scope, installed.spki(), &signature).is_ok());
}

#[test]
fn signs_the_same_rotation_transcript_with_each_bound_key() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let active = create_in(&store, &scope).unwrap();
    let (pending, handle) = prepare_replacement_in(&store, &scope, active.fingerprint()).unwrap();
    let transcript = rotation_transcript(active.fingerprint(), pending.fingerprint());
    let (active_der, pending_der) = sign_rotation_in(&store, &scope, &handle, &transcript).unwrap();

    for (spki, signature, other_signature) in [
        (active.spki(), &active_der, &pending_der),
        (pending.spki(), &pending_der, &active_der),
    ] {
        let public_key = UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            &spki[P256_SPKI_PREFIX.len()..],
        );
        assert!(P256_SIGNATURE_BYTES.contains(&signature.len()));
        assert!(public_key.verify(&transcript, signature).is_ok());
        assert!(public_key.verify(&transcript, other_signature).is_err());
    }
}

#[test]
fn rotation_proof_rejects_stale_or_substituted_slots() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap().fingerprint();
    let (first, obsolete) = prepare_replacement_in(&store, &scope, old).unwrap();
    let obsolete_transcript = rotation_transcript(old, first.fingerprint());

    cancel_replacement_in(&store, &obsolete).unwrap();
    assert_eq!(sign_rotation_in(&store, &scope, &obsolete, &obsolete_transcript), Err(Missing));
    let (second, handle) = prepare_replacement_in(&store, &scope, old).unwrap();
    assert_eq!(sign_rotation_in(&store, &scope, &obsolete, &obsolete_transcript), Err(KeyChanged));

    let transcript = rotation_transcript(old, second.fingerprint());
    store.interrupt_pending_delete.set(true);
    assert!(matches!(
        activate_replacement_in(&store, &scope, old, second.fingerprint()),
        Err(KeychainUnavailable)
    ));
    assert_eq!(sign_rotation_in(&store, &scope, &handle, &transcript), Err(KeyChanged));

    retire_in(&store, &scope).unwrap();
    assert_eq!(sign_rotation_in(&store, &scope, &handle, &transcript), Err(Missing));
}

#[test]
fn rotation_proof_rejects_wrong_installation_in_scope_transcript_or_slot() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let other = PairingPeerKeyScope::new(OTHER_INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap().fingerprint();
    let (pending, handle) = prepare_replacement_in(&store, &scope, old).unwrap();
    let transcript = rotation_transcript(old, pending.fingerprint());

    assert_eq!(sign_rotation_in(&store, &other, &handle, &transcript), Err(ScopeMismatch));
    let mut wrong_installation = transcript;
    wrong_installation[38] ^= 1;
    assert_eq!(sign_rotation_in(&store, &scope, &handle, &wrong_installation), Err(ScopeMismatch));

    let (_, wrong_pending) = generate_record(&other, Some(old)).unwrap();
    store.replace(&KeySlot::Pending, &wrong_pending).unwrap();
    assert_eq!(sign_rotation_in(&store, &scope, &handle, &transcript), Err(ScopeMismatch));
}

#[test]
fn rotation_proof_rejects_wrong_domain_keys_uuid_variant_generation_and_times() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap().fingerprint();
    let (pending, handle) = prepare_replacement_in(&store, &scope, old).unwrap();
    let transcript = rotation_transcript(old, pending.fingerprint());

    for offset in [0, 102, 134] {
        let mut invalid = transcript;
        invalid[offset] ^= 1;
        assert_eq!(sign_rotation_in(&store, &scope, &handle, &invalid), Err(InvalidTranscript));
    }
    for offset in [46, 62, 78, 94] {
        let mut invalid = transcript;
        invalid[offset] &= 0x3f;
        assert_eq!(sign_rotation_in(&store, &scope, &handle, &invalid), Err(InvalidTranscript));
    }

    let mut zero_generation = transcript;
    zero_generation[166..174].fill(0);
    let mut equal_times = transcript;
    equal_times[214..].copy_from_slice(&transcript[206..214]);
    let mut reversed_times = transcript;
    reversed_times[206..214].copy_from_slice(&3_000_u64.to_be_bytes());
    for invalid in [zero_generation, equal_times, reversed_times] {
        assert_eq!(sign_rotation_in(&store, &scope, &handle, &invalid), Err(InvalidTranscript));
    }
}

#[test]
fn cancels_only_the_pending_key_identified_by_the_handle() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap().fingerprint();
    let (first, obsolete) = prepare_replacement_in(&store, &scope, old).unwrap();
    cancel_replacement_in(&store, &obsolete).unwrap();
    assert_eq!(cancel_replacement_in(&store, &obsolete), Err(Missing));
    assert!(matches!(activate_replacement_in(&store, &scope, old, first.fingerprint()), Err(KeyChanged)));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), old);

    let (second, current) = prepare_replacement_in(&store, &scope, old).unwrap();
    assert_ne!(first.fingerprint(), second.fingerprint());
    assert_eq!(cancel_replacement_in(&store, &obsolete), Err(KeyChanged));
    assert!(matches!(activate_replacement_in(&store, &scope, old, first.fingerprint()), Err(KeyChanged)));
    let (reopened, _) = prepare_replacement_in(&store, &scope, old).unwrap();
    assert_eq!(reopened.fingerprint(), second.fingerprint());
    cancel_replacement_in(&store, &current).unwrap();
    assert!(store.pending.borrow().is_none());
}

#[test]
fn activation_retries_preserve_the_committed_key_and_any_later_pending_key() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap().fingerprint();
    let (pending, handle) = prepare_replacement_in(&store, &scope, old).unwrap();
    let replacement = pending.fingerprint();

    store.interrupt_replace.set(true);
    assert!(matches!(activate_replacement_in(&store, &scope, old, replacement), Err(KeychainUnavailable)));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), old);
    assert!(store.pending.borrow().is_some());

    store.interrupt_pending_delete.set(true);
    assert!(matches!(activate_replacement_in(&store, &scope, old, replacement), Err(KeychainUnavailable)));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), replacement);
    assert_eq!(cancel_replacement_in(&store, &handle), Err(KeyChanged));
    assert!(matches!(activate_replacement_in(&store, &scope, [0; 32], replacement), Err(KeyChanged)));
    let (recovered, _) = prepare_replacement_in(&store, &scope, old).unwrap();
    assert_eq!(recovered.fingerprint(), replacement);

    // A retry of the committed receipt needs no second write to the active item.
    store.interrupt_replace.set(true);
    let installed = activate_replacement_in(&store, &scope, old, replacement).unwrap();
    assert_eq!(installed.fingerprint(), replacement);
    assert!(store.pending.borrow().is_none());
    assert!(store.interrupt_replace.get());
    let installed = activate_replacement_in(&store, &scope, old, replacement).unwrap();
    assert_eq!(installed.fingerprint(), replacement);
    assert!(matches!(activate_replacement_in(&store, &scope, [0; 32], replacement), Err(KeyChanged)));

    let (next, _) = prepare_replacement_in(&store, &scope, replacement).unwrap();
    activate_replacement_in(&store, &scope, old, replacement).unwrap();
    let (reopened, _) = prepare_replacement_in(&store, &scope, replacement).unwrap();
    assert_eq!(reopened.fingerprint(), next.fingerprint());
}

#[test]
fn retirement_removes_pending_before_touching_the_active_key() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap().fingerprint();
    let (pending, handle) = prepare_replacement_in(&store, &scope, old).unwrap();

    store.interrupt_pending_delete.set(true);
    assert_eq!(retire_in(&store, &scope), Err(KeychainUnavailable));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), old);
    let (reopened, _) = prepare_replacement_in(&store, &scope, old).unwrap();
    assert_eq!(reopened.fingerprint(), pending.fingerprint());

    store.interrupt_active_delete.set(true);
    assert_eq!(retire_in(&store, &scope), Err(KeychainUnavailable));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), old);
    assert!(store.pending.borrow().is_none());

    retire_in(&store, &scope).unwrap();
    assert!(matches!(lookup_in(&store, &scope), Err(Missing)));
    assert!(matches!(activate_replacement_in(&store, &scope, old, pending.fingerprint()), Err(Missing)));
    assert_eq!(cancel_replacement_in(&store, &handle), Err(Missing));
}

#[test]
fn rotation_uses_local_keychain_scope_and_distinct_verified_host_identity() {
    let store = MemoryStore::default();
    let local = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let host = crate::endpoint_counter_wire::uuid_bytes(OTHER_INSTALLATION).unwrap();
    let active = create_in(&store, &local).unwrap();
    let (replacement, handle) = prepare_replacement_in(&store, &local, active.fingerprint()).unwrap();
    let mut transcript = rotation_transcript(active.fingerprint(), replacement.fingerprint());
    let end = ROTATION_LABEL.len() + host.len();
    transcript[ROTATION_LABEL.len()..end].copy_from_slice(&host);
    assert_eq!(sign_rotation_in(&store, &local, &handle, &transcript), Err(ScopeMismatch));
    assert!(sign_bound_rotation_in(&store, &local, &handle, &transcript, host).is_ok());
    assert_eq!(sign_bound_rotation_in(&store, &local, &handle, &transcript, [0; 16]), Err(ScopeMismatch));
}

#[test]
fn rotation_anchor_is_installation_bound_and_clears_on_retirement() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let other = PairingPeerKeyScope::new(OTHER_INSTALLATION).unwrap();
    create_in(&store, &scope).unwrap();
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap(), None);
    rotation_state::save_in(&store, &scope, b"first").unwrap();
    assert_eq!(rotation_state::load_in(&store, &other), Err(ScopeMismatch));
    assert_eq!(rotation_state::save_in(&store, &other, b"substituted"), Err(ScopeMismatch));
    rotation_state::save_in(&store, &scope, b"second").unwrap();
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap().as_deref(), Some(b"second".as_slice()));
    retire_in(&store, &scope).unwrap();
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap(), None);
}

#[test]
fn first_enrollment_remembers_host_pins_without_overwriting_pending_rotation() {
    use crate::{endpoint_counter_wire::lowercase_hex, endpoint_rotation_wire::Anchor};

    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let other = PairingPeerKeyScope::new(OTHER_INSTALLATION).unwrap();
    let key = create_in(&store, &scope).unwrap();
    let mut anchor = Anchor {
        endpoint: "00000000-0000-4000-8000-000000000001".into(),
        host: "192.168.1.2".parse().unwrap(),
        root_digest: "11".repeat(32),
        leaf_pin: "22".repeat(32),
        before: lowercase_hex(&key.fingerprint()),
        pending: false,
        after: None,
    };
    assert_eq!(rotation_state::remember_enrollment_in(&store, &scope, &anchor, || false), Err(StaleOperation));
    assert!(rotation_state::load_in(&store, &scope).unwrap().is_none());
    assert_eq!(rotation_state::remember_enrollment_in(&store, &other, &anchor, || true), Err(ScopeMismatch));
    rotation_state::remember_enrollment_in(&store, &scope, &anchor, || true).unwrap();
    let raw = rotation_state::load_in(&store, &scope).unwrap().unwrap();
    let restored: Anchor = serde_json::from_slice(&raw).unwrap();
    assert_eq!(restored.host, anchor.host);
    assert_eq!(restored.endpoint, anchor.endpoint);
    assert_eq!(restored.root_digest, anchor.root_digest);
    assert_eq!(restored.leaf_pin, anchor.leaf_pin);

    anchor.before = "33".repeat(32);
    assert_eq!(rotation_state::remember_enrollment_in(&store, &scope, &anchor, || true), Err(KeyChanged));
    let mut pending = restored;
    pending.pending = true;
    let saved = serde_json::to_vec(&pending).unwrap();
    rotation_state::save_in(&store, &scope, &saved).unwrap();
    assert!(matches!(rotation_state::monitoring_identity_in(&store, &scope), Err(StaleOperation)));
    pending.pending = false;
    pending.leaf_pin = "44".repeat(32);
    assert_eq!(rotation_state::remember_enrollment_in(&store, &scope, &pending, || true), Err(StaleOperation));
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap().unwrap(), saved);
}

#[test]
fn interrupted_rotation_retains_the_anchor_and_exact_staged_key() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let old = create_in(&store, &scope).unwrap();
    let before = old.fingerprint();
    let staged_anchor = b"pending rotation before staging its replacement";
    rotation_state::save_in(&store, &scope, staged_anchor).unwrap();

    store.interrupt_pending_insert.set(true);
    assert!(matches!(prepare_replacement_in(&store, &scope, before), Err(KeychainUnavailable)));
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap().as_deref(), Some(staged_anchor.as_slice()));
    assert!(store.pending.borrow().is_none());
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), before);

    let (staged, _) = prepare_replacement_in(&store, &scope, before).unwrap();
    let after = staged.fingerprint();
    store.interrupt_replace.set(true);
    assert_eq!(rotation_state::save_in(&store, &scope, &after), Err(KeychainUnavailable));
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap().as_deref(), Some(staged_anchor.as_slice()));
    let (reopened, _) = prepare_replacement_in(&store, &scope, before).unwrap();
    assert_eq!(reopened.fingerprint(), after);
    rotation_state::save_in(&store, &scope, &after).unwrap();

    activate_replacement_in(&store, &scope, before, after).unwrap();
    store.interrupt_replace.set(true);
    assert_eq!(rotation_state::save_in(&store, &scope, b"active replacement"), Err(KeychainUnavailable));
    assert_eq!(rotation_state::load_in(&store, &scope).unwrap().as_deref(), Some(after.as_slice()));
    let (_, proof) = challenge(&old);
    assert_eq!(old.sign_in(&store, &proof.transcript()), Err(KeyChanged));
    let installed = activate_replacement_in(&store, &scope, before, after).unwrap();
    assert_eq!(installed.fingerprint(), after);
    rotation_state::save_in(&store, &scope, b"active replacement").unwrap();
}

#[test]
fn retirement_during_rotation_activation_preserves_the_staged_receipt_retry() {
    let store = MemoryStore::default();
    let scope = PairingPeerKeyScope::new(INSTALLATION).unwrap();
    let before = create_in(&store, &scope).unwrap().fingerprint();
    let (staged, _) = prepare_replacement_in(&store, &scope, before).unwrap();
    let after = staged.fingerprint();

    assert!(matches!(
        super::activate_replacement_in(&store, &scope, before, after, || false),
        Err(StaleOperation)
    ));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), before);
    assert!(store.pending.borrow().is_some());

    // The scope stays live for the replacement write and retires before pending cleanup.
    let live = Cell::new(true);
    assert!(matches!(
        super::activate_replacement_in(&store, &scope, before, after, || live.replace(false)),
        Err(StaleOperation)
    ));
    assert_eq!(lookup_in(&store, &scope).unwrap().fingerprint(), after);
    assert!(store.pending.borrow().is_some());

    let installed = activate_replacement_in(&store, &scope, before, after).unwrap();
    assert_eq!(installed.fingerprint(), after);
    assert!(store.pending.borrow().is_none());
}
