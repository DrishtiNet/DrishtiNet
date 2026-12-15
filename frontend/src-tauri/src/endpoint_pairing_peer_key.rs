//! [INPUT]: Uses the native installation ID, the enrollment and rotation proof formats, OS entropy, and the macOS user Keychain. Activation takes exact fingerprints from a receipt verified by the native owner.
//! [OUTPUT]: Creates, looks up, stages, activates, cancels, and retires installation signing keys and the rotation anchor. Signs enrollment, permission, clock, counter, flow and renewal transcripts. The pending key exposes its public identity and an opaque handle. Rotation signing returns two DER signatures.
//! [POS]: Owns the active and pending Keychain accounts. The active key signs evidence and authorization after native vetting. Both keys sign rotation under the mutation fence after their stored bindings are rechecked.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::Mutex;

use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    endpoint_enrollment::Fingerprint,
    endpoint_enrollment_proof::{
        P256_SIGNATURE_BYTES, P256_SPKI_BYTES, PROTOCOL_LABEL, TRANSCRIPT_BYTES,
    },
    telemetry_delivery::is_uuid,
};

const RECORD_VERSION: u8 = 1;
// The promoted record retains the old fingerprint so a receipt can be retried after cleanup.
const REPLACEMENT_RECORD_VERSION: u8 = 2;
const INSTALLATION_ID_BYTES: usize = 36;
const RECORD_HEADER_BYTES: usize = 1 + INSTALLATION_ID_BYTES + P256_SPKI_BYTES;
const FINGERPRINT_BYTES: usize = std::mem::size_of::<Fingerprint>();
const MAX_PKCS8_BYTES: usize = 512;
const MAX_RECORD_BYTES: usize = RECORD_HEADER_BYTES + FINGERPRINT_BYTES + MAX_PKCS8_BYTES;
// Canonical DER for id-ecPublicKey, named curve prime256v1, and a 65-byte uncompressed point.
const P256_SPKI_PREFIX: &[u8; 26] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
pub(crate) const ROTATION_LABEL: &[u8] = b"DrishtiNet/endpoint-rotation-proof/v1\0";
const UUID_BYTES: usize = 16;
const ROTATION_NONCE_BYTES: usize = 32;
pub(crate) const ROTATION_TRANSCRIPT_BYTES: usize =
    ROTATION_LABEL.len() + 4 * UUID_BYTES + 2 * FINGERPRINT_BYTES + ROTATION_NONCE_BYTES + 3 * 8;
static KEY_MUTATION: Mutex<()> = Mutex::new(());

#[path = "endpoint_rotation_key_state.rs"]
pub(crate) mod rotation_state;

type PeerKeyResult<T> = Result<T, PairingPeerKeyError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PairingPeerKeyError {
    InvalidScope,
    ScopeMismatch,
    AlreadyExists,
    Missing,
    InvalidMaterial,
    GenerationFailed,
    KeyChanged,
    StaleOperation,
    InvalidTranscript,
    SigningFailed,
    KeychainLocked,
    KeychainAccessDenied,
    KeychainUnavailable,
}

#[derive(Clone)]
pub(crate) struct PairingPeerKeyScope([u8; INSTALLATION_ID_BYTES]);

impl PairingPeerKeyScope {
    /// Use the current installation ID from native state.
    pub(crate) fn new(installation_id: &str) -> PeerKeyResult<Self> {
        if !is_uuid(installation_id) || installation_id.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(PairingPeerKeyError::InvalidScope);
        }
        let id = installation_id
            .as_bytes()
            .try_into()
            .map_err(|_| PairingPeerKeyError::InvalidScope)?;
        Ok(Self(id))
    }
}

pub(crate) struct PairingPeerKeyIdentity {
    spki: [u8; P256_SPKI_BYTES],
    fingerprint: Fingerprint,
}

impl PairingPeerKeyIdentity {
    fn new(spki: [u8; P256_SPKI_BYTES]) -> Self {
        Self {
            fingerprint: Sha256::digest(spki).into(),
            spki,
        }
    }

    pub(crate) fn spki(&self) -> &[u8; P256_SPKI_BYTES] {
        &self.spki
    }

    pub(crate) fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }
}

pub(crate) struct PendingPairingPeerKey {
    scope: PairingPeerKeyScope,
    expected_old: Fingerprint,
    fingerprint: Fingerprint,
}

pub(crate) struct PairingPeerKey {
    scope: PairingPeerKeyScope,
    identity: PairingPeerKeyIdentity,
}

impl PairingPeerKey {
    pub(crate) fn spki(&self) -> &[u8; P256_SPKI_BYTES] {
        self.identity.spki()
    }

    pub(crate) fn fingerprint(&self) -> Fingerprint {
        self.identity.fingerprint()
    }

    /// Sign the challenge after the native connection verifies the approved invitation binding.
    pub(crate) fn sign_enrollment(&self, transcript: &[u8; TRANSCRIPT_BYTES]) -> PeerKeyResult<Vec<u8>> {
        self.sign_in(&macos::Keychain::open()?, transcript)
    }

    pub(crate) fn sign_permission(
        &self, transcript: &[u8; crate::endpoint_telemetry_wire::PERMISSION_TRANSCRIPT_BYTES],
    ) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_telemetry_wire::PERMISSION_DOMAIN, 6)
    }

    pub(crate) fn sign_counter(
        &self, transcript: &[u8; crate::endpoint_counter_wire::ENDPOINT_COUNTER_TRANSCRIPT_BYTES],
    ) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_counter_wire::DOMAIN, 4)
    }

    pub(crate) fn sign_counter_clock(
        &self, transcript: &[u8; crate::endpoint_telemetry_wire::CLOCK_TRANSCRIPT_BYTES],
    ) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_telemetry_wire::CLOCK_DOMAIN, 6)
    }

    pub(crate) fn sign_flow_permission(&self, transcript: &[u8]) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_flow_wire::FLOW_PERMISSION_DOMAIN, 6)
    }

    pub(crate) fn sign_flow_report(&self, transcript: &[u8]) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_flow_wire::FLOW_REPORT_DOMAIN, 7)
    }

    pub(crate) fn sign_flow_clock(&self, transcript: &[u8]) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_flow_wire::FLOW_CLOCK_DOMAIN, 7)
    }

    pub(crate) fn sign_monitoring_renewal(&self, transcript: &[u8]) -> PeerKeyResult<Vec<u8>> {
        self.sign_telemetry(transcript, crate::endpoint_telemetry::renewal::DOMAIN, 9)
    }

    fn sign_telemetry(&self, transcript: &[u8], domain: &[u8], scope_ids: usize) -> PeerKeyResult<Vec<u8>> {
        let fingerprint = transcript.strip_prefix(domain)
            .and_then(|payload| payload.get(scope_ids * UUID_BYTES..scope_ids * UUID_BYTES + FINGERPRINT_BYTES))
            .ok_or(PairingPeerKeyError::InvalidTranscript)?;
        if fingerprint != self.fingerprint() {
            return Err(PairingPeerKeyError::InvalidTranscript);
        }
        with_keychain_mutation(|store| self.sign_active(store, transcript))
    }

    fn new(scope: &PairingPeerKeyScope, identity: PairingPeerKeyIdentity) -> Self {
        Self {
            scope: scope.clone(),
            identity,
        }
    }

    fn sign_in(
        &self,
        store: &impl PeerKeyStore,
        transcript: &[u8; TRANSCRIPT_BYTES],
    ) -> PeerKeyResult<Vec<u8>> {
        let invalid = PairingPeerKeyError::InvalidTranscript;
        let payload = transcript.strip_prefix(PROTOCOL_LABEL).ok_or(invalid)?;
        let (generation, payload) = payload.split_at(8);
        let (_, payload) = payload.split_at(16 + 32);
        let (peer, _) = payload.split_at(32);
        if generation == [0; 8] || peer != self.fingerprint() {
            return Err(invalid);
        }

        self.sign_active(store, transcript)
    }

    fn sign_active(&self, store: &impl PeerKeyStore, transcript: &[u8]) -> PeerKeyResult<Vec<u8>> {
        let item = store.find(KeySlot::Active)?;
        let record = store.read(&item)?;
        let decoded = decode_record(&record, &self.scope)?;
        if decoded.identity.spki() != self.spki() {
            return Err(PairingPeerKeyError::KeyChanged);
        }
        decoded.sign_der(transcript)
    }
}

/// Create only after the trusted native owner authorizes enrollment for this installation.
pub(crate) fn create(scope: &PairingPeerKeyScope) -> PeerKeyResult<PairingPeerKey> {
    with_keychain_mutation(|store| create_in(store, scope))
}

pub(crate) fn lookup(scope: &PairingPeerKeyScope) -> PeerKeyResult<PairingPeerKey> {
    lookup_in(&macos::Keychain::open()?, scope)
}

/// Retire both slots after the native owner has stopped signing for this installation.
pub(crate) fn retire(scope: &PairingPeerKeyScope) -> PeerKeyResult<()> {
    with_keychain_mutation(|store| retire_in(store, scope))
}

/// Stage a replacement or reopen the same pending item after interruption.
pub(crate) fn prepare_replacement(
    scope: &PairingPeerKeyScope,
    expected_old: Fingerprint,
) -> PeerKeyResult<(PairingPeerKeyIdentity, PendingPairingPeerKey)> {
    with_keychain_mutation(|store| prepare_replacement_in(store, scope, expected_old))
}

/// Return the active and pending DER signatures, in that order, for an admitted challenge.
/// The native caller checks the workspace, organization, endpoint and live challenge binding.
pub(crate) fn sign_rotation(
    scope: &PairingPeerKeyScope,
    handle: &PendingPairingPeerKey,
    transcript: &[u8; ROTATION_TRANSCRIPT_BYTES],
) -> PeerKeyResult<(Vec<u8>, Vec<u8>)> {
    with_keychain_mutation(|store| sign_rotation_in(store, scope, handle, transcript))
}

/// Call only after the native owner verifies the committed receipt for both fingerprints.
/// Recheck current scope before mutating each item without retaining the runtime mutex in Keychain.
pub(crate) fn activate_replacement(
    scope: &PairingPeerKeyScope,
    expected_old: Fingerprint,
    expected_pending: Fingerprint,
    current: impl Fn() -> bool,
) -> PeerKeyResult<PairingPeerKey> {
    with_keychain_mutation(|store| {
        activate_replacement_in(store, scope, expected_old, expected_pending, current)
    })
}

/// Cancel only when the native owner knows the rotation has not committed.
pub(crate) fn cancel_replacement(handle: &PendingPairingPeerKey) -> PeerKeyResult<()> {
    with_keychain_mutation(|store| cancel_replacement_in(store, handle))
}

fn with_keychain_mutation<T>(
    operation: impl FnOnce(&macos::Keychain) -> PeerKeyResult<T>,
) -> PeerKeyResult<T> {
    let _mutation = KEY_MUTATION
        .lock()
        .map_err(|_| PairingPeerKeyError::KeychainUnavailable)?;
    operation(&macos::Keychain::open()?)
}

#[derive(Clone, Copy)]
enum KeySlot {
    Active,
    Pending,
    RotationAnchor,
}

trait PeerKeyStore {
    type Item;

    fn find(&self, slot: KeySlot) -> PeerKeyResult<Self::Item>;
    fn read(&self, item: &Self::Item) -> PeerKeyResult<Zeroizing<Vec<u8>>>;
    fn insert(&self, slot: KeySlot, record: &[u8]) -> PeerKeyResult<()>;
    fn replace(&self, item: &Self::Item, record: &[u8]) -> PeerKeyResult<()>;
    fn delete(&self, item: Self::Item) -> PeerKeyResult<()>;
}

fn create_in(store: &impl PeerKeyStore, scope: &PairingPeerKeyScope) -> PeerKeyResult<PairingPeerKey> {
    match store.find(KeySlot::Active) {
        Ok(_) => return Err(PairingPeerKeyError::AlreadyExists),
        Err(PairingPeerKeyError::Missing) => {}
        Err(error) => return Err(error),
    }
    let (identity, record) = generate_record(scope, None)?;
    store.insert(KeySlot::Active, &record)?;
    Ok(PairingPeerKey::new(scope, identity))
}

fn lookup_in(store: &impl PeerKeyStore, scope: &PairingPeerKeyScope) -> PeerKeyResult<PairingPeerKey> {
    let item = store.find(KeySlot::Active)?;
    let record = store.read(&item)?;
    Ok(PairingPeerKey::new(scope, decode_record(&record, scope)?.identity))
}

fn retire_in(store: &impl PeerKeyStore, scope: &PairingPeerKeyScope) -> PeerKeyResult<()> {
    let item = store.find(KeySlot::Active)?;
    decode_record(&store.read(&item)?, scope)?;
    if let Some(pending_item) = find_pending(store)? {
        decode_pending(&store.read(&pending_item)?, scope)?;
        store.delete(pending_item)?;
    }
    rotation_state::retire_in(store, scope)?;
    store.delete(item)
}

fn prepare_replacement_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    expected_old: Fingerprint,
) -> PeerKeyResult<(PairingPeerKeyIdentity, PendingPairingPeerKey)> {
    let active_item = store.find(KeySlot::Active)?;
    let active = decode_record(&store.read(&active_item)?, scope)?;
    let identity = if let Some(pending_item) = find_pending(store)? {
        let pending = decode_pending(&store.read(&pending_item)?, scope)?;
        if pending.replaces != Some(expected_old)
            || (active.identity.fingerprint() != expected_old
                && !active.matches_replacement(expected_old, pending.identity.fingerprint()))
        {
            return Err(PairingPeerKeyError::KeyChanged);
        }
        pending.identity
    } else {
        if active.identity.fingerprint() != expected_old {
            return Err(PairingPeerKeyError::KeyChanged);
        }
        let (identity, record) = generate_record(scope, Some(expected_old))?;
        store.insert(KeySlot::Pending, &record)?;
        identity
    };
    let handle = PendingPairingPeerKey {
        scope: scope.clone(),
        expected_old,
        fingerprint: identity.fingerprint(),
    };
    Ok((identity, handle))
}

fn sign_rotation_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    handle: &PendingPairingPeerKey,
    transcript: &[u8; ROTATION_TRANSCRIPT_BYTES],
) -> PeerKeyResult<(Vec<u8>, Vec<u8>)> {
    let installation = std::str::from_utf8(&scope.0).map_err(|_| PairingPeerKeyError::InvalidScope)?;
    let installation = crate::endpoint_counter_wire::uuid_bytes(installation)
        .ok_or(PairingPeerKeyError::InvalidScope)?;
    sign_bound_rotation_in(store, scope, handle, transcript, installation)
}

fn sign_bound_rotation_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    handle: &PendingPairingPeerKey,
    transcript: &[u8; ROTATION_TRANSCRIPT_BYTES],
    host_installation: [u8; UUID_BYTES],
) -> PeerKeyResult<(Vec<u8>, Vec<u8>)> {
    use PairingPeerKeyError::{InvalidTranscript, KeyChanged, ScopeMismatch};

    if scope.0 != handle.scope.0 {
        return Err(ScopeMismatch);
    }
    let payload = transcript.strip_prefix(ROTATION_LABEL).ok_or(InvalidTranscript)?;
    let (scope_ids, payload) = payload.split_at(4 * UUID_BYTES);
    if scope_ids.chunks_exact(UUID_BYTES).any(|id| id[8] & 0xc0 != 0x80) {
        return Err(InvalidTranscript);
    }
    if scope_ids[..UUID_BYTES] != host_installation {
        return Err(ScopeMismatch);
    }

    let (current, payload) = payload.split_at(FINGERPRINT_BYTES);
    let (replacement, payload) = payload.split_at(FINGERPRINT_BYTES);
    let (generation, challenge) = payload.split_at(8);
    let (issued, expires) = challenge[ROTATION_NONCE_BYTES..].split_at(8);
    // The big-endian timestamps sort in numeric order.
    if current != handle.expected_old
        || replacement != handle.fingerprint
        || current == replacement
        || generation == [0; 8]
        || issued >= expires
    {
        return Err(InvalidTranscript);
    }

    let active_item = store.find(KeySlot::Active)?;
    let active = decode_record(&store.read(&active_item)?, scope)?;
    let pending_item = store.find(KeySlot::Pending)?;
    let pending = decode_pending(&store.read(&pending_item)?, scope)?;
    if active.identity.fingerprint() != handle.expected_old
        || !pending.matches_replacement(handle.expected_old, handle.fingerprint)
    {
        return Err(KeyChanged);
    }
    Ok((active.sign_der(transcript)?, pending.sign_der(transcript)?))
}

fn activate_replacement_in(
    store: &impl PeerKeyStore,
    scope: &PairingPeerKeyScope,
    expected_old: Fingerprint,
    expected_pending: Fingerprint,
    current: impl Fn() -> bool,
) -> PeerKeyResult<PairingPeerKey> {
    let active_item = store.find(KeySlot::Active)?;
    let active = decode_record(&store.read(&active_item)?, scope)?;
    let installed = active.matches_replacement(expected_old, expected_pending);
    if !installed && active.identity.fingerprint() != expected_old {
        return Err(PairingPeerKeyError::KeyChanged);
    }

    if let Some(pending_item) = find_pending(store)? {
        let record = store.read(&pending_item)?;
        let pending = decode_pending(&record, scope)?;
        if pending.matches_replacement(expected_old, expected_pending) {
            if !installed {
                if !current() {
                    return Err(PairingPeerKeyError::StaleOperation);
                }
                store.replace(&active_item, &record)?;
            }
            if !current() {
                return Err(PairingPeerKeyError::StaleOperation);
            }
            store.delete(pending_item)?;
            return Ok(PairingPeerKey::new(scope, pending.identity));
        }
    }
    if installed {
        return Ok(PairingPeerKey::new(scope, active.identity));
    }
    Err(PairingPeerKeyError::KeyChanged)
}

fn cancel_replacement_in(
    store: &impl PeerKeyStore,
    handle: &PendingPairingPeerKey,
) -> PeerKeyResult<()> {
    let active = lookup_in(store, &handle.scope)?;
    if active.fingerprint() != handle.expected_old {
        return Err(PairingPeerKeyError::KeyChanged);
    }
    let item = store.find(KeySlot::Pending)?;
    let pending = decode_pending(&store.read(&item)?, &handle.scope)?;
    if !pending.matches_replacement(handle.expected_old, handle.fingerprint) {
        return Err(PairingPeerKeyError::KeyChanged);
    }
    store.delete(item)
}

fn find_pending<S: PeerKeyStore>(store: &S) -> PeerKeyResult<Option<S::Item>> {
    match store.find(KeySlot::Pending) {
        Ok(item) => Ok(Some(item)),
        Err(PairingPeerKeyError::Missing) => Ok(None),
        Err(error) => Err(error),
    }
}

fn generate_record(
    scope: &PairingPeerKeyScope,
    replaces: Option<Fingerprint>,
) -> PeerKeyResult<(PairingPeerKeyIdentity, Zeroizing<Vec<u8>>)> {
    let key = Zeroizing::new(
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|_| PairingPeerKeyError::GenerationFailed)?,
    );
    let pkcs8 = Zeroizing::new(key.serialize_der());
    let identity = PairingPeerKeyIdentity::new(canonical_spki(&parse_pkcs8(&pkcs8)?)?);
    let mut record = Zeroizing::new(Vec::with_capacity(MAX_RECORD_BYTES));
    record.push(if replaces.is_some() {
        REPLACEMENT_RECORD_VERSION
    } else {
        RECORD_VERSION
    });
    record.extend_from_slice(&scope.0);
    if let Some(old) = replaces {
        if old == identity.fingerprint() {
            return Err(PairingPeerKeyError::GenerationFailed);
        }
        record.extend_from_slice(&old);
    }
    record.extend_from_slice(identity.spki());
    record.extend_from_slice(&pkcs8);
    Ok((identity, record))
}

struct DecodedRecord {
    key: EcdsaKeyPair,
    identity: PairingPeerKeyIdentity,
    replaces: Option<Fingerprint>,
}

impl DecodedRecord {
    fn matches_replacement(&self, old: Fingerprint, replacement: Fingerprint) -> bool {
        self.replaces == Some(old) && self.identity.fingerprint() == replacement
    }

    fn sign_der(&self, transcript: &[u8]) -> PeerKeyResult<Vec<u8>> {
        let signature = self
            .key
            .sign(&SystemRandom::new(), transcript)
            .map_err(|_| PairingPeerKeyError::SigningFailed)?;
        if !P256_SIGNATURE_BYTES.contains(&signature.as_ref().len()) {
            return Err(PairingPeerKeyError::SigningFailed);
        }
        Ok(signature.as_ref().to_vec())
    }
}

fn decode_pending(record: &[u8], scope: &PairingPeerKeyScope) -> PeerKeyResult<DecodedRecord> {
    let pending = decode_record(record, scope)?;
    if pending.replaces.is_none() {
        return Err(PairingPeerKeyError::InvalidMaterial);
    }
    Ok(pending)
}

fn decode_record(record: &[u8], scope: &PairingPeerKeyScope) -> PeerKeyResult<DecodedRecord> {
    let invalid = PairingPeerKeyError::InvalidMaterial;
    if !(RECORD_HEADER_BYTES + 1..=MAX_RECORD_BYTES).contains(&record.len()) {
        return Err(invalid);
    }
    let (installation_id, payload) = record[1..].split_at(INSTALLATION_ID_BYTES);
    let (replaces, payload) = match record[0] {
        RECORD_VERSION => (None, payload),
        REPLACEMENT_RECORD_VERSION if payload.len() > FINGERPRINT_BYTES + P256_SPKI_BYTES => {
            let (old, payload) = payload.split_at(FINGERPRINT_BYTES);
            (Some(old.try_into().map_err(|_| invalid)?), payload)
        }
        _ => return Err(invalid),
    };
    if installation_id != scope.0 {
        return Err(PairingPeerKeyError::ScopeMismatch);
    }
    let (stored_spki, pkcs8) = payload.split_at(P256_SPKI_BYTES);
    let key = parse_pkcs8(pkcs8)?;
    let identity = PairingPeerKeyIdentity::new(canonical_spki(&key)?);
    if stored_spki != identity.spki() || replaces == Some(identity.fingerprint()) {
        return Err(invalid);
    }
    Ok(DecodedRecord {
        key,
        identity,
        replaces,
    })
}

fn parse_pkcs8(pkcs8: &[u8]) -> PeerKeyResult<EcdsaKeyPair> {
    let invalid = PairingPeerKeyError::InvalidMaterial;
    if !(1..=MAX_PKCS8_BYTES).contains(&pkcs8.len()) {
        return Err(invalid);
    }
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new())
        .map_err(|_| invalid)
}

fn canonical_spki(key: &EcdsaKeyPair) -> PeerKeyResult<[u8; P256_SPKI_BYTES]> {
    let mut spki = [0; P256_SPKI_BYTES];
    let (prefix, point) = spki.split_at_mut(P256_SPKI_PREFIX.len());
    let public_key = key.public_key().as_ref();
    if public_key.len() != point.len() || public_key.first() != Some(&0x04) {
        return Err(PairingPeerKeyError::InvalidMaterial);
    }
    prefix.copy_from_slice(P256_SPKI_PREFIX);
    point.copy_from_slice(public_key);
    Ok(spki)
}

mod macos {
    use std::{ffi::c_void, ptr, slice};

    use core_foundation_sys::base::{CFRelease, CFTypeRef, OSStatus};
    use security_framework_sys::base::{
        errSecAuthFailed as AUTH_FAILED, errSecDuplicateItem as DUPLICATE_ITEM,
        errSecItemNotFound as ITEM_NOT_FOUND, errSecSuccess as SUCCESS, SecKeychainAttributeList,
        SecKeychainItemRef, SecKeychainRef,
    };
    use security_framework_sys::keychain::{
        SecKeychainAddGenericPassword, SecKeychainCopyDomainDefault, SecKeychainFindGenericPassword,
        SecPreferencesDomain,
    };
    use security_framework_sys::keychain_item::{
        SecKeychainItemDelete, SecKeychainItemFreeContent, SecKeychainItemModifyAttributesAndData,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{KeySlot, PairingPeerKeyError, PeerKeyResult, PeerKeyStore, MAX_RECORD_BYTES};

    const SERVICE: &[u8] = b"dev.drishtinet.desktop.endpoint-pairing";
    const ACTIVE_ACCOUNT: &[u8] = b"enrolling-device-signing-key";
    const PENDING_ACCOUNT: &[u8] = b"pending-enrolling-device-signing-key";
    const ROTATION_ANCHOR_ACCOUNT: &[u8] = b"enrolling-device-rotation-anchor";
    const UNLOCKED: u32 = 1;
    const READABLE: u32 = 2;
    const WRITABLE: u32 = 4;
    const USER_CANCELED: OSStatus = -128;
    const WRITE_DENIED: OSStatus = -61;
    const READ_ONLY: OSStatus = -25292;
    const INTERACTION_NOT_ALLOWED: OSStatus = -25308;
    const INTERACTION_REQUIRED: OSStatus = -25315;
    const DECODE_FAILED: OSStatus = -26275;

    impl KeySlot {
        fn account(self) -> &'static [u8] {
            match self {
                Self::Active => ACTIVE_ACCOUNT,
                Self::Pending => PENDING_ACCOUNT,
                Self::RotationAnchor => ROTATION_ANCHOR_ACCOUNT,
            }
        }
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecKeychainGetStatus(keychain: SecKeychainRef, status: *mut u32) -> OSStatus;
        fn SecKeychainItemCopyContent(
            item: SecKeychainItemRef,
            item_class: *mut u32,
            attributes: *mut SecKeychainAttributeList,
            length: *mut u32,
            data: *mut *mut c_void,
        ) -> OSStatus;
    }

    pub(super) struct Keychain(CfObject);

    impl Keychain {
        pub(super) fn open() -> PeerKeyResult<Self> {
            let mut keychain = ptr::null_mut();
            check(unsafe {
                SecKeychainCopyDomainDefault(SecPreferencesDomain::User, &mut keychain)
            })?;
            CfObject::new(keychain.cast(), PairingPeerKeyError::KeychainUnavailable).map(Self)
        }

        fn keychain_ref(&self) -> SecKeychainRef {
            self.0.as_mut_ptr().cast()
        }

        fn require_access(&self, permissions: u32) -> PeerKeyResult<()> {
            let mut status = 0;
            check(unsafe { SecKeychainGetStatus(self.keychain_ref(), &mut status) })?;
            if status & UNLOCKED == 0 {
                return Err(PairingPeerKeyError::KeychainLocked);
            }
            if status & permissions != permissions {
                return Err(PairingPeerKeyError::KeychainAccessDenied);
            }
            Ok(())
        }
    }

    impl PeerKeyStore for Keychain {
        type Item = CfObject;

        fn find(&self, slot: KeySlot) -> PeerKeyResult<Self::Item> {
            self.require_access(READABLE)?;
            let account = slot.account();
            let mut item = ptr::null_mut();
            let status = unsafe {
                SecKeychainFindGenericPassword(
                    self.keychain_ref().cast(),
                    SERVICE.len() as u32,
                    SERVICE.as_ptr().cast(),
                    account.len() as u32,
                    account.as_ptr().cast(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut item,
                )
            };
            if status == ITEM_NOT_FOUND {
                self.require_access(READABLE)?;
            }
            check(status)?;
            CfObject::new(item.cast(), PairingPeerKeyError::InvalidMaterial)
        }

        fn read(&self, item: &Self::Item) -> PeerKeyResult<Zeroizing<Vec<u8>>> {
            let mut record = PasswordBuffer {
                data: ptr::null_mut(),
                length: 0,
            };
            check(unsafe {
                SecKeychainItemCopyContent(
                    item.as_mut_ptr().cast(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut record.length,
                    &mut record.data,
                )
            })?;
            let length = record.length as usize;
            if record.data.is_null() || !(1..=MAX_RECORD_BYTES).contains(&length) {
                return Err(PairingPeerKeyError::InvalidMaterial);
            }
            let bytes = unsafe { slice::from_raw_parts(record.data.cast(), length) };
            Ok(Zeroizing::new(bytes.to_vec()))
        }

        fn insert(&self, slot: KeySlot, record: &[u8]) -> PeerKeyResult<()> {
            self.require_access(READABLE | WRITABLE)?;
            let account = slot.account();
            // Add uses the creating application's default ACL and refuses duplicate items.
            check(unsafe {
                SecKeychainAddGenericPassword(
                    self.keychain_ref(),
                    SERVICE.len() as u32,
                    SERVICE.as_ptr().cast(),
                    account.len() as u32,
                    account.as_ptr().cast(),
                    record.len() as u32,
                    record.as_ptr().cast(),
                    ptr::null_mut(),
                )
            })
        }

        fn replace(&self, item: &Self::Item, record: &[u8]) -> PeerKeyResult<()> {
            self.require_access(READABLE | WRITABLE)?;
            check(unsafe {
                SecKeychainItemModifyAttributesAndData(
                    item.as_mut_ptr().cast(),
                    ptr::null(),
                    record.len() as u32,
                    record.as_ptr().cast(),
                )
            })
        }

        fn delete(&self, item: Self::Item) -> PeerKeyResult<()> {
            self.require_access(READABLE | WRITABLE)?;
            check(unsafe { SecKeychainItemDelete(item.as_mut_ptr().cast()) })
        }
    }

    fn check(status: OSStatus) -> PeerKeyResult<()> {
        use PairingPeerKeyError::*;
        match status {
            SUCCESS => Ok(()),
            ITEM_NOT_FOUND => Err(Missing),
            DUPLICATE_ITEM => Err(AlreadyExists),
            AUTH_FAILED | USER_CANCELED | WRITE_DENIED | READ_ONLY | INTERACTION_NOT_ALLOWED
            | INTERACTION_REQUIRED => Err(KeychainAccessDenied),
            DECODE_FAILED => Err(InvalidMaterial),
            _ => Err(KeychainUnavailable),
        }
    }

    pub(super) struct CfObject(CFTypeRef);

    impl CfObject {
        fn new(object: CFTypeRef, error: PairingPeerKeyError) -> PeerKeyResult<Self> {
            if object.is_null() {
                return Err(error);
            }
            Ok(Self(object))
        }

        fn as_mut_ptr(&self) -> *mut c_void {
            self.0.cast_mut()
        }
    }

    impl Drop for CfObject {
        fn drop(&mut self) {
            unsafe { CFRelease(self.0) };
        }
    }

    struct PasswordBuffer {
        data: *mut c_void,
        length: u32,
    }

    impl Drop for PasswordBuffer {
        fn drop(&mut self) {
            if !self.data.is_null() {
                unsafe {
                    slice::from_raw_parts_mut(self.data.cast::<u8>(), self.length as usize)
                        .zeroize();
                    SecKeychainItemFreeContent(ptr::null_mut(), self.data);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "endpoint_pairing_peer_key_tests.rs"]
mod tests;
