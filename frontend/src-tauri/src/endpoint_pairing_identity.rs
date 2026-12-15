//! [INPUT]: Takes a trusted native installation ID and approved bind IP. Uses rcgen, ring, x509-parser, and the macOS user Keychain.
//! [OUTPUT]: Creates, loads, and retires one scoped TLS identity. Exposes public certificate DER and zeroizing leaf PKCS#8 to the native TLS owner.
//! [POS]: Owns the fixed pairing identity item outside workspace archives. The listener owner supplies authorization and serializes lifecycle changes.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::net::IpAddr;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use time::{Duration, OffsetDateTime};
use x509_parser::{
    extensions::GeneralName,
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256},
    parse_x509_certificate,
    prelude::X509Certificate,
};
use zeroize::Zeroizing;

const RECORD_VERSION: u8 = 1;
const MAX_RECORD_BYTES: usize = 4096;
const MAX_CERT_BYTES: usize = 1536;
const MAX_KEY_BYTES: usize = 512;
const CERT_LIFETIME: Duration = Duration::days(365);
const CLOCK_SKEW: Duration = Duration::minutes(5);

type IdentityResult<T> = Result<T, PairingIdentityError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PairingIdentityError {
    InvalidScope,
    ScopeMismatch,
    AlreadyExists,
    Missing,
    InvalidMaterial,
    NotCurrent,
    GenerationFailed,
    KeychainLocked,
    KeychainAccessDenied,
    KeychainUnavailable,
}

pub(crate) struct PairingIdentityScope {
    installation_id: String,
    bind_ip: IpAddr,
}

impl PairingIdentityScope {
    pub(crate) fn new(installation_id: &str, bind_ip: IpAddr) -> IdentityResult<Self> {
        if !crate::telemetry_delivery::is_uuid(installation_id)
            || installation_id.bytes().any(|byte| byte.is_ascii_uppercase())
            || bind_ip.is_unspecified()
            || bind_ip.is_multicast()
            || matches!(bind_ip, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(PairingIdentityError::InvalidScope);
        }
        Ok(Self {
            installation_id: installation_id.into(),
            bind_ip,
        })
    }

    fn record_scope(&self) -> Vec<u8> {
        let mut scope = self.installation_id.as_bytes().to_vec();
        match self.bind_ip {
            IpAddr::V4(ip) => {
                scope.push(4);
                scope.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                scope.push(6);
                scope.extend_from_slice(&ip.octets());
            }
        }
        scope
    }
}

pub(crate) struct PairingIdentity {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_pkcs8: Zeroizing<Vec<u8>>,
}

impl PairingIdentity {
    pub(crate) fn root_der(&self) -> &[u8] {
        &self.root_der
    }

    pub(crate) fn leaf_der(&self) -> &[u8] {
        &self.leaf_der
    }

    pub(crate) fn leaf_pkcs8(&self) -> &[u8] {
        &self.leaf_pkcs8
    }
}

pub(crate) fn create(scope: &PairingIdentityScope) -> IdentityResult<PairingIdentity> {
    create_in(&macos::Keychain::open()?, scope)
}

pub(crate) fn lookup(scope: &PairingIdentityScope) -> IdentityResult<PairingIdentity> {
    lookup_in(&macos::Keychain::open()?, scope)
}

/// The native owner must close the corresponding listener before retiring its item.
pub(crate) fn retire(scope: &PairingIdentityScope) -> IdentityResult<()> {
    retire_in(&macos::Keychain::open()?, scope)
}

trait IdentityStore {
    type Item;

    fn find(&self) -> IdentityResult<Self::Item>;
    fn read(&self, item: &Self::Item) -> IdentityResult<Zeroizing<Vec<u8>>>;
    fn insert(&self, record: &[u8]) -> IdentityResult<()>;
    fn delete(&self, item: Self::Item) -> IdentityResult<()>;
}

fn create_in(
    store: &impl IdentityStore,
    scope: &PairingIdentityScope,
) -> IdentityResult<PairingIdentity> {
    match store.find() {
        Ok(_) => return Err(PairingIdentityError::AlreadyExists),
        Err(PairingIdentityError::Missing) => {}
        Err(error) => return Err(error),
    }
    let identity = issue(scope.bind_ip, OffsetDateTime::now_utc())?;
    let material = Material {
        root_der: identity.root_der(),
        leaf_der: identity.leaf_der(),
        leaf_pkcs8: identity.leaf_pkcs8(),
    };
    if !material.validate(scope.bind_ip)? {
        return Err(PairingIdentityError::NotCurrent);
    }
    store.insert(&material.encode(scope))?;
    Ok(identity)
}

fn lookup_in(
    store: &impl IdentityStore,
    scope: &PairingIdentityScope,
) -> IdentityResult<PairingIdentity> {
    let item = store.find()?;
    let record = store.read(&item)?;
    let material = Material::decode(&record, scope)?;
    if !material.validate(scope.bind_ip)? {
        return Err(PairingIdentityError::NotCurrent);
    }
    Ok(PairingIdentity {
        root_der: material.root_der.to_vec(),
        leaf_der: material.leaf_der.to_vec(),
        leaf_pkcs8: Zeroizing::new(material.leaf_pkcs8.to_vec()),
    })
}

fn retire_in(store: &impl IdentityStore, scope: &PairingIdentityScope) -> IdentityResult<()> {
    let item = store.find()?;
    let record = store.read(&item)?;
    let material = Material::decode(&record, scope)?;
    // Expiration blocks listener startup. An expired, consistent item can still be retired.
    material.validate(scope.bind_ip)?;
    store.delete(item)
}

pub(super) fn issue(bind_ip: IpAddr, now: OffsetDateTime) -> IdentityResult<PairingIdentity> {
    let generation_failed = |_| PairingIdentityError::GenerationFailed;
    let mut root = CertificateParams::default();
    root.distinguished_name
        .push(DnType::CommonName, "DrishtiNet Endpoint Pairing Root");
    root.not_before = now - CLOCK_SKEW;
    root.not_after = now + CERT_LIFETIME;
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];

    let mut leaf = CertificateParams::default();
    leaf.distinguished_name
        .push(DnType::CommonName, "DrishtiNet Endpoint Pairing");
    leaf.not_before = root.not_before;
    leaf.not_after = root.not_after;
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.subject_alt_names = vec![SanType::IpAddress(bind_ip)];
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let leaf_key = Zeroizing::new(
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(generation_failed)?,
    );
    let (root_cert, leaf_cert) = {
        let root_key = Zeroizing::new(
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(generation_failed)?,
        );
        let root_cert = root.self_signed(&*root_key).map_err(generation_failed)?;
        let issuer = Issuer::new(root, &*root_key);
        let leaf_cert = leaf.signed_by(&*leaf_key, &issuer).map_err(generation_failed)?;
        (root_cert, leaf_cert)
    };
    Ok(PairingIdentity {
        root_der: root_cert.der().as_ref().to_vec(),
        leaf_der: leaf_cert.der().as_ref().to_vec(),
        leaf_pkcs8: Zeroizing::new(leaf_key.serialize_der()),
    })
}

struct Material<'a> {
    root_der: &'a [u8],
    leaf_der: &'a [u8],
    leaf_pkcs8: &'a [u8],
}

impl<'a> Material<'a> {
    fn encode(&self, scope: &PairingIdentityScope) -> Zeroizing<Vec<u8>> {
        let scope = scope.record_scope();
        let size =
            1 + scope.len() + 4 + self.root_der.len() + self.leaf_der.len() + self.leaf_pkcs8.len();
        let mut record = Zeroizing::new(Vec::with_capacity(size));
        record.push(RECORD_VERSION);
        record.extend_from_slice(&scope);
        for cert in [self.root_der, self.leaf_der] {
            record.extend_from_slice(&(cert.len() as u16).to_be_bytes());
            record.extend_from_slice(cert);
        }
        record.extend_from_slice(self.leaf_pkcs8);
        record
    }

    fn decode(record: &'a [u8], scope: &PairingIdentityScope) -> IdentityResult<Self> {
        let invalid = PairingIdentityError::InvalidMaterial;
        if record.len() > MAX_RECORD_BYTES {
            return Err(invalid);
        }
        let payload = record.strip_prefix(&[RECORD_VERSION]).ok_or(invalid)?;
        let payload = payload
            .strip_prefix(scope.record_scope().as_slice())
            .ok_or(PairingIdentityError::ScopeMismatch)?;
        let (root_der, payload) = read_certificate(payload)?;
        let (leaf_der, leaf_pkcs8) = read_certificate(payload)?;
        if !(1..=MAX_KEY_BYTES).contains(&leaf_pkcs8.len()) {
            return Err(invalid);
        }
        Ok(Self {
            root_der,
            leaf_der,
            leaf_pkcs8,
        })
    }

    fn validate(&self, bind_ip: IpAddr) -> IdentityResult<bool> {
        let invalid = PairingIdentityError::InvalidMaterial;
        let root = parse_certificate(self.root_der)?;
        let leaf = parse_certificate(self.leaf_der)?;
        let root_ca = root.basic_constraints().map_err(|_| invalid)?.ok_or(invalid)?;
        let leaf_ca = leaf.basic_constraints().map_err(|_| invalid)?.ok_or(invalid)?;
        let root_usage = root.key_usage().map_err(|_| invalid)?.ok_or(invalid)?.value;
        let leaf_usage = leaf.key_usage().map_err(|_| invalid)?.ok_or(invalid)?.value;
        let leaf_eku = leaf.extended_key_usage().map_err(|_| invalid)?.ok_or(invalid)?.value;
        let leaf_san = leaf.subject_alternative_name().map_err(|_| invalid)?.ok_or(invalid)?.value;
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            self.leaf_pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|_| invalid)?;

        let exact_ip = match leaf_san.general_names.as_slice() {
            [GeneralName::IPAddress(bytes)] => match bind_ip {
                IpAddr::V4(ip) => *bytes == ip.octets().as_slice(),
                IpAddr::V6(ip) => *bytes == ip.octets().as_slice(),
            },
            _ => false,
        };
        if root.subject() != root.issuer()
            || leaf.issuer() != root.subject()
            || !root_ca.critical
            || !root_ca.value.ca
            || root_ca.value.path_len_constraint != Some(0)
            || !root_usage.key_cert_sign()
            || leaf_ca.value.ca
            || !leaf_usage.digital_signature()
            || leaf_usage.key_cert_sign()
            || !leaf_eku.server_auth
            || leaf_eku.any
            || leaf_eku.client_auth
            || !exact_ip
            || leaf.public_key().subject_public_key.data.as_ref() != key.public_key().as_ref()
            || root.public_key().raw == leaf.public_key().raw
        {
            return Err(invalid);
        }
        root.verify_signature(None).map_err(|_| invalid)?;
        leaf.verify_signature(Some(root.public_key()))
            .map_err(|_| invalid)?;
        Ok(root.validity().is_valid() && leaf.validity().is_valid())
    }
}

fn read_certificate(payload: &[u8]) -> IdentityResult<(&[u8], &[u8])> {
    let invalid = PairingIdentityError::InvalidMaterial;
    let (size, payload) = payload.split_at_checked(2).ok_or(invalid)?;
    let size = u16::from_be_bytes([size[0], size[1]]) as usize;
    if !(1..=MAX_CERT_BYTES).contains(&size) {
        return Err(invalid);
    }
    payload.split_at_checked(size).ok_or(invalid)
}

fn parse_certificate(der: &[u8]) -> IdentityResult<X509Certificate<'_>> {
    let invalid = PairingIdentityError::InvalidMaterial;
    let (remaining, cert) = parse_x509_certificate(der).map_err(|_| invalid)?;
    let key = cert.public_key();
    if !remaining.is_empty()
        || cert.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256
        || cert.signature_algorithm != cert.tbs_certificate.signature
        || key.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY
        || key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|value| value.as_oid().ok())
            != Some(OID_EC_P256)
        || key.subject_public_key.unused_bits != 0
    {
        return Err(invalid);
    }
    Ok(cert)
}

mod macos {
    use std::{ffi::c_void, ptr, slice};

    use core_foundation_sys::base::{CFRelease, CFTypeRef, OSStatus};
    use security_framework_sys::base::{
        errSecAuthFailed as AUTH_FAILED, errSecDuplicateItem as DUPLICATE_ITEM,
        errSecItemNotFound as ITEM_NOT_FOUND, errSecSuccess as SUCCESS,
        SecKeychainAttributeList, SecKeychainItemRef, SecKeychainRef,
    };
    use security_framework_sys::keychain::{
        SecKeychainAddGenericPassword, SecKeychainCopyDomainDefault,
        SecKeychainFindGenericPassword, SecPreferencesDomain,
    };
    use security_framework_sys::keychain_item::{SecKeychainItemDelete, SecKeychainItemFreeContent};
    use zeroize::{Zeroize, Zeroizing};

    use super::{IdentityResult, IdentityStore, PairingIdentityError, MAX_RECORD_BYTES};

    const SERVICE: &[u8] = b"dev.drishtinet.desktop.endpoint-pairing";
    const ACCOUNT: &[u8] = b"tls-identity";
    const UNLOCKED: u32 = 1;
    const READABLE: u32 = 2;
    const WRITABLE: u32 = 4;
    const USER_CANCELED: OSStatus = -128;
    const WRITE_DENIED: OSStatus = -61;
    const READ_ONLY: OSStatus = -25292;
    const INTERACTION_NOT_ALLOWED: OSStatus = -25308;
    const INTERACTION_REQUIRED: OSStatus = -25315;
    const DECODE_FAILED: OSStatus = -26275;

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

    pub(super) struct Keychain {
        object: CfObject,
    }

    impl Keychain {
        pub(super) fn open() -> IdentityResult<Self> {
            let mut keychain = ptr::null_mut();
            check(unsafe {
                SecKeychainCopyDomainDefault(SecPreferencesDomain::User, &mut keychain)
            })?;
            let object = CfObject::new(keychain.cast(), PairingIdentityError::KeychainUnavailable)?;
            Ok(Self { object })
        }

        fn keychain_ref(&self) -> SecKeychainRef {
            self.object.0.cast_mut().cast()
        }

        fn require_access(&self, permissions: u32) -> IdentityResult<()> {
            let mut status = 0;
            check(unsafe { SecKeychainGetStatus(self.keychain_ref(), &mut status) })?;
            if status & UNLOCKED == 0 {
                return Err(PairingIdentityError::KeychainLocked);
            }
            if status & permissions != permissions {
                return Err(PairingIdentityError::KeychainAccessDenied);
            }
            Ok(())
        }
    }

    impl IdentityStore for Keychain {
        type Item = CfObject;

        fn find(&self) -> IdentityResult<Self::Item> {
            self.require_access(READABLE)?;
            let mut item = ptr::null_mut();
            let status = unsafe {
                SecKeychainFindGenericPassword(
                    self.keychain_ref().cast(),
                    SERVICE.len() as u32,
                    SERVICE.as_ptr().cast(),
                    ACCOUNT.len() as u32,
                    ACCOUNT.as_ptr().cast(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut item,
                )
            };
            if status == ITEM_NOT_FOUND {
                self.require_access(READABLE)?;
            }
            check(status)?;
            CfObject::new(item.cast(), PairingIdentityError::InvalidMaterial)
        }

        fn read(&self, item: &Self::Item) -> IdentityResult<Zeroizing<Vec<u8>>> {
            let mut record = PasswordBuffer {
                data: ptr::null_mut(),
                length: 0,
            };
            check(unsafe {
                SecKeychainItemCopyContent(
                    item.0.cast_mut().cast(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut record.length,
                    &mut record.data,
                )
            })?;
            let length = record.length as usize;
            if record.data.is_null() || !(1..=MAX_RECORD_BYTES).contains(&length) {
                return Err(PairingIdentityError::InvalidMaterial);
            }
            let bytes = unsafe { slice::from_raw_parts(record.data.cast(), length) };
            Ok(Zeroizing::new(bytes.to_vec()))
        }

        fn insert(&self, record: &[u8]) -> IdentityResult<()> {
            self.require_access(READABLE | WRITABLE)?;
            // Add uses the creating application's default ACL and refuses a duplicate account.
            check(unsafe {
                SecKeychainAddGenericPassword(
                    self.keychain_ref(),
                    SERVICE.len() as u32,
                    SERVICE.as_ptr().cast(),
                    ACCOUNT.len() as u32,
                    ACCOUNT.as_ptr().cast(),
                    record.len() as u32,
                    record.as_ptr().cast(),
                    ptr::null_mut(),
                )
            })
        }

        fn delete(&self, item: Self::Item) -> IdentityResult<()> {
            self.require_access(READABLE | WRITABLE)?;
            check(unsafe { SecKeychainItemDelete(item.0.cast_mut().cast()) })
        }
    }

    fn check(status: OSStatus) -> IdentityResult<()> {
        use PairingIdentityError::*;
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
        fn new(object: CFTypeRef, error: PairingIdentityError) -> IdentityResult<Self> {
            if object.is_null() {
                return Err(error);
            }
            Ok(Self(object))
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
#[path = "endpoint_pairing_identity_tests.rs"]
mod tests;
