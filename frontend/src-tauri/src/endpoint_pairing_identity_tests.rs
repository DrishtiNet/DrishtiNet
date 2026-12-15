//! [INPUT]: Uses disposable certificate material and an in-memory identity store.
//! [OUTPUT]: Exercises scoped creation, lookup, corruption rejection, expiration, and retirement.
//! [POS]: Exercises the pairing identity lifecycle without calling macOS Keychain.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::cell::{Cell, RefCell};

use super::*;
use PairingIdentityError::*;

const INSTALLATION: &str = "a1aa1438-7154-4302-9360-2fdefab08573";
const OTHER_INSTALLATION: &str = "409dab25-80a6-4349-aaf3-9ca4c05bd38e";

#[derive(Default)]
struct MemoryStore {
    record: RefCell<Option<Zeroizing<Vec<u8>>>>,
    find_error: Cell<Option<PairingIdentityError>>,
    read_error: Cell<Option<PairingIdentityError>>,
}

impl IdentityStore for MemoryStore {
    type Item = ();

    fn find(&self) -> IdentityResult<Self::Item> {
        if let Some(error) = self.find_error.get() {
            return Err(error);
        }
        self.record.borrow().as_ref().map(|_| ()).ok_or(Missing)
    }

    fn read(&self, _: &Self::Item) -> IdentityResult<Zeroizing<Vec<u8>>> {
        if let Some(error) = self.read_error.get() {
            return Err(error);
        }
        self.record.borrow().clone().ok_or(Missing)
    }

    fn insert(&self, bytes: &[u8]) -> IdentityResult<()> {
        let mut record = self.record.borrow_mut();
        if record.is_some() {
            return Err(AlreadyExists);
        }
        *record = Some(Zeroizing::new(bytes.to_vec()));
        Ok(())
    }

    fn delete(&self, _: Self::Item) -> IdentityResult<()> {
        self.record.borrow_mut().take().map(drop).ok_or(Missing)
    }
}

fn scope(installation: &str, address: &str) -> PairingIdentityScope {
    PairingIdentityScope::new(installation, address.parse().unwrap()).unwrap()
}

#[test]
fn identity_survives_lookup_and_requires_exact_scope_for_retirement() {
    for (address, ip_bytes) in [
        ("192.0.2.10", &b"\xc0\x00\x02\x0a"[..]),
        ("2001:db8::10", &b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10"[..]),
    ] {
        let store = MemoryStore::default();
        let approved = scope(INSTALLATION, address);
        assert!(matches!(lookup_in(&store, &approved), Err(Missing)));
        assert_eq!(retire_in(&store, &approved), Err(Missing));

        let created = create_in(&store, &approved).unwrap();
        let leaf = parse_certificate(created.leaf_der()).unwrap();
        assert_eq!(
            leaf.subject_alternative_name()
                .unwrap()
                .unwrap()
                .value
                .general_names
                .as_slice(),
            &[GeneralName::IPAddress(ip_bytes)]
        );

        for mismatch in [
            scope(OTHER_INSTALLATION, address),
            scope(INSTALLATION, "192.0.2.20"),
        ] {
            assert!(matches!(lookup_in(&store, &mismatch), Err(ScopeMismatch)));
            assert_eq!(retire_in(&store, &mismatch), Err(ScopeMismatch));
            assert!(matches!(create_in(&store, &mismatch), Err(AlreadyExists)));
        }
        let loaded = lookup_in(&store, &approved).unwrap();
        assert_eq!(created.root_der(), loaded.root_der());
        assert_eq!(created.leaf_der(), loaded.leaf_der());
        assert!(created.leaf_pkcs8() == loaded.leaf_pkcs8());

        retire_in(&store, &approved).unwrap();
        assert!(matches!(lookup_in(&store, &approved), Err(Missing)));
        let rotated = create_in(&store, &approved).unwrap();
        assert_ne!(created.root_der(), rotated.root_der());
        assert_ne!(created.leaf_der(), rotated.leaf_der());
    }
}

#[test]
fn inconsistent_material_fails_closed_without_replacement() {
    let approved = scope(INSTALLATION, "192.0.2.10");
    let now = OffsetDateTime::now_utc();
    let original = issue(approved.bind_ip, now).unwrap();
    let unrelated = issue(approved.bind_ip, now).unwrap();
    let other_ip = issue("192.0.2.11".parse().unwrap(), now).unwrap();

    for (root_der, leaf_der, leaf_pkcs8) in [
        (unrelated.root_der(), original.leaf_der(), original.leaf_pkcs8()),
        (original.root_der(), original.leaf_der(), unrelated.leaf_pkcs8()),
        (other_ip.root_der(), other_ip.leaf_der(), other_ip.leaf_pkcs8()),
        (original.root_der(), original.leaf_der(), &[]),
        (original.root_der(), &[], original.leaf_pkcs8()),
    ] {
        let store = MemoryStore::default();
        let record = Material {
            root_der,
            leaf_der,
            leaf_pkcs8,
        }
        .encode(&approved);
        store.insert(&record).unwrap();
        assert!(matches!(lookup_in(&store, &approved), Err(InvalidMaterial)));
        assert_eq!(retire_in(&store, &approved), Err(InvalidMaterial));
        assert!(matches!(create_in(&store, &approved), Err(AlreadyExists)));
        assert!(store.read(&()).unwrap().as_slice() == record.as_slice());
    }
}

#[test]
fn expired_identity_requires_explicit_retirement_before_rotation() {
    let store = MemoryStore::default();
    let approved = scope(INSTALLATION, "192.0.2.10");
    let old = issue(approved.bind_ip, OffsetDateTime::now_utc() - Duration::days(366)).unwrap();
    let record = Material {
        root_der: old.root_der(),
        leaf_der: old.leaf_der(),
        leaf_pkcs8: old.leaf_pkcs8(),
    }
    .encode(&approved);
    store.insert(&record).unwrap();
    assert!(matches!(lookup_in(&store, &approved), Err(NotCurrent)));
    assert!(matches!(create_in(&store, &approved), Err(AlreadyExists)));
    retire_in(&store, &approved).unwrap();
    assert!(create_in(&store, &approved).is_ok());
}

#[test]
fn keychain_errors_do_not_trigger_creation_or_retirement() {
    let store = MemoryStore::default();
    let approved = scope(INSTALLATION, "192.0.2.10");
    store.find_error.set(Some(KeychainLocked));
    assert!(matches!(create_in(&store, &approved), Err(KeychainLocked)));
    assert!(store.record.borrow().is_none());

    store.find_error.set(None);
    let created = create_in(&store, &approved).unwrap();
    store.read_error.set(Some(KeychainAccessDenied));
    assert!(matches!(lookup_in(&store, &approved), Err(KeychainAccessDenied)));
    assert_eq!(retire_in(&store, &approved), Err(KeychainAccessDenied));
    assert!(matches!(create_in(&store, &approved), Err(AlreadyExists)));
    store.read_error.set(None);

    // The competing item can appear between find and insert.
    store.find_error.set(Some(Missing));
    assert!(matches!(create_in(&store, &approved), Err(AlreadyExists)));
    store.find_error.set(None);
    assert_eq!(
        lookup_in(&store, &approved).unwrap().leaf_der(),
        created.leaf_der()
    );
}
