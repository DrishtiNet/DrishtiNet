// [INPUT]: Trusted native callers supply opaque scope IDs and zeroizing credential bytes. Security.framework opens the macOS user default Keychain.
// [OUTPUT]: Provides scoped insert, read, delete, and metadata-only presence checks with stable error codes.
// [POS]: Owns a provider-only Keychain namespace. The native caller authorizes access and controls credential lifetime.
// [PROTOCOL]: Update this header on change, then check AGENTS.md

use zeroize::Zeroizing;

const MAX_SCOPE_COMPONENT_BYTES: usize = 64;
pub(crate) const MAX_SECRET_BYTES: usize = 4096;

pub(crate) struct ProviderCredentialScope {
    account: String,
}

impl ProviderCredentialScope {
    pub(crate) fn new(
        installation_id: &str,
        workspace_id: &str,
        provider_profile_id: &str,
        credential_ref: &str,
    ) -> Result<Self, ProviderKeychainError> {
        for component in [
            installation_id,
            workspace_id,
            provider_profile_id,
            credential_ref,
        ] {
            if !(1..=MAX_SCOPE_COMPONENT_BYTES).contains(&component.len())
                || !component.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
            {
                return Err(ProviderKeychainError::InvalidScope);
            }
        }

        // The separator is outside the component alphabet, so distinct tuples cannot alias.
        Ok(Self {
            account: format!(
                "v1.{installation_id}.{workspace_id}.{provider_profile_id}.{credential_ref}"
            ),
        })
    }
}

pub(crate) struct ProviderSecret(Zeroizing<Vec<u8>>);

impl ProviderSecret {
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Result<Self, ProviderKeychainError> {
        if !secret_is_valid(&bytes) {
            return Err(ProviderKeychainError::InvalidSecret);
        }
        Ok(Self(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn secret_is_valid(bytes: &[u8]) -> bool {
    (1..=MAX_SECRET_BYTES).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_and_secret_validation_reject_ambiguous_and_unsafe_values() {
        let first =
            ProviderCredentialScope::new("install", "workspace", "profile", "key-a").unwrap();
        let other = ProviderCredentialScope::new("install", "other", "profile", "key-a").unwrap();
        assert_ne!(first.account, other.account);
        assert!(matches!(
            ProviderCredentialScope::new("a.b", "workspace", "profile", "key-a"),
            Err(ProviderKeychainError::InvalidScope)
        ));
        let valid = ProviderSecret::new(Zeroizing::new(b"fixture-secret".to_vec())).unwrap();
        assert_eq!(valid.as_bytes().len(), 14);
        for invalid in [
            vec![],
            vec![b'a'; MAX_SECRET_BYTES + 1],
            b"fixture\r\nsecret".to_vec(),
        ] {
            assert!(matches!(
                ProviderSecret::new(Zeroizing::new(invalid)),
                Err(ProviderKeychainError::InvalidSecret)
            ));
        }
        assert_eq!(
            ProviderKeychainError::InvalidScope.code(),
            "provider_keychain_invalid_scope"
        );
    }

    #[test]
    fn links_the_platform_adapter_without_using_the_secret_store() {
        std::hint::black_box(
            insert
                as fn(
                    &ProviderCredentialScope,
                    &ProviderSecret,
                ) -> Result<(), ProviderKeychainError>,
        );
        std::hint::black_box(
            read as fn(&ProviderCredentialScope) -> Result<ProviderSecret, ProviderKeychainError>,
        );
        std::hint::black_box(
            delete as fn(&ProviderCredentialScope) -> Result<(), ProviderKeychainError>,
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderKeychainError {
    InvalidScope,
    InvalidSecret,
    #[cfg(not(target_os = "macos"))]
    UnsupportedPlatform,
    #[cfg(target_os = "macos")]
    DuplicateItem,
    #[cfg(target_os = "macos")]
    ItemNotFound,
    #[cfg(target_os = "macos")]
    InvalidItem,
    #[cfg(target_os = "macos")]
    Locked,
    #[cfg(target_os = "macos")]
    AccessDenied,
    #[cfg(target_os = "macos")]
    Unavailable,
}

impl ProviderKeychainError {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::InvalidScope => "provider_keychain_invalid_scope",
            Self::InvalidSecret => "provider_keychain_invalid_secret",
            #[cfg(not(target_os = "macos"))]
            Self::UnsupportedPlatform => "provider_keychain_unsupported_platform",
            #[cfg(target_os = "macos")]
            Self::DuplicateItem => "provider_keychain_duplicate_item",
            #[cfg(target_os = "macos")]
            Self::ItemNotFound => "provider_keychain_item_not_found",
            #[cfg(target_os = "macos")]
            Self::InvalidItem => "provider_keychain_invalid_item",
            #[cfg(target_os = "macos")]
            Self::Locked => "provider_keychain_locked",
            #[cfg(target_os = "macos")]
            Self::AccessDenied => "provider_keychain_access_denied",
            #[cfg(target_os = "macos")]
            Self::Unavailable => "provider_keychain_unavailable",
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use macos::{contains, delete, insert, read};

#[cfg(not(target_os = "macos"))]
pub(crate) fn insert(
    _scope: &ProviderCredentialScope,
    _secret: &ProviderSecret,
) -> Result<(), ProviderKeychainError> {
    Err(ProviderKeychainError::UnsupportedPlatform)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn read(
    _scope: &ProviderCredentialScope,
) -> Result<ProviderSecret, ProviderKeychainError> {
    Err(ProviderKeychainError::UnsupportedPlatform)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn contains(_scope: &ProviderCredentialScope) -> Result<(), ProviderKeychainError> {
    Err(ProviderKeychainError::UnsupportedPlatform)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn delete(_scope: &ProviderCredentialScope) -> Result<(), ProviderKeychainError> {
    Err(ProviderKeychainError::UnsupportedPlatform)
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{secret_is_valid, ProviderCredentialScope, ProviderKeychainError, ProviderSecret};
    use core_foundation_sys::base::{CFRelease, CFTypeRef, OSStatus};
    use security_framework_sys::base::{
        errSecAuthFailed as AUTH_FAILED, errSecDuplicateItem as DUPLICATE_ITEM,
        errSecItemNotFound as ITEM_NOT_FOUND, errSecSuccess as SUCCESS, SecKeychainAttributeList,
        SecKeychainItemRef, SecKeychainRef,
    };
    use security_framework_sys::keychain::{
        SecKeychainAddGenericPassword, SecKeychainCopyDomainDefault,
        SecKeychainFindGenericPassword, SecPreferencesDomain,
    };
    use security_framework_sys::keychain_item::{
        SecKeychainItemDelete, SecKeychainItemFreeContent,
    };
    use std::ffi::c_void;
    use std::{ptr, slice};
    use zeroize::{Zeroize, Zeroizing};

    const SERVICE: &[u8] = b"dev.drishtinet.desktop.ai-provider";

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

    pub(crate) fn insert(
        scope: &ProviderCredentialScope,
        secret: &ProviderSecret,
    ) -> Result<(), ProviderKeychainError> {
        let keychain = user_keychain()?;
        let keychain_ref = keychain.0.cast_mut().cast();
        require_access(keychain_ref, READABLE | WRITABLE)?;
        let bytes = secret.as_bytes();
        // This API uses the file-based Keychain and the creating application's default item ACL.
        check(unsafe {
            SecKeychainAddGenericPassword(
                keychain_ref,
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                scope.account.len() as u32,
                scope.account.as_ptr().cast(),
                bytes.len() as u32,
                bytes.as_ptr().cast(),
                ptr::null_mut(),
            )
        })
    }

    pub(crate) fn read(
        scope: &ProviderCredentialScope,
    ) -> Result<ProviderSecret, ProviderKeychainError> {
        let keychain = user_keychain()?;
        let item = find_item(&keychain, scope, READABLE)?;
        let mut password = PasswordBuffer {
            data: ptr::null_mut(),
            length: 0,
        };
        check(unsafe {
            SecKeychainItemCopyContent(
                item.0.cast_mut().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut password.length,
                &mut password.data,
            )
        })?;
        if password.data.is_null()
            || !(1..=super::MAX_SECRET_BYTES).contains(&(password.length as usize))
        {
            return Err(ProviderKeychainError::InvalidItem);
        }
        let bytes =
            unsafe { slice::from_raw_parts(password.data.cast(), password.length as usize) };
        if !secret_is_valid(bytes) {
            return Err(ProviderKeychainError::InvalidItem);
        }
        Ok(ProviderSecret(Zeroizing::new(bytes.to_vec())))
    }

    pub(crate) fn delete(scope: &ProviderCredentialScope) -> Result<(), ProviderKeychainError> {
        let keychain = user_keychain()?;
        let item = find_item(&keychain, scope, READABLE | WRITABLE)?;
        check(unsafe { SecKeychainItemDelete(item.0.cast_mut().cast()) })
    }

    pub(crate) fn contains(scope: &ProviderCredentialScope) -> Result<(), ProviderKeychainError> {
        let keychain = user_keychain()?;
        find_item(&keychain, scope, READABLE).map(drop)
    }

    fn user_keychain() -> Result<CfObject, ProviderKeychainError> {
        let mut keychain = ptr::null_mut();
        check(unsafe { SecKeychainCopyDomainDefault(SecPreferencesDomain::User, &mut keychain) })?;
        CfObject::new(keychain.cast(), ProviderKeychainError::Unavailable)
    }

    fn find_item(
        keychain: &CfObject,
        scope: &ProviderCredentialScope,
        permissions: u32,
    ) -> Result<CfObject, ProviderKeychainError> {
        let keychain_ref = keychain.0.cast_mut().cast();
        require_access(keychain_ref, permissions)?;
        let mut item = ptr::null_mut();
        let status = unsafe {
            SecKeychainFindGenericPassword(
                keychain.0,
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                scope.account.len() as u32,
                scope.account.as_ptr().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            )
        };
        if status == ITEM_NOT_FOUND {
            require_access(keychain_ref, permissions)?;
        }
        check(status)?;
        CfObject::new(item.cast(), ProviderKeychainError::InvalidItem)
    }

    fn require_access(
        keychain: SecKeychainRef,
        permissions: u32,
    ) -> Result<(), ProviderKeychainError> {
        let mut status = 0;
        check(unsafe { SecKeychainGetStatus(keychain, &mut status) })?;
        if status & UNLOCKED == 0 {
            return Err(ProviderKeychainError::Locked);
        }
        if status & permissions != permissions {
            return Err(ProviderKeychainError::AccessDenied);
        }
        Ok(())
    }

    fn check(status: OSStatus) -> Result<(), ProviderKeychainError> {
        match status {
            SUCCESS => Ok(()),
            DUPLICATE_ITEM => Err(ProviderKeychainError::DuplicateItem),
            ITEM_NOT_FOUND => Err(ProviderKeychainError::ItemNotFound),
            AUTH_FAILED
            | USER_CANCELED
            | WRITE_DENIED
            | READ_ONLY
            | INTERACTION_NOT_ALLOWED
            | INTERACTION_REQUIRED => Err(ProviderKeychainError::AccessDenied),
            DECODE_FAILED => Err(ProviderKeychainError::InvalidItem),
            _ => Err(ProviderKeychainError::Unavailable),
        }
    }

    struct CfObject(CFTypeRef);

    impl CfObject {
        fn new(
            object: CFTypeRef,
            error: ProviderKeychainError,
        ) -> Result<Self, ProviderKeychainError> {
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
