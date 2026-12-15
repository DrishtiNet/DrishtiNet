// [INPUT]: Security.framework and Core Foundation access the current user's macOS Keychain. getrandom supplies OS randomness and zeroize clears key buffers.
// [OUTPUT]: Provides export and recovery lookups for an opaque 32-byte backup key and stable error codes.
// [POS]: Owns the native backup key. The caller authorizes the operation and uses the key within Rust.
// [PROTOCOL]: Update this header on change, then check AGENTS.md

use zeroize::Zeroizing;

const KEY_LENGTH: usize = 32;

pub(crate) struct BackupKey(Box<Zeroizing<[u8; KEY_LENGTH]>>);

impl BackupKey {
    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BackupKeyError {
    #[cfg(not(target_os = "macos"))]
    UnsupportedPlatform,
    #[cfg(target_os = "macos")]
    ItemNotFound,
    #[cfg(target_os = "macos")]
    Locked,
    #[cfg(target_os = "macos")]
    AccessDenied,
    #[cfg(target_os = "macos")]
    InvalidItem,
    #[cfg(target_os = "macos")]
    Unavailable,
    #[cfg(target_os = "macos")]
    RandomnessUnavailable,
}

impl BackupKeyError {
    pub(crate) fn code(self) -> &'static str {
        match self {
            #[cfg(not(target_os = "macos"))]
            Self::UnsupportedPlatform => "backup_key_unsupported_platform",
            #[cfg(target_os = "macos")]
            Self::ItemNotFound => "backup_key_not_found",
            #[cfg(target_os = "macos")]
            Self::Locked => "backup_keychain_locked",
            #[cfg(target_os = "macos")]
            Self::AccessDenied => "backup_keychain_access_denied",
            #[cfg(target_os = "macos")]
            Self::InvalidItem => "backup_key_invalid_item",
            #[cfg(target_os = "macos")]
            Self::Unavailable => "backup_keychain_unavailable",
            #[cfg(target_os = "macos")]
            Self::RandomnessUnavailable => "backup_key_randomness_unavailable",
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use macos::{key_for_export, key_for_recovery};

#[cfg(not(target_os = "macos"))]
pub(crate) fn key_for_export() -> Result<BackupKey, BackupKeyError> {
    Err(BackupKeyError::UnsupportedPlatform)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn key_for_recovery() -> Result<BackupKey, BackupKeyError> {
    Err(BackupKeyError::UnsupportedPlatform)
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{BackupKey, BackupKeyError, KEY_LENGTH};
    use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetValueAtIndex, CFArrayRef};
    use core_foundation_sys::base::{kCFAllocatorNull, CFRelease, CFTypeRef, OSStatus};
    use core_foundation_sys::data::CFDataCreateWithBytesNoCopy;
    use core_foundation_sys::dictionary::{
        kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFDictionaryCreate,
    };
    use core_foundation_sys::string::{kCFStringEncodingUTF8, CFStringCreateWithCString};
    use security_framework_sys::base::{
        errSecAuthFailed as AUTH_FAILED, errSecDuplicateItem, errSecItemNotFound,
        errSecSuccess as SUCCESS, SecKeychainAttributeList, SecKeychainItemRef, SecKeychainRef,
    };
    use security_framework_sys::item::{
        kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecUseKeychain,
        kSecValueData,
    };
    use security_framework_sys::keychain::{
        SecKeychainCopyDomainDefault, SecKeychainFindGenericPassword, SecPreferencesDomain,
    };
    use security_framework_sys::keychain_item::{SecItemAdd, SecKeychainItemFreeContent};
    use std::ffi::{c_void, CStr};
    use std::{ptr, slice};
    use zeroize::{Zeroize, Zeroizing};

    const SERVICE: &CStr = c"dev.drishtinet.desktop.backup";
    const ACCOUNT: &CStr = c"backup-key";

    // Security.framework constants and functions absent from security-framework-sys.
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
        fn SecKeychainCopyDomainSearchList(
            domain: SecPreferencesDomain,
            list: *mut CFArrayRef,
        ) -> OSStatus;
        fn SecKeychainGetStatus(keychain: SecKeychainRef, status: *mut u32) -> OSStatus;
        fn SecKeychainItemCopyContent(
            item: SecKeychainItemRef,
            item_class: *mut u32,
            attributes: *mut SecKeychainAttributeList,
            length: *mut u32,
            data: *mut *mut c_void,
        ) -> OSStatus;
    }

    pub(crate) fn key_for_export() -> Result<BackupKey, BackupKeyError> {
        let keychain = user_keychain()?;
        match find_key(&keychain) {
            Err(BackupKeyError::ItemNotFound) => create_key(&keychain),
            result => result,
        }
    }

    pub(crate) fn key_for_recovery() -> Result<BackupKey, BackupKeyError> {
        find_key(&user_keychain()?)
    }

    fn user_keychain() -> Result<CfObject, BackupKeyError> {
        let mut keychain = ptr::null_mut();
        check(unsafe { SecKeychainCopyDomainDefault(SecPreferencesDomain::User, &mut keychain) })?;
        CfObject::new(keychain.cast())
    }

    fn require_access(keychain: SecKeychainRef, permissions: u32) -> Result<(), BackupKeyError> {
        let mut status = 0;
        check(unsafe { SecKeychainGetStatus(keychain, &mut status) })?;
        if status & UNLOCKED == 0 {
            return Err(BackupKeyError::Locked);
        }
        if status & permissions != permissions {
            return Err(BackupKeyError::AccessDenied);
        }
        Ok(())
    }

    fn find_key(default: &CfObject) -> Result<BackupKey, BackupKeyError> {
        let default_ref = default.0.cast_mut().cast();
        match read_key(default_ref) {
            Err(BackupKeyError::ItemNotFound) => (),
            result => return result,
        }
        let mut list = ptr::null();
        check(unsafe { SecKeychainCopyDomainSearchList(SecPreferencesDomain::User, &mut list) })?;
        let list = CfObject::new(list.cast())?;
        let list_ref = list.0.cast();
        for index in 0..unsafe { CFArrayGetCount(list_ref) } {
            let candidate: SecKeychainRef = unsafe { CFArrayGetValueAtIndex(list_ref, index) }
                .cast_mut()
                .cast();
            if candidate == default_ref {
                continue;
            }
            match read_key(candidate) {
                Err(BackupKeyError::ItemNotFound) => (),
                result => return result,
            }
        }
        Err(BackupKeyError::ItemNotFound)
    }

    fn read_key(keychain: SecKeychainRef) -> Result<BackupKey, BackupKeyError> {
        require_access(keychain, READABLE)?;
        let mut item = ptr::null_mut();
        // Look up the record first so a failure retrieving its contents cannot trigger creation.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                keychain.cast(),
                SERVICE.to_bytes().len() as u32,
                SERVICE.as_ptr(),
                ACCOUNT.to_bytes().len() as u32,
                ACCOUNT.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            )
        };
        if status == errSecItemNotFound {
            require_access(keychain, READABLE)?;
            return Err(BackupKeyError::ItemNotFound);
        }
        check(status)?;
        let item = CfObject::new(item.cast()).map_err(|_| BackupKeyError::InvalidItem)?;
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
        if password.data.is_null() || password.length as usize != KEY_LENGTH {
            return Err(BackupKeyError::InvalidItem);
        }
        let mut key = BackupKey(Box::new(Zeroizing::new([0; KEY_LENGTH])));
        key.0
            .copy_from_slice(unsafe { slice::from_raw_parts(password.data.cast(), KEY_LENGTH) });
        Ok(key)
    }

    fn create_key(keychain: &CfObject) -> Result<BackupKey, BackupKeyError> {
        let keychain_ref = keychain.0.cast_mut().cast();
        require_access(keychain_ref, READABLE | WRITABLE)?;
        let mut key = BackupKey(Box::new(Zeroizing::new([0; KEY_LENGTH])));
        getrandom::fill(&mut key.0[..]).map_err(|_| BackupKeyError::RandomnessUnavailable)?;
        match add_key(keychain, &key)? {
            true => Ok(key),
            false => {
                drop(key);
                read_key(keychain_ref)
            }
        }
    }

    fn add_key(keychain: &CfObject, key: &BackupKey) -> Result<bool, BackupKeyError> {
        let service = cf_string(SERVICE)?;
        let account = cf_string(ACCOUNT)?;
        // The dictionary and CFData drop before the borrowed key buffer leaves scope.
        let data = CfObject::new(unsafe {
            CFDataCreateWithBytesNoCopy(
                ptr::null(),
                key.as_bytes().as_ptr(),
                KEY_LENGTH as isize,
                kCFAllocatorNull,
            )
            .cast()
        })?;
        let mut keys: [CFTypeRef; 5] = unsafe {
            [
                kSecClass.cast(),
                kSecAttrService.cast(),
                kSecAttrAccount.cast(),
                kSecUseKeychain.cast(),
                kSecValueData.cast(),
            ]
        };
        let mut values = [
            unsafe { kSecClassGenericPassword.cast() },
            service.0,
            account.0,
            keychain.0,
            data.0,
        ];
        let query = CfObject::new(unsafe {
            CFDictionaryCreate(
                ptr::null(),
                keys.as_mut_ptr(),
                values.as_mut_ptr(),
                keys.len() as isize,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
            .cast()
        })?;
        let status = unsafe { SecItemAdd(query.0.cast(), ptr::null_mut()) };
        if status == errSecDuplicateItem {
            return Ok(false);
        }
        check(status)?;
        Ok(true)
    }

    fn check(status: OSStatus) -> Result<(), BackupKeyError> {
        match status {
            SUCCESS => Ok(()),
            AUTH_FAILED
            | USER_CANCELED
            | WRITE_DENIED
            | READ_ONLY
            | INTERACTION_NOT_ALLOWED
            | INTERACTION_REQUIRED => Err(BackupKeyError::AccessDenied),
            DECODE_FAILED => Err(BackupKeyError::InvalidItem),
            _ => Err(BackupKeyError::Unavailable),
        }
    }

    fn cf_string(value: &CStr) -> Result<CfObject, BackupKeyError> {
        CfObject::new(unsafe {
            CFStringCreateWithCString(ptr::null(), value.as_ptr(), kCFStringEncodingUTF8).cast()
        })
    }

    struct CfObject(CFTypeRef);

    impl CfObject {
        fn new(object: CFTypeRef) -> Result<Self, BackupKeyError> {
            if object.is_null() {
                return Err(BackupKeyError::Unavailable);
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
