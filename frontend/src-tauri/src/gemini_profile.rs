//! [INPUT]: The locked native broker supplies the canonical application-data directory, workspace scope digest, and opaque credential references.
//! [OUTPUT]: Reads and atomically commits staged, active and retired Gemini credential references.
//! [POS]: Stores Gemini profile metadata outside the workspace. The broker owns Keychain access and serialization.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, CString},
    fmt,
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Component, Path},
};

use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};

const PROFILES_DIR: &CStr = c"provider-profiles";
#[cfg(test)]
const PROFILE_NAME: &CStr = c"gemini.json";
const PROFILE_VERSION: u8 = 1;
const MAX_RETIRED_REFS: usize = 16;
const MAX_RECORD_BYTES: usize = 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GeminiProfile {
    version: u8,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    active_ref: Option<String>,
    revision: u64,
    retired_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_ref: Option<String>,
}

impl GeminiProfile {
    fn disconnected() -> Self {
        Self {
            version: PROFILE_VERSION,
            active_ref: None,
            revision: 0,
            retired_refs: Vec::new(),
            staged_ref: None,
        }
    }

    pub(crate) fn active_ref(&self) -> Option<&str> {
        self.active_ref.as_deref()
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn retired_refs(&self) -> &[String] {
        &self.retired_refs
    }

    pub(crate) fn cleanup_pending(&self) -> bool {
        self.staged_ref.is_some() || !self.retired_refs.is_empty()
    }

    fn validate(&self) -> Result<(), GeminiProfileError> {
        if self.version != PROFILE_VERSION
            || !self.has_retirement_capacity(0)
            || self.active_ref().is_some_and(|reference| {
                !is_lower_hex(reference, 32) || matches!(self.revision, 0 | u64::MAX)
            })
            || self.staged_ref.as_ref().is_some_and(|reference| {
                self.active_ref() == Some(reference.as_str())
                    || !is_lower_hex(reference, 32)
                    || self.retired_refs.contains(reference)
            })
        {
            return Err(GeminiProfileError::InvalidRecord);
        }
        for (index, reference) in self.retired_refs.iter().enumerate() {
            if !is_lower_hex(reference, 32)
                || self.active_ref() == Some(reference.as_str())
                || self.retired_refs[..index].contains(reference)
            {
                return Err(GeminiProfileError::InvalidRecord);
            }
        }
        Ok(())
    }

    fn has_retirement_capacity(&self, additional: usize) -> bool {
        self.retired_refs.len()
            + usize::from(self.active_ref.is_some())
            + usize::from(self.staged_ref.is_some())
            + additional
            <= MAX_RETIRED_REFS
    }

    fn apply(&mut self, change: GeminiProfileChange<'_>) -> Result<bool, GeminiProfileError> {
        match change {
            GeminiProfileChange::Stage(reference) => {
                if !is_lower_hex(reference, 32)
                    || self.active_ref() == Some(reference)
                    || self.staged_ref.is_some()
                    || self.retired_refs.iter().any(|retired| retired == reference)
                {
                    return Err(GeminiProfileError::InvalidReference);
                }
                if !self.has_retirement_capacity(1) {
                    return Err(GeminiProfileError::RetiredLimit);
                }
                self.next_revision()?;
                self.staged_ref = Some(reference.to_owned());
            }
            GeminiProfileChange::Activate(reference) => {
                if self.staged_ref.as_deref() != Some(reference) {
                    return Err(GeminiProfileError::InvalidReference);
                }
                self.revision = self.next_revision()?;
                self.retired_refs.extend(self.active_ref.take());
                self.active_ref = self.staged_ref.take();
            }
            GeminiProfileChange::Disconnect => {
                let recovered = self.retire_staged();
                let Some(previous) = self.active_ref.take() else {
                    return Ok(recovered);
                };
                self.revision += 1;
                self.retired_refs.push(previous);
            }
            GeminiProfileChange::Recover => return Ok(self.retire_staged()),
            GeminiProfileChange::RemoveRetired(deleted) => {
                if deleted.len() > MAX_RETIRED_REFS
                    || deleted.iter().any(|reference| !is_lower_hex(reference, 32))
                {
                    return Err(GeminiProfileError::InvalidReference);
                }
                let count = self.retired_refs.len();
                self.retired_refs
                    .retain(|reference| !deleted.contains(reference));
                return Ok(self.retired_refs.len() != count);
            }
        }
        Ok(true)
    }

    fn next_revision(&self) -> Result<u64, GeminiProfileError> {
        // Reserve the final revision for disconnecting the last active reference.
        self.revision
            .checked_add(1)
            .filter(|revision| *revision < u64::MAX)
            .ok_or(GeminiProfileError::RevisionExhausted)
    }

    fn retire_staged(&mut self) -> bool {
        let Some(reference) = self.staged_ref.take() else {
            return false;
        };
        self.retired_refs.push(reference);
        true
    }
}

pub(crate) enum GeminiProfileChange<'a> {
    /// Reserve a fresh reference durably before creating its Keychain item.
    Stage(&'a str),
    /// Activate only after creating the matching staged Keychain item.
    Activate(&'a str),
    Disconnect,
    /// Confirm the current record is durable and retire any interrupted candidate.
    Recover,
    /// The caller confirms these retired items are deleted or already absent.
    RemoveRetired(&'a [String]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GeminiProfileError {
    InvalidScope,
    InvalidRecord,
    InvalidReference,
    RetiredLimit,
    RevisionExhausted,
    SaveFailed,
    DurabilityUncertain,
}

impl fmt::Display for GeminiProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidScope => "Invalid Gemini profile scope",
            Self::InvalidRecord => "Could not read a valid Gemini profile",
            Self::InvalidReference => "Invalid Gemini credential reference",
            Self::RetiredLimit => "Gemini credential cleanup queue is full",
            Self::RevisionExhausted => "Gemini credential revision is exhausted",
            Self::SaveFailed => "Could not save the Gemini profile",
            Self::DurabilityUncertain => {
                "Gemini profile was published but its durability is uncertain"
            }
        })
    }
}

impl std::error::Error for GeminiProfileError {}

/// The caller holds the profile broker lock for the read.
pub(crate) fn read_profile(
    data_root: &Path,
    scope_digest: &str,
    file: &CStr,
) -> Result<GeminiProfile, GeminiProfileError> {
    let scope = scope_name(scope_digest)?;
    let root = open_data_root(data_root).map_err(|_| GeminiProfileError::InvalidRecord)?;
    let directory =
        open_scope(&root, &scope, false).map_err(|_| GeminiProfileError::InvalidRecord)?;
    match directory {
        Some(directory) => read_current(&directory, file),
        None => Ok(GeminiProfile::disconnected()),
    }
}

/// The caller holds the profile broker lock across Keychain work and commit.
/// After DurabilityUncertain, a read can see the new record before it is durable.
/// Commit Recover before deleting any affected Keychain items.
pub(crate) fn commit_profile(
    data_root: &Path,
    scope_digest: &str,
    file: &CStr,
    change: GeminiProfileChange<'_>,
) -> Result<GeminiProfile, GeminiProfileError> {
    let scope = scope_name(scope_digest)?;
    let root = open_data_root(data_root).map_err(|_| GeminiProfileError::InvalidRecord)?;
    let directory = open_scope(&root, &scope, true)
        .map_err(|_| GeminiProfileError::SaveFailed)?
        .ok_or(GeminiProfileError::SaveFailed)?;
    let mut profile = read_current(&directory, file)?;
    if profile.apply(change)? {
        publish_profile(&directory, file, &profile)?;
    }
    directory
        .sync_all()
        .map_err(|_| GeminiProfileError::DurabilityUncertain)?;
    Ok(profile)
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn scope_name(scope_digest: &str) -> Result<CString, GeminiProfileError> {
    if !is_lower_hex(scope_digest, 64) {
        return Err(GeminiProfileError::InvalidScope);
    }
    CString::new(scope_digest).map_err(|_| GeminiProfileError::InvalidScope)
}

fn open_data_root(data_root: &Path) -> io::Result<File> {
    let mut components = data_root.components();
    if components.next() != Some(Component::RootDir) || data_root == Path::new("/") {
        return Err(io::Error::other(
            "Invalid Gemini application-data directory",
        ));
    }
    let mut directory = File::open("/")?;
    for component in components {
        let Component::Normal(part) = component else {
            return Err(io::Error::other(
                "Invalid Gemini application-data directory",
            ));
        };
        let name = CString::new(part.as_bytes())?;
        directory = open_at(&directory, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }
    let metadata = directory.metadata()?;
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7022 != 0 {
        return Err(io::Error::other(
            "Untrusted Gemini application-data directory",
        ));
    }
    Ok(directory)
}

fn open_scope(root: &File, scope: &CStr, create: bool) -> io::Result<Option<File>> {
    let Some(profiles) = open_private_directory(root, PROFILES_DIR, create)? else {
        return Ok(None);
    };
    open_private_directory(&profiles, scope, create)
}

pub(super) fn ensure_profile_directory(data_root: &Path, scope_digest: &str) -> io::Result<File> {
    let scope = scope_name(scope_digest).map_err(io::Error::other)?;
    let root = open_data_root(data_root)?;
    open_scope(&root, &scope, true)?.ok_or_else(|| io::Error::other("Missing profile directory"))
}

fn open_private_directory(parent: &File, name: &CStr, create: bool) -> io::Result<Option<File>> {
    if create {
        // SAFETY: The live directory descriptor and NUL-terminated relative name are valid.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }
    let directory = match open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY) {
        Ok(directory) => directory,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = directory.metadata()?;
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other("Untrusted Gemini profile directory"));
    }
    if create {
        parent.sync_all()?;
    }
    Ok(Some(directory))
}

fn read_current(directory: &File, file: &CStr) -> Result<GeminiProfile, GeminiProfileError> {
    let Some(record) = read_private_record(directory, file, MAX_RECORD_BYTES)
        .map_err(|_| GeminiProfileError::InvalidRecord)?
    else {
        return Ok(GeminiProfile::disconnected());
    };

    struct ProfileObject;
    impl<'de> Visitor<'de> for ProfileObject {
        type Value = GeminiProfile;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a Gemini profile object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            GeminiProfile::deserialize(MapAccessDeserializer::new(map))
        }
    }

    let mut deserializer = serde_json::Deserializer::from_slice(&record);
    let profile = deserializer
        .deserialize_map(ProfileObject)
        .map_err(|_| GeminiProfileError::InvalidRecord)?;
    deserializer
        .end()
        .map_err(|_| GeminiProfileError::InvalidRecord)?;
    profile.validate()?;
    Ok(profile)
}

pub(super) fn read_private_record(
    directory: &File,
    name: &CStr,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    let file = match open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::other("Untrusted private record"));
    }
    let mut record = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut record)?;
    if record.len() > limit {
        return Err(io::Error::other("Private record exceeds its size limit"));
    }
    Ok(Some(record))
}

fn open_at(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: The live directory descriptor and NUL-terminated relative name are valid.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful openat transfers ownership of a new descriptor.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn publish_profile(
    directory: &File,
    file: &CStr,
    profile: &GeminiProfile,
) -> Result<(), GeminiProfileError> {
    let record = serde_json::to_vec(profile).map_err(|_| GeminiProfileError::SaveFailed)?;
    if record.len() > MAX_RECORD_BYTES {
        return Err(GeminiProfileError::InvalidRecord);
    }
    publish_private_record(directory, file, &record).map_err(|_| GeminiProfileError::SaveFailed)
}

/// The caller synchronizes the directory after publication.
pub(super) fn publish_private_record(
    directory: &File,
    name: &CStr,
    record: &[u8],
) -> io::Result<()> {
    let mut temporary = TemporaryRecord::create(directory)?;
    temporary.file.write_all(record)?;
    temporary.file.sync_all()?;
    temporary.publish(name)
}

struct TemporaryRecord<'a> {
    directory: &'a File,
    name: CString,
    file: File,
    published: bool,
}

impl<'a> TemporaryRecord<'a> {
    fn create(directory: &'a File) -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("Temporary profile randomness is unavailable"))?;
        let name = CString::new(format!(".gemini-{:032x}.tmp", u128::from_ne_bytes(random)))?;
        let file = open_at(
            directory,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        let temporary = Self {
            directory,
            name,
            file,
            published: false,
        };
        temporary
            .file
            .set_permissions(Permissions::from_mode(0o600))?;
        Ok(temporary)
    }

    fn publish(&mut self, destination: &CStr) -> io::Result<()> {
        let directory = self.directory.as_raw_fd();
        // SAFETY: Both NUL-terminated names are relative to the live directory descriptor.
        if unsafe {
            libc::renameat(
                directory,
                self.name.as_ptr(),
                directory,
                destination.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.published = true;
        Ok(())
    }
}

impl Drop for TemporaryRecord<'_> {
    fn drop(&mut self) {
        if !self.published {
            // SAFETY: The unpublished name is relative to the live directory descriptor.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::{symlink, DirBuilderExt},
        path::PathBuf,
    };

    const SCOPE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_SCOPE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const FIRST: &str = "11111111111111111111111111111111";
    const SECOND: &str = "22222222222222222222222222222222";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let root = std::env::temp_dir()
                .join(format!("dn-gemini-{:032x}", u128::from_ne_bytes(random)));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root.canonicalize().unwrap())
        }

        fn read(&self) -> Result<GeminiProfile, GeminiProfileError> {
            read_profile(&self.0, SCOPE, PROFILE_NAME)
        }

        fn commit(
            &self,
            change: GeminiProfileChange<'_>,
        ) -> Result<GeminiProfile, GeminiProfileError> {
            commit_profile(&self.0, SCOPE, PROFILE_NAME, change)
        }

        fn install(&self, reference: &str) -> GeminiProfile {
            self.commit(GeminiProfileChange::Stage(reference)).unwrap();
            self.commit(GeminiProfileChange::Activate(reference))
                .unwrap()
        }

        fn record(&self) -> PathBuf {
            self.0
                .join("provider-profiles")
                .join(SCOPE)
                .join("gemini.json")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn missing_state_is_disconnected_and_scope_isolated() {
        let fixture = Fixture::new();
        assert_eq!(fixture.read(), Ok(GeminiProfile::disconnected()));
        assert!(!fixture.0.join("provider-profiles").exists());
        fixture.install(FIRST);
        assert_eq!(
            read_profile(&fixture.0, OTHER_SCOPE, PROFILE_NAME),
            Ok(GeminiProfile::disconnected())
        );
        assert_eq!(
            read_profile(&fixture.0, &SCOPE.to_ascii_uppercase(), PROFILE_NAME),
            Err(GeminiProfileError::InvalidScope)
        );
        fs::remove_file(fixture.record()).unwrap();
        assert_eq!(fixture.read(), Ok(GeminiProfile::disconnected()));
    }

    #[test]
    fn disconnecting_openai_does_not_retire_the_gemini_reference() {
        use crate::byok_provider::ProviderKind;

        let fixture = Fixture::new();
        fixture.install(FIRST);
        let openai_file = ProviderKind::OpenAi.profile_file();
        let openai = |change| commit_profile(&fixture.0, SCOPE, openai_file, change).unwrap();
        openai(GeminiProfileChange::Stage(SECOND));
        openai(GeminiProfileChange::Activate(SECOND));
        assert_eq!(
            openai(GeminiProfileChange::Disconnect).retired_refs(),
            [SECOND]
        );
        assert_eq!(fixture.read().unwrap().active_ref(), Some(FIRST));
        assert!(fixture.read().unwrap().retired_refs().is_empty());
    }

    #[test]
    fn malformed_state_fails_closed_even_on_disconnect() {
        let fixture = Fixture::new();
        fixture.install(FIRST);
        for invalid in [
            r#"{"version":1,"revision":2,"retired_refs":[]}"#,
            r#"{"version":2,"active_ref":null,"revision":2,"retired_refs":[]}"#,
            r#"{"version":1,"active_ref":null,"revision":1,"revision":2,"retired_refs":[]}"#,
            r#"{"version":1,"active_ref":null,"revision":2,"retired_refs":[],"enabled":true}"#,
            r#"{"version":1,"active_ref":"not-a-reference","revision":2,"retired_refs":[]}"#,
            r#"{"version":1,"active_ref":null,"revision":2,"retired_refs":[]}{}"#,
            r#"[1,null,2,[]]"#,
        ] {
            fs::write(fixture.record(), invalid).unwrap();
            assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
            assert_eq!(
                fixture.commit(GeminiProfileChange::Disconnect),
                Err(GeminiProfileError::InvalidRecord)
            );
        }
        let duplicate = format!(
            r#"{{"version":1,"active_ref":null,"revision":2,"retired_refs":["{FIRST}","{FIRST}"]}}"#
        );
        fs::write(fixture.record(), duplicate).unwrap();
        assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
        fs::write(fixture.record(), vec![b' '; MAX_RECORD_BYTES + 1]).unwrap();
        assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
    }

    #[test]
    fn unsafe_permissions_links_and_symlinked_scope_fail_closed() {
        let fixture = Fixture::new();
        fixture.install(FIRST);
        let record = fixture.record();
        fs::set_permissions(&record, Permissions::from_mode(0o640)).unwrap();
        assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
        fs::set_permissions(&record, Permissions::from_mode(0o600)).unwrap();
        let other = record.with_file_name("other");
        fs::hard_link(&record, &other).unwrap();
        assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
        fs::remove_file(&other).unwrap();
        fs::rename(&record, &other).unwrap();
        symlink(&other, &record).unwrap();
        assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
        fs::remove_file(&record).unwrap();
        fs::rename(&other, &record).unwrap();
        let scope = record.parent().unwrap();
        let moved = scope.with_file_name("moved");
        fs::rename(scope, &moved).unwrap();
        symlink(&moved, scope).unwrap();
        assert_eq!(fixture.read(), Err(GeminiProfileError::InvalidRecord));
    }

    #[test]
    fn replacement_removal_and_cleanup_preserve_revision_rules() {
        let fixture = Fixture::new();
        let first = fixture.install(FIRST);
        assert_eq!(first.active_ref(), Some(FIRST));
        assert_eq!(first.revision(), 1);
        fixture.install(SECOND);
        let rotated = fixture.read().unwrap();
        assert_eq!(rotated.active_ref(), Some(SECOND));
        assert_eq!(rotated.revision(), 2);
        assert_eq!(rotated.retired_refs(), &[FIRST.to_owned()]);
        assert_eq!(
            fixture.commit(GeminiProfileChange::Stage(FIRST)),
            Err(GeminiProfileError::InvalidReference)
        );

        fixture.commit(GeminiProfileChange::Disconnect).unwrap();
        let disconnected = fixture.read().unwrap();
        assert_eq!(disconnected.active_ref(), None);
        assert_eq!(disconnected.revision(), 3);
        assert_eq!(
            disconnected.retired_refs(),
            &[FIRST.to_owned(), SECOND.to_owned()]
        );
        assert_eq!(
            fixture.commit(GeminiProfileChange::Disconnect),
            Ok(disconnected)
        );
        fixture
            .commit(GeminiProfileChange::RemoveRetired(&[FIRST.to_owned()]))
            .unwrap();
        let cleaned = fixture.read().unwrap();
        assert_eq!(cleaned.active_ref(), None);
        assert_eq!(cleaned.revision(), 3);
        assert_eq!(cleaned.retired_refs(), &[SECOND.to_owned()]);
    }

    #[test]
    fn a_full_cleanup_queue_leaves_room_to_disconnect() {
        let fixture = Fixture::new();
        fixture.install(FIRST);
        for number in 0..MAX_RETIRED_REFS - 1 {
            let orphan = format!("{number:032x}");
            fixture.commit(GeminiProfileChange::Stage(&orphan)).unwrap();
            fixture.commit(GeminiProfileChange::Recover).unwrap();
        }
        assert_eq!(
            fixture.commit(GeminiProfileChange::Stage(SECOND)),
            Err(GeminiProfileError::RetiredLimit)
        );
        let current = fixture.read().unwrap();
        assert_eq!(current.active_ref(), Some(FIRST));
        assert_eq!(current.revision(), 1);
        let disconnected = fixture.commit(GeminiProfileChange::Disconnect).unwrap();
        assert_eq!(disconnected.retired_refs().len(), MAX_RETIRED_REFS);
        assert_eq!(
            disconnected.retired_refs().last().map(String::as_str),
            Some(FIRST)
        );
    }

    #[test]
    fn interrupted_key_creation_recovers_the_candidate_without_reactivating_it() {
        let fixture = Fixture::new();
        fixture.install(FIRST);
        fixture.commit(GeminiProfileChange::Stage(SECOND)).unwrap();

        let staged = fixture.read().unwrap();
        assert_eq!(staged.active_ref(), Some(FIRST));
        assert_eq!(staged.revision(), 1);
        assert!(staged.cleanup_pending());
        assert!(staged.retired_refs().is_empty());
        assert_eq!(
            fixture.commit(GeminiProfileChange::Activate(FIRST)),
            Err(GeminiProfileError::InvalidReference)
        );

        let recovered = fixture.commit(GeminiProfileChange::Recover).unwrap();
        assert_eq!(recovered.active_ref(), Some(FIRST));
        assert_eq!(recovered.revision(), 1);
        assert_eq!(recovered.retired_refs(), &[SECOND.to_owned()]);
        assert_eq!(
            fixture.commit(GeminiProfileChange::Activate(SECOND)),
            Err(GeminiProfileError::InvalidReference)
        );
        assert_eq!(fixture.commit(GeminiProfileChange::Recover), Ok(recovered));
    }

    #[test]
    fn failed_atomic_publication_preserves_destination_and_unlinks_temporary_file() {
        let fixture = Fixture::new();
        let destination = fixture.0.join("gemini.json");
        fs::create_dir(&destination).unwrap();
        let marker = destination.join("kept");
        fs::write(&marker, b"fixture").unwrap();
        let directory = open_data_root(&fixture.0).unwrap();
        assert_eq!(
            publish_profile(&directory, PROFILE_NAME, &GeminiProfile::disconnected()),
            Err(GeminiProfileError::SaveFailed)
        );
        assert_eq!(fs::read(&marker).unwrap().as_slice(), b"fixture");
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
}
