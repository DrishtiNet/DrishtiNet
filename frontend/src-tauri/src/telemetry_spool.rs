//! [INPUT]: Uses the broker's native data root, batch bytes, and validated commit acknowledgements. Capture uses the workspace held by the supervisor and the verified installation UUID.
//! [OUTPUT]: Provides bounded durable enqueue, ordered replay, acknowledged removal, and read-only capture for a stopped workspace.
//! [POS]: Owns the broker's private telemetry files between native sampling and engine commit.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, CString},
    fmt,
    fs::{File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use std::{os::unix::ffi::OsStrExt, path::Component};

const MAX_RECORDS: usize = 256;
const MAX_RECORD_BYTES: usize = 8 * 1024;
const MAX_SPOOL_BYTES: usize = 2 * 1024 * 1024;
const MAX_SESSION_ID_BYTES: usize = 64;
const UNPUBLISHED_RECORD: &CStr = c".unpublished";

static OPERATIONS: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub(crate) enum SpoolError {
    Full,
    InvalidSessionId,
    InvalidPayloadSize,
    ConflictingRecord,
    InvalidAcknowledgement,
    Io(io::Error),
}

impl fmt::Display for SpoolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => formatter.write_str("Telemetry spool is full"),
            Self::InvalidSessionId => formatter.write_str("Invalid telemetry session ID"),
            Self::InvalidPayloadSize => formatter.write_str("Invalid telemetry batch size"),
            Self::ConflictingRecord => {
                formatter.write_str("Telemetry record already has different bytes")
            }
            Self::InvalidAcknowledgement => {
                formatter.write_str("Telemetry ACK does not match a pending record")
            }
            Self::Io(error) => write!(formatter, "Telemetry spool storage error: {error}"),
        }
    }
}

impl std::error::Error for SpoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SpoolError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug)]
pub(crate) struct SpoolRecord {
    pub(crate) session_id: String,
    pub(crate) seq: u64,
    pub(crate) payload: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct TelemetrySpool {
    directory: File,
}

impl TelemetrySpool {
    pub(crate) fn open(
        data_root: &Path,
        installation_id: &str,
        recovered: bool,
    ) -> Result<Self, SpoolError> {
        let _operation = lock_operations()?;
        let name = spool_name(installation_id, recovered)?;
        let data_root: PathBuf = data_root.components().collect();
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(data_root)?;
        // SAFETY: The directory descriptor and static name remain valid for mkdirat.
        if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
        let directory = open_at(&root, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        validate_spool_directory(&directory)?;

        remove_unpublished(&directory)?;
        scan_records(&directory, true)?;
        directory.sync_all()?;
        root.sync_all()?;
        Ok(Self { directory })
    }

    /// The caller must hold the stopped-workspace boundary for the entire capture
    /// and provide an absolute workspace root with no symlink components.
    /// An absent spool returns `None`. An existing empty spool returns an empty vector.
    pub(crate) fn capture_stopped(
        data_root: &Path,
        installation_id: &str,
        recovered: bool,
    ) -> Result<Option<Vec<SpoolRecord>>, SpoolError> {
        let _operation = lock_operations()?;
        let name = spool_name(installation_id, recovered)?;
        let root = open_capture_root(data_root)?;
        let directory = match open_at(&root, &name, libc::O_RDONLY | libc::O_DIRECTORY) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        validate_spool_directory(&directory)?;
        let records = read_records(&directory, false)?;
        if records.iter().any(|record| {
            !(1..=i64::MAX as u64).contains(&record.seq)
                || !crate::telemetry_delivery::is_uuid(&record.session_id)
                || record
                    .session_id
                    .bytes()
                    .any(|byte| byte.is_ascii_uppercase())
        }) {
            return Err(invalid_storage("Invalid captured telemetry identity").into());
        }
        Ok(Some(records))
    }

    pub(crate) fn enqueue(
        &self,
        session_id: &str,
        seq: u64,
        payload: &[u8],
    ) -> Result<(), SpoolError> {
        if !valid_session_id(session_id) || !(1..=i64::MAX as u64).contains(&seq) {
            return Err(SpoolError::InvalidSessionId);
        }
        if payload.is_empty() || payload.len() > MAX_RECORD_BYTES {
            return Err(SpoolError::InvalidPayloadSize);
        }

        let _operation = lock_operations()?;
        let records = scan_records(&self.directory, true)?;
        if let Some(existing) = records
            .iter()
            .find(|record| record.session_id == session_id && record.seq == seq)
        {
            let (file, _) = open_private_file(&self.directory, &existing.name)?;
            if read_payload(&file, existing.length)? != payload {
                return Err(SpoolError::ConflictingRecord);
            }
            file.sync_all()?;
            self.directory.sync_all()?;
            return Ok(());
        }
        let bytes: usize = records.iter().map(|record| record.length).sum();
        if records.len() == MAX_RECORDS || bytes + payload.len() > MAX_SPOOL_BYTES {
            return Err(SpoolError::Full);
        }

        remove_unpublished(&self.directory)?;
        let mut temporary = TemporaryRecord::create(&self.directory)?;
        temporary.file.write_all(payload)?;
        temporary.file.sync_all()?;
        temporary.publish(&record_name(session_id, seq))?;
        self.directory.sync_all()?;
        Ok(())
    }

    pub(crate) fn pending(&self) -> Result<Vec<SpoolRecord>, SpoolError> {
        let _operation = lock_operations()?;
        Ok(read_records(&self.directory, true)?)
    }

    pub(crate) fn acknowledge(
        &self,
        session_id: &str,
        committed_through_seq: u64,
    ) -> Result<(), SpoolError> {
        if !valid_session_id(session_id) {
            return Err(SpoolError::InvalidSessionId);
        }

        let _operation = lock_operations()?;
        let records = scan_records(&self.directory, true)?;
        let mut acknowledged = records.iter().filter(|record| {
            record.session_id == session_id && record.seq <= committed_through_seq
        });
        if acknowledged
            .clone()
            .next_back()
            .is_some_and(|record| record.seq != committed_through_seq)
        {
            return Err(SpoolError::InvalidAcknowledgement);
        }

        // Remove the commit boundary last so an interrupted ACK can still match it.
        let removal = acknowledged.try_for_each(|record| unlink_at(&self.directory, &record.name));
        self.directory.sync_all()?;
        removal?;
        Ok(())
    }
}

fn spool_name(installation_id: &str, recovered: bool) -> Result<CString, SpoolError> {
    if !crate::telemetry_delivery::is_uuid(installation_id)
        || installation_id
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(SpoolError::InvalidSessionId);
    }
    let prefix = if recovered {
        "recovered-telemetry-spool"
    } else {
        "telemetry-spool"
    };
    let name = CString::new(format!("{prefix}-{installation_id}"))
        .expect("Validated UUID contains no NUL");
    Ok(name)
}

fn open_capture_root(data_root: &Path) -> io::Result<File> {
    let mut components = data_root.components();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid_storage("Invalid telemetry workspace root"));
    }
    let mut root = File::open("/")?;
    for component in components {
        let Component::Normal(part) = component else {
            return Err(invalid_storage("Invalid telemetry workspace root"));
        };
        let name = CString::new(part.as_bytes())
            .map_err(|_| invalid_storage("Invalid telemetry workspace root"))?;
        root = open_at(&root, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    }
    if !is_private(&root.metadata()?, 0o700) {
        return Err(invalid_storage("Telemetry workspace root is not private"));
    }
    Ok(root)
}

fn validate_spool_directory(directory: &File) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || !is_private(&metadata, 0o700) {
        return Err(invalid_storage("Telemetry spool directory is not private"));
    }
    Ok(())
}

fn lock_operations() -> io::Result<MutexGuard<'static, ()>> {
    OPERATIONS
        .lock()
        .map_err(|_| io::Error::other("Telemetry spool lock is poisoned"))
}

fn valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= MAX_SESSION_ID_BYTES
        && session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn record_name(session_id: &str, seq: u64) -> CString {
    // A lowercase byte encoding preserves session identity on case-insensitive volumes.
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::with_capacity(session_id.len() * 2 + 26);
    for byte in session_id.bytes() {
        name.push(HEX[usize::from(byte >> 4)] as char);
        name.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    name.push('.');
    name.push_str(&seq.to_string());
    name.push_str(".json");
    CString::new(name).expect("Encoded telemetry record name contains no NUL")
}

fn parse_record_name(name: &CStr) -> Option<(String, u64)> {
    let (encoded, seq) = name.to_str().ok()?.strip_suffix(".json")?.split_once('.')?;
    let bytes = encoded.as_bytes().chunks_exact(2);
    if !bytes.remainder().is_empty() || bytes.len() > MAX_SESSION_ID_BYTES {
        return None;
    }
    let decoded: Option<Vec<u8>> = bytes
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    let session_id = String::from_utf8(decoded?).ok()?;
    let seq = seq.parse().ok()?;
    if !valid_session_id(&session_id) || record_name(&session_id, seq).as_c_str() != name {
        return None;
    }
    Some((session_id, seq))
}

struct RecordFile {
    name: CString,
    session_id: String,
    seq: u64,
    length: usize,
}

fn read_records(directory: &File, allow_unpublished: bool) -> io::Result<Vec<SpoolRecord>> {
    scan_records(directory, allow_unpublished)?
        .into_iter()
        .map(|record| {
            let (file, _) = open_private_file(directory, &record.name)?;
            Ok(SpoolRecord {
                session_id: record.session_id,
                seq: record.seq,
                payload: read_payload(&file, record.length)?,
            })
        })
        .collect()
}

fn scan_records(directory: &File, allow_unpublished: bool) -> io::Result<Vec<RecordFile>> {
    let mut entries = DirectoryEntries::open(directory)?;
    let mut records = Vec::new();
    let mut bytes = 0;
    while let Some(name) = entries.next_name()? {
        if name == c"." || name == c".." {
            continue;
        }
        if name == UNPUBLISHED_RECORD {
            if !allow_unpublished {
                return Err(invalid_storage(
                    "Telemetry spool contains an unpublished record",
                ));
            }
            open_private_file(directory, name)?;
            continue;
        }
        let (session_id, seq) = parse_record_name(name)
            .ok_or_else(|| invalid_storage("Unexpected telemetry spool entry"))?;
        let (_, length) = open_private_file(directory, name)?;
        if length == 0 || length > MAX_RECORD_BYTES as u64 {
            return Err(invalid_storage(
                "Stored telemetry record exceeds its size bounds",
            ));
        }
        let length = length as usize;
        bytes += length;
        if records.len() == MAX_RECORDS || bytes > MAX_SPOOL_BYTES {
            return Err(invalid_storage("Stored telemetry exceeds spool capacity"));
        }
        records.push(RecordFile {
            name: name.to_owned(),
            session_id,
            seq,
            length,
        });
    }
    records.sort_unstable_by(|left, right| {
        (&left.session_id, left.seq).cmp(&(&right.session_id, right.seq))
    });
    Ok(records)
}

fn invalid_storage(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn is_private(metadata: &Metadata, mode: u32) -> bool {
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o7777 == mode
}

fn open_at(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: The descriptor and NUL-terminated relative name remain valid for openat.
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

fn open_private_file(directory: &File, name: &CStr) -> io::Result<(File, u64)> {
    let file = open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !is_private(&metadata, 0o600) || metadata.nlink() != 1 {
        return Err(invalid_storage(
            "Telemetry spool entry is not a private regular file",
        ));
    }
    Ok((file, metadata.len()))
}

fn read_payload(file: &File, length: usize) -> io::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(length);
    file.take(length as u64 + 1).read_to_end(&mut payload)?;
    if payload.len() != length {
        return Err(invalid_storage("Stored telemetry record changed size"));
    }
    Ok(payload)
}

fn unlink_at(directory: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: The descriptor and NUL-terminated relative name remain valid for unlinkat.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn remove_unpublished(directory: &File) -> io::Result<()> {
    match open_private_file(directory, UNPUBLISHED_RECORD) {
        Ok(_) => unlink_at(directory, UNPUBLISHED_RECORD),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

struct TemporaryRecord<'a> {
    directory: &'a File,
    file: File,
}

impl<'a> TemporaryRecord<'a> {
    fn create(directory: &'a File) -> io::Result<Self> {
        let file = open_at(
            directory,
            UNPUBLISHED_RECORD,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        Ok(Self { directory, file })
    }

    fn publish(&self, name: &CStr) -> io::Result<()> {
        let directory = self.directory.as_raw_fd();
        // SAFETY: Both NUL-terminated names are relative to the live directory descriptor.
        let result = unsafe {
            libc::renameatx_np(
                directory,
                UNPUBLISHED_RECORD.as_ptr(),
                directory,
                name.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

impl Drop for TemporaryRecord<'_> {
    fn drop(&mut self) {
        let _ = unlink_at(self.directory, UNPUBLISHED_RECORD);
    }
}

struct DirectoryEntries(*mut libc::DIR);

impl DirectoryEntries {
    fn open(directory: &File) -> io::Result<Self> {
        let file = open_at(directory, c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
        // SAFETY: fdopendir takes ownership of the valid descriptor on success.
        let entries = unsafe { libc::fdopendir(file.as_raw_fd()) };
        if entries.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = file.into_raw_fd();
        Ok(Self(entries))
    }

    fn next_name(&mut self) -> io::Result<Option<&CStr>> {
        // SAFETY: The stream is live and exclusively borrowed. The name is valid
        // until the next read or close. Clear errno to distinguish EOF from failure.
        unsafe {
            let errno = libc::__error();
            *errno = 0;
            let entry = libc::readdir(self.0);
            if entry.is_null() {
                return if *errno == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::last_os_error())
                };
            }
            Ok(Some(CStr::from_ptr((*entry).d_name.as_ptr())))
        }
    }
}

impl Drop for DirectoryEntries {
    fn drop(&mut self) {
        // SAFETY: This stream is owned by self and closed exactly once.
        unsafe { libc::closedir(self.0) };
    }
}
