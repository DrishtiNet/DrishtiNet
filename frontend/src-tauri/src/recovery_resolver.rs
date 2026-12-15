//! [INPUT]: Uses the trusted native workspace root and the private backup publication layout.
//! [OUTPUT]: Resolves an opaque recovery ID to a native path and lists bounded recovery candidates.
//! [POS]: Checks filesystem containment before the backend validates a recovered workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, CString, OsStr},
    fs::{File, OpenOptions},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

use crate::telemetry_delivery::is_uuid;

const RECOVERIES: &CStr = c"recoveries";
const WORKSPACE: &CStr = c"workspace";
const DATABASE: &CStr = c"state.sqlite3";
const MAX_SCAN_ENTRIES: usize = 1024;
const RESOLVE_ERROR: &str = "Workspace recovery copy is unavailable";
const LIST_ERROR: &str = "Workspace recovery copies could not be listed";

/// Filesystem candidates in ID order. The backend validates workspace contents.
pub(crate) struct RecoveryCandidates {
    pub(crate) recovery_ids: Vec<String>,
    /// The scan reached its limit before examining all entries.
    pub(crate) truncated: bool,
}

pub(crate) fn resolve_recovery_root(
    primary_root: &Path,
    recovery_id: &str,
) -> Result<PathBuf, String> {
    if !is_recovery_id(recovery_id) {
        return Err(RESOLVE_ERROR.into());
    }
    let name = CString::new(recovery_id).map_err(|_| RESOLVE_ERROR)?;
    let recoveries = Recoveries::open(primary_root)
        .map_err(|_| RESOLVE_ERROR)?
        .ok_or(RESOLVE_ERROR)?;
    recoveries
        .validate_candidate(&name, recovery_id)
        .map_err(|_| RESOLVE_ERROR.into())
}

pub(crate) fn list_recovery_ids(primary_root: &Path) -> Result<RecoveryCandidates, String> {
    let mut recovery_ids = Vec::new();
    let mut truncated = false;
    if let Some(recoveries) = Recoveries::open(primary_root).map_err(|_| LIST_ERROR)? {
        let mut entries = DirectoryEntries::open(&recoveries.directory).map_err(|_| LIST_ERROR)?;
        for scanned in 0..=MAX_SCAN_ENTRIES {
            let Some(name) = entries.next_name().map_err(|_| LIST_ERROR)? else {
                break;
            };
            if scanned == MAX_SCAN_ENTRIES {
                truncated = true;
                break;
            }
            if let Ok(id) = name.to_str() {
                if is_recovery_id(id) && recoveries.validate_candidate(name, id).is_ok() {
                    recovery_ids.push(id.to_owned());
                }
            }
        }
        recovery_ids.sort_unstable();
    }
    Ok(RecoveryCandidates {
        recovery_ids,
        truncated,
    })
}

fn is_recovery_id(value: &str) -> bool {
    is_uuid(value)
        && value.as_bytes()[14] == b'4'
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
}

struct Recoveries {
    directory: File,
    path: PathBuf,
}

impl Recoveries {
    fn open(primary_root: &Path) -> io::Result<Option<Self>> {
        let primary = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(primary_root)
        {
            Ok(primary) => primary,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        validate_private_directory(&primary)?;
        let directory = match open_private_directory_at(&primary, RECOVERIES) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let path = opened_path(&primary)?.join("recoveries");
        if opened_path(&directory)? != path {
            return Err(unsafe_recovery());
        }
        Ok(Some(Self { directory, path }))
    }

    fn validate_candidate(&self, name: &CStr, id: &str) -> io::Result<PathBuf> {
        let recovery = open_private_directory_at(&self.directory, name)?;
        let workspace = open_private_directory_at(&recovery, WORKSPACE)?;
        validate_database(&workspace)?;

        // Check the opened names as well as the input ID on case-insensitive volumes.
        let path = self.path.join(id);
        if opened_path(&workspace)? != path.join("workspace") {
            return Err(unsafe_recovery());
        }
        Ok(path)
    }
}

fn validate_private_directory(directory: &File) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || !is_private(metadata.uid(), metadata.mode(), 0o700) {
        return Err(unsafe_recovery());
    }
    Ok(())
}

fn open_private_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    let directory = open_directory_at(parent, name)?;
    validate_private_directory(&directory)?;
    Ok(directory)
}

fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    // SAFETY: The NUL-terminated name is relative to the live parent descriptor.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful openat transfers ownership of the new descriptor.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn validate_database(workspace: &File) -> io::Result<()> {
    let mut info = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: The descriptor and name are live. fstatat initializes info on success.
    let result = unsafe {
        libc::fstatat(
            workspace.as_raw_fd(),
            DATABASE.as_ptr(),
            info.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded.
    let info = unsafe { info.assume_init() };
    if info.st_mode & libc::S_IFMT != libc::S_IFREG
        || !is_private(info.st_uid, u32::from(info.st_mode), 0o600)
        || info.st_nlink != 1
    {
        return Err(unsafe_recovery());
    }
    Ok(())
}

fn is_private(uid: libc::uid_t, mode: u32, required_mode: u32) -> bool {
    // SAFETY: geteuid takes no arguments.
    uid == unsafe { libc::geteuid() } && mode & 0o7777 == required_mode
}

fn unsafe_recovery() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Unsafe workspace recovery copy")
}

fn opened_path(file: &File) -> io::Result<PathBuf> {
    let mut path = [0 as libc::c_char; libc::MAXPATHLEN as usize];
    // SAFETY: F_GETPATH takes a live descriptor and a writable MAXPATHLEN buffer.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: On success F_GETPATH writes a NUL-terminated path.
    let path = unsafe { CStr::from_ptr(path.as_ptr()) };
    Ok(PathBuf::from(OsStr::from_bytes(path.to_bytes())))
}

struct DirectoryEntries(*mut libc::DIR);

impl DirectoryEntries {
    fn open(directory: &File) -> io::Result<Self> {
        let file = open_directory_at(directory, c".")?;
        // SAFETY: fdopendir takes ownership of the valid descriptor on success.
        let entries = unsafe { libc::fdopendir(file.as_raw_fd()) };
        if entries.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = file.into_raw_fd();
        Ok(Self(entries))
    }

    fn next_name(&mut self) -> io::Result<Option<&CStr>> {
        // SAFETY: The stream is live and exclusive. Its name is valid until the next read or close.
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
