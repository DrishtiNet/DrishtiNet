//! [INPUT]: Uses native dialog selections, archive streams, OS randomness, and Darwin file operations.
//! [OUTPUT]: Provides bounded input grants for archive recovery and SQLite export import, and exclusive archive destinations.
//! [POS]: Keeps user-selected paths and file descriptors inside native maintenance operations.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

use tauri::{async_runtime, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FilePath};

pub(crate) const MAX_BACKUP_BYTES: u64 = 2 * 1024 * 1024 * 1024 + 44;
const MAX_LEGACY_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const INVALID_LEGACY_EXPORT: &str = "The selected workspace export could not be verified";
const STAGED_ARCHIVE: &CStr = c"archive";

pub(crate) struct BackupDestination {
    directory: File,
    name: CString,
}

pub(crate) struct BackupSource {
    file: File,
    length: u64,
}

impl BackupSource {
    pub(crate) fn into_parts(self) -> (impl Read, u64) {
        (self.file.take(self.length), self.length)
    }
}

pub(crate) struct LegacySource {
    file: File,
    path: PathBuf,
    opened: fs::Metadata,
}

impl LegacySource {
    pub(crate) fn stream_to(mut self, output: &mut impl Write) -> io::Result<()> {
        self.validate()?;
        let length = self.opened.len();
        output.write_all(&length.to_be_bytes())?;
        // Withhold the last byte until the opened export can satisfy the entire frame.
        if io::copy(&mut (&mut self.file).take(length - 1), output)? != length - 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut last = [0];
        self.file.read_exact(&mut last)?;
        if self.file.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.validate()?;
        output.write_all(&last)
    }

    fn validate(&self) -> io::Result<()> {
        let expected = source_fingerprint(&self.opened);
        if self.path.canonicalize()? != self.path
            || source_fingerprint(&self.file.metadata()?) != expected
            || source_fingerprint(&fs::symlink_metadata(&self.path)?) != expected
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        for suffix in ["-journal", "-wal", "-shm"] {
            let mut companion = self.path.as_os_str().to_os_string();
            companion.push(suffix);
            match fs::symlink_metadata(companion) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        Ok(())
    }
}

fn source_fingerprint(info: &fs::Metadata) -> (u64, u64, u64, u64, i64, i64, i64, i64) {
    (
        info.dev(), info.ino(), info.nlink(), info.len(),
        info.mtime(), info.mtime_nsec(), info.ctime(), info.ctime_nsec(),
    )
}

pub(crate) struct StagedBackup {
    stage: StagingDirectory,
    destination_name: CString,
    bytes_written: u64,
}

pub(crate) struct BackupExport {
    pub(crate) bytes_written: u64,
}

pub(crate) async fn pick_backup_destination(
    window: &WebviewWindow,
) -> Result<Option<BackupDestination>, String> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title("Save encrypted backup")
        .set_file_name("drishtinet-backup.dnbackup")
        .add_filter("DrishtiNet backup", &["dnbackup"])
        .save_file(move |selection| {
            let _ = sender.try_send(selection);
        });

    let selection = receiver
        .recv()
        .await
        .ok_or("Backup save dialog closed unexpectedly")?;
    let Some(path) = local_backup_path(selection)? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || open_backup_destination(&path))
        .await
        .map_err(|_| "Could not select the backup destination")?
        .map(Some)
}

pub(crate) async fn pick_backup_source(
    window: &WebviewWindow,
) -> Result<Option<BackupSource>, String> {
    let selection = pick_source(window, "Open encrypted backup", "DrishtiNet backup", &["dnbackup"])
        .await
        .ok_or("Backup open dialog closed unexpectedly")?;
    let Some(path) = local_backup_path(selection)? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || open_backup_source(&path))
        .await
        .map_err(|_| "Could not open the selected backup")?
        .map(Some)
}

pub(crate) async fn pick_legacy_source(window: &WebviewWindow) -> Result<Option<LegacySource>, String> {
    let selection = pick_source(window, "Import workspace export", "SQLite workspace export", &["sqlite3", "sqlite", "db"])
        .await
        .ok_or("Workspace export dialog closed unexpectedly")?;
    let path = match selection {
        None => return Ok(None),
        Some(FilePath::Path(path)) if path.is_absolute() => path,
        Some(_) => return Err(INVALID_LEGACY_EXPORT.into()),
    };
    async_runtime::spawn_blocking(move || open_legacy_source(path))
        .await
        .map_err(|_| INVALID_LEGACY_EXPORT)?
        .map(Some)
}

async fn pick_source(
    window: &WebviewWindow,
    title: &str,
    file_type: &str,
    extensions: &[&str],
) -> Option<Option<FilePath>> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title(title)
        .add_filter(file_type, extensions)
        .pick_file(move |selection| {
            let _ = sender.try_send(selection);
        });

    receiver.recv().await
}

pub(crate) fn stage_backup(
    destination: BackupDestination,
    encrypted: impl Read,
    length: u64,
) -> Result<StagedBackup, String> {
    if length > MAX_BACKUP_BYTES {
        return Err("The backup exceeds the archive size limit".into());
    }

    let write_error = "Could not write the backup";
    let mut stage = StagingDirectory::create(destination.directory).map_err(|_| write_error)?;
    if !has_backup_space(&stage.parent, length).map_err(|_| write_error)? {
        return Err("There is insufficient space on the backup destination".into());
    }
    let archive = stage.create_archive().map_err(|_| write_error)?;
    let bytes_written =
        io::copy(&mut encrypted.take(length + 1), archive).map_err(|_| write_error)?;
    if bytes_written != length {
        return Err("The backup stream length does not match the archive length".into());
    }
    archive.sync_all().map_err(|_| write_error)?;
    if archive.metadata().map_err(|_| write_error)?.len() != length {
        return Err("The staged backup length could not be verified".into());
    }
    Ok(StagedBackup {
        stage,
        destination_name: destination.name,
        bytes_written,
    })
}

impl StagedBackup {
    pub(crate) fn publish(self) -> Result<BackupExport, String> {
        self.stage
            .directory
            .sync_all()
            .map_err(|_| "Could not sync the staged backup")?;
        // SAFETY: Both C strings are relative to directory descriptors owned by the stage.
        let result = unsafe {
            libc::renameatx_np(
                self.stage.directory.as_raw_fd(),
                STAGED_ARCHIVE.as_ptr(),
                self.stage.parent.as_raw_fd(),
                self.destination_name.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if result < 0 {
            return Err(
                if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
                    "A file already exists at the backup destination".into()
                } else {
                    "Could not publish the backup".into()
                },
            );
        }
        self.stage
            .parent
            .sync_all()
            .map_err(|_| "The backup was saved, but the destination sync could not be confirmed")?;
        Ok(BackupExport {
            bytes_written: self.bytes_written,
        })
    }
}

fn has_backup_space(directory: &File, length: u64) -> io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fstatvfs fills the structure on success using the open directory.
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    let available = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
    Ok(available >= u128::from(length) + 64 * 1024 * 1024)
}

fn local_backup_path(selection: Option<FilePath>) -> Result<Option<PathBuf>, String> {
    let path = match selection {
        None => return Ok(None),
        Some(FilePath::Path(path)) if path.is_absolute() => path,
        Some(_) => return Err("Select a local backup file".into()),
    };
    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("dnbackup"))
    {
        return Err("Select a .dnbackup file".into());
    }
    Ok(Some(path))
}

fn open_backup_source(path: &Path) -> Result<BackupSource, String> {
    let (file, opened) = open_source(
        path,
        "Could not open the selected backup",
        "Select a regular backup file without a symbolic link",
    )?;
    let length = opened.len();
    if length > MAX_BACKUP_BYTES {
        return Err("The selected backup exceeds the archive size limit".into());
    }
    Ok(BackupSource { file, length })
}

fn open_legacy_source(path: PathBuf) -> Result<LegacySource, String> {
    let (file, opened) = open_source(&path, INVALID_LEGACY_EXPORT, INVALID_LEGACY_EXPORT)?;
    if opened.len() > MAX_LEGACY_BYTES {
        return Err("The selected workspace export exceeds the size limit".into());
    }

    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs fills the structure on success using the open file.
    if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(INVALID_LEGACY_EXPORT.into());
    }
    let filesystem = unsafe { filesystem.assume_init() };
    if opened.len() < 100 || opened.nlink() != 1 || filesystem.f_flags & libc::MNT_LOCAL as u32 == 0 {
        return Err(INVALID_LEGACY_EXPORT.into());
    }

    let source = LegacySource { file, path, opened };
    source.validate().map_err(|_| INVALID_LEGACY_EXPORT)?;
    Ok(source)
}

fn open_source(path: &Path, open_error: &str, invalid_file: &str) -> Result<(File, fs::Metadata), String> {
    let selected = fs::symlink_metadata(path).map_err(|_| open_error)?;
    if !selected.is_file() {
        return Err(invalid_file.into());
    }

    // O_NONBLOCK lets the worker reject a FIFO swapped in after the metadata lookup.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| open_error)?;
    let opened = file.metadata().map_err(|_| open_error)?;
    if !opened.is_file() || opened.dev() != selected.dev() || opened.ino() != selected.ino() {
        return Err(invalid_file.into());
    }
    Ok((file, opened))
}

fn open_backup_destination(path: &Path) -> Result<BackupDestination, String> {
    let error = "Could not select the backup destination";
    let parent = path.parent().ok_or(error)?;
    let name = CString::new(path.file_name().ok_or(error)?.as_bytes()).map_err(|_| error)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|_| error)?;
    Ok(BackupDestination { directory, name })
}

struct StagingDirectory {
    parent: File,
    name: CString,
    directory: File,
    archive: Option<File>,
}

impl StagingDirectory {
    fn create(parent: File) -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("Backup staging randomness is unavailable"))?;
        let name = CString::new(format!(
            ".drishtinet-backup-{:032x}.tmp",
            u128::from_ne_bytes(random)
        ))?;
        // SAFETY: The name is NUL-terminated and relative to the live parent descriptor.
        let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The name and parent descriptor remain live. A successful open owns a new fd.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: Remove only the empty staging directory relative to the live parent.
            unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
            return Err(error);
        }
        // SAFETY: The successful openat transferred ownership of the descriptor.
        let stage = Self {
            parent,
            name,
            directory: unsafe { File::from_raw_fd(descriptor) },
            archive: None,
        };
        let metadata = stage.directory.metadata()?;
        // SAFETY: geteuid takes no arguments.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Backup staging directory is not private",
            ));
        }
        Ok(stage)
    }

    fn create_archive(&mut self) -> io::Result<&mut File> {
        // SAFETY: The fixed name is relative to the live private directory descriptor.
        let descriptor = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                STAGED_ARCHIVE.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The successful openat transferred ownership of the descriptor.
        Ok(self
            .archive
            .insert(unsafe { File::from_raw_fd(descriptor) }))
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        // SAFETY: The names are relative to the two live directory descriptors.
        unsafe {
            if self.archive.is_some() {
                libc::unlinkat(self.directory.as_raw_fd(), STAGED_ARCHIVE.as_ptr(), 0);
            }
            libc::unlinkat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let path = std::env::temp_dir().join(format!(
                "drishti-backup-{:032x}",
                u128::from_ne_bytes(nonce)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn backup_grants_reject_source_links_and_keep_the_opened_file() {
        let fixture = Fixture::new();
        let source = fixture.0.join("fixture.dnbackup");
        fs::write(&source, b"first file").unwrap();
        let link = fixture.0.join("link.dnbackup");
        symlink(&source, &link).unwrap();
        assert!(open_backup_source(&link).is_err());

        let grant = open_backup_source(&source).unwrap();
        fs::rename(&source, fixture.0.join("moved.dnbackup")).unwrap();
        fs::write(&source, b"replacement").unwrap();
        let (mut held, length) = grant.into_parts();
        let mut restored = Vec::new();
        assert_eq!(held.read_to_end(&mut restored).unwrap() as u64, length);
        assert_eq!(&restored, b"first file");
    }

    #[test]
    fn legacy_grant_frames_one_unchanged_export_and_rejects_links_and_companions() {
        let fixture = Fixture::new();
        let directory = fixture.0.canonicalize().unwrap();
        let source = directory.join("fixture.sqlite3");
        let bytes = [b'x'; 100];
        fs::write(&source, bytes).unwrap();

        let link = directory.join("link.sqlite3");
        symlink(&source, &link).unwrap();
        assert!(open_legacy_source(link).is_err());
        let journal = directory.join("fixture.sqlite3-journal");
        fs::write(&journal, b"pending").unwrap();
        assert!(open_legacy_source(source.clone()).is_err());
        fs::remove_file(journal).unwrap();

        let grant = open_legacy_source(source.clone()).unwrap();
        let mut frame = Vec::new();
        grant.stream_to(&mut frame).unwrap();
        assert_eq!(&frame[..8], &100u64.to_be_bytes());
        assert_eq!(&frame[8..], &bytes);

        let grant = open_legacy_source(source.clone()).unwrap();
        fs::rename(&source, directory.join("moved.sqlite3")).unwrap();
        fs::write(&source, bytes).unwrap();
        assert!(grant.stream_to(&mut Vec::new()).is_err());
    }

    #[test]
    fn backup_publish_is_exclusive_and_removes_failed_stages() {
        let fixture = Fixture::new();
        let target = fixture.0.join("archive.dnbackup");
        let destination = open_backup_destination(&target).unwrap();
        let archive = b"encrypted fixture";
        assert!(stage_backup(destination, &archive[..], 1).is_err());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);

        let destination = open_backup_destination(&target).unwrap();
        let pending = stage_backup(destination, &archive[..], archive.len() as u64).unwrap();
        fs::write(&target, b"existing").unwrap();
        assert!(pending.publish().is_err());
        assert_eq!(fs::read(&target).unwrap(), b"existing");
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);

        fs::remove_file(&target).unwrap();
        let destination = open_backup_destination(&target).unwrap();
        stage_backup(destination, &archive[..], archive.len() as u64)
            .unwrap()
            .publish()
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), archive);
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
}
