//! [INPUT]: Uses parented native pickers, Unix file operations, and the endpoint invitation and rotation descriptor codecs.
//! [OUTPUT]: Provides a bounded CSV reader, one-use destinations for atomic export, and pairing invitation, QR image and rotation descriptor imports.
//! [POS]: Converts native picker results into broker-owned file grants without exposing paths to IPC.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::CString,
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    time::SystemTime,
};

use tauri::{async_runtime, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FilePath};
use zeroize::Zeroizing;

use crate::endpoint_invitation_bundle::{
    EncodedInvitationBundle, InvitationBundle, InvitationBundleError, MAX_INVITATION_BUNDLE_BYTES,
};

const MAX_CSV_BYTES: u64 = 100 * 1024 * 1024;
const INVITATION_EXTENSION: &str = "drishti-pair";
const INVITATION_FILE_FILTER: &str = "DrishtiNet pairing invitation";

pub(crate) struct ReportDestination(FileDestination);

pub(crate) struct InvitationDestination(FileDestination);

struct FileDestination {
    directory: File,
    name: CString,
}

pub(crate) async fn pick_forecast_csv(
    window: &WebviewWindow,
) -> Result<Option<(File, u64)>, String> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title("Import forecast CSV")
        .add_filter("CSV", &["csv"])
        .pick_file(move |selection| {
            let _ = sender.try_send(selection);
        });

    let selection = receiver
        .recv()
        .await
        .ok_or("CSV picker closed unexpectedly")?;
    let Some(path) = local_path(selection, "csv")? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || open_csv(&path))
        .await
        .map_err(|_| "Could not open the selected CSV")?
        .map(Some)
}

pub(crate) async fn pick_report_destination(
    window: &WebviewWindow,
) -> Result<Option<ReportDestination>, String> {
    pick_file_destination(
        window,
        "Save workspace report",
        "drishtinet-report.html",
        "HTML",
        "html",
        "Report save dialog closed unexpectedly",
        "Could not select the report destination",
    )
    .await
    .map(|selection| selection.map(ReportDestination))
}

pub(crate) async fn pick_diagnostics_destination(
    window: &WebviewWindow,
) -> Result<Option<ReportDestination>, String> {
    pick_file_destination(
        window,
        "Save workspace diagnostics",
        "drishtinet-diagnostics.json",
        "JSON",
        "json",
        "Report save dialog closed unexpectedly",
        "Could not select the report destination",
    )
    .await
    .map(|selection| selection.map(ReportDestination))
}

pub(crate) async fn pick_invitation_destination(
    window: &WebviewWindow,
) -> Result<Option<InvitationDestination>, String> {
    pick_file_destination(
        window,
        "Save pairing invitation",
        "drishtinet-invitation.drishti-pair",
        INVITATION_FILE_FILTER,
        INVITATION_EXTENSION,
        "Pairing invitation save dialog closed unexpectedly",
        "Could not select the pairing invitation destination",
    )
    .await
    .map(|selection| selection.map(InvitationDestination))
}

pub(crate) async fn pick_invitation_source(
    window: &WebviewWindow,
) -> Result<Option<InvitationBundle>, String> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title("Open pairing invitation")
        .add_filter(INVITATION_FILE_FILTER, &[INVITATION_EXTENSION])
        .pick_file(move |selection| {
            let _ = sender.try_send(selection);
        });

    let selection = receiver
        .recv()
        .await
        .ok_or("Pairing invitation open dialog closed unexpectedly")?;
    let Some(path) = local_path(selection, INVITATION_EXTENSION)? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || read_invitation(&path))
        .await
        .map_err(|_| "Could not read the selected pairing invitation")?
        .map(Some)
}

pub(crate) async fn pick_invitation_qr(
    window: &WebviewWindow,
) -> Result<Option<InvitationBundle>, String> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title("Open a pairing QR image")
        .add_filter("PNG", &["png"])
        .pick_file(move |selection| {
            let _ = sender.try_send(selection);
        });
    let selection = receiver.recv().await.ok_or("QR image picker closed unexpectedly")?;
    let Some(path) = local_path(selection, "png")? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || {
        let image = read_stable_invitation_file(
            &path,
            crate::endpoint_pairing_qr::MAX_PNG_BYTES,
            "The selected QR image is too large",
        )?;
        crate::endpoint_pairing_qr::read_png(&image, SystemTime::now())
            .map_err(str::to_owned)
    })
    .await
    .map_err(|_| "Could not read the selected QR image")?
    .map(Some)
}

const TELEMETRY_EXTENSION: &str = "drishti-monitor";
const TELEMETRY_FILTER: &str = "DrishtiNet monitoring session";
const MAX_TELEMETRY_DESCRIPTOR: usize = 16 * 1024;

pub(crate) enum PeerSessionFile {
    Counter,
    Flow,
}

pub(crate) async fn pick_peer_session_destination(
    window: &WebviewWindow,
    source: PeerSessionFile,
) -> Result<Option<ReportDestination>, String> {
    let (title, filename) = match source {
        PeerSessionFile::Counter => ("Save counter session", "drishtinet-counters.drishti-monitor"),
        PeerSessionFile::Flow => ("Save packet-flow session", "drishtinet-flows.drishti-monitor"),
    };
    pick_file_destination(
        window, title, filename, TELEMETRY_FILTER, TELEMETRY_EXTENSION,
        "Monitoring session dialog closed", "Monitoring session destination is unavailable",
    ).await.map(|selection| selection.map(ReportDestination))
}

pub(crate) async fn pick_peer_session_source(
    window: &WebviewWindow,
    source: PeerSessionFile,
) -> Result<Option<crate::endpoint_telemetry::SessionDescriptor>, String> {
    let title = match source {
        PeerSessionFile::Counter => "Open counter session",
        PeerSessionFile::Flow => "Open packet-flow session",
    };
    let (sender, mut receiver) = async_runtime::channel(1);
    window.dialog().file().set_parent(window).set_title(title)
        .add_filter(TELEMETRY_FILTER, &[TELEMETRY_EXTENSION])
        .pick_file(move |selection| { let _ = sender.try_send(selection); });
    let selection = receiver.recv().await.ok_or("Monitoring session dialog closed")?;
    let Some(path) = local_path(selection, TELEMETRY_EXTENSION)? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || {
        let bytes = read_stable_invitation_file(&path, MAX_TELEMETRY_DESCRIPTOR, "Monitoring session exceeds the size limit")?;
        serde_json::from_slice(&bytes).map(Some).map_err(|_| "Monitoring session is invalid".into())
    }).await.map_err(|_| "Monitoring session is unavailable")?
}

const ROTATION_EXTENSION: &str = "drishti-rotate";
const ROTATION_FILTER: &str = "DrishtiNet credential rotation";
const MAX_ROTATION_DESCRIPTOR: usize = 16 * 1024;

pub(crate) async fn pick_rotation_destination(window: &WebviewWindow) -> Result<Option<ReportDestination>, String> {
    pick_file_destination(
        window, "Save rotation session", "drishtinet-device.drishti-rotate",
        ROTATION_FILTER, ROTATION_EXTENSION, "Rotation session dialog closed",
        "Rotation session destination is unavailable",
    ).await.map(|selection| selection.map(ReportDestination))
}

pub(crate) async fn pick_rotation_source(
    window: &WebviewWindow,
) -> Result<Option<crate::endpoint_rotation_wire::Descriptor>, String> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window.dialog().file().set_parent(window).set_title("Open rotation session")
        .add_filter(ROTATION_FILTER, &[ROTATION_EXTENSION])
        .pick_file(move |selection| { let _ = sender.try_send(selection); });
    let selection = receiver.recv().await.ok_or("Rotation session dialog closed")?;
    let Some(path) = local_path(selection, ROTATION_EXTENSION)? else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || {
        let bytes = read_stable_invitation_file(
            &path, MAX_ROTATION_DESCRIPTOR, "Rotation session exceeds the size limit",
        )?;
        serde_json::from_slice(&bytes).map(Some).map_err(|_| "Rotation session is invalid".into())
    }).await.map_err(|_| "Rotation session is unavailable")?
}

async fn pick_file_destination(
    window: &WebviewWindow,
    title: &str,
    file_name: &str,
    kind: &str,
    extension: &str,
    closed_error: &str,
    select_error: &str,
) -> Result<Option<FileDestination>, String> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title(title)
        .set_file_name(file_name)
        .add_filter(kind, &[extension])
        .save_file(move |selection| {
            let _ = sender.try_send(selection);
        });

    let selection = receiver.recv().await.ok_or(closed_error)?;
    let Some(path) = local_path(selection, extension)? else {
        return Ok(None);
    };
    let destination = async_runtime::spawn_blocking(move || open_destination(&path))
        .await
        .map_err(|_| select_error)?
        .map_err(|_| select_error)?;
    Ok(Some(destination))
}

pub(crate) async fn write_report_atomic(
    ReportDestination(destination): ReportDestination,
    report: Vec<u8>,
) -> Result<(), String> {
    async_runtime::spawn_blocking(move || {
        let write_error = "Could not write the report";
        let temporary = TemporaryFile::create(&destination.directory).map_err(|_| write_error)?;
        temporary
            .write_and_publish(&destination.name, &report)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    "A file already exists at the report destination"
                } else {
                    write_error
                }
            })?;
        Ok(())
    })
    .await
    .map_err(|_| "Could not write the report")?
}

/// Called on the blocking native worker with encoded bytes from the active host.
pub(crate) fn write_invitation_atomic(
    InvitationDestination(destination): InvitationDestination,
    encoded: EncodedInvitationBundle,
) -> Result<(), String> {
    let write_error = "Could not write the pairing invitation";
    let temporary = TemporaryFile::create(&destination.directory).map_err(|_| write_error)?;
    temporary.file.set_permissions(Permissions::from_mode(0o600)).map_err(|_| write_error)?;
    temporary.write_and_publish(&destination.name, encoded.as_bytes()).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            "A file already exists at the pairing invitation destination".into()
        } else {
            write_error.into()
        }
    })
}

fn local_path(selection: Option<FilePath>, extension: &str) -> Result<Option<PathBuf>, String> {
    let path = match selection {
        None => return Ok(None),
        Some(FilePath::Path(path)) => path,
        Some(_) => return Err("Select a local file".into()),
    };
    if !path.is_absolute() {
        return Err("Select a local file".into());
    }
    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case(extension))
    {
        return Err(format!("Select a .{extension} file"));
    }
    Ok(Some(path))
}

fn open_csv(path: &Path) -> Result<(File, u64), String> {
    let invalid_file = "Select a regular CSV file without a symbolic link";
    let open_error = "Could not open the selected CSV";
    let selected = fs::symlink_metadata(path).map_err(|_| open_error)?;
    if !selected.is_file() {
        return Err(invalid_file.into());
    }
    // A replacement FIFO must also leave the worker free to return an error.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| open_error)?;
    let opened = file.metadata().map_err(|_| open_error)?;
    if !opened.is_file() || opened.dev() != selected.dev() || opened.ino() != selected.ino() {
        return Err(invalid_file.into());
    }
    let length = opened.len();
    if length == 0 {
        return Err("The selected CSV is empty".into());
    }
    if length > MAX_CSV_BYTES {
        return Err("The selected CSV exceeds 100 MiB".into());
    }
    Ok((file, length))
}

fn read_invitation(path: &Path) -> Result<InvitationBundle, String> {
    let document = read_stable_invitation_file(
        path,
        MAX_INVITATION_BUNDLE_BYTES,
        invitation_validation_error(InvitationBundleError::TooLarge),
    )?;
    InvitationBundle::decode(&document, SystemTime::now())
        .map_err(|error| invitation_validation_error(error).into())
}

fn read_stable_invitation_file(
    path: &Path,
    maximum_length: usize,
    too_large: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let read_error = "Could not read the selected pairing invitation";
    let changed = "The selected pairing invitation changed while it was being read";
    let selected = fs::symlink_metadata(path).map_err(|_| read_error)?;
    if !selected.is_file() {
        return Err("Select a regular pairing invitation file without a symbolic link".into());
    }
    if selected.len() > maximum_length as u64 {
        return Err(too_large.into());
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| read_error)?;
    let opened = file.metadata().map_err(|_| read_error)?;
    if !same_invitation_file(&selected, &opened) {
        return Err(changed.into());
    }

    // Reserve the EOF probe in the zeroizing buffer so growth cannot move or escape it.
    let length = opened.len() as usize;
    let mut document = Zeroizing::new(vec![0; length + 1]);
    file.read_exact(&mut document[..length]).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            changed
        } else {
            read_error
        }
    })?;
    match file.read_exact(&mut document[length..]) {
        Ok(()) => return Err(changed.into()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(_) => return Err(read_error.into()),
    }

    let after_read = file.metadata().map_err(|_| read_error)?;
    let at_path = fs::symlink_metadata(path).map_err(|_| changed)?;
    if !same_invitation_file(&opened, &after_read) || !same_invitation_file(&opened, &at_path) {
        return Err(changed.into());
    }
    document.truncate(length);
    Ok(document)
}

fn same_invitation_file(before: &Metadata, after: &Metadata) -> bool {
    after.is_file()
        && before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && (before.mtime(), before.mtime_nsec()) == (after.mtime(), after.mtime_nsec())
        && (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec())
}

fn invitation_validation_error(error: InvitationBundleError) -> &'static str {
    match error {
        InvitationBundleError::Expired => "The pairing invitation has expired",
        InvitationBundleError::TooLarge => "The pairing invitation exceeds the file size limit",
        _ => "The pairing invitation is invalid",
    }
}

fn open_destination(path: &Path) -> io::Result<FileDestination> {
    let invalid_path = || io::Error::new(io::ErrorKind::InvalidInput, "Invalid file destination");
    let parent = path.parent().ok_or_else(invalid_path)?;
    let name = CString::new(path.file_name().ok_or_else(invalid_path)?.as_bytes())?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    Ok(FileDestination { directory, name })
}

struct TemporaryFile<'a> {
    directory: &'a File,
    name: CString,
    file: File,
}

impl<'a> TemporaryFile<'a> {
    fn create(directory: &'a File) -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("Temporary report randomness is unavailable"))?;
        let name = CString::new(format!(
            ".drishtinet-report-{:032x}.tmp",
            u128::from_ne_bytes(random)
        ))?;
        // The directory descriptor and NUL-terminated filename remain live for openat.
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // A successful openat transfers ownership of a new descriptor.
        let file = unsafe { File::from_raw_fd(descriptor) };
        Ok(Self {
            directory,
            name,
            file,
        })
    }

    fn write_and_publish(mut self, destination: &CString, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)?;
        self.file.sync_all()?;
        let directory = self.directory.as_raw_fd();
        // SAFETY: Both names are NUL-terminated and relative to the live directory descriptor.
        let result = unsafe {
            libc::renameatx_np(
                directory,
                self.name.as_ptr(),
                directory,
                destination.as_ptr(),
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

impl Drop for TemporaryFile<'_> {
    fn drop(&mut self) {
        // SAFETY: Unlink only the temporary name relative to the live directory descriptor.
        unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_publish_preserves_existing_files_and_leaves_no_partial_output() {
        let directory =
            std::env::temp_dir().join(format!("drishtinet-report-{:x}", getrandom::u64().unwrap()));
        fs::create_dir(&directory).unwrap();
        let report = directory.join("report.html");
        let first = ReportDestination(open_destination(&report).unwrap());
        async_runtime::block_on(write_report_atomic(first, b"first report".to_vec())).unwrap();
        let replacement = ReportDestination(open_destination(&report).unwrap());
        assert!(
            async_runtime::block_on(write_report_atomic(replacement, b"replacement".to_vec()))
                .is_err()
        );
        assert_eq!(fs::read(&report).unwrap(), b"first report");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_file(report).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn invitation_round_trips_privately_and_never_replaces_the_first_file() {
        let directory = std::env::temp_dir().join(format!("drishtinet-pair-{:x}", getrandom::u64().unwrap()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("invitation.drishti-pair");
        let now = SystemTime::now();
        let invite = |secret: u8| InvitationBundle::new(
            "192.168.8.2:44532".parse().unwrap(), [5; 16], &[secret; 32],
            now + std::time::Duration::from_secs(60), vec![1], [6; 32],
        ).encode(now).unwrap();
        let destination = || InvitationDestination(open_destination(&path).unwrap());
        write_invitation_atomic(destination(), invite(7)).unwrap();
        assert!(write_invitation_atomic(destination(), invite(8)).is_err());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(read_invitation(&path).unwrap().secret() == &[7; 32]);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
