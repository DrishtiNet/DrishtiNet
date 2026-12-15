//! [INPUT]: Uses Tauri's dialog plugin and async runtime, and Unix file operations.
//! [OUTPUT]: Provides bounded native read grants for signed packs and package range JSON.
//! [POS]: Converts a picker selection into one Rust-owned regular-file handle without exposing its path.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use tauri::{async_runtime, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FilePath};

const PACK_EXTENSION: &str = "dnintel";
const MAX_PACK_BYTES: u64 = 16 * 1024 * 1024;
const OPEN_ERROR: &str = "Could not open the selected intelligence pack";
pub(crate) const MAX_PACKAGE_RANGE_BYTES: usize = 1024 * 1024;
const RANGE_PICKER_ERROR: &str = "asset_package_picker_unavailable";
const RANGE_FILE_ERROR: &str = "invalid_package_range_file";

pub(crate) struct IntelPackSource {
    file: File,
    length: u64,
}

impl IntelPackSource {
    pub(crate) fn into_parts(self) -> (impl Read, u64) {
        (self.file.take(self.length), self.length)
    }
}

pub(crate) async fn pick_intel_pack_source(
    window: &WebviewWindow,
) -> Result<Option<IntelPackSource>, String> {
    let Some(path) = pick_file(
        window,
        "Open intelligence pack",
        "DrishtiNet intelligence pack",
        PACK_EXTENSION,
    )
    .await
    .map_err(|error| match error {
        SelectionError::Unavailable => "Intelligence pack picker closed unexpectedly",
        SelectionError::NonLocal => "Select a local intelligence pack file",
        SelectionError::WrongExtension => "Select a .dnintel file",
    })?
    else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || open_intel_pack_source(&path))
        .await
        .map_err(|_| OPEN_ERROR)?
        .map(Some)
}

pub(crate) async fn pick_package_range_source(
    window: &WebviewWindow,
) -> Result<Option<PackageRangeSource>, String> {
    let Some(path) = pick_file(
        window,
        "Open advisory package ranges",
        "Advisory package ranges",
        "json",
    )
    .await
    .map_err(|error| match error {
        SelectionError::Unavailable => RANGE_PICKER_ERROR,
        SelectionError::NonLocal | SelectionError::WrongExtension => RANGE_FILE_ERROR,
    })?
    else {
        return Ok(None);
    };
    async_runtime::spawn_blocking(move || open_package_range_source(&path))
        .await
        .map_err(|_| RANGE_PICKER_ERROR)?
        .map(Some)
}

enum SelectionError {
    Unavailable,
    NonLocal,
    WrongExtension,
}

async fn pick_file(
    window: &WebviewWindow,
    title: &str,
    filter: &str,
    extension: &str,
) -> Result<Option<std::path::PathBuf>, SelectionError> {
    let (sender, mut receiver) = async_runtime::channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title(title)
        .add_filter(filter, &[extension])
        .pick_file(move |selection| {
            let _ = sender.try_send(selection);
        });

    let selection = receiver.recv().await.ok_or(SelectionError::Unavailable)?;
    let path = match selection {
        None => return Ok(None),
        Some(FilePath::Path(path)) if path.is_absolute() => path,
        Some(_) => return Err(SelectionError::NonLocal),
    };
    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case(extension))
    {
        return Err(SelectionError::WrongExtension);
    }

    Ok(Some(path))
}

enum FileAdmissionError {
    Open,
    NotRegular,
}

fn open_regular_file(path: &Path) -> Result<(File, fs::Metadata), FileAdmissionError> {
    let selected = fs::symlink_metadata(path).map_err(|_| FileAdmissionError::Open)?;
    if !selected.is_file() {
        return Err(FileAdmissionError::NotRegular);
    }

    // O_NONBLOCK prevents a replacement FIFO from stalling the worker during open.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| FileAdmissionError::Open)?;
    let opened = file.metadata().map_err(|_| FileAdmissionError::Open)?;
    if !opened.is_file() || opened.dev() != selected.dev() || opened.ino() != selected.ino() {
        return Err(FileAdmissionError::NotRegular);
    }
    Ok((file, opened))
}

fn open_intel_pack_source(path: &Path) -> Result<IntelPackSource, String> {
    let (file, opened) = open_regular_file(path).map_err(|error| match error {
        FileAdmissionError::Open => OPEN_ERROR,
        FileAdmissionError::NotRegular => "Select a regular .dnintel file without a symbolic link",
    })?;
    let length = opened.len();
    if length == 0 {
        return Err("The selected intelligence pack is empty".into());
    }
    if length > MAX_PACK_BYTES {
        return Err("The selected intelligence pack exceeds 16 MiB".into());
    }
    Ok(IntelPackSource { file, length })
}

pub(crate) struct PackageRangeSource {
    file: File,
    opened: fs::Metadata,
}

fn open_package_range_source(path: &Path) -> Result<PackageRangeSource, String> {
    let (file, opened) = open_regular_file(path).map_err(|_| RANGE_FILE_ERROR)?;
    if !(1..=MAX_PACKAGE_RANGE_BYTES as u64).contains(&opened.len()) {
        return Err(RANGE_FILE_ERROR.into());
    }
    Ok(PackageRangeSource { file, opened })
}

impl PackageRangeSource {
    pub(crate) fn read(self) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::with_capacity(self.opened.len() as usize);
        (&self.file)
            .take(self.opened.len() + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| RANGE_FILE_ERROR)?;
        let after = self.file.metadata().map_err(|_| RANGE_FILE_ERROR)?;
        if bytes.len() as u64 != self.opened.len()
            || after.len() != self.opened.len()
            || (after.mtime(), after.mtime_nsec())
                != (self.opened.mtime(), self.opened.mtime_nsec())
            || (after.ctime(), after.ctime_nsec())
                != (self.opened.ctime(), self.opened.ctime_nsec())
        {
            return Err(RANGE_FILE_ERROR.into());
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "drishti-range-source-{}",
                crate::telemetry_journal::random_uuid().unwrap()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn asset_package_range_file_is_read_once_from_the_exact_opened_handle() {
        let root = Scratch::new();
        let path = root.0.join("ranges.json");
        fs::write(&path, b"[]").unwrap();
        assert_eq!(
            open_package_range_source(&path).unwrap().read().unwrap(),
            b"[]"
        );

        let retained = open_package_range_source(&path).unwrap();
        fs::write(&path, b"[1,2]").unwrap();
        assert_eq!(retained.read().unwrap_err(), RANGE_FILE_ERROR);
    }

    #[test]
    fn asset_package_range_file_rejects_symlinks_directories_empty_and_oversized_files() {
        let root = Scratch::new();
        let path = root.0.join("ranges.json");
        let link = root.0.join("alias.json");
        File::create(&path).unwrap();
        symlink(&path, &link).unwrap();
        for rejected in [&root.0, &path, &link] {
            assert_eq!(
                open_package_range_source(rejected).err().unwrap(),
                RANGE_FILE_ERROR
            );
        }

        let large = File::create(&path).unwrap();
        large.set_len(MAX_PACKAGE_RANGE_BYTES as u64 + 1).unwrap();
        assert_eq!(
            open_package_range_source(&path).err().unwrap(),
            RANGE_FILE_ERROR
        );
        large.set_len(MAX_PACKAGE_RANGE_BYTES as u64).unwrap();
        assert_eq!(
            open_package_range_source(&path)
                .unwrap()
                .read()
                .unwrap()
                .len(),
            MAX_PACKAGE_RANGE_BYTES
        );
    }
}
