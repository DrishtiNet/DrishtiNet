//! [INPUT]: Uses private application-data storage and the shared rollback scope and installer identities.
//! [OUTPUT]: Reads and atomically saves launch choices and stages a paired activation ticket with its prior active choice.
//! [POS]: Keeps launch selection in the application-data directory, outside the workspace roots.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, CString},
    fmt,
    fs::{File, OpenOptions, Permissions},
    io::{self, Read, Write},
    marker::PhantomData,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};

use crate::{
    paired_capture::{Installer, Scope},
    telemetry_delivery::is_uuid,
};

const SELECTION_NAME: &CStr = c"workspace-selection";
const PRIMARY_RECORD: &str = "1 primary\n";
const RECOVERED_PREFIX: &str = "1 recovered ";
pub(crate) const MAX_PAIRED_TICKET_BYTES: usize = 4096;
const MAX_RECORD_BYTES: usize = 2 * MAX_PAIRED_TICKET_BYTES + 256;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PairedActivationTicket {
    #[serde(deserialize_with = "deserialize_object")]
    pub(crate) claims: PairedActivationClaims,
    pub(crate) mac: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PairedActivationClaims {
    pub(crate) version: u8,
    pub(crate) set_id: String,
    pub(crate) manifest_sha256: String,
    #[serde(deserialize_with = "deserialize_object")]
    pub(crate) scope: Scope,
    #[serde(deserialize_with = "deserialize_object")]
    pub(crate) installer: Installer,
    pub(crate) schema_version: u32,
    pub(crate) cdhash: String,
    pub(crate) target_root: String,
    pub(crate) target_device: u64,
    pub(crate) target_inode: u64,
    pub(crate) database_device: u64,
    pub(crate) database_inode: u64,
    pub(crate) database_sha256: String,
}

impl PairedActivationTicket {
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, SelectionError> {
        if bytes.len() > MAX_PAIRED_TICKET_BYTES {
            return Err(SelectionError::InvalidRecord);
        }
        let ticket: Self = parse_object(bytes)?;
        ticket.validate()?;
        Ok(ticket)
    }

    fn validate(&self) -> Result<(), SelectionError> {
        let claims = &self.claims;
        let hex = |value: &str, size| {
            value.len() == size
                && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        };
        if claims.version != 1
            || !is_recovery_id(&claims.set_id)
            || !hex(&self.mac, 64)
            || !hex(&claims.manifest_sha256, 64)
            || !hex(&claims.database_sha256, 64)
            || !hex(&claims.cdhash, 40)
            || !claims.scope.is_valid()
            || claims.installer.release_id.len() > 128
            || !claims.installer.is_valid()
            || claims.schema_version == 0
            || claims.target_root.len() > MAX_PAIRED_TICKET_BYTES
            || claims.target_root.contains('\0')
            || !Path::new(&claims.target_root).is_absolute()
            || claims.target_inode == 0
            || claims.database_inode == 0
        {
            return Err(SelectionError::InvalidRecord);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RecoverySelection {
    Primary,
    Recovered { recovery_id: String },
    Paired { ticket: PairedActivationTicket },
    PendingPaired { ticket: PairedActivationTicket, previous: Box<RecoverySelection> },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PairedSelectionRecord {
    version: u8,
    #[serde(deserialize_with = "deserialize_object")]
    selection: PairedSelection,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PairedSelection {
    Paired {
        #[serde(deserialize_with = "deserialize_object")]
        ticket: PairedActivationTicket,
    },
    PendingPaired {
        #[serde(deserialize_with = "deserialize_object")]
        ticket: PairedActivationTicket,
        #[serde(deserialize_with = "deserialize_object")]
        previous: ActiveSelection,
    },
}

// The previous choice has no pending variant, so the wire format never recurses.
#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActiveSelection {
    Primary {},
    Recovered { recovery_id: String },
    Paired {
        #[serde(deserialize_with = "deserialize_object")]
        ticket: PairedActivationTicket,
    },
}

fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

fn parse_object<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, SelectionError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = deserialize_object(&mut deserializer).map_err(|_| SelectionError::InvalidRecord)?;
    deserializer.end().map_err(|_| SelectionError::InvalidRecord)?;
    Ok(value)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SelectionError {
    InvalidRecord,
    InvalidRecoveryId,
    SaveFailed,
    DurabilityUncertain,
}

impl fmt::Display for SelectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRecord => "Could not read a valid workspace selection",
            Self::InvalidRecoveryId => "Invalid workspace recovery ID",
            Self::SaveFailed => "Could not save workspace selection",
            Self::DurabilityUncertain => {
                "Workspace selection was published but its durability is uncertain"
            }
        })
    }
}

impl std::error::Error for SelectionError {}

impl RecoverySelection {
    pub(crate) fn recovery_id(&self) -> Option<&str> {
        match self {
            Self::Recovered { recovery_id } => Some(recovery_id),
            _ => None,
        }
    }
}

pub(crate) fn read_selection(data_root: &Path) -> Result<RecoverySelection, SelectionError> {
    let directory = open_data_root(data_root).map_err(|_| SelectionError::InvalidRecord)?;
    read_current(&directory)
}

/// The caller serializes selection commands and confirms consent before saving.
pub(crate) fn save_selection(
    data_root: &Path,
    selection: &RecoverySelection,
) -> Result<(), SelectionError> {
    let record = encode_selection(selection)?;
    let directory = open_data_root(data_root).map_err(|_| SelectionError::SaveFailed)?;
    if *selection == RecoverySelection::Primary {
        // Explicit primary consent can reset malformed contents in a private regular record.
        open_current(&directory)?;
    } else {
        read_current(&directory)?;
    }

    publish_selection(&directory, &record)
}

/// The caller holds native file action admission for the selection read and replacement.
pub(crate) fn schedule_paired(
    data_root: &Path,
    ticket: PairedActivationTicket,
) -> Result<(), SelectionError> {
    let directory = open_data_root(data_root).map_err(|_| SelectionError::SaveFailed)?;
    let previous = match read_current(&directory)? {
        RecoverySelection::PendingPaired { previous, .. } => previous,
        active => Box::new(active),
    };
    let record = encode_selection(&RecoverySelection::PendingPaired { ticket, previous })?;
    publish_selection(&directory, &record)
}

fn encode_selection(selection: &RecoverySelection) -> Result<Vec<u8>, SelectionError> {
    let selection = match selection {
        RecoverySelection::Primary => return Ok(PRIMARY_RECORD.as_bytes().to_vec()),
        RecoverySelection::Recovered { recovery_id } => {
            require_recovery_id(recovery_id)?;
            return Ok(format!("{RECOVERED_PREFIX}{recovery_id}\n").into_bytes());
        }
        RecoverySelection::Paired { ticket } => {
            ticket.validate()?;
            PairedSelection::Paired { ticket: ticket.clone() }
        }
        RecoverySelection::PendingPaired { ticket, previous } => {
            ticket.validate()?;
            let previous = match previous.as_ref() {
                RecoverySelection::Primary => ActiveSelection::Primary {},
                RecoverySelection::Recovered { recovery_id } => {
                    require_recovery_id(recovery_id)?;
                    ActiveSelection::Recovered { recovery_id: recovery_id.clone() }
                }
                RecoverySelection::Paired { ticket } => {
                    ticket.validate()?;
                    ActiveSelection::Paired { ticket: ticket.clone() }
                }
                RecoverySelection::PendingPaired { .. } => return Err(SelectionError::InvalidRecord),
            };
            PairedSelection::PendingPaired { ticket: ticket.clone(), previous }
        }
    };
    let record = serde_json::to_vec(&PairedSelectionRecord { version: 1, selection })
        .map_err(|_| SelectionError::SaveFailed)?;
    if record.len() > MAX_RECORD_BYTES {
        return Err(SelectionError::InvalidRecord);
    }
    Ok(record)
}

fn require_recovery_id(recovery_id: &str) -> Result<(), SelectionError> {
    if !is_recovery_id(recovery_id) {
        return Err(SelectionError::InvalidRecoveryId);
    }
    Ok(())
}

fn publish_selection(directory: &File, record: &[u8]) -> Result<(), SelectionError> {
    let mut temporary =
        TemporarySelection::create(directory).map_err(|_| SelectionError::SaveFailed)?;
    temporary
        .file
        .write_all(record)
        .and_then(|()| temporary.file.sync_all())
        .map_err(|_| SelectionError::SaveFailed)?;
    temporary
        .publish()
        .map_err(|_| SelectionError::SaveFailed)?;
    directory
        .sync_all()
        .map_err(|_| SelectionError::DurabilityUncertain)
}

fn is_recovery_id(recovery_id: &str) -> bool {
    let bytes = recovery_id.as_bytes();
    is_uuid(recovery_id)
        && bytes[14] == b'4'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        && !bytes.iter().any(u8::is_ascii_uppercase)
}

fn open_current(directory: &File) -> Result<Option<File>, SelectionError> {
    let file = match open_at(directory, SELECTION_NAME, libc::O_RDONLY | libc::O_NONBLOCK) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(_) => return Err(SelectionError::InvalidRecord),
    };
    let metadata = file.metadata().map_err(|_| SelectionError::InvalidRecord)?;
    // SAFETY: geteuid has no arguments or memory preconditions.
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(SelectionError::InvalidRecord);
    }
    Ok(Some(file))
}

fn read_current(directory: &File) -> Result<RecoverySelection, SelectionError> {
    let Some(file) = open_current(directory)? else {
        return Ok(RecoverySelection::Primary);
    };
    let mut record = Vec::with_capacity(MAX_RECORD_BYTES + 1);
    file.take((MAX_RECORD_BYTES + 1) as u64)
        .read_to_end(&mut record)
        .map_err(|_| SelectionError::InvalidRecord)?;
    if record.len() > MAX_RECORD_BYTES {
        return Err(SelectionError::InvalidRecord);
    }
    decode_selection(&record)
}

fn decode_selection(bytes: &[u8]) -> Result<RecoverySelection, SelectionError> {
    let record = std::str::from_utf8(bytes).map_err(|_| SelectionError::InvalidRecord)?;
    if record == PRIMARY_RECORD {
        return Ok(RecoverySelection::Primary);
    }
    if let Some(recovery_id) = record
        .strip_prefix(RECOVERED_PREFIX)
        .and_then(|record| record.strip_suffix('\n'))
        .filter(|id| is_recovery_id(id))
    {
        return Ok(RecoverySelection::Recovered { recovery_id: recovery_id.to_owned() });
    }
    let record: PairedSelectionRecord = parse_object(bytes)?;
    if record.version != 1 {
        return Err(SelectionError::InvalidRecord);
    }
    match record.selection {
        PairedSelection::Paired { ticket } => {
            ticket.validate()?;
            Ok(RecoverySelection::Paired { ticket })
        }
        PairedSelection::PendingPaired { ticket, previous } => {
            ticket.validate()?;
            let previous = match previous {
                ActiveSelection::Primary {} => RecoverySelection::Primary,
                ActiveSelection::Recovered { recovery_id } if is_recovery_id(&recovery_id) => {
                    RecoverySelection::Recovered { recovery_id }
                }
                ActiveSelection::Recovered { .. } => return Err(SelectionError::InvalidRecord),
                ActiveSelection::Paired { ticket } => {
                    ticket.validate()?;
                    RecoverySelection::Paired { ticket }
                }
            };
            Ok(RecoverySelection::PendingPaired { ticket, previous: Box::new(previous) })
        }
    }
}

fn open_data_root(data_root: &Path) -> io::Result<File> {
    let data_root: PathBuf = data_root.components().collect();
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(data_root)?;
    let metadata = directory.metadata()?;
    // SAFETY: geteuid has no arguments or memory preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "Application data directory is not trusted",
        ));
    }
    Ok(directory)
}

fn open_at(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: The live directory descriptor and NUL-terminated relative name are valid for openat.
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

struct TemporarySelection<'a> {
    directory: &'a File,
    name: CString,
    file: File,
    published: bool,
}

impl<'a> TemporarySelection<'a> {
    fn create(directory: &'a File) -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("Temporary selection randomness is unavailable"))?;
        let name = CString::new(format!(
            ".workspace-selection-{:032x}.tmp",
            u128::from_ne_bytes(random)
        ))?;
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

    fn publish(&mut self) -> io::Result<()> {
        let directory = self.directory.as_raw_fd();
        // SAFETY: Both NUL-terminated names are relative to the live directory descriptor.
        if unsafe {
            libc::renameat(
                directory,
                self.name.as_ptr(),
                directory,
                SELECTION_NAME.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.published = true;
        Ok(())
    }
}

impl Drop for TemporarySelection<'_> {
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
    use std::{fs, os::unix::fs::symlink};

    fn temporary_root() -> PathBuf {
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let root =
            std::env::temp_dir().join(format!("dn-selection-{:016x}", u64::from_ne_bytes(random)));
        fs::create_dir(&root).unwrap();
        root.canonicalize().unwrap()
    }

    fn ticket() -> PairedActivationTicket {
        let id = "00000000-0000-4000-8000-000000000001";
        PairedActivationTicket {
            claims: PairedActivationClaims {
                version: 1,
                set_id: id.into(),
                manifest_sha256: "a".repeat(64),
                scope: Scope {
                    workspace_id: id.into(),
                    organization_id: id.into(),
                    installation_id: id.into(),
                },
                installer: Installer {
                    release_id: "prior".into(),
                    byte_count: 64,
                    sha256: "b".repeat(64),
                },
                schema_version: 4,
                cdhash: "c".repeat(40),
                target_root: format!("/fixture/paired-recoveries/{id}"),
                target_device: 0,
                target_inode: 1,
                database_device: 0,
                database_inode: 2,
                database_sha256: "d".repeat(64),
            },
            mac: "e".repeat(64),
        }
    }

    #[test]
    fn scheduling_replaces_pending_without_losing_the_previous_active_ticket() {
        let root = temporary_root();
        let active = RecoverySelection::Paired { ticket: ticket() };
        save_selection(&root, &active).unwrap();
        assert_eq!(read_selection(&root), Ok(active.clone()));

        for mac in ['1', '2'] {
            let mut candidate = ticket();
            candidate.mac = mac.to_string().repeat(64);
            schedule_paired(&root, candidate.clone()).unwrap();
            assert_eq!(
                read_selection(&root),
                Ok(RecoverySelection::PendingPaired {
                    ticket: candidate,
                    previous: Box::new(active.clone()),
                })
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn trial_only_becomes_active_after_supervisor_promotion() {
        let data_dir = temporary_root();
        let target = data_dir.join("workspace-data/paired-recoveries").join(ticket().claims.set_id);
        fs::create_dir_all(&target).unwrap();
        let mut approved = ticket();
        approved.claims.target_root = target.to_str().unwrap().into();
        schedule_paired(&data_dir, approved.clone()).unwrap();

        let workspace = crate::recovery_workspace::RecoveryWorkspace::new(data_dir.clone());
        assert_eq!(workspace.root().unwrap(), data_dir.join("workspace-data"));
        assert_eq!(workspace.resolve(workspace.pending().unwrap()).unwrap(), target);
        workspace.promote_paired_trial().unwrap();
        assert_eq!(workspace.root().unwrap(), target);
        assert_eq!(
            read_selection(&data_dir),
            Ok(RecoverySelection::Paired { ticket: approved }),
        );
        assert!(crate::recovery_workspace::RecoveryWorkspace::new(data_dir.clone()).pending().is_none());
        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn failed_or_superseded_trial_preserves_the_launch_fallback() {
        let data_dir = temporary_root();
        let prior = RecoverySelection::Recovered { recovery_id: ticket().claims.set_id };
        save_selection(&data_dir, &prior).unwrap();
        schedule_paired(&data_dir, ticket()).unwrap();

        let workspace = crate::recovery_workspace::RecoveryWorkspace::new(data_dir.clone());
        assert_eq!(workspace.active().unwrap(), prior);
        assert!(workspace.resolve(workspace.pending().unwrap()).is_err());
        workspace.reject_paired_trial();
        assert_eq!(workspace.active().unwrap(), prior);
        assert_eq!(read_selection(&data_dir), Ok(prior));

        schedule_paired(&data_dir, ticket()).unwrap();
        let workspace = crate::recovery_workspace::RecoveryWorkspace::new(data_dir.clone());
        save_selection(&data_dir, &RecoverySelection::Primary).unwrap();
        assert!(workspace.promote_paired_trial().is_err());
        workspace.reject_paired_trial();
        assert_eq!(read_selection(&data_dir), Ok(RecoverySelection::Primary));
        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn nested_pending_choices_are_rejected_on_read_and_write() {
        let pending = RecoverySelection::PendingPaired {
            ticket: ticket(),
            previous: Box::new(RecoverySelection::PendingPaired {
                ticket: ticket(),
                previous: Box::new(RecoverySelection::Primary),
            }),
        };
        assert_eq!(encode_selection(&pending), Err(SelectionError::InvalidRecord));
        let nested = serde_json::json!({
            "version": 1,
            "selection": {
                "kind": "pending_paired",
                "ticket": ticket(),
                "previous": {
                    "kind": "pending_paired",
                    "ticket": ticket(),
                    "previous": {"kind": "primary"},
                },
            },
        });
        assert_eq!(
            decode_selection(&serde_json::to_vec(&nested).unwrap()),
            Err(SelectionError::InvalidRecord)
        );
    }

    #[test]
    fn explicit_primary_can_reset_bad_contents_but_rejects_symlink() {
        let root = temporary_root();
        let state = root.join("workspace-selection");
        assert_eq!(read_selection(&root), Ok(RecoverySelection::Primary));
        let recovered = RecoverySelection::Recovered {
            recovery_id: "00000000-0000-4000-8000-000000000002".into(),
        };
        save_selection(&root, &recovered).unwrap();
        assert_eq!(read_selection(&root), Ok(recovered));
        fs::write(&state, b"bad record").unwrap();
        assert_eq!(read_selection(&root), Err(SelectionError::InvalidRecord));
        save_selection(&root, &RecoverySelection::Primary).unwrap();
        assert_eq!(read_selection(&root), Ok(RecoverySelection::Primary));
        fs::rename(&state, root.join("kept")).unwrap();
        symlink("kept", &state).unwrap();
        assert_eq!(
            save_selection(&root, &RecoverySelection::Primary),
            Err(SelectionError::InvalidRecord)
        );
        assert!(fs::symlink_metadata(&state).unwrap().is_symlink());
        assert_eq!(
            fs::read(root.join("kept")).unwrap(),
            PRIMARY_RECORD.as_bytes()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
