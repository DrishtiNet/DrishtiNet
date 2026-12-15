//! [INPUT]: Uses embedded L20 approval, selected release media, and the tracked native maintenance helper.
//! [OUTPUT]: Validates installer and media code identity receipts for capture and replay.
//! [POS]: Exchanges the private installer verification frame before native rollback capture consent.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    backup_operations::{BackupJobs, HelperWithPipes},
    paired_capture::{CaptureError, Installer},
    rollback_trust::ApprovedRelease,
};

const MAX_FRAME_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
pub(crate) struct ReleaseApproval<'a> {
    pub(crate) release_id: &'a str,
    pub(crate) version: &'a str,
    pub(crate) workspace_schema: u32,
    pub(crate) bundle_identifier: &'a str,
    pub(crate) team_id: &'a str,
}

struct StagedRoot {
    directory: PathBuf,
    path: PathBuf,
}

impl StagedRoot {
    fn create(release_directory: &Path, root: &[u8; 32]) -> io::Result<Self> {
        let parent = std::env::temp_dir().canonicalize()?;
        if parent.starts_with(release_directory) {
            return Err(io::Error::other(
                "Rollback trust needs a separate staging directory",
            ));
        }
        let mut template = parent
            .join("drishti-release.XXXXXX")
            .into_os_string()
            .into_vec();
        if template.contains(&0) {
            return Err(io::Error::other("Invalid temporary directory"));
        }
        template.push(0);
        // SAFETY: The mutable template is NUL-terminated and has six trailing X bytes.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        template.pop();
        let directory = PathBuf::from(OsString::from_vec(template));
        let staged = Self {
            path: directory.join("release-root.pub"),
            directory,
        };
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged.path)?
            .write_all(root)?;
        Ok(staged)
    }
}

impl Drop for StagedRoot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.directory);
    }
}

#[derive(Serialize)]
struct Request<'a> {
    version: u8,
    release_directory: &'a Path,
    trusted_root: &'a Path,
    approval: &'a ReleaseApproval<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installer: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    release_id: String,
    byte_count: u64,
    sha256: String,
    workspace_schema: u32,
}

pub(crate) fn verify_installer(
    jobs: &BackupJobs,
    release_directory: &Path,
    approved: &ApprovedRelease<'_>,
) -> Result<(Installer, u32), CaptureError> {
    let payload = request_receipt(jobs, release_directory, approved, None)?;
    decode_installer(&payload, &approved.approval())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleReceipt {
    release_id: String,
    byte_count: u64,
    sha256: String,
    architecture: String,
    hash_algorithm: String,
    cdhash: String,
}

pub(crate) fn verify_media_code(
    jobs: &BackupJobs,
    directory: &Path,
    name: &str,
    approved: &ApprovedRelease<'_>,
    installer: &Installer,
) -> Result<String, CaptureError> {
    let payload = request_receipt(jobs, directory, approved, Some(name))?;
    let receipt: BundleReceipt =
        serde_json::from_slice(&payload).map_err(|_| CaptureError::InvalidEvidence)?;
    if receipt.release_id != approved.approval().release_id
        || receipt.release_id != installer.release_id
        || receipt.byte_count != installer.byte_count
        || receipt.sha256 != installer.sha256
        || receipt.architecture != "arm64"
        || receipt.hash_algorithm != "sha256"
        || receipt.cdhash.len() != 40
        || !receipt
            .cdhash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CaptureError::InvalidEvidence);
    }
    Ok(receipt.cdhash)
}

fn request_receipt(
    jobs: &BackupJobs,
    release_directory: &Path,
    approved: &ApprovedRelease<'_>,
    installer: Option<&str>,
) -> Result<Vec<u8>, CaptureError> {
    if !release_directory.is_absolute()
        || release_directory.canonicalize().ok().as_deref() != Some(release_directory)
    {
        return Err(CaptureError::InvalidEvidence);
    }
    let staged = StagedRoot::create(release_directory, approved.release_root())
        .map_err(|_| CaptureError::HelperFailed)?;
    let approval = approved.approval();
    let request = serde_json::to_vec(&Request {
        version: if installer.is_some() { 2 } else { 1 },
        installer,
        release_directory,
        trusted_root: &staged.path,
        approval: &approval,
    })
    .map_err(|_| CaptureError::InvalidEvidence)?;
    if !(1..=MAX_FRAME_BYTES).contains(&request.len()) {
        return Err(CaptureError::InvalidEvidence);
    }
    let HelperWithPipes {
        helper,
        mut input,
        output,
    } = jobs
        .verify_installer()
        .map_err(|_| CaptureError::HelperFailed)?;
    input
        .write_all(&(request.len() as u32).to_be_bytes())
        .and_then(|_| input.write_all(&request))
        .map_err(|_| CaptureError::HelperFailed)?;
    drop(input);
    let receipt = read_payload(output)?;
    helper.finish().map_err(|_| CaptureError::HelperFailed)?;
    Ok(receipt)
}

fn read_payload(mut output: impl Read) -> Result<Vec<u8>, CaptureError> {
    let mut length = [0; 4];
    output
        .read_exact(&mut length)
        .map_err(|_| CaptureError::HelperFailed)?;
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&length) {
        return Err(CaptureError::HelperFailed);
    }
    let mut payload = vec![0; length];
    output
        .read_exact(&mut payload)
        .map_err(|_| CaptureError::HelperFailed)?;
    if !matches!(output.read_exact(&mut [0]), Err(error) if error.kind() == io::ErrorKind::UnexpectedEof)
    {
        return Err(CaptureError::HelperFailed);
    }
    Ok(payload)
}

fn decode_installer(
    payload: &[u8],
    approval: &ReleaseApproval<'_>,
) -> Result<(Installer, u32), CaptureError> {
    let receipt: Receipt =
        serde_json::from_slice(&payload).map_err(|_| CaptureError::InvalidEvidence)?;
    if receipt.release_id != approval.release_id
        || receipt.workspace_schema != approval.workspace_schema
        || !(1..=i64::MAX as u64).contains(&receipt.byte_count)
        || receipt.sha256.len() != 64
        || !receipt
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(CaptureError::InvalidEvidence);
    }
    Ok((
        Installer {
            release_id: receipt.release_id,
            byte_count: receipt.byte_count,
            sha256: receipt.sha256,
        },
        receipt.workspace_schema,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_receipt(
        output: impl Read,
        approval: &ReleaseApproval<'_>,
    ) -> Result<(Installer, u32), CaptureError> {
        decode_installer(&read_payload(output)?, approval)
    }

    const APPROVAL: ReleaseApproval<'static> = ReleaseApproval {
        release_id: "fixture-release",
        version: "1.2.3",
        workspace_schema: 4,
        bundle_identifier: "com.example.fixture",
        team_id: "ABCDEFGHIJ",
    };

    fn response() -> serde_json::Value {
        serde_json::json!({
            "release_id": APPROVAL.release_id,
            "workspace_schema": APPROVAL.workspace_schema,
            "byte_count": 100,
            "sha256": "a".repeat(64),
        })
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut framing = (payload.len() as u32).to_be_bytes().to_vec();
        framing.extend_from_slice(payload);
        framing
    }

    #[test]
    fn installer_receipt_matches_the_independent_approval() {
        let mut reply = response();
        let good = frame(reply.to_string().as_bytes());
        let (installer, schema) = read_receipt(good.as_slice(), &APPROVAL).ok().unwrap();
        assert_eq!(installer.release_id, APPROVAL.release_id);
        assert_eq!(installer.byte_count, 100);
        assert_eq!(installer.sha256, "a".repeat(64));
        assert_eq!(schema, APPROVAL.workspace_schema);

        for (field, value) in [
            ("release_id", serde_json::json!("other-release")),
            ("workspace_schema", serde_json::json!(2)),
            ("sha256", serde_json::json!("A".repeat(64))),
            ("byte_count", serde_json::json!(0)),
            ("unknown", serde_json::json!(true)),
        ] {
            reply[field] = value;
            let bytes = frame(reply.to_string().as_bytes());
            assert!(matches!(
                read_receipt(bytes.as_slice(), &APPROVAL),
                Err(CaptureError::InvalidEvidence)
            ));
            reply = response();
        }
    }

    #[test]
    fn installer_receipt_rejects_incomplete_or_extra_output() {
        let good = frame(response().to_string().as_bytes());
        let extra = [good.as_slice(), b"extra"].concat();
        for bytes in [
            b"ERROR\n".as_slice(),
            &good[..good.len() - 1],
            extra.as_slice(),
        ] {
            assert!(matches!(
                read_receipt(bytes, &APPROVAL),
                Err(CaptureError::HelperFailed)
            ));
        }
    }
}
