//! [INPUT]: Uses authenticated inspection receipts, the verified media CDHash, and one pinned supervisor reservation.
//! [OUTPUT]: Returns a typed activation ticket after replay and receipt identity both match the fresh approved evidence.
//! [POS]: Runs both inspections and replay under the supervisor’s dialog and quit fences.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, Read, Write},
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};

use serde::Deserialize;
use tauri::WebviewWindow;
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    backup_operations::HelperWithPipes,
    paired_capture::{write_bootstrap, Installer, PackFingerprint, Scope, VerifiedCaptureEvidence},
    recovery_selection::{PairedActivationTicket, SelectionError, MAX_PAIRED_TICKET_BYTES},
    rollback_evidence::PackRoots,
    telemetry_delivery::is_uuid,
    CaptureOwnership,
};

const REPLAY: &str = "Replay Recovery Copy";
const APPROVAL_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ConsentError {
    Unavailable,
    InvalidEvidence,
    Cancelled,
    Stale,
    KeyUnavailable,
    Unconfirmed { set_id: String },
}

#[derive(Eq, PartialEq)]
pub(crate) struct ReplayEvidence {
    artifacts: VerifiedCaptureEvidence,
    sealed_manifest_sha256: String,
    cdhash: String,
    set_id: String,
    source: PathBuf,
    target: PathBuf,
    generation: u64,
}

impl ReplayEvidence {
    /// Supply the authenticated set identity, verified installer receipt, and pinned source root.
    pub(crate) fn new(
        artifacts: VerifiedCaptureEvidence,
        sealed_manifest_sha256: String,
        cdhash: String,
        set_id: String,
        source: PathBuf,
        generation: u64,
    ) -> Result<Self, ConsentError> {
        let valid_id = |id: &str| {
            is_uuid(id)
                && matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
                && !id.bytes().any(|b| b.is_ascii_uppercase())
        };
        let valid_hex = |s: &str, size| {
            s.len() == size
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !valid_id(&set_id)
            || set_id.as_bytes()[14] != b'4'
            || !valid_hex(&sealed_manifest_sha256, 64)
            || !valid_hex(&cdhash, 40)
            || artifacts.validate().is_err()
            || !source.is_dir()
            || source
                .canonicalize()
                .map_err(|_| ConsentError::InvalidEvidence)?
                .as_os_str()
                != source.as_os_str()
        {
            return Err(ConsentError::InvalidEvidence);
        }
        let target = source.join("paired-recoveries").join(&set_id);
        Ok(Self {
            artifacts,
            sealed_manifest_sha256,
            cdhash,
            set_id,
            source,
            target,
            generation,
        })
    }

    fn replay_header(
        &self,
        roots: &PackRoots,
        retained: &[&[u8]],
    ) -> Result<Vec<u8>, ConsentError> {
        let roles = [&self.artifacts.active_pack, &self.artifacts.prior_pack];
        let mut sizes = roles.into_iter().flatten().map(|p| p.byte_count);
        if !sizes
            .by_ref()
            .eq(retained.iter().map(|data| data.len() as u64))
            || retained.iter().any(|data| data.len() > 16 * 1024 * 1024)
        {
            return Err(ConsentError::InvalidEvidence);
        }
        serde_json::to_vec(&serde_json::json!({
            "version": 2, "set_id": self.set_id, "scope": self.artifacts.scope,
            "installer": self.artifacts.installer, "schema_version": self.artifacts.schema_version,
            "packs": self.artifacts.packs(), "pack_roots": roots, "manifest_sha256": self.sealed_manifest_sha256,
            "cdhash": self.cdhash,
            "target_root": self.target.to_str().ok_or(ConsentError::InvalidEvidence)?,
        })).map_err(|_| ConsentError::InvalidEvidence)
    }

    fn matches_ticket(&self, ticket: &PairedActivationTicket) -> bool {
        let claims = &ticket.claims;
        claims.set_id == self.set_id
            && claims.manifest_sha256 == self.sealed_manifest_sha256
            && claims.scope == self.artifacts.scope
            && claims.installer == self.artifacts.installer
            && claims.schema_version == self.artifacts.schema_version
            && claims.cdhash == self.cdhash
            && self.target.to_str() == Some(claims.target_root.as_str())
    }
}

pub(crate) struct ReplayApproval {
    evidence: ReplayEvidence,
    expires_at: Instant,
}

impl ReplayApproval {
    fn from_result(
        evidence: ReplayEvidence,
        result: MessageDialogResult,
        decision_time: Instant,
    ) -> Result<Self, ConsentError> {
        if !matches!(result, MessageDialogResult::Custom(label) if label == REPLAY) {
            return Err(ConsentError::Cancelled);
        }
        Ok(Self {
            evidence,
            expires_at: decision_time + APPROVAL_TTL,
        })
    }

    pub(crate) fn replay(
        self,
        ownership: &CaptureOwnership,
        fresh: &ReplayEvidence,
        retained: &[&[u8]],
        roots: &PackRoots,
        key: &[u8; 32],
    ) -> Result<PairedActivationTicket, ConsentError> {
        let metadata = fresh.replay_header(roots, retained)?;
        let pipes = ownership
            .start_helper(|root, _, generation| {
                if root != fresh.source || generation != fresh.generation {
                    return Err(ConsentError::Stale);
                }
                self.consume(fresh)?;
                ownership
                    .reservation
                    .replay(root)
                    .map_err(|_| ConsentError::Unavailable)
            })
            .map_err(|_| ConsentError::Unavailable)??;
        replay_exchange(pipes, key, &metadata, retained, fresh)
    }

    /// Call at handoff with a freshly verified snapshot under the operation's generation fence.
    pub(crate) fn consume(self, current: &ReplayEvidence) -> Result<(), ConsentError> {
        self.consume_at(current, Instant::now())
    }

    fn consume_at(self, current: &ReplayEvidence, now: Instant) -> Result<(), ConsentError> {
        self.require_current(current, now)
    }

    fn require_current(&self, current: &ReplayEvidence, now: Instant) -> Result<(), ConsentError> {
        if now >= self.expires_at || self.evidence != *current {
            return Err(ConsentError::Stale);
        }
        Ok(())
    }
}

fn replay_exchange(
    pipes: HelperWithPipes,
    key: &[u8; 32],
    metadata: &[u8],
    retained: &[&[u8]],
    fresh: &ReplayEvidence,
) -> Result<PairedActivationTicket, ConsentError> {
    let HelperWithPipes { helper, mut input, output } = pipes;
    let uncertain = || ConsentError::Unconfirmed { set_id: fresh.set_id.clone() };
    write_bootstrap(&mut input, key, metadata).map_err(|_| uncertain())?;
    for bytes in retained {
        input.write_all(bytes).map_err(|_| uncertain())?;
    }
    drop(input);
    let ticket = read_ticket(output).map_err(|_| uncertain())?;
    helper.finish().map_err(|_| uncertain())?;
    if !fresh.matches_ticket(&ticket) {
        return Err(uncertain());
    }
    Ok(ticket)
}

fn read_ticket(mut output: impl Read) -> Result<PairedActivationTicket, SelectionError> {
    let mut length = [0; 4];
    output.read_exact(&mut length).map_err(|_| SelectionError::InvalidRecord)?;
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=MAX_PAIRED_TICKET_BYTES).contains(&length) {
        return Err(SelectionError::InvalidRecord);
    }
    let mut bytes = vec![0; length];
    output.read_exact(&mut bytes).map_err(|_| SelectionError::InvalidRecord)?;
    if !matches!(output.read_exact(&mut [0]), Err(error) if error.kind() == io::ErrorKind::UnexpectedEof) {
        return Err(SelectionError::InvalidRecord);
    }
    PairedActivationTicket::from_json(&bytes)
}

/// Wait outside the quit fence so shutdown can release the supervisor during an open sheet.
pub(crate) fn wait_live<T>(
    ownership: &CaptureOwnership, receiver: mpsc::Receiver<T>,
) -> Result<T, ConsentError> {
    loop {
        ownership.quit.while_live(|| ()).map_err(|_| ConsentError::Unavailable)?;
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(value) => return Ok(value),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(ConsentError::Cancelled),
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
}

pub(crate) fn confirm(
    window: &WebviewWindow,
    ownership: &CaptureOwnership,
    evidence: ReplayEvidence,
    release_version: &str,
) -> Result<ReplayApproval, ConsentError> {
    let (sender, receiver) = mpsc::sync_channel(1);
    crate::native_confirmation::show(window, "Replay verified rollback set?", format!(
        "Prior release: {} ({})\nInstaller SHA-256: {}\nWorkspace ID: {}\nRollback set: {}\nManifest SHA-256: {}\nRecovery copy: {:?}\n\nReplay pending telemetry into this recovery copy? Monitoring will stay off.",
        evidence.artifacts.installer.release_id, release_version, evidence.artifacts.installer.sha256, evidence.artifacts.scope.workspace_id,
        evidence.set_id, evidence.sealed_manifest_sha256, evidence.target,
    ), REPLAY, move |result| {
        let _ = sender.try_send((result, Instant::now()));
    });
    let (result, decision_time) = wait_live(ownership, receiver)?;
    ReplayApproval::from_result(evidence, result, decision_time)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inspection {
    version: u8,
    manifest_version: u8,
    set_id: String,
    manifest_sha256: String,
    scope: Scope,
    installer: Installer,
    schema_version: u32,
    packs: Vec<InspectedPack>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectedPack {
    role: String,
    pack_id: String,
    revision: u64,
    signing_key_id: String,
    byte_count: u64,
    sha256: String,
}

pub(crate) struct SelectedSet<'a> {
    pub(crate) id: &'a str,
    pub(crate) installer: &'a Installer,
    pub(crate) cdhash: &'a str,
    pub(crate) scope: &'a Scope,
    pub(crate) schema: u32,
}

impl SelectedSet<'_> {
    pub(crate) fn inspect(
        &self, ownership: &CaptureOwnership, key: &[u8; 32], roots: &PackRoots,
    ) -> Result<ReplayEvidence, ConsentError> {
        let HelperWithPipes { helper, mut input, mut output } = ownership
            .start_helper(|root, _, _| ownership.reservation.inspect(root))
            .map_err(|_| ConsentError::Unavailable)?
            .map_err(|_| ConsentError::Unavailable)?;
        let request = serde_json::to_vec(&serde_json::json!({"version": 1, "set_id": self.id}))
            .map_err(|_| ConsentError::InvalidEvidence)?;
        write_bootstrap(&mut input, key, &request).map_err(|_| ConsentError::Unavailable)?;
        drop(input);
        let mut length = [0; 4];
        output.read_exact(&mut length).map_err(|_| ConsentError::Unavailable)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(1..=128 * 1024).contains(&length) {
            return Err(ConsentError::InvalidEvidence);
        }
        let mut bytes = vec![0; length];
        output.read_exact(&mut bytes).map_err(|_| ConsentError::Unavailable)?;
        if output.read(&mut [0]).map_err(|_| ConsentError::Unavailable)? != 0 {
            return Err(ConsentError::InvalidEvidence);
        }
        helper.finish().map_err(|_| ConsentError::Unavailable)?;
        let receipt: Inspection = serde_json::from_slice(&bytes).map_err(|_| ConsentError::InvalidEvidence)?;
        if receipt.version != 1 || receipt.manifest_version != 2 || receipt.set_id != self.id
            || receipt.scope != *self.scope || receipt.schema_version != self.schema
            || receipt.installer != *self.installer
        {
            return Err(ConsentError::InvalidEvidence);
        }
        let mut artifacts = VerifiedCaptureEvidence {
            installer: self.installer.clone(), scope: receipt.scope,
            schema_version: self.schema, active_pack: None, prior_pack: None,
        };
        for pack in receipt.packs {
            if !roots.contains_key(pack.signing_key_id.as_str())
                || !(1..=16 * 1024 * 1024).contains(&pack.byte_count)
            {
                return Err(ConsentError::InvalidEvidence);
            }
            let slot = match pack.role.as_str() {
                "active" if artifacts.active_pack.is_none() => &mut artifacts.active_pack,
                "prior" if artifacts.prior_pack.is_none() => &mut artifacts.prior_pack,
                _ => return Err(ConsentError::InvalidEvidence),
            };
            *slot = Some(PackFingerprint {
                pack_id: pack.pack_id, revision: pack.revision, signing_key_id: pack.signing_key_id,
                byte_count: pack.byte_count, sha256: pack.sha256,
            });
        }
        if artifacts.active_pack.is_none() && artifacts.prior_pack.is_some() {
            return Err(ConsentError::InvalidEvidence);
        }
        ReplayEvidence::new(artifacts, receipt.manifest_sha256, self.cdhash.to_owned(), receipt.set_id,
                            ownership.workspace.clone(), ownership.generation)
    }
}

impl ReplayEvidence {
    pub(crate) fn required_packs(&self) -> impl Iterator<Item = &PackFingerprint> {
        [&self.artifacts.active_pack, &self.artifacts.prior_pack].into_iter().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paired_capture::{Installer, Scope};

    fn fixture() -> ReplayEvidence {
        let id = "73cd295a-0f86-494d-8766-58974243d96b";
        ReplayEvidence::new(
            VerifiedCaptureEvidence {
                installer: Installer {
                    release_id: "prior".into(),
                    byte_count: 64,
                    sha256: "a".repeat(64),
                },
                schema_version: 4,
                active_pack: None,
                prior_pack: None,
                scope: Scope {
                    installation_id: "d6c46174-700d-45a1-aa75-386b240ccdb7".into(),
                    organization_id: "def5fd74-7706-451d-9afc-cb598a84658b".into(),
                    workspace_id: "6ac6469d-54fc-4332-b15f-7eaac24e1959".into(),
                },
            },
            "b".repeat(64),
            "c".repeat(40),
            id.into(),
            PathBuf::from("/"),
            7,
        )
        .unwrap()
    }

    fn approve(now: Instant) -> ReplayApproval {
        ReplayApproval::from_result(fixture(), MessageDialogResult::Custom(REPLAY.into()), now)
            .unwrap()
    }

    fn ticket_json(evidence: &ReplayEvidence) -> serde_json::Value {
        serde_json::json!({
            "claims": {
                "version": 1,
                "set_id": evidence.set_id,
                "manifest_sha256": evidence.sealed_manifest_sha256,
                "scope": evidence.artifacts.scope,
                "installer": evidence.artifacts.installer,
                "schema_version": evidence.artifacts.schema_version,
                "cdhash": evidence.cdhash,
                "target_root": evidence.target.to_str().unwrap(),
                "target_device": 0,
                "target_inode": 1,
                "database_device": 0,
                "database_inode": 2,
                "database_sha256": "d".repeat(64),
            },
            "mac": "e".repeat(64),
        })
    }

    #[test]
    fn framed_ticket_requires_exact_eof_and_strict_object_fields() {
        let mut json = ticket_json(&fixture());
        let frame = |json: &serde_json::Value| {
            let payload = serde_json::to_vec(json).unwrap();
            let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
            frame.extend(payload);
            frame
        };
        let mut framed = frame(&json);
        assert!(read_ticket(framed.as_slice()).is_ok());
        assert!(read_ticket(&framed[..framed.len() - 1]).is_err());
        framed.push(b'\n');
        assert!(read_ticket(framed.as_slice()).is_err());
        assert!(read_ticket(4097u32.to_be_bytes().as_slice()).is_err());

        json["claims"]["installer"] = serde_json::json!(["prior", 64, "a".repeat(64)]);
        assert!(read_ticket(frame(&json).as_slice()).is_err());
    }

    #[test]
    fn replay_ticket_must_match_each_approved_identity() {
        let evidence = fixture();
        let json = ticket_json(&evidence);
        let parse = |json: &serde_json::Value| {
            PairedActivationTicket::from_json(&serde_json::to_vec(json).unwrap()).unwrap()
        };
        assert!(evidence.matches_ticket(&parse(&json)));
        let mut scope = json["claims"]["scope"].clone();
        scope["installation_id"] = serde_json::json!("73cd295a-0f86-494d-8766-58974243d96b");
        let mut installer = json["claims"]["installer"].clone();
        installer["byte_count"] = serde_json::json!(65);
        for (field, replacement) in [
            ("set_id", serde_json::json!("00000000-0000-4000-8000-000000000001")),
            ("manifest_sha256", serde_json::json!("f".repeat(64))),
            ("scope", scope),
            ("installer", installer),
            ("schema_version", serde_json::json!(5)),
            ("cdhash", serde_json::json!("a".repeat(40))),
            ("target_root", serde_json::json!(format!("{}/", evidence.target.display()))),
        ] {
            let mut changed = json.clone();
            changed["claims"][field] = replacement;
            assert!(!evidence.matches_ticket(&parse(&changed)), "{field}");
        }
    }

    #[test]
    fn lost_receipt_after_input_returns_original_set_and_reaps_helper() {
        let jobs = crate::backup_operations::BackupJobs::default();
        let reserved = jobs.reserve_capture().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "/bin/cat >/dev/null"]);
        let pipes = reserved.begin_fixture(command, Duration::from_secs(5)).unwrap();
        let evidence = fixture();
        assert_eq!(replay_exchange(pipes, &[0; 32], b"{}", &[], &evidence),
                   Err(ConsentError::Unconfirmed { set_id: evidence.set_id }));
        drop(reserved);
        assert!(jobs.reserve_capture().is_some());
    }

    #[test]
    fn named_consent_admits_exact_snapshot_once() {
        let now = Instant::now();
        assert_eq!(approve(now).consume(&fixture()), Ok(()));
    }

    #[test]
    fn cancel_and_dismissal_withhold_approval() {
        for result in [
            MessageDialogResult::Custom("Cancel".into()),
            MessageDialogResult::Cancel,
            MessageDialogResult::Ok,
            MessageDialogResult::No,
            MessageDialogResult::Yes,
        ] {
            assert!(matches!(
                ReplayApproval::from_result(fixture(), result, Instant::now()),
                Err(ConsentError::Cancelled)
            ));
        }
    }

    #[test]
    fn deadline_expires_at_boundary() {
        let now = Instant::now();
        assert_eq!(
            approve(now).consume_at(&fixture(), now + APPROVAL_TTL),
            Err(ConsentError::Stale)
        );
    }

    #[test]
    fn changed_sealed_bytes_under_same_uuid_require_consent() {
        let now = Instant::now();
        let mut changed = fixture();
        changed.sealed_manifest_sha256 = "c".repeat(64);
        assert_eq!(
            approve(now).consume_at(&changed, now),
            Err(ConsentError::Stale)
        );
    }

    #[test]
    fn changed_target_requires_consent() {
        let now = Instant::now();
        let mut changed = fixture();
        changed.target = PathBuf::from("/other-copy");
        assert_eq!(
            approve(now).consume_at(&changed, now),
            Err(ConsentError::Stale)
        );
    }

    #[test]
    fn stale_operation_generation_requires_consent() {
        let now = Instant::now();
        let mut changed = fixture();
        changed.generation += 1;
        assert_eq!(
            approve(now).consume_at(&changed, now),
            Err(ConsentError::Stale)
        );
    }
}
