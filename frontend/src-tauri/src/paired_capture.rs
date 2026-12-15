//! [INPUT]: Uses selected release media, embedded format approval, live broker evidence, and native confirmation.
//! [OUTPUT]: Provides native capture and shared scope and installer identities for replay tickets.
//! [POS]: Binds one consent decision to exact evidence before acquiring the backup key and requesting supervisor ownership.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    backup_keychain::key_for_recovery,
    backup_operations::{BackupJobs, Helper, HelperWithPipes},
    desktop_features::{ensure_current, NativeFileActions},
    recovery_workspace::RecoveryWorkspace,
    rollback_evidence::{self, LiveEvidence, PackRoots},
    rollback_installer::verify_installer,
    rollback_trust::approved_release,
    runtime_status::{EnginePhase, EngineStatus, RuntimeStatus},
    telemetry_delivery::is_uuid,
    telemetry_spool::{SpoolRecord, TelemetrySpool},
    CaptureFailure, EngineWorker,
};

const MAX_METADATA_BYTES: usize = 128 * 1024;
const APPROVAL_TTL: Duration = Duration::from_secs(30);
const CREATE_COPY: &str = "Create Rollback Copy";

struct ApprovedCapture {
    request: VerifiedCaptureRequest,
    expires_at: Instant,
}

pub(crate) struct VerifiedCaptureRequest {
    pub(crate) generation: u64,
    pub(crate) workspace: PathBuf,
    pub(crate) evidence: VerifiedCaptureEvidence,
}

#[derive(PartialEq, Eq)]
pub(crate) struct VerifiedCaptureEvidence {
    pub(crate) scope: Scope,
    pub(crate) installer: Installer,
    pub(crate) schema_version: u32,
    // Each None represents independently verified absence for that role.
    pub(crate) active_pack: Option<PackFingerprint>,
    pub(crate) prior_pack: Option<PackFingerprint>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub(crate) workspace_id: String,
    pub(crate) organization_id: String,
    pub(crate) installation_id: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Installer {
    pub(crate) release_id: String,
    pub(crate) byte_count: u64,
    pub(crate) sha256: String,
}

impl Scope {
    pub(crate) fn is_valid(&self) -> bool {
        [&self.workspace_id, &self.organization_id, &self.installation_id]
            .into_iter()
            .all(|id| {
                is_uuid(id)
                    && matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
                    && !id.bytes().any(|byte| byte.is_ascii_uppercase())
            })
    }
}

impl Installer {
    pub(crate) fn is_valid(&self) -> bool {
        !self.release_id.trim().is_empty()
            && !self.release_id.chars().any(char::is_control)
            && valid_fingerprint(self.byte_count, &self.sha256)
    }
}

fn valid_fingerprint(byte_count: u64, sha256: &str) -> bool {
    byte_count > 0
        && sha256.len() == 64
        && sha256.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum PackRole {
    Active,
    Prior,
}

#[derive(Serialize)]
pub(crate) struct Pack<'a> {
    role: PackRole,
    #[serde(flatten)]
    fingerprint: &'a PackFingerprint,
}

#[derive(PartialEq, Eq, Serialize)]
pub(crate) struct PackFingerprint {
    pub(crate) pack_id: String,
    pub(crate) revision: u64,
    pub(crate) signing_key_id: String,
    pub(crate) byte_count: u64,
    pub(crate) sha256: String,
}

#[derive(Serialize)]
struct CaptureMetadata<'a> {
    version: u8,
    set_id: &'a str,
    scope: &'a Scope,
    installer: &'a Installer,
    schema_version: u32,
    packs: &'a [Pack<'a>],
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_roots: Option<&'a PackRoots<'a>>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CaptureOutcome {
    Published { set_id: String },
    PublicationUncertain { set_id: String },
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CaptureError {
    Cancelled,
    MissingEvidence,
    StaleEvidence,
    InvalidEvidence,
    KeyUnavailable,
    SpoolUnavailable,
    HelperFailed,
    Stop(CaptureFailure),
}

impl VerifiedCaptureEvidence {
    pub(crate) fn packs(&self) -> Vec<Pack<'_>> {
        [
            (PackRole::Active, self.active_pack.as_ref()),
            (PackRole::Prior, self.prior_pack.as_ref()),
        ]
        .into_iter()
        .filter_map(|(role, fingerprint)| fingerprint.map(|fingerprint| Pack { role, fingerprint }))
        .collect()
    }

    pub(crate) fn validate(&self) -> Result<(), CaptureError> {
        if !self.scope.is_valid() || self.schema_version == 0 || !self.installer.is_valid() {
            return Err(CaptureError::InvalidEvidence);
        }
        for pack in [&self.active_pack, &self.prior_pack].into_iter().flatten() {
            if pack.pack_id.is_empty()
                || pack.signing_key_id.is_empty()
                || pack.revision == 0
                || !valid_fingerprint(pack.byte_count, &pack.sha256)
            {
                return Err(CaptureError::InvalidEvidence);
            }
        }
        Ok(())
    }
}

impl VerifiedCaptureRequest {
    fn require_target(&self, root: &Path, status: RuntimeStatus) -> Result<(), CaptureError> {
        if root != self.workspace.as_path()
            || status.phase != EnginePhase::Ready
            || status.generation != self.generation
        {
            return Err(CaptureError::StaleEvidence);
        }
        Ok(())
    }

    fn read_current(
        &self,
        app: &AppHandle,
        roots: &PackRoots<'_>,
    ) -> Result<VerifiedCaptureEvidence, CaptureError> {
        let root = app
            .state::<RecoveryWorkspace>()
            .root()
            .map_err(|_| CaptureError::MissingEvidence)?;
        // The same path must match the supervisor's pinned launch root.
        require_canonical_root(&root)?;
        let state = app.state::<EngineStatus>();
        self.require_target(&root, state.snapshot())?;
        let engine = state
            .connection()
            .filter(|engine| engine.generation() == self.generation)
            .ok_or(CaptureError::StaleEvidence)?;
        let evidence = rollback_evidence::read(&engine, roots)?;
        ensure_current(&state, &engine).map_err(|_| CaptureError::StaleEvidence)?;
        Ok(with_installer(evidence, self.evidence.installer.clone()))
    }
}

fn with_installer(snapshot: LiveEvidence, installer: Installer) -> VerifiedCaptureEvidence {
    VerifiedCaptureEvidence {
        scope: snapshot.scope,
        installer,
        schema_version: snapshot.schema_version,
        active_pack: snapshot.active_pack,
        prior_pack: snapshot.prior_pack,
    }
}

fn require_canonical_root(root: &Path) -> Result<(), CaptureError> {
    let canonical = root.canonicalize().map_err(|_| CaptureError::MissingEvidence)?;
    if canonical.as_path() != root || !canonical.is_dir() {
        return Err(CaptureError::StaleEvidence);
    }
    Ok(())
}

fn confirm_capture(window: &WebviewWindow, request: &VerifiedCaptureRequest) -> MessageDialogResult {
    let (sender, receiver) = mpsc::sync_channel(1);
    crate::native_confirmation::show(window, "Create encrypted rollback copy?", format!(
            "Prior release: {}\nWorkspace: {}\n\n\
             DrishtiNet will temporarily stop monitoring and create an encrypted rollback copy \
             of this workspace and its pending telemetry.",
            request.evidence.installer.release_id,
            request.workspace.display(),
        ), CREATE_COPY, move |result| {
            let _ = sender.try_send(result);
        });
    receiver.recv().unwrap_or_default()
}

impl ApprovedCapture {
    fn after_consent(
        request: VerifiedCaptureRequest,
        result: MessageDialogResult,
        now: Instant,
    ) -> Result<Self, CaptureError> {
        if !matches!(result, MessageDialogResult::Custom(label) if label == CREATE_COPY) {
            return Err(CaptureError::Cancelled);
        }
        Ok(Self { request, expires_at: now + APPROVAL_TTL })
    }

    fn require_current(
        &self,
        evidence: Result<VerifiedCaptureEvidence, CaptureError>,
        now: Instant,
    ) -> Result<(), CaptureError> {
        self.require_fresh(now)?;
        if self.request.evidence != evidence? {
            return Err(CaptureError::StaleEvidence);
        }
        Ok(())
    }

    fn require_fresh(&self, now: Instant) -> Result<(), CaptureError> {
        if now >= self.expires_at {
            return Err(CaptureError::StaleEvidence);
        }
        Ok(())
    }
}

/// Run on a native background thread with independently retained release media.
/// The helper rechecks the principal and pack roles under the stopped writer lease.
pub(crate) fn capture(
    app: &AppHandle,
    release_id: &str,
    release_directory: &Path,
) -> Result<CaptureOutcome, CaptureError> {
    let window = app.get_webview_window("main").ok_or(CaptureError::MissingEvidence)?;
    let actions = app.state::<NativeFileActions>();
    let dialog_guard = actions.0.try_lock().map_err(|_| CaptureError::Stop(CaptureFailure::Busy))?;
    let approved = approved_release(release_id).map_err(|_| CaptureError::MissingEvidence)?;
    let pack_roots = approved.intel_roots().map(|(key_id, raw)| {
        let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
        (key_id, hex)
    }).collect();
    let workspace = app.state::<RecoveryWorkspace>().root().map_err(|_| CaptureError::MissingEvidence)?;
    require_canonical_root(&workspace)?;
    let state = app.state::<EngineStatus>();
    let engine = state.connection().ok_or(CaptureError::MissingEvidence)?;
    let (installer, schema) = verify_installer(&app.state::<BackupJobs>(), release_directory, &approved)?;
    let live = rollback_evidence::read(&engine, &pack_roots)?;
    ensure_current(&state, &engine).map_err(|_| CaptureError::StaleEvidence)?;
    if schema != live.schema_version {
        return Err(CaptureError::StaleEvidence);
    }
    let request = VerifiedCaptureRequest {
        generation: engine.generation(),
        workspace,
        evidence: with_installer(live, installer),
    };
    request.evidence.validate()?;
    let result = confirm_capture(&window, &request);
    let approval = ApprovedCapture::after_consent(request, result, Instant::now())?;
    let request = &approval.request;
    let evidence = &request.evidence;
    approval.require_current(request.read_current(app, &pack_roots), Instant::now())?;

    let set_id = new_set_id()?;
    let packs = evidence.packs();
    let mut header = CaptureMetadata {
        version: 1,
        set_id: &set_id,
        scope: &evidence.scope,
        installer: &evidence.installer,
        schema_version: evidence.schema_version,
        packs: &packs,
        pack_roots: None,
    };
    let verification_metadata =
        serde_json::to_vec(&header).map_err(|_| CaptureError::InvalidEvidence)?;
    header.version = approved.capture_protocol_version();
    header.pack_roots = Some(&pack_roots);
    let metadata = serde_json::to_vec(&header).map_err(|_| CaptureError::InvalidEvidence)?;
    metadata_length(&metadata)?;
    approval.require_fresh(Instant::now())?;
    let key = key_for_recovery().map_err(|_| CaptureError::KeyUnavailable)?;
    approval.require_fresh(Instant::now())?;
    // The supervisor takes this guard itself and retains it through capture ownership.
    drop(dialog_guard);
    let ownership = EngineWorker::stop_for_capture(
        app,
        request.generation,
        request.workspace.clone(),
        approval.expires_at,
    )
    .map_err(CaptureError::Stop)?;
    // A competing native action could have completed before the supervisor acquired the guard.
    require_canonical_root(&ownership.workspace)?;
    let ApprovedCapture { request, expires_at } = approval;
    let pipes = ownership
        .start_helper(|workspace, _, _| {
            if Instant::now() >= expires_at {
                return Err(CaptureError::StaleEvidence);
            }
            ownership.reservation.begin(workspace).map_err(|_| CaptureError::HelperFailed)
        })
        .map_err(CaptureError::Stop)??;
    let outcome = exchange(pipes, key.as_bytes(), &metadata, set_id, || {
        TelemetrySpool::capture_stopped(
            &ownership.workspace,
            &request.evidence.scope.installation_id,
            ownership.recovered,
        )
        .map_err(|_| CaptureError::SpoolUnavailable)
    })?;
    let CaptureOutcome::PublicationUncertain { set_id } = outcome else {
        return Ok(outcome);
    };
    // The capture helper has exited. The reservation excludes other helpers during verification.
    let verified = match ownership.start_helper(|workspace, _, _| {
        ownership.reservation.verify(workspace)
    }) {
        Ok(Ok(pipes)) => verify_publication(pipes, key.as_bytes(), &verification_metadata).is_ok(),
        _ => false,
    };
    Ok(if verified {
        CaptureOutcome::Published { set_id }
    } else {
        CaptureOutcome::PublicationUncertain { set_id }
    })
}

fn new_set_id() -> Result<String, CaptureError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| CaptureError::HelperFailed)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id = u128::from_be_bytes(bytes);
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        id >> 96,
        (id >> 80) & 0xffff,
        (id >> 64) & 0xffff,
        (id >> 48) & 0xffff,
        id & 0xffffffffffff,
    ))
}

fn metadata_length(metadata: &[u8]) -> Result<[u8; 4], CaptureError> {
    if !(1..=MAX_METADATA_BYTES).contains(&metadata.len()) {
        return Err(CaptureError::InvalidEvidence);
    }
    Ok((metadata.len() as u32).to_be_bytes())
}

pub(crate) fn write_bootstrap(
    output: &mut impl Write,
    key: &[u8; 32],
    metadata: &[u8],
) -> Result<(), CaptureError> {
    let length = metadata_length(metadata)?;
    output.write_all(key)
        .and_then(|_| output.write_all(&length))
        .and_then(|_| output.write_all(metadata))
        .map_err(|_| CaptureError::HelperFailed)
}

fn write_spool(output: &mut impl Write, records: Option<&[SpoolRecord]>) -> io::Result<()> {
    match records {
        None => output.write_all(&[0])?,
        Some(records) => {
            output.write_all(&[1])?;
            output.write_all(&(records.len() as u16).to_be_bytes())?;
            for record in records {
                output.write_all(record.session_id.as_bytes())?;
                output.write_all(&record.seq.to_be_bytes())?;
                output.write_all(&(record.payload.len() as u32).to_be_bytes())?;
                output.write_all(&record.payload)?;
            }
        }
    }
    output.write_all(b"DONE")
}

fn read_status(input: &mut impl Read, expected: &[u8]) -> Result<(), CaptureError> {
    for byte in expected {
        let mut actual = [0];
        input.read_exact(&mut actual).map_err(|_| CaptureError::HelperFailed)?;
        if actual[0] != *byte {
            return Err(CaptureError::HelperFailed);
        }
    }
    Ok(())
}

pub(crate) fn confirm_helper_success(
    mut output: impl Read,
    helper: &Helper,
) -> Result<(), CaptureError> {
    read_status(&mut output, b"OK\n")?;
    if !matches!(output.read_exact(&mut [0]), Err(error) if error.kind() == io::ErrorKind::UnexpectedEof) {
        return Err(CaptureError::HelperFailed);
    }
    helper.finish().map_err(|_| CaptureError::HelperFailed)
}

fn verify_publication(
    pipes: HelperWithPipes,
    key: &[u8; 32],
    metadata: &[u8],
) -> Result<(), CaptureError> {
    let HelperWithPipes { helper, mut input, output } = pipes;
    write_bootstrap(&mut input, key, metadata)?;
    drop(input);
    confirm_helper_success(output, &helper)
}

fn exchange(
    pipes: HelperWithPipes,
    key: &[u8; 32],
    metadata: &[u8],
    set_id: String,
    read_spool: impl FnOnce() -> Result<Option<Vec<SpoolRecord>>, CaptureError>,
) -> Result<CaptureOutcome, CaptureError> {
    let HelperWithPipes { helper, mut input, mut output } = pipes;
    write_bootstrap(&mut input, key, metadata)?;
    read_status(&mut output, b"READY\n")?;
    let spool = read_spool()?;
    write_spool(&mut input, spool.as_deref()).map_err(|_| CaptureError::HelperFailed)?;
    drop(input);

    // DONE and EOF allow publication. A failed receipt from here can follow the rename.
    let confirmed = confirm_helper_success(output, &helper).is_ok();
    if spool.is_none() {
        return Err(CaptureError::SpoolUnavailable);
    }
    Ok(if confirmed {
        CaptureOutcome::Published { set_id }
    } else {
        CaptureOutcome::PublicationUncertain { set_id }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_operations::{BackupJobs, CaptureReservation};
    use std::{process::Command, sync::mpsc, thread};

    const SET_ID: &str = "20a1b117-7c79-4e64-b178-391093606825";
    const SESSION_ID: &str = "331fc693-d3be-470c-8d0f-062115d77127";
    const WORKSPACE_ID: &str = "8570c2ca-8acb-446e-a3bf-612f35aef667";
    const ORGANIZATION_ID: &str = "def5fd74-7706-451d-9afc-cb598a84658b";
    const KEY: [u8; 32] = [0xaa; 32];
    const FIXTURE_TIMEOUT: Duration = Duration::from_secs(3);

    fn evidence() -> VerifiedCaptureEvidence {
        VerifiedCaptureEvidence {
            scope: Scope {
                workspace_id: WORKSPACE_ID.into(),
                organization_id: ORGANIZATION_ID.into(),
                installation_id: SESSION_ID.into(),
            },
            installer: Installer {
                release_id: "fixture-release".into(),
                byte_count: 100,
                sha256: "a".repeat(64),
            },
            schema_version: 4,
            active_pack: Some(PackFingerprint {
                pack_id: "fixture-pack".into(),
                revision: 2,
                signing_key_id: "fixture-key".into(),
                byte_count: 102,
                sha256: "b".repeat(64),
            }),
            prior_pack: None,
        }
    }

    fn request() -> VerifiedCaptureRequest {
        VerifiedCaptureRequest {
            generation: 7,
            workspace: PathBuf::from("/fixture"),
            evidence: evidence(),
        }
    }

    fn metadata() -> Vec<u8> {
        let evidence = evidence();
        serde_json::to_vec(&CaptureMetadata {
            version: 1,
            set_id: SET_ID,
            scope: &evidence.scope,
            installer: &evidence.installer,
            schema_version: evidence.schema_version,
            packs: &evidence.packs(),
            pack_roots: None,
        })
        .unwrap()
    }

    fn helper(reservation: &CaptureReservation, script: &str, timeout: Duration) -> HelperWithPipes {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).env_clear();
        reservation.begin_fixture(command, timeout).unwrap()
    }

    #[test]
    fn cancellation_and_generic_dialog_results_never_issue_approval() {
        for result in [
            MessageDialogResult::Cancel,
            MessageDialogResult::No,
            MessageDialogResult::Ok,
            MessageDialogResult::Yes,
            MessageDialogResult::Custom("Cancel".into()),
        ] {
            assert!(matches!(
                ApprovedCapture::after_consent(request(), result, Instant::now()),
                Err(CaptureError::Cancelled),
            ));
        }
    }

    #[test]
    fn explicit_consent_admits_exact_current_evidence_until_expiry() {
        let now = Instant::now();
        let request = request();
        assert_eq!(request.evidence.validate(), Ok(()));
        let approval = ApprovedCapture::after_consent(
            request, MessageDialogResult::Custom(CREATE_COPY.into()), now,
        ).unwrap();
        assert_eq!(approval.require_current(Ok(evidence()), now), Ok(()));
        assert_eq!(
            approval.require_current(Ok(evidence()), now + APPROVAL_TTL),
            Err(CaptureError::StaleEvidence),
        );
    }

    #[test]
    fn stale_engine_or_different_workspace_rejects_the_target() {
        let request = request();
        let ready = RuntimeStatus { phase: EnginePhase::Ready, generation: request.generation };
        assert_eq!(request.require_target(Path::new("/fixture"), ready), Ok(()));
        for (root, status) in [
            ("/other", ready),
            ("/fixture", RuntimeStatus { generation: ready.generation + 1, ..ready }),
            ("/fixture", RuntimeStatus { phase: EnginePhase::Stopping, ..ready }),
        ] {
            assert_eq!(request.require_target(Path::new(root), status), Err(CaptureError::StaleEvidence));
        }
    }

    #[test]
    fn consent_rejects_changed_or_unavailable_evidence() {
        let now = Instant::now();
        let approve = || ApprovedCapture::after_consent(
            request(), MessageDialogResult::Custom(CREATE_COPY.into()), now,
        ).unwrap();
        let changes: [fn(&mut VerifiedCaptureEvidence); 9] = [
            |value| value.scope.installation_id = WORKSPACE_ID.into(),
            |value| value.scope.workspace_id = SESSION_ID.into(),
            |value| value.scope.organization_id = WORKSPACE_ID.into(),
            |value| value.installer.release_id = "other-release".into(),
            |value| value.installer.byte_count += 1,
            |value| value.installer.sha256 = "c".repeat(64),
            |value| value.schema_version += 1,
            |value| value.active_pack.as_mut().unwrap().sha256 = "d".repeat(64),
            |value| value.prior_pack = value.active_pack.take(),
        ];
        for change in changes {
            let mut changed = evidence();
            change(&mut changed);
            assert_eq!(approve().require_current(Ok(changed), now), Err(CaptureError::StaleEvidence));
        }
        assert_eq!(
            approve().require_current(Err(CaptureError::MissingEvidence), now),
            Err(CaptureError::MissingEvidence),
        );
    }

    #[test]
    fn bootstrap_sends_bounded_v1_metadata_after_the_key() {
        let metadata = metadata();
        let mut frame = Vec::new();
        write_bootstrap(&mut frame, &KEY, &metadata).unwrap();
        assert_eq!(&frame[..32], &KEY);
        assert_eq!(&frame[32..36], &(metadata.len() as u32).to_be_bytes());
        assert_eq!(&frame[36..], metadata.as_slice());
        let json: serde_json::Value = serde_json::from_slice(&frame[36..]).unwrap();
        assert_eq!(json, serde_json::json!({
            "version": 1,
            "set_id": SET_ID,
            "scope": {
                "workspace_id": WORKSPACE_ID,
                "organization_id": ORGANIZATION_ID,
                "installation_id": SESSION_ID,
            },
            "installer": { "release_id": "fixture-release", "byte_count": 100, "sha256": "a".repeat(64) },
            "schema_version": 4,
            "packs": [{
                "role": "active",
                "pack_id": "fixture-pack",
                "revision": 2,
                "signing_key_id": "fixture-key",
                "byte_count": 102,
                "sha256": "b".repeat(64),
            }],
        }));
        frame.clear();
        assert_eq!(
            write_bootstrap(&mut frame, &KEY, &vec![0; MAX_METADATA_BYTES + 1]),
            Err(CaptureError::InvalidEvidence),
        );
        assert!(frame.is_empty());
    }

    #[test]
    fn spool_framing_preserves_presence_order_and_binary_payloads() {
        let mut frame = Vec::new();
        write_spool(&mut frame, None).unwrap();
        assert_eq!(frame.as_slice(), b"\0DONE");
        frame.clear();
        write_spool(&mut frame, Some(&[])).unwrap();
        assert_eq!(frame.as_slice(), b"\x01\0\0DONE");
        frame.clear();
        let records = [
            SpoolRecord { session_id: SESSION_ID.into(), seq: 3, payload: vec![0, b'\n', 0xff] },
            SpoolRecord { session_id: SESSION_ID.into(), seq: 258, payload: vec![0xfe] },
        ];
        write_spool(&mut frame, Some(&records)).unwrap();
        let mut expected = vec![1, 0, 2];
        expected.extend_from_slice(SESSION_ID.as_bytes());
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 3, 0, b'\n', 0xff]);
        expected.extend_from_slice(SESSION_ID.as_bytes());
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1, 0xfe]);
        expected.extend_from_slice(b"DONE");
        assert_eq!(frame, expected);
    }

    #[test]
    fn premature_exit_and_malformed_ready_never_read_the_spool() {
        let jobs = BackupJobs::default();
        let reservation = jobs.reserve_capture().unwrap();
        for script in ["exit 1", "printf 'READY\\r\\n'", "printf 'ERROR\\n'"] {
            let pipes = helper(&reservation, script, FIXTURE_TIMEOUT);
            assert_eq!(
                exchange(pipes, &KEY, &metadata(), SET_ID.into(), || panic!("read before READY")),
                Err(CaptureError::HelperFailed),
            );
        }
    }

    #[test]
    fn done_and_eof_preserve_the_id_if_the_receipt_or_exit_is_lost() {
        let jobs = BackupJobs::default();
        let reservation = jobs.reserve_capture().unwrap();
        // Read until EOF using the shell builtin, so no process can inherit the child pipes.
        let ready_then_read = "printf 'READY\\n'; while IFS= read -r line; do :; done; ";
        for (receipt, outcome) in [
            ("printf 'OK\\n'", CaptureOutcome::Published { set_id: SET_ID.into() }),
            ("exit 1", CaptureOutcome::PublicationUncertain { set_id: SET_ID.into() }),
            ("printf 'OK\\nextra'", CaptureOutcome::PublicationUncertain { set_id: SET_ID.into() }),
            ("printf 'ERROR\\n'; exit 1", CaptureOutcome::PublicationUncertain { set_id: SET_ID.into() }),
            ("printf 'OK\\n'; exit 1", CaptureOutcome::PublicationUncertain { set_id: SET_ID.into() }),
        ] {
            let pipes = helper(&reservation, &format!("{ready_then_read}{receipt}"), FIXTURE_TIMEOUT);
            assert_eq!(
                exchange(pipes, &KEY, &metadata(), SET_ID.into(), || Ok(Some(Vec::new()))),
                Ok(outcome),
            );
        }
        let pipes = helper(&reservation, &format!("{ready_then_read}exit 1"), FIXTURE_TIMEOUT);
        assert_eq!(
            exchange(pipes, &KEY, &metadata(), SET_ID.into(), || Ok(None)),
            Err(CaptureError::SpoolUnavailable),
        );
    }

    #[test]
    fn timeout_unblocks_the_read_before_ready() {
        let jobs = BackupJobs::default();
        let reservation = jobs.reserve_capture().unwrap();
        let pipes = helper(&reservation, "exec /bin/sleep 30", Duration::from_millis(100));
        assert_eq!(
            exchange(pipes, &KEY, &metadata(), SET_ID.into(), || panic!("read before READY")),
            Err(CaptureError::HelperFailed),
        );
        assert!(jobs.reserve_capture().is_none());
        drop(reservation);
        assert!(jobs.reserve_capture().is_some());
    }

    #[test]
    fn reverification_closes_input_and_requires_an_exact_successful_receipt() {
        let jobs = BackupJobs::default();
        let reservation = jobs.reserve_capture().unwrap();
        let read_header = "while IFS= read -r line; do :; done; ";
        for (receipt, expected) in [
            ("printf 'OK\\n'", Ok(())),
            ("printf 'OK\\n'; exit 1", Err(CaptureError::HelperFailed)),
            ("printf 'OK\\nextra'", Err(CaptureError::HelperFailed)),
        ] {
            let pipes = helper(&reservation, &format!("{read_header}{receipt}"), FIXTURE_TIMEOUT);
            assert_eq!(verify_publication(pipes, &KEY, &metadata()), expected);
        }
    }

    #[test]
    fn quit_cancels_a_child_that_has_stopped_reading_its_pipe() {
        let jobs = BackupJobs::default();
        let reservation = jobs.reserve_capture().unwrap();
        let pipes = helper(&reservation, "printf 'READY\\n'; exec /bin/sleep 30", FIXTURE_TIMEOUT);
        let (ready, waiting) = mpsc::channel();
        let transfer = thread::spawn(move || {
            let _reservation = reservation;
            exchange(pipes, &KEY, &metadata(), SET_ID.into(), || {
                let records = (1..=256).map(|seq| SpoolRecord {
                    session_id: SESSION_ID.into(), seq, payload: vec![0xaa; 8192],
                }).collect();
                ready.send(()).unwrap();
                Ok(Some(records))
            })
        });
        let started = waiting.recv_timeout(FIXTURE_TIMEOUT);
        jobs.stop();
        assert_eq!(transfer.join().unwrap(), Err(CaptureError::HelperFailed));
        assert!(started.is_ok());
        assert!(jobs.reserve_capture().is_none());
    }
}
