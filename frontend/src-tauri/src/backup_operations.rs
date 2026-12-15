//! [INPUT]: Uses native file grants, the recovery root, and the fixed packaged launcher. Archive commands use Keychain.
//! [OUTPUT]: Exposes archive export, archive recovery, and SQLite export import. Tracks private installer verification and reserved capture, inspection and replay helpers.
//! [POS]: Owns maintenance child registration and reaping. Quit and timeout cancel pipe operations while the capture reservation excludes other helper launches.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::Serialize;
use tauri::{State, WebviewWindow};

use crate::{desktop_features::NativeFileActions, runtime_status::EngineStatus};

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum BackupOutcome {
    Cancelled,
    Saved,
    Recovered {
        recovery_id: String,
        schema_version: u32,
    },
}

#[cfg(target_os = "macos")]
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum LegacyImportOutcome {
    Cancelled,
    Imported { recovery_id: String },
}

#[cfg(target_os = "macos")]
pub(crate) use macos::BackupJobs;
#[cfg(target_os = "macos")]
pub(crate) use macos::{CaptureReservation, Helper, HelperWithPipes};

#[cfg(not(target_os = "macos"))]
#[derive(Default)]
pub(crate) struct BackupJobs;

#[tauri::command]
pub(crate) async fn desktop_backup_export(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
    jobs: State<'_, BackupJobs>,
) -> Result<BackupOutcome, String> {
    #[cfg(target_os = "macos")]
    return macos::export(window, &state, &actions, &jobs).await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (window, state, actions, jobs);
        Err("Workspace backup is unsupported on this platform".into())
    }
}

#[tauri::command]
pub(crate) async fn desktop_backup_recover(
    window: WebviewWindow,
    actions: State<'_, NativeFileActions>,
    jobs: State<'_, BackupJobs>,
) -> Result<BackupOutcome, String> {
    #[cfg(target_os = "macos")]
    return macos::recover(window, &actions, &jobs).await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (window, actions, jobs);
        Err("Workspace recovery is unsupported on this platform".into())
    }
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn desktop_import_legacy_copy(
    window: WebviewWindow,
    actions: State<'_, NativeFileActions>,
    jobs: State<'_, BackupJobs>,
) -> Result<LegacyImportOutcome, String> {
    macos::import_legacy_copy(window, &actions, &jobs).await
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        env,
        io::{self, Read, Write},
        path::{Path, PathBuf},
        process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
        sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError},
        thread,
        time::Duration,
    };

    use serde::Deserialize;
    use tauri::{async_runtime, Manager, WebviewWindow};
    use tauri_plugin_dialog::MessageDialogResult;

    use super::{BackupOutcome, EngineStatus, LegacyImportOutcome, NativeFileActions};
    use crate::{
        backup_files::{
            pick_backup_destination, pick_backup_source, pick_legacy_source, stage_backup,
            INVALID_LEGACY_EXPORT, MAX_BACKUP_BYTES,
        },
        backup_keychain::{key_for_export, key_for_recovery, BackupKey},
        desktop_features::ensure_current,
        desktop_monitor::monitoring_is_active,
        recovery_resolver::resolve_recovery_root,
        sidecar_supervisor::ReadyEngine,
        telemetry_delivery::is_uuid,
    };

    const HELPER_FAILURE: &str = "Workspace backup operation could not finish";
    const IMPORT_FAILURE: &str = "Workspace export import could not finish";
    const CAPTURE_FAILURE: &str = "Rollback capture could not finish";
    const INSTALLER_FAILURE: &str = "Rollback installer verification could not finish";
    const IMPORT_WHILE_MONITORING: &str = "Pause monitoring before importing a workspace export";
    const HELPER_TIMEOUT: Duration = Duration::from_secs(180);

    #[derive(Clone, Copy)]
    enum MaintenanceMode {
        BackupExport,
        BackupRecover,
        LegacyImport,
        CaptureRollbackSet,
        VerifyRollbackSet,
        VerifyRollbackInstaller,
        InspectRollbackSet,
        ReplayRollbackSet,
    }

    impl MaintenanceMode {
        fn flag(self) -> &'static str {
            match self {
                Self::InspectRollbackSet => "--inspect-rollback-set",
                Self::ReplayRollbackSet => "--replay-rollback-set",
                Self::BackupExport => "--backup-export",
                Self::BackupRecover => "--backup-recover",
                Self::LegacyImport => "--import-legacy-copy",
                Self::CaptureRollbackSet => "--capture-rollback-set",
                Self::VerifyRollbackSet => "--verify-rollback-set",
                Self::VerifyRollbackInstaller => "--verify-rollback-installer",
            }
        }

        fn failure(self) -> &'static str {
            match self {
                Self::InspectRollbackSet => "Rollback set inspection could not finish",
                Self::ReplayRollbackSet => "Paired recovery replay could not finish",
                Self::LegacyImport => IMPORT_FAILURE,
                Self::CaptureRollbackSet | Self::VerifyRollbackSet => CAPTURE_FAILURE,
                Self::VerifyRollbackInstaller => INSTALLER_FAILURE,
                Self::BackupExport | Self::BackupRecover => HELPER_FAILURE,
            }
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct BackupJobs(Arc<Mutex<JobState>>);

    #[derive(Default)]
    struct JobState {
        child: Option<Child>,
        stopping: bool,
        capture_reserved: bool,
    }

    pub(crate) struct CaptureReservation(BackupJobs);

    impl CaptureReservation {
        pub(crate) fn begin(&self, root: &Path) -> Result<HelperWithPipes, String> {
            self.0.begin(root, MaintenanceMode::CaptureRollbackSet)
        }

        pub(crate) fn inspect(&self, root: &Path) -> Result<HelperWithPipes, String> {
            self.0.begin(root, MaintenanceMode::InspectRollbackSet)
        }

        pub(crate) fn replay(&self, root: &Path) -> Result<HelperWithPipes, String> {
            self.0.begin(root, MaintenanceMode::ReplayRollbackSet)
        }

        pub(crate) fn verify(&self, root: &Path) -> Result<HelperWithPipes, String> {
            self.0.begin(root, MaintenanceMode::VerifyRollbackSet)
        }

        #[cfg(test)]
        pub(crate) fn begin_fixture(
            &self,
            command: Command,
            timeout: Duration,
        ) -> Result<HelperWithPipes, String> {
            self.0.begin_command(command, MaintenanceMode::CaptureRollbackSet, timeout)
        }
    }

    impl Drop for CaptureReservation {
        fn drop(&mut self) {
            self.0.lock().capture_reserved = false;
        }
    }

    impl BackupJobs {
        fn lock(&self) -> MutexGuard<'_, JobState> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub(crate) fn reserve_capture(&self) -> Option<CaptureReservation> {
            let mut state = self.lock();
            if state.stopping || state.capture_reserved || state.child.is_some() {
                return None;
            }
            state.capture_reserved = true;
            Some(CaptureReservation(self.clone()))
        }

        pub(crate) fn stop(&self) {
            let mut state = self.lock();
            state.stopping = true;
            if let Some(mut child) = state.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        fn begin(&self, root: &Path, mode: MaintenanceMode) -> Result<HelperWithPipes, String> {
            self.begin_helper(Some(root), mode)
        }

        pub(crate) fn verify_installer(&self) -> Result<HelperWithPipes, String> {
            self.begin_helper(None, MaintenanceMode::VerifyRollbackInstaller)
        }

        fn begin_helper(
            &self,
            root: Option<&Path>,
            mode: MaintenanceMode,
        ) -> Result<HelperWithPipes, String> {
            let failure = mode.failure();
            let executable = env::current_exe().map_err(|_| failure)?;
            let launcher = executable
                .parent()
                .ok_or(failure)?
                .join("drishtinet-sidecar");
            let mut command = Command::new(launcher);
            command.arg(mode.flag())
                .env_clear()
                .env("APP_ENV", "desktop-release")
                .env("DRISHTI_SUPERVISOR_PID", std::process::id().to_string());
            if let Some(root) = root {
                command.env("DRISHTI_DESKTOP_DATA_ROOT", root);
            }
            self.begin_command(command, mode, HELPER_TIMEOUT)
        }

        fn begin_command(
            &self,
            mut command: Command,
            mode: MaintenanceMode,
            timeout: Duration,
        ) -> Result<HelperWithPipes, String> {
            let failure = mode.failure();
            let capture = matches!(
                mode,
                MaintenanceMode::CaptureRollbackSet | MaintenanceMode::VerifyRollbackSet | MaintenanceMode::InspectRollbackSet | MaintenanceMode::ReplayRollbackSet
            );
            let mut state = self.lock();
            if state.stopping || state.capture_reserved != capture || state.child.is_some() {
                return Err(failure.into());
            }
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| failure)?;
            let pipes = child.stdin.take().zip(child.stdout.take());
            let (done, ended) = mpsc::channel();
            let jobs = self.clone();
            if thread::Builder::new()
                .name("drishti-backup-timeout".into())
                .spawn(move || {
                    if ended.recv_timeout(timeout) == Err(mpsc::RecvTimeoutError::Timeout) {
                        let mut state = jobs.lock();
                        // Drop signals before clearing the slot, so this timer cannot kill a later job.
                        if ended.try_recv() == Err(mpsc::TryRecvError::Empty) {
                            if let Some(child) = state.child.as_mut() {
                                let _ = child.kill();
                                let _ = child.wait();
                            }
                        }
                    }
                })
                .is_err()
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failure.into());
            }
            state.child = Some(child);
            drop(state);
            let helper = Helper {
                jobs: self.clone(),
                done,
                mode,
            };
            let (input, output) = pipes.ok_or(failure)?;
            Ok(HelperWithPipes {
                helper,
                input,
                output,
            })
        }
    }

    pub(crate) struct Helper {
        jobs: BackupJobs,
        done: mpsc::Sender<()>,
        mode: MaintenanceMode,
    }

    pub(crate) struct HelperWithPipes {
        pub(crate) helper: Helper,
        pub(crate) input: ChildStdin,
        pub(crate) output: ChildStdout,
    }

    impl Helper {
        pub(crate) fn finish(&self) -> Result<(), String> {
            // Keep the child tracked while the watchdog or Quit can cancel it.
            let failure = self.mode.failure();
            loop {
                let status = self
                    .jobs
                    .lock()
                    .child
                    .as_mut()
                    .ok_or(failure)?
                    .try_wait()
                    .map_err(|_| failure)?;
                if let Some(status) = status {
                    return check_exit(status, self.mode);
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    impl Drop for Helper {
        fn drop(&mut self) {
            let _ = self.done.send(());
            if let Some(mut child) = self.jobs.lock().child.take() {
                if !matches!(child.try_wait(), Ok(Some(_))) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }

    fn check_exit(status: ExitStatus, mode: MaintenanceMode) -> Result<(), String> {
        match (status.code(), mode) {
            (Some(0), _) => Ok(()),
            (_, MaintenanceMode::CaptureRollbackSet | MaintenanceMode::VerifyRollbackSet) => {
                Err(CAPTURE_FAILURE.into())
            }
            (_, MaintenanceMode::VerifyRollbackInstaller) => Err(INSTALLER_FAILURE.into()),
            (Some(10), MaintenanceMode::LegacyImport) => {
                Err("There is insufficient space for the workspace import".into())
            }
            (Some(11), MaintenanceMode::LegacyImport) => Err(INVALID_LEGACY_EXPORT.into()),
            (Some(10), _) => Err("There is insufficient space for the workspace backup".into()),
            (Some(11), _) => {
                Err("The selected archive or its Keychain key could not be verified".into())
            }
            _ => Err(mode.failure().into()),
        }
    }

    fn read_receipt(output: ChildStdout, helper: &Helper) -> Result<Vec<u8>, String> {
        let failure = helper.mode.failure();
        let mut receipt = Vec::new();
        output.take(513).read_to_end(&mut receipt).map_err(|_| failure)?;
        if receipt.len() > 512 {
            return Err(failure.into());
        }
        helper.finish()?;
        Ok(receipt)
    }

    fn workspace_root(window: &WebviewWindow) -> Result<PathBuf, String> {
        window
            .state::<crate::recovery_workspace::RecoveryWorkspace>()
            .root()
    }

    fn ready_engine(
        window: &WebviewWindow,
        state: &EngineStatus,
    ) -> Result<Arc<ReadyEngine>, String> {
        if monitoring_is_active(window.app_handle()) {
            return Err("Pause monitoring before working with workspace backups".into());
        }
        state
            .connection()
            .ok_or_else(|| "Local engine is unavailable".into())
    }

    fn write_key(input: &mut ChildStdin, key: BackupKey) -> Result<(), String> {
        input
            .write_all(key.as_bytes())
            .map_err(|_| HELPER_FAILURE.into())
    }

    pub(super) async fn export(
        window: WebviewWindow,
        state: &EngineStatus,
        actions: &NativeFileActions,
        jobs: &BackupJobs,
    ) -> Result<BackupOutcome, String> {
        let _action = actions
            .0
            .try_lock()
            .map_err(|_| "Another native action is active")?;
        let engine = ready_engine(&window, state)?;
        let Some(destination) = pick_backup_destination(&window).await? else {
            return Ok(BackupOutcome::Cancelled);
        };
        ensure_current(state, &engine)?;
        let root = workspace_root(&window)?;
        let jobs = jobs.clone();
        let stage = async_runtime::spawn_blocking(move || {
            let key = key_for_export().map_err(|error| error.code())?;
            let HelperWithPipes {
                helper,
                mut input,
                mut output,
            } = jobs.begin(&root, MaintenanceMode::BackupExport)?;
            write_key(&mut input, key)?;
            drop(input);
            let mut header = [0u8; 28];
            if output.read_exact(&mut header).is_err() {
                helper.finish()?;
                return Err(HELPER_FAILURE.into());
            }
            if &header[..8] != b"DRISHT12" {
                return Err(HELPER_FAILURE.into());
            }
            let size = u64::from_be_bytes(header[20..].try_into().expect("Fixed header"));
            let length = size
                .checked_add(44)
                .filter(|length| *length <= MAX_BACKUP_BYTES)
                .ok_or(HELPER_FAILURE)?;
            let stage = stage_backup(destination, io::Cursor::new(header).chain(output), length)?;
            helper.finish()?;
            Ok::<_, String>(stage)
        })
        .await
        .map_err(|_| HELPER_FAILURE)??;
        ensure_current(state, &engine)?;
        let result = stage.publish()?;
        if result.bytes_written < 44 {
            return Err(HELPER_FAILURE.into());
        }
        Ok(BackupOutcome::Saved)
    }

    async fn confirm_copy(
        window: &WebviewWindow,
        title: &str,
        message: &str,
        approve: &'static str,
    ) -> Option<bool> {
        let (sender, mut receiver) = async_runtime::channel(1);
        crate::native_confirmation::show(window, title, message, approve, move |result| {
                let _ = sender.try_send(matches!(result, MessageDialogResult::Custom(choice) if choice == approve));
            });
        receiver.recv().await
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryReceipt {
        recovery_id: String,
        schema_version: u32,
    }

    pub(super) async fn recover(
        window: WebviewWindow,
        actions: &NativeFileActions,
        jobs: &BackupJobs,
    ) -> Result<BackupOutcome, String> {
        let _action = actions
            .0
            .try_lock()
            .map_err(|_| "Another native action is active")?;
        if monitoring_is_active(window.app_handle()) {
            return Err("Pause monitoring before working with workspace backups".into());
        }
        let Some(source) = pick_backup_source(&window).await? else {
            return Ok(BackupOutcome::Cancelled);
        };
        if !confirm_copy(
            &window,
            "Recover a workspace copy?",
            "DrishtiNet will use the Keychain key to validate this archive and save a separate recovery copy. The open workspace will stay in use.",
            "Recover copy",
        ).await.ok_or("Recovery confirmation closed unexpectedly")? {
            return Ok(BackupOutcome::Cancelled);
        }
        let root = window
            .state::<crate::recovery_workspace::RecoveryWorkspace>()
            .primary_root();
        let jobs = jobs.clone();
        async_runtime::spawn_blocking(move || {
            let key = key_for_recovery().map_err(|error| error.code())?;
            let HelperWithPipes {
                helper,
                mut input,
                output,
            } = jobs.begin(&root, MaintenanceMode::BackupRecover)?;
            write_key(&mut input, key)?;
            let (mut reader, expected) = source.into_parts();
            let copied = io::copy(&mut reader, &mut input);
            drop(input);
            let receipt = read_receipt(output, &helper)?;
            if copied.ok() != Some(expected) {
                return Err(HELPER_FAILURE.into());
            }
            let receipt: RecoveryReceipt =
                serde_json::from_slice(&receipt).map_err(|_| HELPER_FAILURE)?;
            if !is_uuid(&receipt.recovery_id) || !(1..=4).contains(&receipt.schema_version) {
                return Err(HELPER_FAILURE.into());
            }
            Ok(BackupOutcome::Recovered {
                recovery_id: receipt.recovery_id,
                schema_version: receipt.schema_version,
            })
        })
        .await
        .map_err(|_| HELPER_FAILURE)?
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyImportReceipt {
        recovery_id: String,
    }

    pub(super) async fn import_legacy_copy(
        window: WebviewWindow,
        actions: &NativeFileActions,
        jobs: &BackupJobs,
    ) -> Result<LegacyImportOutcome, String> {
        if window.label() != "main" {
            return Err(IMPORT_FAILURE.into());
        }
        let _action = actions.0.try_lock().map_err(|_| "Another native action is active")?;
        if monitoring_is_active(window.app_handle()) {
            return Err(IMPORT_WHILE_MONITORING.into());
        }
        let Some(source) = pick_legacy_source(&window).await? else {
            return Ok(LegacyImportOutcome::Cancelled);
        };
        if !confirm_copy(
            &window,
            "Import a workspace export?",
            "DrishtiNet will save a separate workspace copy in Recovery and remove legacy credentials from the copy. You can choose the copy for the next launch in Recovery.",
            "Import copy",
        ).await.ok_or(IMPORT_FAILURE)? {
            return Ok(LegacyImportOutcome::Cancelled);
        }
        if monitoring_is_active(window.app_handle()) {
            return Err(IMPORT_WHILE_MONITORING.into());
        }

        let root = window.state::<crate::recovery_workspace::RecoveryWorkspace>().primary_root();
        let jobs = jobs.clone();
        async_runtime::spawn_blocking(move || {
            let HelperWithPipes { helper, mut input, output } =
                jobs.begin(&root, MaintenanceMode::LegacyImport)?;
            let transferred = source.stream_to(&mut input);
            drop(input);
            let receipt = read_receipt(output, &helper)?;
            transferred.map_err(|_| INVALID_LEGACY_EXPORT)?;
            let receipt: LegacyImportReceipt = serde_json::from_slice(&receipt).map_err(|_| IMPORT_FAILURE)?;
            resolve_recovery_root(&root, &receipt.recovery_id).map_err(|_| IMPORT_FAILURE)?;
            Ok(LegacyImportOutcome::Imported { recovery_id: receipt.recovery_id })
        })
        .await
        .map_err(|_| IMPORT_FAILURE)?
    }
}
