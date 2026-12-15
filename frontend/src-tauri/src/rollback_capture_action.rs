//! [INPUT]: Uses approved release records, native file grants, the launch principal and supervisor ownership.
//! [OUTPUT]: Runs tray capture and verified replay, then offers separate consent to schedule the completed copy.
//! [POS]: Keeps next-launch consent and selection replacement inside supervisor ownership and native file admission.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{io::Read, path::{Path, PathBuf}, sync::mpsc, time::{Duration, Instant}};

use tauri::{async_runtime, Manager, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FilePath, MessageDialogKind, MessageDialogResult};

use crate::{
    desktop_features::NativeFileActions,
    paired_capture::{self, CaptureError, CaptureOutcome},
    paired_replay_consent::{self as replay, ConsentError, SelectedSet},
    recovery_selection::{schedule_paired, PairedActivationTicket, SelectionError},
    runtime_status::{EnginePhase, EngineStatus},
    CaptureFailure, CaptureOwnership, EngineWorker,
};

const USE_ON_NEXT_LAUNCH: &str = "Use on Next Launch";

enum Scheduling {
    Declined,
    Scheduled,
    Interrupted,
    Failed(SelectionError),
}

struct CompletedReplay {
    target: String,
    scheduling: Scheduling,
}

pub(crate) fn start(window: WebviewWindow, release_id: &'static str) {
    drop(async_runtime::spawn_blocking(move || run(window, release_id)));
}

fn run(window: WebviewWindow, release_id: &str) {
    let app = window.app_handle();
    let actions = app.state::<NativeFileActions>();
    let status = app.state::<EngineStatus>();
    let selection = {
        let Ok(_selection_guard) = actions.0.try_lock() else {
            return;
        };
        if status.snapshot().phase == EnginePhase::Stopping {
            return;
        }
        pick_release_directory(&window, release_id)
    };
    // Capture takes the same admission guard for verification and consent.
    let result = selection.and_then(|directory| paired_capture::capture(app, release_id, &directory));
    if matches!(&result, Err(CaptureError::Stop(CaptureFailure::Quitting))) {
        return;
    }

    let _report_guard = actions.0.blocking_lock();
    if status.snapshot().phase == EnginePhase::Stopping {
        return;
    }
    let (kind, message) = result_message(result);
    let (sender, receiver) = mpsc::sync_channel(1);
    window
        .dialog()
        .message(message)
        .title("Encrypted rollback copy")
        .kind(kind)
        .parent(&window)
        .show(move |_| {
            let _ = sender.try_send(());
        });
    let _ = receiver.recv();
}

fn pick_release_directory(window: &WebviewWindow, release_id: &str) -> Result<PathBuf, CaptureError> {
    let (sender, receiver) = mpsc::sync_channel(1);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title(format!("Select release media for {release_id}"))
        .set_can_create_directories(false)
        .pick_folder(move |selection| {
            let _ = sender.try_send(selection);
        });
    match receiver.recv().map_err(|_| CaptureError::HelperFailed)? {
        Some(FilePath::Path(path)) if path.is_absolute() => Ok(path),
        None => Err(CaptureError::Cancelled),
        Some(_) => Err(CaptureError::InvalidEvidence),
    }
}

fn result_message(result: Result<CaptureOutcome, CaptureError>) -> (MessageDialogKind, String) {
    match result {
        Ok(CaptureOutcome::Published { .. }) => (
            MessageDialogKind::Info,
            "Encrypted rollback copy created.".into(),
        ),
        Ok(CaptureOutcome::PublicationUncertain { set_id }) => (
            MessageDialogKind::Warning,
            format!(
                "Publication could not be confirmed. Keep this set ID for reverification.\n\n{set_id}"
            ),
        ),
        Err(CaptureError::Cancelled) => (
            MessageDialogKind::Info,
            "Rollback copy creation cancelled.".into(),
        ),
        Err(CaptureError::Stop(CaptureFailure::Busy)) => (
            MessageDialogKind::Warning,
            "Another native action is active. Try again when it finishes.".into(),
        ),
        Err(_) => (
            MessageDialogKind::Error,
            "Could not create an encrypted rollback copy.".into(),
        ),
    }
}

pub(crate) fn start_replay(window: WebviewWindow, release_id: &'static str) {
    drop(async_runtime::spawn_blocking(move || {
        let actions = window.state::<NativeFileActions>();
        let Ok(selection) = actions.0.try_lock() else { return };
        let result = recover(&window, release_id, || drop(selection));
        let _report = actions.0.blocking_lock();
        if window.state::<EngineStatus>().snapshot().phase == EnginePhase::Stopping {
            return;
        }
        let (kind, message) = replay_result(result);
        let (sent, closed) = mpsc::sync_channel(1);
        window.dialog().message(message).title("Rollback recovery").parent(&window).kind(kind)
            .show(move |_| { let _ = sent.try_send(()); });
        let _ = closed.recv();
    }));
}

fn replay_result(result: Result<CompletedReplay, ConsentError>) -> (MessageDialogKind, String) {
    match result {
        Ok(CompletedReplay { target, scheduling }) => {
            let (kind, selection) = match scheduling {
                Scheduling::Declined => (MessageDialogKind::Info, "The next-launch selection is unchanged."),
                Scheduling::Scheduled => (MessageDialogKind::Info, "The copy is scheduled for the next app launch."),
                Scheduling::Interrupted => (MessageDialogKind::Warning, "Shutdown interrupted next-launch scheduling."),
                Scheduling::Failed(SelectionError::DurabilityUncertain) => (
                    MessageDialogKind::Warning,
                    "The next-launch selection was published, but its durability could not be confirmed.",
                ),
                Scheduling::Failed(_) => (
                    MessageDialogKind::Error,
                    "Could not schedule the copy for the next app launch.",
                ),
            };
            (kind, format!("Replay completed in the recovery copy at {target}. {selection}"))
        }
        Err(ConsentError::Unconfirmed { set_id }) => (MessageDialogKind::Warning, format!(
            "Replay completion could not be confirmed. Retry with the original rollback set {set_id}."
        )),
        Err(ConsentError::Cancelled) => (MessageDialogKind::Info, "Rollback recovery cancelled.".into()),
        Err(ConsentError::Stale) => (MessageDialogKind::Warning, "The approval expired or the verified evidence changed. Select the set again.".into()),
        Err(_) => (MessageDialogKind::Error, "Could not verify and replay the selected rollback set.".into()),
    }
}

fn local_path(selected: Option<FilePath>) -> Result<PathBuf, ConsentError> {
    match selected {
        Some(FilePath::Path(path)) if path.is_absolute() => Ok(path),
        None => Err(ConsentError::Cancelled),
        _ => Err(ConsentError::InvalidEvidence),
    }
}

fn pick_set(window: &WebviewWindow, source: &Path) -> Result<String, ConsentError> {
    let parent = source.join("rollback-sets");
    let (send, receive) = mpsc::sync_channel(1);
    window.dialog().file().set_parent(window).set_title("Select rollback set")
        .set_directory(&parent).set_can_create_directories(false)
        .pick_folder(move |value| { let _ = send.try_send(value); });
    let path = local_path(receive.recv().map_err(|_| ConsentError::Cancelled)?)?;
    let id = path.file_name().and_then(|name| name.to_str()).ok_or(ConsentError::InvalidEvidence)?;
    if !crate::telemetry_delivery::is_uuid(id) || id.as_bytes()[14] != b'4'
        || !matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        || id.bytes().any(|byte| byte.is_ascii_uppercase())
        || path.as_os_str() != parent.join(id).as_os_str()
        || !path.is_dir() || path.canonicalize().ok().as_deref().map(Path::as_os_str) != Some(path.as_os_str())
    {
        return Err(ConsentError::InvalidEvidence);
    }
    Ok(id.to_owned())
}

fn recover(
    window: &WebviewWindow,
    release_id: &str,
    release_selection: impl FnOnce(),
) -> Result<CompletedReplay, ConsentError> {
    let release = crate::rollback_trust::approved_release(release_id)
        .map_err(|_| ConsentError::InvalidEvidence)?;
    if release.capture_protocol_version() != 3 {
        return Err(ConsentError::InvalidEvidence);
    }
    let root = window.state::<crate::recovery_workspace::RecoveryWorkspace>().root()
        .map_err(|_| ConsentError::Unavailable)?;
    let status = window.state::<EngineStatus>();
    let engine = status.connection().ok_or(ConsentError::Unavailable)?;
    let generation = engine.generation();
    let (send, receive) = mpsc::sync_channel(1);
    window.dialog().file().set_parent(window).set_title(format!("Select installer DMG for {release_id}"))
        .add_filter("Disk image", &["dmg"]).pick_file(move |value| { let _ = send.try_send(value); });
    let dmg = local_path(receive.recv().map_err(|_| ConsentError::Cancelled)?)?;
    let directory = dmg.parent().ok_or(ConsentError::InvalidEvidence)?;
    let name = dmg.file_name().and_then(|name| name.to_str()).ok_or(ConsentError::InvalidEvidence)?;
    let id = pick_set(window, &root)?;
    let jobs = window.state::<crate::backup_operations::BackupJobs>();
    let (installer, schema) = crate::rollback_installer::verify_installer(&jobs, directory, &release)
        .map_err(|_| ConsentError::InvalidEvidence)?;
    let cdhash = crate::rollback_installer::verify_media_code(&jobs, directory, name, &release, &installer)
        .map_err(|_| ConsentError::InvalidEvidence)?;
    crate::rollback_running_bundle::verify_running_bundle(&release, &cdhash)
        .map_err(|_| ConsentError::InvalidEvidence)?;
    let roots = release.intel_roots().map(|(id, raw)| {
        (id, raw.iter().map(|byte| format!("{byte:02x}")).collect())
    }).collect();
    let scope = crate::rollback_evidence::replay_scope(&engine).map_err(|_| ConsentError::Unavailable)?;
    crate::desktop_features::ensure_current(&status, &engine).map_err(|_| ConsentError::Stale)?;
    const PAUSE: &str = "Pause and Inspect";
    let (send, receive) = mpsc::sync_channel(1);
    crate::native_confirmation::show(window, "Pause monitoring for inspection?", format!(
        "Stop monitoring and pause the engine to inspect rollback set {id} for {release_id}? Monitoring stays off even if you cancel replay. If the set requires signed packs, select the active envelope first, then the prior envelope. Replay requires a separate approval."
    ), PAUSE, move |value| { let _ = send.try_send((value, Instant::now())); });
    let (result, time) = receive.recv().map_err(|_| ConsentError::Cancelled)?;
    if !matches!(result, MessageDialogResult::Custom(label) if label == PAUSE) {
        return Err(ConsentError::Cancelled);
    }
    let deadline = time + Duration::from_secs(30);
    let key = crate::backup_keychain::key_for_recovery().map_err(|_| ConsentError::KeyUnavailable)?;
    // The supervisor acquires the shared dialog lock at handoff and holds it until ownership drops.
    release_selection();
    let ownership = EngineWorker::stop_for_capture(window.app_handle(), generation, root, deadline)
        .map_err(|_| ConsentError::Unavailable)?;
    let selected = SelectedSet { id: &id, installer: &installer, cdhash: &cdhash, schema, scope: &scope };
    let ticket = replay_sequence(
        &ownership,
        |owner| selected.inspect(owner, key.as_bytes(), &roots),
        |owner, evidence| {
            let envelopes = evidence.required_packs().map(|pack| pick_envelope(window, owner, pack))
                .collect::<Result<Vec<_>, _>>()?;
            let approval = replay::confirm(window, owner, evidence, release.approval().version)?;
            Ok((approval, envelopes))
        },
        |owner, fresh, (approval, envelopes)| {
            let retained: Vec<_> = envelopes.iter().map(Vec::as_slice).collect();
            approval.replay(owner, &fresh, &retained, &roots, key.as_bytes())
        },
    )?;
    let target = ticket.claims.target_root.clone();
    let scheduling = offer_next_launch(window, &ownership, ticket);
    Ok(CompletedReplay { target, scheduling })
}

fn offer_next_launch(
    window: &WebviewWindow,
    ownership: &CaptureOwnership,
    ticket: PairedActivationTicket,
) -> Scheduling {
    let (send, receive) = mpsc::sync_channel(1);
    crate::native_confirmation::show(
        window,
        "Use the recovered workspace on next launch?",
        format!(
            "Replay completed for rollback set {}. Open this recovery copy the next time you launch DrishtiNet?\n\n{}",
            ticket.claims.set_id, ticket.claims.target_root,
        ),
        USE_ON_NEXT_LAUNCH,
        move |result| { let _ = send.try_send(result); },
    );
    let result = match replay::wait_live(ownership, receive) {
        Ok(result) => result,
        Err(ConsentError::Cancelled) => return Scheduling::Declined,
        Err(_) => return Scheduling::Interrupted,
    };
    if !approved_next_launch(result) {
        return Scheduling::Declined;
    }
    let Some(data_root) = window.app_handle().path().app_data_dir().ok()
        .and_then(|path| path.canonicalize().ok())
    else {
        return Scheduling::Failed(SelectionError::SaveFailed);
    };
    match ownership.quit.while_live(|| schedule_paired(&data_root, ticket)) {
        Ok(Ok(())) => Scheduling::Scheduled,
        Ok(Err(error)) => Scheduling::Failed(error),
        Err(_) => Scheduling::Interrupted,
    }
}

fn approved_next_launch(result: MessageDialogResult) -> bool {
    matches!(result, MessageDialogResult::Custom(label) if label == USE_ON_NEXT_LAUNCH)
}

fn replay_sequence<E, A, R>(
    owner: &CaptureOwnership,
    inspect: impl Fn(&CaptureOwnership) -> Result<E, ConsentError>,
    approve: impl FnOnce(&CaptureOwnership, E) -> Result<A, ConsentError>,
    replay: impl FnOnce(&CaptureOwnership, E, A) -> Result<R, ConsentError>,
) -> Result<R, ConsentError> {
    let first = inspect(owner)?;
    let approval = approve(owner, first)?;
    let fresh = inspect(owner)?;
    replay(owner, fresh, approval)
}

fn pick_envelope(
    window: &WebviewWindow, ownership: &CaptureOwnership, pack: &crate::paired_capture::PackFingerprint,
) -> Result<Vec<u8>, ConsentError> {
    let (send, receive) = mpsc::sync_channel(1);
    let parent = window.clone();
    drop(async_runtime::spawn(async move {
        let result = crate::intel_pack_files::pick_intel_pack_source(&parent).await;
        let _ = send.try_send(result);
    }));
    let grant = replay::wait_live(ownership, receive)?.map_err(|_| ConsentError::InvalidEvidence)?
        .ok_or(ConsentError::Cancelled)?;
    let (mut reader, size) = grant.into_parts();
    if size != pack.byte_count || size > 16 * 1024 * 1024 {
        return Err(ConsentError::InvalidEvidence);
    }
    let mut bytes = vec![0; size as usize];
    reader.read_exact(&mut bytes).map_err(|_| ConsentError::InvalidEvidence)?;
    extern "C" {
        fn CC_SHA256(data: *const std::ffi::c_void, len: u32, digest: *mut u8) -> *mut u8;
    }
    let mut digest = [0u8; 32];
    // CommonCrypto reads the bounded buffer synchronously and writes a 32-byte digest.
    unsafe { CC_SHA256(bytes.as_ptr().cast(), size as u32, digest.as_mut_ptr()); }
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if hex != pack.sha256 {
        return Err(ConsentError::InvalidEvidence);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET_ID: &str = "421015a0-3eff-4ae6-8d76-0648e44f8c01";

    #[test]
    fn inspection_and_replay_keep_one_reservation_until_return() {
        use std::{cell::RefCell, sync::Arc};
        let jobs = crate::backup_operations::BackupJobs::default();
        let (release, _released) = mpsc::channel();
        let owner = CaptureOwnership {
            workspace: PathBuf::from("/fixture"), recovered: false, generation: 7,
            quit: Arc::default(), reservation: jobs.reserve_capture().unwrap(), _release: release,
        };
        let events = RefCell::new(Vec::new());
        let record = |held: &CaptureOwnership, action: &'static str| {
            assert!(std::ptr::eq(held, &owner));
            assert!(jobs.reserve_capture().is_none());
            events.borrow_mut().push(action);
        };
        for allow in [false, true] {
            events.borrow_mut().clear();
            let result = replay_sequence(&owner, |held| { record(held, "inspect"); Ok(()) },
                |held, ()| {
                    record(held, "approve");
                    if allow { Ok(()) } else { Err(ConsentError::Cancelled) }
                },
                |held, (), ()| { record(held, "target"); Ok(held.workspace.clone()) },
            );
            if allow {
                assert_eq!(result, Ok(owner.workspace.clone()));
                assert_eq!(*events.borrow(), ["inspect", "approve", "inspect", "target"]);
            } else {
                assert_eq!(result, Err(ConsentError::Cancelled));
                assert_eq!(*events.borrow(), ["inspect", "approve"]);
            }
        }
        drop(owner);
        assert!(jobs.reserve_capture().is_some());
    }

    #[test]
    fn replay_receipt_loss_keeps_the_selected_uuid() {
        let (_, message) = replay_result(Err(ConsentError::Unconfirmed { set_id: SET_ID.into() }));
        assert!(message.contains(SET_ID));
    }

    #[test]
    fn scheduling_requires_the_distinct_next_launch_button() {
        for result in [
            MessageDialogResult::Cancel,
            MessageDialogResult::Ok,
            MessageDialogResult::Custom("Cancel".into()),
            MessageDialogResult::Custom("Replay Recovery Copy".into()),
        ] {
            assert!(!approved_next_launch(result));
        }
        assert!(approved_next_launch(MessageDialogResult::Custom(
            USE_ON_NEXT_LAUNCH.into(),
        )));
    }

    #[test]
    fn scheduling_outcomes_preserve_confirmed_replay() {
        for (scheduling, detail) in [
            (Scheduling::Declined, "selection is unchanged"),
            (Scheduling::Failed(SelectionError::SaveFailed), "Could not schedule"),
            (Scheduling::Failed(SelectionError::DurabilityUncertain), "durability could not be confirmed"),
        ] {
            let (_, message) = replay_result(Ok(CompletedReplay {
                target: "/fixture".into(),
                scheduling,
            }));
            assert!(message.starts_with("Replay completed in the recovery copy at /fixture."));
            assert!(message.contains(detail));
        }
    }

    #[test]
    fn reports_capture_completion_and_cancellation() {
        let (_, completed) = result_message(Ok(CaptureOutcome::Published { set_id: SET_ID.into() }));
        assert_eq!(completed, "Encrypted rollback copy created.");
        let (_, cancelled) = result_message(Err(CaptureError::Cancelled));
        assert_eq!(cancelled, "Rollback copy creation cancelled.");
    }

    #[test]
    fn reports_uncertainty_with_the_original_set_id() {
        let (_, uncertain) = result_message(Ok(CaptureOutcome::PublicationUncertain {
            set_id: SET_ID.into(),
        }));
        assert_eq!(
            uncertain,
            format!(
                "Publication could not be confirmed. Keep this set ID for reverification.\n\n{SET_ID}"
            ),
        );
    }
}
