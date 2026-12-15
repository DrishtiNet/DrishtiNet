//! [INPUT]: Uses app-owned recovery paths, the native consent dialog, and the next-launch record.
//! [OUTPUT]: Exposes the active workspace, pending paired trial, and opaque native recovery status.
//! [POS]: Promotes a paired choice after authenticated engine readiness and retains the previous selection on trial failure.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use serde::Serialize;
use tauri::{State, WebviewWindow};

use crate::{
    desktop_features::NativeFileActions,
    recovery_consent::confirm_recovery_selection,
    recovery_resolver::{list_recovery_ids, resolve_recovery_root},
    recovery_selection::{read_selection, save_selection, RecoverySelection, SelectionError},
};

pub(crate) struct RecoveryWorkspace {
    data_dir: PathBuf,
    pending: Option<RecoverySelection>,
    launch: Mutex<LaunchSelection>,
}

struct LaunchSelection {
    active: Result<RecoverySelection, SelectionError>,
    paired_activation: Option<&'static str>,
}

impl RecoveryWorkspace {
    pub(crate) fn new(data_dir: PathBuf) -> Self {
        let initial = read_selection(&data_dir);
        let (active, pending) = if let Ok(RecoverySelection::PendingPaired { previous, .. }) = &initial {
            (Ok(previous.as_ref().clone()), initial.ok())
        } else {
            (initial, None)
        };
        Self {
            data_dir,
            pending,
            launch: Mutex::new(LaunchSelection { active, paired_activation: None }),
        }
    }

    pub(crate) fn root(&self) -> Result<PathBuf, String> {
        self.resolve(&self.active()?)
    }

    pub(crate) fn active(&self) -> Result<RecoverySelection, String> {
        self.launch().active.clone().map_err(|error| error.to_string())
    }

    pub(crate) fn pending(&self) -> Option<&RecoverySelection> {
        self.pending.as_ref()
    }

    // Hold shared native file action admission and publish engine readiness only after this returns.
    pub(crate) fn promote_paired_trial(&self) -> Result<(), String> {
        let Some(pending @ RecoverySelection::PendingPaired { ticket, .. }) = &self.pending else {
            return Err("No paired workspace is scheduled".into());
        };
        if read_selection(&self.data_dir).as_ref() != Ok(pending) {
            return Err("The scheduled workspace changed".into());
        }
        let active = RecoverySelection::Paired { ticket: ticket.clone() };
        let durability_uncertain = match save_selection(&self.data_dir, &active) {
            Ok(()) => false,
            Err(SelectionError::DurabilityUncertain)
                if read_selection(&self.data_dir).as_ref() == Ok(&active) => true,
            Err(error) => return Err(error.to_string()),
        };
        let mut launch = self.launch();
        launch.active = Ok(active);
        launch.paired_activation = Some(if durability_uncertain {
            "durability_uncertain"
        } else {
            "activated"
        });
        Ok(())
    }

    pub(crate) fn mark_paired_unavailable(&self) {
        self.launch().paired_activation = Some("unavailable");
    }

    // Hold shared native file action admission. A failed save leaves the previous
    // choice inside the pending record and allows another attempt on restart.
    pub(crate) fn reject_paired_trial(&self) {
        if let Some(pending @ RecoverySelection::PendingPaired { previous, .. }) = &self.pending {
            if read_selection(&self.data_dir).as_ref() == Ok(pending) {
                let _ = save_selection(&self.data_dir, previous);
            }
        }
        self.launch().paired_activation = Some("failed");
    }

    pub(crate) fn resolve(&self, choice: &RecoverySelection) -> Result<PathBuf, String> {
        resolve_selection(&self.primary_root(), choice)
    }

    fn launch(&self) -> MutexGuard<'_, LaunchSelection> {
        self.launch.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn primary_root(&self) -> PathBuf {
        self.data_dir.join("workspace-data")
    }
}

fn resolve_selection(primary: &Path, selection: &RecoverySelection) -> Result<PathBuf, String> {
    match selection {
        RecoverySelection::Primary => Ok(primary.to_path_buf()),
        RecoverySelection::Recovered { recovery_id } => resolve_recovery_root(primary, recovery_id),
        RecoverySelection::Paired { ticket } | RecoverySelection::PendingPaired { ticket, .. } => {
            let path = Path::new(&ticket.claims.target_root);
            if !path.starts_with(primary) || path == primary
                || !path.ends_with(Path::new("paired-recoveries").join(&ticket.claims.set_id))
                || path.canonicalize().ok().as_deref().map(Path::as_os_str) != Some(path.as_os_str())
            {
                return Err("The selected paired workspace is unavailable".into());
            }
            Ok(path.to_owned())
        }
    }
}

#[derive(Serialize)]
pub(crate) struct SelectionStatus {
    active_recovery_id: Option<String>,
    active_paired_recovery_id: Option<String>,
    active_selection_invalid: bool,
    next_launch_recovery_id: Option<String>,
    next_launch_paired_recovery_id: Option<String>,
    next_selection_invalid: bool,
    paired_activation: Option<&'static str>,
    recovery_ids: Vec<String>,
    listing_unavailable: bool,
    truncated: bool,
}

#[derive(Serialize)]
pub(crate) struct SelectionOutcome {
    outcome: &'static str,
    next_launch_recovery_id: Option<String>,
    next_launch_paired_recovery_id: Option<String>,
    next_selection_invalid: bool,
}

#[tauri::command]
pub(crate) fn recovery_workspace_status(state: State<'_, RecoveryWorkspace>) -> SelectionStatus {
    let next = read_selection(&state.data_dir);
    let candidates = list_recovery_ids(&state.primary_root());
    let launch = state.launch();
    SelectionStatus {
        active_recovery_id: selected_id(&launch.active),
        active_paired_recovery_id: paired_id(&launch.active),
        active_selection_invalid: launch.active.is_err(),
        next_launch_recovery_id: selected_id(&next),
        next_launch_paired_recovery_id: paired_id(&next),
        next_selection_invalid: next.is_err(),
        paired_activation: launch.paired_activation,
        listing_unavailable: candidates.is_err(),
        truncated: candidates.as_ref().is_ok_and(|list| list.truncated),
        recovery_ids: candidates.map_or_else(|_| Vec::new(), |list| list.recovery_ids),
    }
}

fn selected_id(selection: &Result<RecoverySelection, SelectionError>) -> Option<String> {
    selection.as_ref().ok()?.recovery_id().map(str::to_owned)
}

fn paired_id(selection: &Result<RecoverySelection, SelectionError>) -> Option<String> {
    match selection.as_ref().ok()? {
        RecoverySelection::Paired { ticket } | RecoverySelection::PendingPaired { ticket, .. } => {
            Some(ticket.claims.set_id.clone())
        }
        _ => None,
    }
}

#[tauri::command]
pub(crate) async fn recovery_select_workspace(
    window: WebviewWindow,
    state: State<'_, RecoveryWorkspace>,
    actions: State<'_, NativeFileActions>,
    recovery_id: Option<String>,
) -> Result<SelectionOutcome, String> {
    let _action = actions
        .0
        .try_lock()
        .map_err(|_| "Another native action is active")?;
    let selection = match recovery_id {
        Some(recovery_id) => RecoverySelection::Recovered { recovery_id },
        None => RecoverySelection::Primary,
    };
    let primary = state.primary_root();
    resolve_selection(&primary, &selection)?;
    if !confirm_recovery_selection(&window, selection.recovery_id()).await {
        let next = read_selection(&state.data_dir);
        return Ok(SelectionOutcome {
            outcome: "cancelled",
            next_launch_recovery_id: selected_id(&next),
            next_launch_paired_recovery_id: paired_id(&next),
            next_selection_invalid: next.is_err(),
        });
    }
    resolve_selection(&primary, &selection)?;
    save_selection(&state.data_dir, &selection).map_err(|error| error.to_string())?;
    Ok(SelectionOutcome {
        outcome: "scheduled",
        next_launch_recovery_id: selection.recovery_id().map(str::to_owned),
        next_launch_paired_recovery_id: None,
        next_selection_invalid: false,
    })
}
