//! [INPUT]: Uses a trusted Tauri window and an optional prevalidated recovery ID.
//! [OUTPUT]: Provides `confirm_recovery_selection` to return the native consent decision.
//! [POS]: Presents the workspace choice before the broker records it for the next launch.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use tauri::{async_runtime, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

const USE_ON_NEXT_LAUNCH: &str = "Use on Next Launch";

pub(crate) async fn confirm_recovery_selection(
    window: &WebviewWindow,
    recovery_id: Option<&str>,
) -> bool {
    let message = match recovery_id {
        Some(id) => format!(
            "After you quit and reopen DrishtiNet, it will open the recovered workspace ({id}). \
             Your current workspace will be preserved. The recovered copy contains data through \
             the backup point."
        ),
        None => "After you quit and reopen DrishtiNet, it will open the primary workspace. \
                 Your current workspace will be preserved."
            .into(),
    };

    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(window, "Choose workspace for next launch?", message, USE_ON_NEXT_LAUNCH, move |result| {
            let approved = matches!(
                result,
                MessageDialogResult::Custom(label) if label == USE_ON_NEXT_LAUNCH
            );
            let _ = sender.try_send(approved);
        });
    receiver.recv().await.unwrap_or(false)
}
