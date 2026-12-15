//! [INPUT]: Takes the trusted window, a default Cancel button, and one named approval action.
//! [OUTPUT]: Returns the named action only for an explicit matching native button response.
//! [POS]: Keeps a dismissed macOS sheet distinct from the alternate button for privileged dialogs.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use rfd::{AsyncMessageDialog, MessageButtons};
use tauri::WebviewWindow;
use tauri_plugin_dialog::MessageDialogResult;

fn decision(result: rfd::MessageDialogResult, action: &str) -> MessageDialogResult {
    match result {
        rfd::MessageDialogResult::Custom(label) if label == action => {
            MessageDialogResult::Custom(label)
        }
        _ => MessageDialogResult::Cancel,
    }
}

pub(crate) fn show(
    window: &WebviewWindow,
    title: &str,
    message: impl AsRef<str>,
    action: &'static str,
    callback: impl FnOnce(MessageDialogResult) + Send + 'static,
) {
    let parent = window.clone();
    let dialog = AsyncMessageDialog::new()
        .set_title(title)
        .set_description(message.as_ref())
        .set_buttons(MessageButtons::OkCancelCustom(
            "Cancel".into(),
            action.into(),
        ));
    let _ = window.run_on_main_thread(move || {
        let sheet = dialog.set_parent(&parent).show();
        tauri::async_runtime::spawn(async move {
            callback(decision(sheet.await, action));
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicit_native_action_grants_consent() {
        let action = "Replay Recovery Copy";
        for denied in [
            rfd::MessageDialogResult::Cancel,
            rfd::MessageDialogResult::Ok,
            rfd::MessageDialogResult::Custom("Cancel".into()),
        ] {
            assert_eq!(decision(denied, action), MessageDialogResult::Cancel);
        }
        assert_eq!(
            decision(rfd::MessageDialogResult::Custom(action.into()), action),
            MessageDialogResult::Custom(action.into())
        );
    }
}
