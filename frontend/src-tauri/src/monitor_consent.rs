//! [INPUT]: Uses Tauri's async runtime, the native dialog plugin, and a broker-verified interface label.
//! [OUTPUT]: Provides separate native approvals for interface counters, one passive cache read, and snapshot storage.
//! [POS]: Presents the monitoring scope and returns the user's decision to the Rust broker.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use tauri::{async_runtime, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

const START_MONITORING: &str = "Start Monitoring";

fn approved(result: MessageDialogResult) -> bool {
    matches!(result, MessageDialogResult::Custom(label) if label == START_MONITORING)
}

pub(crate) async fn confirm_monitoring(
    window: &WebviewWindow,
    interface_label: &str,
    loopback: bool,
) -> Result<bool, String> {
    let scope = if loopback { " (loopback)" } else { "" };
    let message = format!(
        "DrishtiNet will read only the totals for packets and bytes sent and received on \
         {interface_label}{scope}. Byte and packet totals are saved as intervals in this local workspace.\n\n\
         Use Pause monitoring, Revoke consent, or quit DrishtiNet to stop sampling. \
         This approval applies to one monitoring session. Each new session requires approval."
    );

    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(
        window,
        "Allow network monitoring?",
        message,
        START_MONITORING,
        move |result| {
            let _ = sender.try_send(approved(result));
        },
    );

    receiver
        .recv()
        .await
        .ok_or_else(|| "Monitoring consent dialog did not return a response".into())
}

pub(crate) async fn confirm_neighbor_snapshot(
    window: &WebviewWindow,
    interface_label: &str,
) -> Result<bool, &'static str> {
    const READ_CACHE: &str = "Read Cache";
    let message = format!(
        "Read the IPv4 addresses and link-layer addresses already cached for {interface_label}. \
         The preview clears when the session ends. Reading the cache sends no network probes. Saving requires separate approval."
    );
    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(
        window,
        "Read cached IPv4 neighbors?",
        &message,
        READ_CACHE,
        move |result| {
            let _ = sender.try_send(
                matches!(result, MessageDialogResult::Custom(label) if label == READ_CACHE),
            );
        },
    );
    receiver
        .recv()
        .await
        .ok_or("Neighbor consent dialog did not return a response")
}

pub(crate) async fn confirm_neighbor_save(
    window: &WebviewWindow,
    interface_label: &str,
    pair_count: usize,
) -> Result<bool, &'static str> {
    const SAVE: &str = "Save Snapshot";
    let message = format!(
        "Save the reviewed snapshot of {pair_count} IPv4 and link-address pairs for {interface_label} +         in this local workspace? The workspace keeps the last 32 saved snapshots. +         Observation times and current device presence are unknown."
    );
    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(window, "Save cached IPv4 neighbors?", message, SAVE, move |result| {
        let _ = sender.try_send(matches!(result, MessageDialogResult::Custom(label) if label == SAVE));
    });
    receiver.recv().await.ok_or("Neighbor save dialog did not return a response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_named_approval_authorizes_sampling() {
        assert!(approved(MessageDialogResult::Custom(
            START_MONITORING.into()
        )));
        assert!(!approved(MessageDialogResult::Custom("Cancel".into())));
        assert!(!approved(MessageDialogResult::Cancel));
        assert!(!approved(MessageDialogResult::Ok));
    }
}
