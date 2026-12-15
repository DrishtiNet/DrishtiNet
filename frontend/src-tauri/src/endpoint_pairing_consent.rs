//! [INPUT]: Takes the trusted window, reviewed scope, and fingerprints from native pairing or the registry.
//! [OUTPUT]: Returns native decisions for hosting, joining, enrollment and revocation.
//! [POS]: Uses parented native sheets for decisions that change pairing state.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{fmt::Write, net::{IpAddr, SocketAddr}, time::Duration};

use tauri::{async_runtime, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::endpoint_enrollment::{Fingerprint, OperatorDecision};
use crate::native_confirmation;

pub(crate) struct ListenerApproval {
    interface: String,
    address: IpAddr,
    invitation_duration: Duration,
}

impl ListenerApproval {
    pub(crate) fn into_scope(self) -> (String, IpAddr, Duration) {
        (self.interface, self.address, self.invitation_duration)
    }
}

pub(crate) async fn confirm_listener(
    window: &WebviewWindow,
    interface: &str,
    address: IpAddr,
    invitation_duration: Duration,
) -> Result<Option<ListenerApproval>, &'static str> {
    let message = format!(
        "DrishtiNet will listen on {interface} at {address} for a pairing request.\n\n\
         The invitation expires after {invitation_duration:?}."
    );
    let approved = confirm(
        window,
        "Create a pairing invitation?",
        message,
        "Create Invitation",
    )
    .await?;
    Ok(approved.then(|| ListenerApproval {
        interface: interface.to_owned(),
        address,
        invitation_duration,
    }))
}

pub(crate) async fn confirm_peer(
    window: &WebviewWindow,
    fingerprint: Fingerprint,
) -> Result<OperatorDecision, &'static str> {
    let fingerprint_hex = fingerprint_hex(&fingerprint);

    let message = format!(
        "Verified SHA-256 fingerprint\n\n{fingerprint_hex}\n\n\
         Compare the full fingerprint on both devices. Choose Pair Endpoint only if every character matches."
    );
    let approved = confirm(window, "Pair this endpoint?", message, "Pair Endpoint").await?;
    Ok(if approved {
        OperatorDecision::Accept { fingerprint }
    } else {
        OperatorDecision::Decline
    })
}

pub(crate) fn fingerprint_hex(fingerprint: &Fingerprint) -> String {
    let mut encoded = String::with_capacity(fingerprint.len() * 2);
    for byte in fingerprint {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

pub(crate) async fn confirm_revoke(
    window: &WebviewWindow,
    endpoint_id: &str,
    fingerprint: &str,
) -> Result<bool, &'static str> {
    confirm(
        window,
        "Revoke this enrolled device?",
        format!(
            "Endpoint {endpoint_id}\n\nSHA-256 fingerprint\n{fingerprint}\n\n\
             DrishtiNet will permanently revoke this key in the current workspace."
        ),
        "Revoke Device",
    )
    .await
}

pub(crate) async fn confirm_join(window: &WebviewWindow, address: SocketAddr, pin: Fingerprint) -> Result<bool, &'static str> {
    let fingerprint = fingerprint_hex(&pin);
    confirm(window, "Join this local pairing invitation?", format!(
        "Connect to {address} and verify this host's public-key fingerprint:\n\n{fingerprint}\n\nContinue only if you received this invitation directly from the host operator. DrishtiNet may create a local Keychain key for this device."
    ), "Join Pairing").await
}

pub(crate) async fn confirm(
    window: &WebviewWindow,
    title: &str,
    message: String,
    action: &'static str,
) -> Result<bool, &'static str> {
    let (sender, mut receiver) = async_runtime::channel(1);
    native_confirmation::show(window, title, message, action, move |result| {
        let _ = sender.try_send(
            matches!(result, MessageDialogResult::Custom(label) if label == action),
        );
    });
    receiver.recv().await.ok_or("Pairing consent dialog did not return a response")
}
