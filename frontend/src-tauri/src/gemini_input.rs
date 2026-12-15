//! [INPUT]: A trusted Tauri window supplies the parent for AppKit input sheets.
//! [OUTPUT]: Returns a zeroizing provider key or bounded defensive selector after explicit continuation.
//! [POS]: Collects native drafts for the native broker before request preparation and approval.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use crate::ai_provider_keychain::ProviderSecret;
use tauri::WebviewWindow;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
pub(crate) use macos::{prompt_context, prompt_endpoint, prompt_key};

#[cfg(target_os = "macos")]
mod macos {
    use super::{ProviderSecret, WebviewWindow, Zeroizing};
    use crate::ai_provider_keychain::{ProviderKeychainError, MAX_SECRET_BYTES};
    use crate::byok_provider::{NativeInput, ProviderKind};
    use crate::custom_provider_endpoint::{CustomProviderEndpoint, MAX_ENDPOINT_BYTES};
    use block2::RcBlock;
    use objc2::{rc::Retained, MainThreadMarker};
    use objc2_app_kit::{
        NSAlert, NSAlertSecondButtonReturn, NSModalResponse, NSSecureTextField, NSTextField,
        NSWindow,
    };
    use objc2_foundation::{
        NSPoint, NSRange, NSRect, NSSize, NSString, NSStringEncodingConversionOptions,
        NSUTF8StringEncoding,
    };
    use std::cell::RefCell;

    const MAX_CONTEXT_BYTES: usize = 32;
    const UNAVAILABLE: &str = "provider_input_unavailable";

    pub(crate) async fn prompt_key(
        window: &WebviewWindow,
        provider: ProviderKind,
    ) -> Result<Option<ProviderSecret>, &'static str> {
        prompt(
            window,
            provider,
            "Enter API key",
            "Enter your API key. This step collects the key locally.",
            |mtm, frame| NSSecureTextField::initWithFrame(mtm.alloc(), frame).into_super(),
            |value| {
                let invalid = ProviderKeychainError::InvalidSecret.code();
                let length = value.lengthOfBytesUsingEncoding(NSUTF8StringEncoding);
                if !(1..=MAX_SECRET_BYTES).contains(&length) {
                    return Err(invalid);
                }
                let bytes = utf8_bytes(value, length).ok_or(invalid)?;
                ProviderSecret::new(bytes).map_err(|error| error.code())
            },
        )
        .await
    }

    pub(crate) async fn prompt_endpoint(
        window: &WebviewWindow,
        provider: ProviderKind,
    ) -> Result<Option<CustomProviderEndpoint>, &'static str> {
        prompt(
            window, provider, "Enter HTTPS base URL",
            "Enter your provider's base URL, including its API prefix, such as https://api.example/v1. Use a public HTTPS endpoint. A connection check or generation still needs separate approval.",
            |mtm, frame| NSTextField::initWithFrame(mtm.alloc(), frame),
            |value| {
                let length = value.lengthOfBytesUsingEncoding(NSUTF8StringEncoding);
                if !(1..=MAX_ENDPOINT_BYTES).contains(&length) {
                    return Err("custom_invalid_endpoint");
                }
                let bytes = utf8_bytes(value, length).ok_or("custom_invalid_endpoint")?;
                let text = std::str::from_utf8(&bytes).map_err(|_| "custom_invalid_endpoint")?;
                CustomProviderEndpoint::parse(text).map_err(|error| error.code())
            },
        ).await
    }

    pub(crate) async fn prompt_context(
        window: &WebviewWindow,
        provider: ProviderKind,
    ) -> Result<Option<NativeInput>, &'static str> {
        prompt(
            window,
            provider,
            "Choose a defensive topic",
            "Enter hardening, monitoring, incident response, or a public CVE identifier such as CVE-2025-1234. You will review the exact request before sending.",
            |mtm, frame| NSTextField::initWithFrame(mtm.alloc(), frame),
            |value| {
                let length = value.lengthOfBytesUsingEncoding(NSUTF8StringEncoding);
                if length > MAX_CONTEXT_BYTES {
                    return Err("context_limit");
                }
                if length == 0 {
                    return Err("invalid_context");
                }
                let mut bytes = utf8_bytes(value, length).ok_or("invalid_context")?;
                let text = match String::from_utf8(std::mem::take(&mut *bytes)) {
                    Ok(text) => Zeroizing::new(text),
                    Err(error) => {
                        drop(Zeroizing::new(error.into_bytes()));
                        return Err("invalid_context");
                    }
                };
                if text.trim().is_empty() {
                    return Err("invalid_context");
                }
                Ok(text)
            },
        )
        .await
    }

    async fn prompt<T: Send + 'static>(
        window: &WebviewWindow,
        provider: ProviderKind,
        title: &'static str,
        instructions: &'static str,
        make_field: impl FnOnce(MainThreadMarker, NSRect) -> Retained<NSTextField> + Send + 'static,
        read: impl FnOnce(&NSString) -> Result<T, &'static str> + Send + 'static,
    ) -> Result<Option<T>, &'static str> {
        let (sender, mut receiver) = tauri::async_runtime::channel(1);
        let parent = window.clone();
        window
            .run_on_main_thread(move || {
                let Some(mtm) = MainThreadMarker::new() else {
                    return;
                };
                let Ok(raw_parent) = parent.ns_window() else {
                    return;
                };
                // Tauri owns this NSWindow and supplies its handle on the main thread.
                let Some(native_parent) = (unsafe { raw_parent.cast::<NSWindow>().as_ref() })
                else {
                    return;
                };
                if sender.is_closed() {
                    return;
                }

                let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(440.0, 24.0));
                let field = make_field(mtm, frame);
                field.setEditable(true);
                field.setSelectable(true);
                field.setBezeled(true);
                field.setAutomaticTextCompletionEnabled(false);

                let alert = NSAlert::new(mtm);
                alert.setMessageText(&NSString::from_str(title));
                alert.setInformativeText(&NSString::from_str(&format!(
                    "{} API at {}\n\n{instructions}",
                    provider.name(),
                    provider.origin()
                )));
                let cancel = alert.addButtonWithTitle(&NSString::from_str("Cancel"));
                cancel.setKeyEquivalent(&NSString::from_str("\r"));
                alert.addButtonWithTitle(&NSString::from_str("Continue"));
                alert.setAccessoryView(Some(&field));
                alert.layout();
                alert.window().setInitialFirstResponder(Some(&field));

                let pending = RefCell::new(Some((sender, read, alert.clone())));
                let completion = RcBlock::new(move |response: NSModalResponse| {
                    let Some((sender, read, _alert)) = pending.borrow_mut().take() else {
                        return;
                    };
                    let editor = field.currentEditor();
                    let result = if response == NSAlertSecondButtonReturn && !sender.is_closed() {
                        field.validateEditing();
                        read(&field.stringValue()).map(Some)
                    } else {
                        Ok(None)
                    };
                    let empty = NSString::from_str("");
                    if let Some(editor) = editor {
                        editor.setString(&empty);
                        field.abortEditing();
                    }
                    field.setStringValue(&empty);
                    let _ = sender.try_send(result);
                });
                alert.beginSheetModalForWindow_completionHandler(native_parent, Some(&completion));
            })
            .map_err(|_| UNAVAILABLE)?;
        receiver.recv().await.ok_or(UNAVAILABLE)?
    }

    fn utf8_bytes(value: &NSString, length: usize) -> Option<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(vec![0; length]);
        let mut written = 0;
        let mut remaining = NSRange::new(0, value.length());
        // Foundation encodes straight into the bounded zeroizing buffer.
        let converted = unsafe {
            value.getBytes_maxLength_usedLength_encoding_options_range_remainingRange(
                bytes.as_mut_ptr().cast(),
                length,
                &mut written,
                NSUTF8StringEncoding,
                NSStringEncodingConversionOptions::empty(),
                remaining,
                &mut remaining,
            )
        };
        (converted && written == length && remaining.length == 0).then_some(bytes)
    }
}
