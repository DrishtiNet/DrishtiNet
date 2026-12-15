//! [INPUT]: Takes a pinned-TLS invitation, trusted macOS window, and optical or native text input.
//! [OUTPUT]: Transfers a bounded pinned invitation as QR or text and collects the separate short code.
//! [POS]: Transfers an invitation to the existing enrollment broker without exposing its secret to renderer IPC.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    cell::RefCell,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use block2::RcBlock;
use objc2::{rc::Retained, AnyThread, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSAlertSecondButtonReturn, NSImage, NSImageView, NSModalResponse, NSSecureTextField,
    NSTextField, NSWindow,
};
use objc2_core_foundation::{CGAffineTransform, CGRect};
use objc2_core_graphics::CGImage;
use objc2_core_image::{
    CIColor, CIContext, CIDetector, CIDetectorTypeQRCode, CIFilter, CIImage, CIQRCodeFeature,
};
use objc2_foundation::{NSData, NSObjectNSKeyValueCoding, NSString, NSUTF8StringEncoding};
use sha2::{Digest, Sha256};
use tauri::WebviewWindow;
use zeroize::Zeroizing;

use crate::{
    danie_pake::ShortCode,
    endpoint_invitation_bundle::{EncodedInvitationBundle, InvitationBundle},
    endpoint_pairing_consent::{confirm, fingerprint_hex},
};

pub(crate) const MAX_PNG_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMAGE_DIMENSION: u32 = 4096;
const MAX_ROOT_BYTES: usize = 768;
pub(crate) const MAX_TEXT_BYTES: usize = 1300;
const PREFIX: &str = "DRISHTINET-PAIR-QR1:";
const INVALID: &str = "pairing_qr_invalid";
const UNAVAILABLE: &str = "pairing_qr_unavailable";
const TEXT_INVALID: &str = "pairing_text_invalid";
const TEXT_UNAVAILABLE: &str = "pairing_text_unavailable";

fn encode(
    invitation: &InvitationBundle,
    now: SystemTime,
) -> Result<Zeroizing<String>, &'static str> {
    if invitation.root_der.is_empty() || invitation.root_der.len() > MAX_ROOT_BYTES {
        return Err(INVALID);
    }
    let root_digest = Sha256::digest(&invitation.root_der).into();
    let payload = danie_pairing::encode_qr_payload(
        invitation.endpoint,
        &invitation.invitation_id,
        invitation.secret(),
        invitation.expires_at_ms().map_err(|_| INVALID)?,
        &root_digest,
        &invitation.leaf_spki_sha256,
        now,
    )
    .map_err(|_| INVALID)?;
    let bytes = payload.as_bytes();
    let mut envelope = Zeroizing::new(Vec::with_capacity(
        2 + bytes.len() + invitation.root_der.len(),
    ));
    envelope.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    envelope.extend_from_slice(bytes);
    envelope.extend_from_slice(&invitation.root_der);
    let mut text = Zeroizing::new(String::with_capacity(MAX_TEXT_BYTES));
    text.push_str(PREFIX);
    URL_SAFE_NO_PAD.encode_string(envelope.as_slice(), &mut text);
    Ok(text)
}

pub(crate) fn decode(text: &str, now: SystemTime) -> Result<InvitationBundle, &'static str> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(INVALID);
    }
    let encoded = text.strip_prefix(PREFIX).ok_or(INVALID)?;
    let mut bytes = Zeroizing::new(vec![0; encoded.len()]);
    let length = URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut bytes)
        .map_err(|_| INVALID)?;
    let (size, body) = bytes[..length].split_at_checked(2).ok_or(INVALID)?;
    let size = u16::from_be_bytes(size.try_into().map_err(|_| INVALID)?);
    let (payload, root) = body.split_at_checked(usize::from(size)).ok_or(INVALID)?;
    if root.is_empty() || root.len() > MAX_ROOT_BYTES {
        return Err(INVALID);
    }
    let decoded = danie_pairing::decode_qr_payload(payload, root, now).map_err(|_| INVALID)?;
    let expires_at = UNIX_EPOCH
        .checked_add(Duration::from_millis(decoded.expires_at_unix_ms))
        .ok_or(INVALID)?;
    Ok(InvitationBundle::new(
        decoded.endpoint,
        decoded.invitation_id,
        decoded.secret(),
        expires_at,
        root.to_vec(),
        decoded.leaf_spki_sha256,
    ))
}

fn qr_image(text: &[u8]) -> Result<(Retained<CIImage>, CGRect), &'static str> {
    const SCALE: f64 = 5.0;
    const QUIET_ZONE: f64 = 4.0 * SCALE;
    // The filter name and KVC keys are fixed Core Image QR generator inputs.
    unsafe {
        let filter = CIFilter::filterWithName(&NSString::from_str("CIQRCodeGenerator"))
            .ok_or(UNAVAILABLE)?;
        filter.setValue_forKey(
            Some(&NSData::with_bytes(text)),
            &NSString::from_str("inputMessage"),
        );
        filter.setValue_forKey(
            Some(&NSString::from_str("M")),
            &NSString::from_str("inputCorrectionLevel"),
        );
        let image = filter
            .outputImage()
            .ok_or(UNAVAILABLE)?
            .imageBySamplingNearest();
        let image = image.imageByApplyingTransform(CGAffineTransform {
            a: SCALE,
            b: 0.0,
            c: 0.0,
            d: SCALE,
            tx: QUIET_ZONE,
            ty: QUIET_ZONE,
        });
        let size = image.extent().size;
        let extent = CGRect::new(
            Default::default(),
            objc2_core_foundation::CGSize::new(
                size.width + 2.0 * QUIET_ZONE,
                size.height + 2.0 * QUIET_ZONE,
            ),
        );
        let white = CIImage::imageWithColor(&CIColor::whiteColor());
        Ok((
            image
                .imageByCompositingOverImage(&white)
                .imageByCroppingToRect(extent),
            extent,
        ))
    }
}

async fn present(
    window: &WebviewWindow,
    qr: Retained<CGImage>,
    fingerprint: String,
    current: impl FnOnce() -> bool + Send + 'static,
) -> Result<(), &'static str> {
    let (sender, mut receiver) = tauri::async_runtime::channel(1);
    let parent = window.clone();
    window.run_on_main_thread(move || {
        let Some(mtm) = MainThreadMarker::new() else { return };
        let Ok(raw_parent) = parent.ns_window() else { return };
        // Tauri owns the NSWindow. It is accessed on its main thread.
        let Some(parent) = (unsafe { raw_parent.cast::<NSWindow>().as_ref() }) else { return };
        if sender.is_closed() || !current() {
            return;
        }
        let side = 480.0;
        let size = objc2_foundation::NSSize::new(side, side);
        let image = NSImage::initWithCGImage_size(NSImage::alloc(), &qr, size);
        let view = NSImageView::initWithFrame(
            NSImageView::alloc(mtm),
            objc2_foundation::NSRect::new(Default::default(), size),
        );
        view.setImage(Some(&image));
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str("Pairing invitation"));
        alert.setInformativeText(&NSString::from_str(&format!(
            "Share only the QR image with the intended operator. Select Done to reveal the separate eight-digit code.\n\nHost SHA-256 fingerprint\n{fingerprint}"
        )));
        alert.addButtonWithTitle(&NSString::from_str("Done"));
        alert.setAccessoryView(Some(&view));
        let keep_alive = alert.clone();
        let completion = RcBlock::new(move |_: NSModalResponse| {
            let _ = &keep_alive;
            let _ = sender.try_send(());
        });
        alert.beginSheetModalForWindow_completionHandler(parent, Some(&completion));
    }).map_err(|_| UNAVAILABLE)?;
    receiver.recv().await.ok_or(UNAVAILABLE)
}

pub(crate) async fn show(
    window: &WebviewWindow,
    encoded: EncodedInvitationBundle,
    current: impl FnOnce() -> bool + Send + 'static,
) -> Result<(), &'static str> {
    let (qr, fingerprint) = tauri::async_runtime::spawn_blocking(move || {
        objc2::rc::autoreleasepool(|_| {
            let now = SystemTime::now();
            let invitation =
                InvitationBundle::decode(encoded.as_bytes(), now).map_err(|_| INVALID)?;
            let text = encode(&invitation, now)?;
            let (image, extent) = qr_image(text.as_bytes())?;
            // The crop is finite and generated locally from a bounded payload.
            let qr = unsafe { CIContext::context().createCGImage_fromRect(&image, extent) }
                .ok_or(UNAVAILABLE)?;
            Ok::<_, &'static str>((qr, fingerprint_hex(&invitation.leaf_spki_sha256)))
        })
    })
    .await
    .map_err(|_| UNAVAILABLE)??;
    present(window, qr, fingerprint, current).await
}

pub(crate) async fn show_text(
    window: &WebviewWindow,
    encoded: EncodedInvitationBundle,
    current: impl FnOnce() -> bool + Send + 'static,
) -> Result<bool, &'static str> {
    let now = SystemTime::now();
    let invitation = InvitationBundle::decode(encoded.as_bytes(), now).map_err(|_| TEXT_INVALID)?;
    let token = encode(&invitation, now).map_err(|_| TEXT_INVALID)?;
    let fingerprint = fingerprint_hex(&invitation.leaf_spki_sha256);
    let (sender, mut receiver) = tauri::async_runtime::channel(1);
    let parent = window.clone();
    window.run_on_main_thread(move || {
        let Some(mtm) = MainThreadMarker::new() else { return };
        let Ok(raw_parent) = parent.ns_window() else { return };
        // Tauri owns the NSWindow. AppKit accesses it on the main thread.
        let Some(parent) = (unsafe { raw_parent.cast::<NSWindow>().as_ref() }) else { return };
        if sender.is_closed() || !current() {
            return;
        }
        let field = NSTextField::initWithFrame(NSTextField::alloc(mtm), input_rect(420.0));
        field.setEditable(false);
        field.setSelectable(true);
        field.setStringValue(&NSString::from_str(&token));
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str("Pairing invitation text"));
        alert.setInformativeText(&NSString::from_str(&format!(
            "Select and share the entire invitation with the intended operator through a trusted channel. Select Continue to reveal the separate eight-digit code.\n\nHost SHA-256 fingerprint\n{fingerprint}"
        )));
        alert.addButtonWithTitle(&NSString::from_str("Cancel"));
        alert.addButtonWithTitle(&NSString::from_str("Continue"));
        alert.setAccessoryView(Some(&field));
        let pending = RefCell::new(Some((sender, alert.clone())));
        let completion = RcBlock::new(move |response: NSModalResponse| {
            let Some((sender, _alert)) = pending.borrow_mut().take() else { return };
            clear_field(&field);
            let _ = sender.try_send(response == NSAlertSecondButtonReturn);
        });
        alert.beginSheetModalForWindow_completionHandler(parent, Some(&completion));
    }).map_err(|_| TEXT_UNAVAILABLE)?;
    receiver.recv().await.ok_or(TEXT_UNAVAILABLE)
}

pub(crate) async fn show_short_code(
    window: &WebviewWindow,
    code: &ShortCode,
) -> Result<bool, &'static str> {
    let digits = std::str::from_utf8(code.as_bytes()).map_err(|_| INVALID)?;
    confirm(
        window,
        "Pairing confirmation code",
        format!("{digits}\n\nRead the code to the intended operator separately. Select Continue before they join."),
        "Continue",
    )
    .await
}

pub(crate) async fn request_short_code(
    window: &WebviewWindow,
) -> Result<Option<ShortCode>, &'static str> {
    request_secret(
        window,
        SecretEntry {
            title: "Enter the host's pairing code",
            instructions: "Enter the eight digits provided separately by the host operator.",
            placeholder: "Eight-digit code",
            max_bytes: 8,
            invalid: INVALID,
            unavailable: UNAVAILABLE,
        },
        |text| ShortCode::parse(text.as_bytes()).ok_or(INVALID),
    )
    .await
}

pub(crate) async fn request_text(
    window: &WebviewWindow,
) -> Result<Option<InvitationBundle>, &'static str> {
    request_secret(window, SecretEntry {
        title: "Enter invitation text",
        instructions: "Enter the full invitation received through a trusted channel from the host operator.",
        placeholder: "Pairing invitation text",
        max_bytes: MAX_TEXT_BYTES,
        invalid: TEXT_INVALID,
        unavailable: TEXT_UNAVAILABLE,
    }, |text| decode(text, SystemTime::now()).map_err(|_| TEXT_INVALID)).await
}

struct SecretEntry {
    title: &'static str,
    instructions: &'static str,
    placeholder: &'static str,
    max_bytes: usize,
    invalid: &'static str,
    unavailable: &'static str,
}

async fn request_secret<T: Send + 'static>(
    window: &WebviewWindow,
    entry: SecretEntry,
    parse: impl FnOnce(&str) -> Result<T, &'static str> + Send + 'static,
) -> Result<Option<T>, &'static str> {
    let unavailable = entry.unavailable;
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
            // Tauri owns the NSWindow. It is accessed on its main thread.
            let Some(parent) = (unsafe { raw_parent.cast::<NSWindow>().as_ref() }) else {
                return;
            };
            if sender.is_closed() {
                return;
            }
            let field =
                NSSecureTextField::initWithFrame(NSSecureTextField::alloc(mtm), input_rect(320.0));
            field.setPlaceholderString(Some(&NSString::from_str(entry.placeholder)));
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&NSString::from_str(entry.title));
            alert.setInformativeText(&NSString::from_str(entry.instructions));
            alert.addButtonWithTitle(&NSString::from_str("Cancel"));
            alert.addButtonWithTitle(&NSString::from_str("Join"));
            alert.setAccessoryView(Some(&field));
            alert.layout();
            alert.window().setInitialFirstResponder(Some(&field));

            let pending = RefCell::new(Some((sender, alert.clone(), parse)));
            let completion = RcBlock::new(move |response: NSModalResponse| {
                let Some((sender, _alert, parse)) = pending.borrow_mut().take() else {
                    return;
                };
                let result = if response == NSAlertSecondButtonReturn && !sender.is_closed() {
                    field.validateEditing();
                    let value = field.stringValue();
                    parse_secret(&value, entry.max_bytes, entry.invalid, parse).map(Some)
                } else {
                    Ok(None)
                };
                clear_field(&field);
                let _ = sender.try_send(result);
            });
            alert.beginSheetModalForWindow_completionHandler(parent, Some(&completion));
        })
        .map_err(|_| unavailable)?;
    receiver.recv().await.ok_or(unavailable)?
}

fn parse_secret<T>(
    value: &NSString,
    max_bytes: usize,
    invalid: &'static str,
    parse: impl FnOnce(&str) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    if value.length() > max_bytes
        || !(1..=max_bytes).contains(&value.lengthOfBytesUsingEncoding(NSUTF8StringEncoding))
    {
        return Err(invalid);
    }
    let text = Zeroizing::new(value.to_string());
    parse(&text)
}

fn input_rect(width: f64) -> objc2_foundation::NSRect {
    objc2_foundation::NSRect::new(
        Default::default(),
        objc2_foundation::NSSize::new(width, 24.0),
    )
}

fn clear_field(field: &NSTextField) {
    let empty = NSString::from_str("");
    if let Some(editor) = field.currentEditor() {
        editor.setString(&empty);
        field.abortEditing();
    }
    field.setStringValue(&empty);
}

fn decode_image(image: &CIImage, now: SystemTime) -> Result<InvitationBundle, &'static str> {
    // The detector and fixed feature class operate only on the bounded local image.
    let message = unsafe {
        let detector = CIDetector::detectorOfType_context_options(CIDetectorTypeQRCode, None, None)
            .ok_or(UNAVAILABLE)?;
        let features = detector.featuresInImage(image);
        if features.count() != 1 {
            return Err(INVALID);
        }
        let feature = features
            .firstObject()
            .ok_or(INVALID)?
            .downcast::<CIQRCodeFeature>()
            .map_err(|_| INVALID)?;
        feature.messageString().ok_or(INVALID)?
    };
    if message.length() > MAX_TEXT_BYTES {
        return Err(INVALID);
    }
    let text = Zeroizing::new(message.to_string());
    decode(&text, now)
}

pub(crate) fn read_png(bytes: &[u8], now: SystemTime) -> Result<InvitationBundle, &'static str> {
    if bytes.len() > MAX_PNG_BYTES || !bytes.starts_with(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR") {
        return Err(INVALID);
    }
    let dimensions = bytes.get(16..24).ok_or(INVALID)?;
    if !dimensions.chunks_exact(4).all(|field| {
        field
            .try_into()
            .is_ok_and(|field| (1..=MAX_IMAGE_DIMENSION).contains(&u32::from_be_bytes(field)))
    }) {
        return Err(INVALID);
    }
    objc2::rc::autoreleasepool(|_| {
        let data = NSData::with_bytes(bytes);
        // Core Image parses a bounded local PNG. The header dimensions were checked above.
        let image = unsafe { CIImage::imageWithData(&data) }.ok_or(INVALID)?;
        decode_image(&image, now)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2_core_graphics::CGColorSpace;
    use objc2_core_image::kCIFormatRGBA8;
    use objc2_foundation::NSDictionary;

    fn invitation(now: SystemTime) -> InvitationBundle {
        InvitationBundle::new(
            "192.168.1.5:38222".parse().unwrap(),
            [1; 16],
            &[2; 32],
            now + Duration::from_secs(60),
            vec![3; 415],
            [4; 32],
        )
    }

    #[test]
    fn qr_preserves_enrollment_binding_and_rejects_modified_root_and_expiry() {
        let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let source = invitation(now);
        let text = encode(&source, now).unwrap();
        let decoded = decode(&text, now).unwrap();
        assert_eq!(decoded.endpoint, source.endpoint);
        assert_eq!(decoded.invitation_id, source.invitation_id);
        assert_eq!(decoded.secret(), source.secret());
        assert_eq!(decoded.expires_at, source.expires_at);
        assert_eq!(decoded.root_der, source.root_der);
        assert_eq!(decoded.leaf_spki_sha256, source.leaf_spki_sha256);
        assert!(decode(&text, source.expires_at).is_err());
        assert!(decode(&text[1..], now).is_err());

        let mut bytes = URL_SAFE_NO_PAD.decode(&text[PREFIX.len()..]).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let changed = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
        assert!(decode(&changed, now).is_err());
    }

    #[test]
    fn native_manual_input_uses_the_same_full_invitation_and_checks_the_byte_limit() {
        objc2::rc::autoreleasepool(|_| {
            let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
            let original = invitation(now);
            let token = encode(&original, now).unwrap();
            let value = NSString::from_str(&token);
            let restored = parse_secret(&value, MAX_TEXT_BYTES, TEXT_INVALID, |text| {
                decode(text, now)
            })
            .unwrap();
            assert_eq!(restored.endpoint, original.endpoint);
            assert_eq!(restored.invitation_id, original.invitation_id);
            assert_eq!(restored.secret(), original.secret());
            assert_eq!(restored.expires_at, original.expires_at);
            assert_eq!(restored.root_der, original.root_der);
            assert_eq!(restored.leaf_spki_sha256, original.leaf_spki_sha256);
            assert!(parse_secret(&value, MAX_TEXT_BYTES, TEXT_INVALID, |text| {
                decode(text, original.expires_at)
            })
            .is_err());
            assert!(parse_secret(
                &NSString::from_str("12345678"),
                MAX_TEXT_BYTES,
                TEXT_INVALID,
                |text| { decode(text, now) }
            )
            .is_err());
            let overlong = NSString::from_str(&"é".repeat(MAX_TEXT_BYTES / 2 + 1));
            assert_eq!(
                parse_secret::<()>(&overlong, MAX_TEXT_BYTES, TEXT_INVALID, |_| {
                    panic!("overlong UTF-8 must be rejected before parsing")
                }),
                Err(TEXT_INVALID)
            );
        });
    }

    #[test]
    fn core_image_preserves_the_generated_qr_and_imported_png() {
        objc2::rc::autoreleasepool(|_| {
            let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
            let source = invitation(now);
            let text = encode(&source, now).unwrap();
            let (image, _) = qr_image(text.as_bytes()).unwrap();
            let rgb = CGColorSpace::new_device_rgb().unwrap();
            // The generated QR is a finite image. Empty options select the standard PNG encoder.
            let png = unsafe {
                CIContext::context().PNGRepresentationOfImage_format_colorSpace_options(
                    &image,
                    kCIFormatRGBA8,
                    &rgb,
                    &NSDictionary::new(),
                )
            }
            .unwrap()
            .to_vec();
            for decoded in [
                decode_image(&image, now).unwrap(),
                read_png(&png, now).unwrap(),
            ] {
                assert_eq!(decoded.endpoint, source.endpoint);
                assert_eq!(decoded.invitation_id, source.invitation_id);
                assert_eq!(decoded.secret(), source.secret());
                assert_eq!(decoded.expires_at, source.expires_at);
                assert_eq!(decoded.root_der, source.root_der);
                assert_eq!(decoded.leaf_spki_sha256, source.leaf_spki_sha256);
            }
            assert!(read_png(&png, source.expires_at).is_err());
        });
    }

    #[test]
    fn png_import_rejects_large_or_truncated_images() {
        let now = SystemTime::now();
        assert!(read_png(b"not a PNG", now).is_err());
        let mut header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
        header.extend_from_slice(&1u32.to_be_bytes());
        header.extend_from_slice(&(MAX_IMAGE_DIMENSION + 1).to_be_bytes());
        assert!(read_png(&header, now).is_err());
        assert!(read_png(&header[..20], now).is_err());
    }
}
