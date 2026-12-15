//! [INPUT]: A ready primary engine, durable scoped dispatch claims, and macOS UserNotifications.
//! [OUTPUT]: OS permission, authenticated platform receipts and a scoped incident navigation target.
//! [POS]: Submits generic notices with stable identifiers. A pending click must still be current and unexpired after workspace lookup.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    cell::RefCell,
    ptr::NonNull,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use block2::{DynBlock, RcBlock};
use objc2::{
    define_class, msg_send,
    rc::{autoreleasepool, Retained},
    runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject},
    AnyThread, DefinedClass,
};
use objc2_foundation::{NSArray, NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNNotificationSetting, UNNotificationSettings,
    UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::{async_runtime, AppHandle, Manager, State};

use crate::{
    runtime_status::{EnginePhase, EngineStatus},
    sidecar_protocol::IncidentRead,
    telemetry_delivery::is_uuid,
};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(3);
const CLAIM_LIMIT: usize = 1;
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const NAVIGATION_TIMEOUT: Duration = Duration::from_secs(300);
const IDENTIFIER_PREFIX: &str = "drishtinet-advisory-";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Permission {
    Granted,
    Denied,
    NotDetermined,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Accepted,
    Delivered,
    Denied,
    Unavailable,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    runtime_generation: u64,
    claims: Vec<Claim>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    notification_id: String,
    token: String,
    reconcile_only: bool,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    notification_id: String,
    outcome: Outcome,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NavigationTarget {
    notification_id: String,
    incident_id: String,
    runtime_generation: u64,
}

struct PendingTarget {
    notification_id: String,
    observed_at: Instant,
}

impl PendingTarget {
    fn live_at(&self, now: Instant) -> bool {
        now.checked_duration_since(self.observed_at)
            .is_some_and(|age| age < NAVIGATION_TIMEOUT)
    }
}

#[derive(Default)]
pub(crate) struct PendingNavigation(Mutex<Option<Arc<PendingTarget>>>);

fn take_current_target(
    slot: &mut Option<Arc<PendingTarget>>,
    expected: &Arc<PendingTarget>,
    now: Instant,
) -> bool {
    if !slot
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, expected))
    {
        return false;
    }
    slot.take().is_some_and(|current| current.live_at(now))
}

define_class!(
    // NSObject permits subclassing and the callback sender is safe to use from OS threads.
    #[unsafe(super(NSObject))]
    #[ivars = async_runtime::Sender<String>]
    struct NotificationDelegate;

    unsafe impl NSObjectProtocol for NotificationDelegate {}

    unsafe impl UNUserNotificationCenterDelegate for NotificationDelegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn present(
            &self, _center: &UNUserNotificationCenter, note: &UNNotification,
            complete: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            let options = if notification_id(&note.request().identifier().to_string()).is_some() {
                UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List
            } else {
                UNNotificationPresentationOptions::empty()
            };
            complete.call((options,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn open(
            &self, _center: &UNUserNotificationCenter, response: &UNNotificationResponse,
            complete: &DynBlock<dyn Fn()>,
        ) {
            // The framework exports an immutable action constant for the default click.
            if &*response.actionIdentifier() == unsafe { UNNotificationDefaultActionIdentifier } {
                if let Some(id) = notification_id(&response.notification().request().identifier().to_string()) {
                    let _ = self.ivars().try_send(id.to_owned());
                }
            }
            complete.call(());
        }
    }
);

thread_local! {
    // UserNotifications keeps a weak delegate. Tauri installs it on the main thread.
    static DELEGATE: RefCell<Option<Retained<NotificationDelegate>>> = const { RefCell::new(None) };
}

fn canonical_uuid(value: &str, version: u8) -> bool {
    is_uuid(value)
        && value.as_bytes()[14] == version
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn notification_id(identifier: &str) -> Option<&str> {
    let id = identifier.strip_prefix(IDENTIFIER_PREFIX)?;
    canonical_uuid(id, b'5').then_some(id)
}

fn decode_batch(raw: &[u8], generation: u64) -> Option<Batch> {
    let batch: Batch = serde_json::from_slice(raw).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(raw).ok()?;
    if serde_json::to_value(&batch).ok()? != wire
        || batch.runtime_generation != generation
        || batch.claims.len() > CLAIM_LIMIT
        || batch.claims.iter().any(|claim| {
            !canonical_uuid(&claim.notification_id, b'5') || !canonical_uuid(&claim.token, b'4')
        })
    {
        return None;
    }
    Some(batch)
}

fn before_expiry(expires_at_ms: u64, allowance: Duration) -> bool {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .is_some_and(|now| now.as_millis() + allowance.as_millis() < u128::from(expires_at_ms))
}

fn resolved_target(raw: &[u8], notification_id: &str, generation: u64) -> Option<NavigationTarget> {
    let target: NavigationTarget = serde_json::from_slice(raw).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(raw).ok()?;
    (serde_json::to_value(&target).ok()? == wire
        && target.notification_id == notification_id
        && target.runtime_generation == generation
        && canonical_uuid(&target.incident_id, b'5'))
    .then_some(target)
}

#[tauri::command]
pub(crate) async fn danie_notification_open(
    state: State<'_, EngineStatus>,
    navigation: State<'_, PendingNavigation>,
    generation: u64,
) -> Result<Option<NavigationTarget>, String> {
    let pending = {
        let mut slot = navigation
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if slot
            .as_ref()
            .is_some_and(|target| !target.live_at(Instant::now()))
        {
            *slot = None;
        }
        slot.clone()
    };
    let Some(pending) = pending else {
        return Ok(None);
    };
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("notification_workspace_unavailable")?;
    let active = Arc::clone(&engine);
    let notification_id = pending.notification_id.clone();
    let target = async_runtime::spawn_blocking(move || {
        let request =
            json!({ "operation": "resolve", "notification_id": notification_id }).to_string();
        let raw = active.read_incidents(IncidentRead::Notifications, request.as_bytes())?;
        resolved_target(&raw, &notification_id, generation)
            .ok_or_else(|| String::from("invalid_notification_target"))
    })
    .await
    .map_err(|_| "notification_read_failed")??;
    state
        .while_current(&engine, || {
            let mut slot = navigation
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            take_current_target(&mut slot, &pending, Instant::now()).then_some(target)
        })
        .ok_or_else(|| String::from("stale_generation"))
}

fn notification_center(app: &AppHandle) -> Option<Retained<UNUserNotificationCenter>> {
    let id = NSBundle::mainBundle().bundleIdentifier()?;
    if *id != *NSString::from_str(&app.config().identifier) {
        return None;
    }
    Some(UNUserNotificationCenter::currentNotificationCenter())
}

fn permission(center: &UNUserNotificationCenter) -> Permission {
    let (send, receive) = mpsc::sync_channel(1);
    let callback = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
        // UserNotifications lends a non-null settings object for the duration of this callback.
        let settings = unsafe { settings.as_ref() };
        let current = match settings.authorizationStatus() {
            UNAuthorizationStatus::NotDetermined => Permission::NotDetermined,
            UNAuthorizationStatus::Denied => Permission::Denied,
            UNAuthorizationStatus::Authorized | UNAuthorizationStatus::Provisional => {
                if settings.alertSetting() == UNNotificationSetting::Enabled
                    || settings.notificationCenterSetting() == UNNotificationSetting::Enabled
                {
                    Permission::Granted
                } else {
                    Permission::Denied
                }
            }
            _ => Permission::Unavailable,
        };
        let _ = send.try_send(current);
    });
    center.getNotificationSettingsWithCompletionHandler(&callback);
    receive
        .recv_timeout(CALLBACK_TIMEOUT)
        .unwrap_or(Permission::Unavailable)
}

#[tauri::command]
pub(crate) async fn danie_notification_permission(app: AppHandle, request: bool) -> Permission {
    async_runtime::spawn_blocking(move || {
        autoreleasepool(|_| {
            let Some(center) = notification_center(&app) else {
                return Permission::Unavailable;
            };
            let status = permission(&center);
            if !request || status != Permission::NotDetermined {
                return status;
            }
            let (send, receive) = mpsc::sync_channel(1);
            let callback = RcBlock::new(move |_: Bool, error: *mut NSError| {
                let _ = send.try_send(error.is_null());
            });
            center.requestAuthorizationWithOptions_completionHandler(
                UNAuthorizationOptions::Alert,
                &callback,
            );
            if receive.recv_timeout(Duration::from_secs(60)) == Ok(true) {
                permission(&center)
            } else {
                Permission::Unavailable
            }
        })
    })
    .await
    .unwrap_or(Permission::Unavailable)
}

fn submit(center: &UNUserNotificationCenter, id: &str) -> mpsc::Receiver<Outcome> {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str("DrishtiNet"));
    content.setBody(&NSString::from_str("Advisory notice"));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(id),
        &content,
        None,
    );
    let (send, receive) = mpsc::sync_channel(1);
    let callback = RcBlock::new(move |error: *mut NSError| {
        let outcome = if error.is_null() {
            Outcome::Accepted
        } else {
            Outcome::Unavailable
        };
        let _ = send.try_send(outcome);
    });
    center.addNotificationRequest_withCompletionHandler(&request, Some(&callback));
    receive
}

fn reconcile(center: &UNUserNotificationCenter, id: &str) -> Option<Outcome> {
    let (send, receive) = mpsc::sync_channel(1);
    let expected = id.to_owned();
    let callback = RcBlock::new(move |items: NonNull<NSArray<UNNotification>>| {
        // The list is borrowed for this callback and is never retained or exported.
        let found = unsafe { items.as_ref() }
            .iter()
            .any(|item| item.request().identifier().to_string() == expected);
        let _ = send.try_send(found);
    });
    center.getDeliveredNotificationsWithCompletionHandler(&callback);
    if receive.recv_timeout(CALLBACK_TIMEOUT).ok()? {
        return Some(Outcome::Delivered);
    }
    let (send, receive) = mpsc::sync_channel(1);
    let expected = id.to_owned();
    let callback = RcBlock::new(move |items: NonNull<NSArray<UNNotificationRequest>>| {
        let found = unsafe { items.as_ref() }
            .iter()
            .any(|item| item.identifier().to_string() == expected);
        let _ = send.try_send(found);
    });
    center.getPendingNotificationRequestsWithCompletionHandler(&callback);
    Some(if receive.recv_timeout(CALLBACK_TIMEOUT).ok()? {
        Outcome::Accepted
    } else {
        Outcome::Unknown
    })
}

fn dispatch(app: &AppHandle) {
    let status = app.state::<EngineStatus>();
    let Some(engine) = status.connection().filter(|engine| engine.allows_pairing()) else {
        return;
    };
    let Some(center) = notification_center(app) else {
        return;
    };
    if matches!(
        permission(&center),
        Permission::NotDetermined | Permission::Unavailable
    ) {
        return;
    }
    let Ok(raw) = engine.read_incidents(IncidentRead::Notifications, br#"{"operation":"claim"}"#)
    else {
        return;
    };
    let Some(batch) = decode_batch(&raw, engine.generation()) else {
        return;
    };
    let Some(claim) = batch.claims.into_iter().next() else {
        return;
    };
    let id = format!("{IDENTIFIER_PREFIX}{}", claim.notification_id);
    let outcome = if claim.reconcile_only {
        before_expiry(claim.expires_at_ms, CALLBACK_TIMEOUT * 2)
            .then(|| reconcile(&center, &id))
            .flatten()
    } else {
        match permission(&center) {
            Permission::Granted => status
                .while_current(&engine, || {
                    before_expiry(claim.expires_at_ms, CALLBACK_TIMEOUT)
                        .then(|| submit(&center, &id))
                })
                .flatten()
                .and_then(|pending| pending.recv_timeout(CALLBACK_TIMEOUT).ok()),
            Permission::Denied => Some(Outcome::Denied),
            Permission::NotDetermined | Permission::Unavailable => Some(Outcome::Unavailable),
        }
    };
    if let Some(outcome) = outcome {
        let result = json!({
            "operation": "receipt", "notification_id": claim.notification_id,
            "token": claim.token, "outcome": outcome,
        })
        .to_string();
        // Retry the exact receipt, without repeating the OS submission.
        for _ in 0..2 {
            if engine
                .read_incidents(IncidentRead::Notifications, result.as_bytes())
                .ok()
                .and_then(|wire| serde_json::from_slice::<Receipt>(&wire).ok())
                .is_some_and(|receipt| {
                    receipt.notification_id == claim.notification_id && receipt.outcome == outcome
                })
            {
                break;
            }
        }
    }
}

fn listen_for_navigation(app: &AppHandle) {
    app.manage(PendingNavigation::default());
    let (send, mut receive) = async_runtime::channel(1);
    let registered = autoreleasepool(|_| {
        let Some(center) = notification_center(app) else {
            return false;
        };
        let delegate = NotificationDelegate::alloc().set_ivars(send);
        // SAFETY: The newly allocated object has initialized ivars. NSObject initializes its superclass.
        let delegate: Retained<NotificationDelegate> = unsafe { msg_send![super(delegate), init] };
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        DELEGATE.with(|slot| slot.replace(Some(delegate)));
        true
    });
    if registered {
        let app = app.clone();
        async_runtime::spawn(async move {
            while let Some(notification_id) = receive.recv().await {
                let state = app.state::<PendingNavigation>();
                *state.0.lock().unwrap_or_else(|error| error.into_inner()) =
                    Some(Arc::new(PendingTarget {
                        notification_id,
                        observed_at: Instant::now(),
                    }));
                if let Some(window) = app.get_webview_window("main") {
                    let active = window.clone();
                    let _ = window.run_on_main_thread(move || {
                        crate::desktop_tray::focus_main_window(&active)
                    });
                }
            }
        });
    }
}

pub(crate) fn start(app: AppHandle) {
    listen_for_navigation(&app);
    async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if app.state::<EngineStatus>().snapshot().phase == EnginePhase::Stopping {
                break;
            }
            let app = app.clone();
            let _ =
                async_runtime::spawn_blocking(move || autoreleasepool(|_| dispatch(&app))).await;
        }
    });
}

pub(crate) fn stop(app: &AppHandle) {
    autoreleasepool(|_| {
        if let Some(center) = notification_center(app) {
            center.setDelegate(None);
        }
        DELEGATE.with(|slot| slot.replace(None));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTICE: &str = "09264fc2-79ff-5622-bb63-2c3d0d6bbcd5";
    const INCIDENT: &str = "92d85051-c7cf-55f9-92ec-8f08a88d63fb";

    #[test]
    fn navigation_accepts_only_our_stable_identifiers_and_a_current_receipt() {
        let identifier = format!("{IDENTIFIER_PREFIX}{NOTICE}");
        assert_eq!(notification_id(&identifier), Some(NOTICE));
        assert!(notification_id(NOTICE).is_none());
        assert!(notification_id(&identifier.to_uppercase()).is_none());
        assert!(notification_id(&format!("{identifier}/details")).is_none());
        let raw = json!({
            "notification_id": NOTICE, "incident_id": INCIDENT, "runtime_generation": 7
        })
        .to_string();
        assert!(resolved_target(raw.as_bytes(), NOTICE, 7).is_some());
        assert!(resolved_target(raw.as_bytes(), INCIDENT, 7).is_none());
        assert!(resolved_target(raw.as_bytes(), NOTICE, 8).is_none());
    }

    #[test]
    fn a_click_must_still_be_live_when_the_lookup_finishes() {
        let observed_at = Instant::now();
        let pending = Arc::new(PendingTarget {
            notification_id: NOTICE.to_owned(),
            observed_at,
        });
        let deadline = observed_at + NAVIGATION_TIMEOUT;
        let before_deadline = deadline - Duration::from_nanos(1);
        assert!(pending.live_at(before_deadline));

        let mut slot = Some(Arc::clone(&pending));
        assert!(!take_current_target(&mut slot, &pending, deadline));
        assert!(slot.is_none());

        slot = Some(Arc::clone(&pending));
        assert!(take_current_target(&mut slot, &pending, before_deadline));
        assert!(!take_current_target(&mut slot, &pending, before_deadline));
    }

    #[test]
    fn a_late_lookup_leaves_another_click_for_the_same_notice_pending() {
        let observed_at = Instant::now();
        let pending = Arc::new(PendingTarget {
            notification_id: NOTICE.to_owned(),
            observed_at,
        });
        let replacement = Arc::new(PendingTarget {
            notification_id: NOTICE.to_owned(),
            observed_at,
        });
        let mut slot = Some(Arc::clone(&replacement));

        assert!(!take_current_target(&mut slot, &pending, observed_at));
        assert!(take_current_target(&mut slot, &replacement, observed_at));
    }

    #[test]
    fn an_expired_claim_cannot_schedule_the_os_submission() {
        assert!(!before_expiry(0, CALLBACK_TIMEOUT));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(!before_expiry(now + 1_000, CALLBACK_TIMEOUT));
        assert!(before_expiry(now + 60_000, CALLBACK_TIMEOUT));
    }

    #[test]
    fn claims_are_bounded_and_bound_to_one_generation_without_text() {
        let claim_id = format!("{:08x}-{:04x}-4000-8000-{:012x}", 1, 2, 3);
        let mut body = json!({
            "runtime_generation": 3,
            "claims": [{
                "notification_id": NOTICE,
                "token": claim_id,
                "reconcile_only": false,
                "expires_at_ms": 42
            }]
        });
        assert!(decode_batch(body.to_string().as_bytes(), 3).is_some());
        assert!(decode_batch(body.to_string().as_bytes(), 4).is_none());
        let duplicate = body["claims"][0].clone();
        body["claims"].as_array_mut().unwrap().push(duplicate);
        assert!(decode_batch(body.to_string().as_bytes(), 3).is_none());
        body["claims"].as_array_mut().unwrap().pop();
        body["claims"][0]["text"] = json!("192.0.2.10");
        assert!(decode_batch(body.to_string().as_bytes(), 3).is_none());
    }
}
