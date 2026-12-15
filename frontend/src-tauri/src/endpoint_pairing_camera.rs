//! [INPUT]: A primary workspace generation, native pairing dialogs, and AVFoundation QR metadata.
//! [OUTPUT]: One decoded invitation, or an explicit permission, timeout, cancellation, or source outcome.
//! [POS]: Retains the camera request's cancellation identity until the pairing worker takes ownership.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, SystemTime},
};

use tauri::{async_runtime, WebviewWindow};
use zeroize::Zeroizing;

use crate::{
    endpoint_invitation_bundle::InvitationBundle,
    endpoint_pairing_consent::confirm,
    endpoint_pairing_qr::{decode, MAX_TEXT_BYTES},
};

type Response = Result<Option<Zeroizing<Vec<u8>>>, &'static str>;
type Reply = extern "C" fn(u64, i32, *const u8, usize);

extern "C" {
    fn drishti_pairing_camera_start(request: u64, reply: Reply);
    fn drishti_pairing_camera_cancel(request: u64);
}

struct Pending {
    id: u64,
    generation: u64,
    sender: Option<async_runtime::Sender<Response>>,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
const UNAVAILABLE: &str = "pairing_camera_unavailable";

fn pending() -> MutexGuard<'static, Option<Pending>> {
    PENDING.lock().unwrap_or_else(|error| error.into_inner())
}

pub(crate) struct CameraJoin {
    id: u64,
}

impl Drop for CameraJoin {
    fn drop(&mut self) {
        let mut slot = pending();
        if slot.as_ref().is_some_and(|entry| entry.id == self.id) {
            cancel_pending(&mut slot);
        }
    }
}

pub(crate) fn cancel(generation: Option<u64>) -> bool {
    let mut slot = pending();
    let matched = slot
        .as_ref()
        .is_some_and(|entry| generation.is_none_or(|generation| entry.generation == generation));
    if matched {
        cancel_pending(&mut slot);
    }
    matched
}

fn cancel_pending(slot: &mut Option<Pending>) {
    if let Some(Pending {
        id,
        sender: Some(sender),
        ..
    }) = slot.take()
    {
        let _ = sender.try_send(Ok(None));
        // The bridge cancels only this exact request on its camera queue.
        unsafe { drishti_pairing_camera_cancel(id) };
    }
}

extern "C" fn receive(id: u64, status: i32, bytes: *const u8, len: usize) {
    let mut slot = pending();
    let Some(sender) = slot
        .as_mut()
        .filter(|entry| entry.id == id)
        .and_then(|entry| entry.sender.take())
    else {
        return;
    };
    let result = match status {
        0 if !bytes.is_null() && (1..=MAX_TEXT_BYTES).contains(&len) => {
            // The native bridge preserves this buffer for the synchronous callback.
            let view = unsafe { std::slice::from_raw_parts(bytes, len) };
            Ok(Some(Zeroizing::new(view.to_vec())))
        }
        2 => Err("pairing_camera_permission_denied"),
        3 => Ok(None),
        4 => Err("pairing_camera_expired"),
        5 => Err("pairing_camera_multiple_codes"),
        _ => Err(UNAVAILABLE),
    };
    let _ = sender.try_send(result);
}

impl CameraJoin {
    pub(crate) fn new(generation: u64) -> Result<Self, &'static str> {
        let mut slot = pending();
        if slot.is_some() {
            return Err("pairing_camera_busy");
        }
        let id = NEXT_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| UNAVAILABLE)?;
        *slot = Some(Pending {
            id,
            generation,
            sender: None,
        });
        Ok(Self { id })
    }

    pub(crate) fn live(&self) -> bool {
        pending().as_ref().is_some_and(|entry| entry.id == self.id)
    }

    pub(crate) async fn scan(
        &self,
        window: &WebviewWindow,
        current: impl Fn() -> bool + Send + Sync,
    ) -> Result<Option<InvitationBundle>, &'static str> {
        let live = || self.live() && current();
        let approved = confirm(
            window,
            "Scan a pairing QR with the camera?",
            "Hold the host's QR in front of the camera. Scanning stops after one matching code, cancellation, or thirty seconds.".into(),
            "Start QR Scan",
        ).await?;
        if !approved || !live() {
            return Ok(None);
        }
        let (sender, mut receiver) = async_runtime::channel(1);
        {
            let mut slot = pending();
            let Some(entry) = slot.as_mut().filter(|entry| entry.id == self.id) else {
                return Ok(None);
            };
            entry.sender = Some(sender);
            // Both the native consent and generation fence succeeded.
            unsafe { drishti_pairing_camera_start(self.id, receive) };
        }
        let bytes = tokio::time::timeout(Duration::from_secs(35), receiver.recv())
            .await
            .map_err(|_| "pairing_camera_expired")?
            .ok_or(UNAVAILABLE)??;
        if !live() {
            return Ok(None);
        }
        bytes
            .map(|bytes| {
                let text = std::str::from_utf8(&bytes).map_err(|_| UNAVAILABLE)?;
                decode(text, SystemTime::now())
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_SLOT: Mutex<()> = Mutex::new(());

    #[test]
    fn bridge_discards_foreign_and_oversize_results_without_accessing_the_camera() {
        let _owner = TEST_SLOT.lock().unwrap();
        let join = CameraJoin::new(4).unwrap();
        let (sender, mut receiver) = async_runtime::channel(1);
        pending().as_mut().unwrap().sender = Some(sender);
        receive(join.id + 1, 0, std::ptr::null(), MAX_TEXT_BYTES + 1);
        assert!(!cancel(Some(5)));
        assert!(receiver.try_recv().is_err());
        receive(join.id, 0, [1u8].as_ptr(), MAX_TEXT_BYTES + 1);
        assert!(matches!(receiver.try_recv(), Ok(Err(UNAVAILABLE))));
        drop(join);
        let join = CameraJoin::new(4).unwrap();
        let (sender, mut receiver) = async_runtime::channel(1);
        pending().as_mut().unwrap().sender = Some(sender);
        assert!(cancel(Some(4)));
        assert!(matches!(receiver.try_recv(), Ok(Ok(None))));
        assert!(!join.live());
    }

    #[test]
    fn cancellation_after_bridge_reply_blocks_the_pending_join_and_preserves_a_replacement() {
        let _owner = TEST_SLOT.lock().unwrap();
        let join = CameraJoin::new(4).unwrap();
        let (sender, mut receiver) = async_runtime::channel(1);
        pending().as_mut().unwrap().sender = Some(sender);
        let bytes = b"fixture QR payload";
        receive(join.id, 0, bytes.as_ptr(), bytes.len());
        assert_eq!(
            receiver.try_recv().unwrap().unwrap().unwrap().as_slice(),
            bytes
        );
        assert!(join.live());
        assert!(CameraJoin::new(4).is_err());
        assert!(!cancel(Some(5)));
        assert!(cancel(Some(4)));
        assert!(!join.live());
        let replacement = CameraJoin::new(4).unwrap();
        receive(join.id, 3, std::ptr::null(), 0);
        drop(join);
        assert!(replacement.live());
        assert!(cancel(None));
        assert!(!replacement.live());
    }

    #[test]
    fn bridge_reports_permission_expiry_and_ambiguity_without_decoding_a_candidate() {
        let _owner = TEST_SLOT.lock().unwrap();
        for (status, expected) in [
            (2, "pairing_camera_permission_denied"),
            (4, "pairing_camera_expired"),
            (5, "pairing_camera_multiple_codes"),
        ] {
            let join = CameraJoin::new(4).unwrap();
            let (sender, mut receiver) = async_runtime::channel(1);
            pending().as_mut().unwrap().sender = Some(sender);
            receive(join.id, status, std::ptr::null(), 0);
            assert!(matches!(receiver.try_recv(), Ok(Err(code)) if code == expected));
        }
    }
}
