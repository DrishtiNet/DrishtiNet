//! [INPUT]: A ready primary engine, the active peer signing key and a committed enrollment anchor.
//! [OUTPUT]: Resolves the pinned host for an explicitly approved native counter or flow connection.
//! [POS]: Restored pins establish host identity only. A pending rotation or new pairing retires admission.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::Arc;

use sha2::{Digest, Sha256};
use tauri::{async_runtime, Manager, WebviewWindow};

use crate::{
    endpoint_counter_wire::{lowercase_hex, uuid_bytes},
    endpoint_pairing_peer_key::{
        rotation_state, PairingPeerKey, PairingPeerKeyError, PairingPeerKeyScope,
    },
    endpoint_rotation_wire::Anchor,
    endpoint_telemetry::SessionDescriptor,
    endpoint_telemetry_wire::hex,
    sidecar_supervisor::ReadyEngine,
};

use super::{
    enrollment_anchor, installation_id, is_current, lan_address, lock, DesktopPairing,
    EnrollmentAnchor,
};

pub(crate) struct MonitoringAnchor {
    anchor: EnrollmentAnchor,
    restored: bool,
}

impl MonitoringAnchor {
    pub(crate) fn matches(
        &self,
        descriptor: &SessionDescriptor,
        root: &[u8],
        pin: [u8; 32],
    ) -> bool {
        let hash: [u8; 32] = Sha256::digest(root).into();
        descriptor.scope.endpoint_id == self.anchor.endpoint_id
            && descriptor.address.ip() == self.anchor.host_ip
            && lan_address(descriptor.address.ip())
            && descriptor.scope.fingerprint == lowercase_hex(&self.anchor.endpoint_fingerprint)
            && hash == self.anchor.root_digest
            && pin == self.anchor.leaf_pin
    }

    pub(crate) fn current(&self, window: &WebviewWindow, engine: &Arc<ReadyEngine>) -> bool {
        if !is_current(window, engine) {
            return false;
        }
        if self.restored {
            let pairing = window.state::<DesktopPairing>();
            let session = lock(&pairing.0);
            session.join.is_none() && !session.busy()
        } else {
            enrollment_anchor(window, engine.generation()).as_ref() == Some(&self.anchor)
        }
    }
}

pub(crate) async fn read(
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
) -> Result<(MonitoringAnchor, PairingPeerKey), &'static str> {
    let ready = Arc::clone(engine);
    let (key, saved) = async_runtime::spawn_blocking(move || {
        let scope = PairingPeerKeyScope::new(&installation_id(&ready)?)
            .map_err(|_| "peer_monitoring_identity_unavailable")?;
        rotation_state::monitoring_identity(&scope).map_err(|error| match error {
            PairingPeerKeyError::StaleOperation => "peer_monitoring_rotation_pending",
            _ => "peer_monitoring_identity_unavailable",
        })
    })
    .await
    .map_err(|_| "peer_monitoring_identity_unavailable")??;
    let live = enrollment_anchor(window, engine.generation());
    let anchor =
        select(live, saved, key.fingerprint()).ok_or("peer_monitoring_identity_unavailable")?;
    if !anchor.current(window, engine) {
        return Err("peer_monitoring_identity_unavailable");
    }
    Ok((anchor, key))
}

fn select(
    live: Option<EnrollmentAnchor>,
    saved: Option<Anchor>,
    key: [u8; 32],
) -> Option<MonitoringAnchor> {
    let restored = live.is_none();
    let anchor = match live {
        Some(anchor) => anchor,
        None => {
            let saved = saved?;
            if saved.pending
                || saved.after.is_some()
                || uuid_bytes(&saved.endpoint).is_none()
                || !lan_address(saved.host)
            {
                return None;
            }
            EnrollmentAnchor {
                endpoint_id: saved.endpoint,
                endpoint_fingerprint: hex(&saved.before)?,
                host_ip: saved.host,
                root_digest: hex(&saved.root_digest)?,
                leaf_pin: hex(&saved.leaf_pin)?,
            }
        }
    };
    (anchor.endpoint_fingerprint == key).then_some(MonitoringAnchor { anchor, restored })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint_telemetry_wire::Scope;

    const ENDPOINT: &str = "00000000-0000-4000-8000-000000000001";
    const KEY: [u8; 32] = [1; 32];
    const PIN: [u8; 32] = [2; 32];
    const ROOT: &[u8] = b"synthetic approved public host root";

    fn saved() -> Anchor {
        Anchor {
            endpoint: ENDPOINT.into(),
            host: "192.168.1.2".parse().unwrap(),
            root_digest: lowercase_hex(&Sha256::digest(ROOT)),
            leaf_pin: lowercase_hex(&PIN),
            before: lowercase_hex(&KEY),
            pending: false,
            after: None,
        }
    }

    #[test]
    fn restores_only_the_active_credential_and_pinned_host() {
        let anchor = select(None, Some(saved()), KEY).unwrap();
        assert!(anchor.restored);
        let mut descriptor = SessionDescriptor {
            renewal: None,
            version: 1,
            runtime_generation: 9,
            writer_generation: 4,
            expires_at_ms: 1,
            address: "192.168.1.2:8234".parse().unwrap(),
            root_der: String::new(),
            leaf_pin: String::new(),
            scope: Scope {
                installation_id: String::new(),
                workspace_id: String::new(),
                organization_id: String::new(),
                endpoint_id: ENDPOINT.into(),
                fingerprint: lowercase_hex(&KEY),
            },
        };
        assert!(anchor.matches(&descriptor, ROOT, PIN));
        assert!(!anchor.matches(&descriptor, b"substituted root", PIN));
        assert!(!anchor.matches(&descriptor, ROOT, [3; 32]));
        descriptor.address.set_ip("192.168.1.3".parse().unwrap());
        assert!(!anchor.matches(&descriptor, ROOT, PIN));
        assert!(select(None, Some(saved()), [4; 32]).is_none());
    }

    #[test]
    fn refuses_pending_or_malformed_stored_enrollment() {
        let mut pending = saved();
        pending.pending = true;
        assert!(select(None, Some(pending), KEY).is_none());
        let mut invalid = saved();
        invalid.root_digest = "invalid".into();
        assert!(select(None, Some(invalid), KEY).is_none());
        assert!(select(None, None, KEY).is_none());
    }
}
