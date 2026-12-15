# 05 | Secure local endpoint pairing

**IDs:** P01–P05. **Depends on:** 03 identity contract; can proceed independently of unavailable live-flow sources. Inspect existing `agent/`, machine intake and legacy enrollment. Do not expose the privileged private-loopback engine.

## Execute

- **P01 Threat model and boundary:** design the narrow, separately authorized LAN ingestion boundary using maintained cryptographic libraries and platform-supported identity storage. Disabled by default; no developer-hosted relay, automatic router changes or public listener.
- **P02 Enrollment:** implement explicit enrollment/confirmation on authorized devices, stable scoped identity, short-lived one-use enrollment, peer verification, credential rotation and revocation. Distinguish user authorization from transport identity. No implicit trust based on subnet or IP.
- **P03 Scoped telemetry:** authenticate bounded metadata ingestion, enforce replay protection, sequence/identity validation, quotas, workspace authorization and admission. Do not grant endpoint clients access to privileged desktop operations. Reject malformed or unauthorized submissions.
- **P04 Native UX:** provide pairing, enrolled-device details, permissions/scope, connection state and explicit revoke. No fake paired devices. Store secrets in approved OS-native facilities; never show retrievable credentials in renderer state or logs.
- **P05 Test:** disposable local endpoint fixtures verify successful enrollment, expiry, duplicate/replay rejection, revoked peer rejection, stale workspace, interrupted enrollment, identity rotation and bounded resource behavior. Native two-device/LAN acceptance requires authorized hardware/network.

## Acceptance

- Authenticated enrollment and scoped metadata exchange work on a controlled, authorized local network or are clearly awaiting that native gate.
- Revocation prevents new ingestion and invalidates associated authorization; credentials remain private.
- The privileged sidecar is still private loopback; service is separately scoped and default off.
- No central backend or mandatory cloud; no unauthorized traffic collection.

**Handoff:** 06_FLEET_INTELLIGENCE.md. Keep actual two-device/native results separate from loopback fixture results.
