# T04 — Finish secure enrollment and QR/pairing-code UX

Read existing `desktop_pairing.rs`, native enrollment exchange, invitation bundle, TLS/identity/peer key, registry and EndpointPairingPanel. V8 P02/P04 source exists; build on it. Do not introduce competing pairing protocol or claim QR itself grants collection.

## Requirements and acceptance criteria

### DN-P01 — Reconcile and preserve native enrollment
**Depends on:** DN-B03.

Reproduce existing file-based host/join flow, one-use five-minute invite, TLS 1.3 pin, proof and native host/peer review, exact commit receipt. Audit scoped listener retire/cancel and current registry limit. Fix only demonstrated defects. Keep file path for fallback.

**Acceptance:** Existing invitation, TLS, challenge, proof, exchange, host/join, registry and revocation fixtures pass. Expired/replayed/wrong-pin/wrong-key/stale-generation and uncertain commit fail safely.

### DN-P02 — Native QR invitation adapter
**Depends on:** DN-P01.

Measure v1 invitation encoding and QR density. Use a compact versioned native transfer only if exact trust material/pin binding, entropy, expiry and proof preserved (05 contract). Public cert retrieval, if needed, is bounded and verified to out-of-band digest before sending secret, never general URL/network bridge. Native display/scanner or trusted native import, camera opt-in, no secrets in webview, logs, clipboard by default. Retain fallback if unsupported.

**Acceptance:** Round-trip valid QR to exact intended enrollment binding; invalid size/version/scheme/expired/wrong host pin, tampering, duplicate or partial scan rejected. Native UX proof or explicit native blocker. No weaker trust path than file invitation.

### DN-P03 — Secure manual pairing code
**Depends on:** DN-P01.

Provide manual transfer preserving sufficient invitation entropy and authenticated host identity. A longer encoded code plus separately verified host identity is acceptable. Short code only after a reviewed established PAKE/independent authenticated channel with online attempt limits, expiry and transcript binding. No custom crypto or unauthenticated short bearer secret. Native entry and cancellation.

**Acceptance:** Golden code roundtrip and malformed/expired/incorrect code rejection, attempts bounded, native confirmation and commit receipt unchanged. Document exact manual format and tradeoff. If secure short form unavailable, long form supported or short-code criterion blocked, never silently weaken.

### DN-P04 — Peer rotation, revocation and recovery reauthorization
**Depends on:** DN-P01.

Finish V8 native dual-key rotation approval and signed proof/leased commit; inspect staged key activation after crash. Retire old key before intake. Use existing public device list and revocation receipts. Explicit reauthorization for recovered workspace, not cloned old live permissions.

**Acceptance:** Old credentials and stale generation cannot register/report after rotation/revoke; same endpoint ID retained where intended; uncertain commit reconcile, no key leak, no restored grant. Fixture and native scopes recorded.

### DN-P05 — Host/device consent and enrollment state UX
**Depends on:** DN-P02, DN-P03.

Expose Enrolled vs Monitoring distinct state. Show exact host, fingerprint, device, source choices, storage, destination and lifecycle. Pairing receipt does not start capture without next separate monitoring authorization. One explicit setup flow can gather required approvals then trigger automatic start. Handle cancellation, expired invite and uncertain receipt with reload, not invented success.

**Acceptance:** UI tests show actual committed enrollment and pending/denied/revoked/unavailable states, no packet access or traffic monitoring just after QR. Native dialogs verified on owned target or recorded as pending.

## Verification and evidence

Run existing Rust endpoint_* tests, renderer EndpointPairingPanel tests and backend registry/rotation/admission suites. Add QR/code canonical vectors, oversized/malformed fixtures and secret-redaction checks. Native target: two authorized Macs on controlled LAN, exact candidate digest, actual approvals and host-pin checks, failure/revoke/reconnect tests. Never use owner's production workspace. If QR camera entitlement unavailable retain secure file/code and mark native scan pending.

## Handoff

Proceed T05 transport even if QR native scanning is blocked: existing file-based pairing can exercise native telemetry; QR/code remains a tracked acceptance item.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
