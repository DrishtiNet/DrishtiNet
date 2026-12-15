# T05 — Finish first real paired-device telemetry vertical slice

V8 P02/P03 v11 already has signed counter wire, backend admission and storage with challenge and receipt semantics. Reuse these exactly before designing richer flow reports. Host may receive only authorized measurements from an authenticated endpoint. Both source and host policy must exist.

## Requirements and acceptance criteria

### DN-C01 — Native host intake and endpoint authorization
**Depends on:** DN-P01, DN-B03.

Implement narrowly scoped post-enrollment TLS listener/session using existing native identity and enrolled key verification. Separate from short-lived enrollment listener and private sidecar. Bind approved LAN address; prove endpoint and host identities, current key and generation, policy expiry, connection limits, close on revoke. Explicit host approval; no listener startup on mere enrollment.

**Acceptance:** Unauthorized/foreign/revoked/stale sessions refused; exact pin and enrolled key proof; no sidecar port/token exposure; listener closes at generation/scope retirement. Owned loopback TLS fixture checks deadlines, malformed frames, limits.

### DN-C02 — Endpoint collector and signed counter sender
**Depends on:** DN-C01.

Use existing macOS native counters on second app/endpoint mode. Separate consent and scope, baseline/delta semantics; handle interface changes, reset, sleep, zero, clock gaps. Send existing v1 counter frame with trusted challenge and platform-secure signer, immutable exact bytes, bounded queue. Verify host and policy before measurement/send; no raw payload. Preserve interval and sequence exactness across lifecycle.

**Acceptance:** Controlled fixtures use genuine collector interface contract; four measured counts with valid interval/signature. Denied/revoked/missing source does not send or report fake zeros; no raw fields beyond v1. Transport control channel accounting disclosed.

### DN-C03 — Durable receipt, retry and transport recovery
**Depends on:** DN-C02, DN-D01.

Invoke `admit_endpoint_counter_report` under current leased writer using trusted challenge; validate active key and policy on each admission, exact frame limit. ACK only matching persisted receipt. Retry exact bytes only while allowed; reconcile uncertain/expired challenge via authenticated status without sequence rollback. Bound queue and close on host loss/revoke; report gaps.

**Acceptance:** Cross-language golden transcript, duplicate same/conflicting bytes, nonce/expiry, replay, retired key, dropped ACK, DB full and disconnect fixtures. No duplicate rows or duplicate detection. Native host/peer receipt matches exact evidence ID/sequence.

### DN-C04 — Per-device counter history and coverage
**Depends on:** DN-C03, DN-D02.

Expose committed history from enrolled endpoint ID, exact decimal counters, actual interval, source and policy; fleet states last seen vs last committed, stale, paired, denied, warm-up. Never correlate endpoint based solely on IP. Avoid merging host flow counters and remote device counters.

**Acceptance:** Two identities sharing/reusing IP remain separate; no data means gap; recorded state persists and reopens under current workspace. Renderer and broker stale-scope checks pass.

### DN-C05 — Native counter-only automatic journey
**Depends on:** DN-C04, DN-P05.

On both approvals and OS permission, automatically start authorized collection and signed delivery during approved session. Stop on deny, pause, revoke, retirement or expiry. Reconnect only under still-valid grants and identity. Validate on two owned Macs: enroll, authorize, transfer benign traffic, observe actual bytes/packets and persisted interval, stop and restart under policy.

**Acceptance:** Native evidence includes exact candidate digest, both device identities redacted, actual consent and committed measurement, matching ACK and source stop. Counter-only UI clear. If hardware unavailable fixture integration may pass but native journey remains BLOCKED.

## Verification and evidence

Run endpoint_counter_wire/admission/contract/store and new transport, lifecycle, receipt and integration tests. Exercise current authenticated registry with disposable engine. Test under local-network-only conditions; no external telemetry. Use two controlled Macs and real permission for native C05; no hardware simulation mislabeled as native.

## Handoff

Connect committed counters to T07 reference alerts now. T06 full flow telemetry is a separate consent/profile; lack of BPF must not prevent counter-only functionality.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
