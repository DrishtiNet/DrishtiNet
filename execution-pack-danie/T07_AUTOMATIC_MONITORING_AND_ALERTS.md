# T07 — Deliver automatic monitoring and evidence-grounded alerts

Build a real user-facing vertical slice as soon as counter intake, D-only core and evidence worker are available. No generative dependency. Current monitoring session grants remain explicit and launch-scoped. Anomaly != attack; notification != successful remediation.

## Requirements and acceptance criteria

### DN-A01 — Automatic post-consent orchestration
**Depends on:** DN-C04, DN-E03, DN-D03.

Tie exact committed enrollment, host intake policy, device monitoring/storage consent and OS permission to automatic session start. Reuse native source/transport lifecycle and policy revision. No repeated per-window consent. Auto resume only within valid grant; no background boot persistence without separate approval. Maintain explicit paired/not monitoring, warm-up, active, stale, paused, unavailable and revoked states.

**Acceptance:** End-to-end fixture shows no collection before both approvals, valid approval starts actual session path, denial/cancel leaves enrolled not monitoring, pause/revoke/retire stops intake and detector stale results. Native C05/F05 evidence separately referenced.

### DN-A02 — Versioned alert decision policy
**Depends on:** DN-D03, DN-E03.

Implement D-only calibrated/shadow profiles, persistence/hysteresis, per-device/reason incident grouping and separate coverage-loss events. Explicit lab threshold may be used for controlled demo but not production calibration claim. Record model/source/profile, threshold, evidence, time, feature deviation, warm-up/abstention, policy revision. Verify stale results before commit. No rule/model can directly modify network or OS.

**Acceptance:** Reproducible sequence of normal, controlled high deviation, repeated candidate, gap, legitimate shift and clear signal produces expected decisions, incident grouping and reset. No alert for insufficient evidence as a security anomaly; distinct health warning. Test duplicate/restart and multi-device isolation.

### DN-A03 — Durable incident inbox and review
**Depends on:** DN-A02, DN-D02.

Persist incident and notification outbox in same decision/cursor transaction or proven replay-safe procedure. Stable incident ID/dedup, first/last evidence, severity rationale, review state, acknowledgement/dismiss/legitimate/resolve meaning, feedback provenance. Acknowledge does not prove fixed, feedback does not immediately train active model. Scope reads/exports and redacted evidence details.

**Acceptance:** Crash/retry, dedup, no duplicate logical incident, stale/cross-scope review denial, retention/export/deletion tests. Reopen history offline. Feedback stored separately for authorized candidate learning.

### DN-A04 — Native notification delivery
**Depends on:** DN-A03.

Use supported Tauri/native OS notification path with explicit permission, bounded retry and logical dedup/cooldown, severity preference and quiet hours. Default lock-screen text minimal (device alias if allowed, general reason); details in local app. No automatic email/push/third-party network, no arbitrary command/URL links. Persist delivery state: pending, attempted, delivered if confirmed, denied/unavailable/unknown. OS may duplicate across uncertain crash; disclose semantics.

**Acceptance:** Native permission denied/unavailable still leaves alert in inbox. Fixture verifies outbox atomicity, idempotency, bounded retry and rate limiting; actual OS notification click-through on approved target separate. No LLM, no internet required.

### DN-A05 — Device detail and anomaly explanation
**Depends on:** DN-A03.

Show observed vs reference traffic, interval, data source, model/profile, contribution and evidence, coverage flags, confidence limitations, detector state, last commit, incident timeline, human action. Use safe deterministic explanation and optional reviewed generic AI only under existing policy. Distinguish anomaly, verified threat indicator and confirmed incident.

**Acceptance:** Renderer tests for all states, keyboard/a11y, stale reply and error handling, no synthetic chart labeled live. A controlled benign burst fixture gives accurate evidence and explanation; all counts derived from store.

### DN-A06 — Native end-to-end alert acceptance
**Depends on:** DN-A01, DN-A04, DN-A05, DN-C05.

Use actual enrolled device on controlled LAN with approved reference learning data; generate authorized benign variation (e.g., a bounded file transfer) that meets test threshold. Measure observation→commit→decision→OS notification. Demonstrate control with baseline, missing window, duplicate, denied notification, pause/revoke and host disconnect. No malware or attack simulation required; label controlled deviation, not malicious detection.

**Acceptance:** Exact candidate, host and peer environment, consent, measurement, score, incident ID, actual notification outcome and latency recorded, negative controls pass. No provider traffic. If external prerequisite missing, native gate BLOCKED, fixture/demo clearly labeled.

## Verification and evidence

Run relevant source, admission, storage, math/replay, worker/alert/outbox and renderer suites. Add actual native journey script/checklist to existing qualification framework and validate evidence record, not fabricated outcomes. Record OS scheduling separate from processing latency. Test notification permission and lock-screen privacy.

## Handoff

Counter-only slice is useful only if clearly scoped; continue full flow profile, graph, evaluation and RSI. Do not declare whole product complete from one synthetic alert.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
