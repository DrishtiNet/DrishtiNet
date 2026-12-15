# Product requirements — DANIE

## Product thesis

A user should enroll a device once, grant a narrowly scoped monitoring policy on both sides and see its behaviour, current coverage and actionable anomaly alerts without repeated packet uploads. The intelligence core distinguishes deviations from confirmed threats, explains evidence and remains useful without generative AI. This is a device-centric, local-first security observation product, not a router replacement or a claim to see every packet everywhere.

### Primary persona and first milestone

An authorized home-lab or small-team operator owns two Apple Silicon Macs on a controlled LAN. The host is the DrishtiNet desktop app; the second uses the same app's endpoint mode initially, minimizing a new companion stack. The owner may also monitor the host itself. First implement replayable ECRND model with a fixed deterministic baseline, then the real authorized paired-device journey. Counter-only monitoring should work where flow permissions are absent, explicitly labeled as such. After actual flow telemetry is supported, richer behavioural evidence becomes available. No fake UI or demo traffic as real.

### Full user journey

1. Fresh install opens account-free local workspace; AI and all monitoring off. Choose host or endpoint mode.
2. Host chooses one local bind scope and creates short-lived invitation; show QR and code when secure supported, retain existing file path as fallback. Endpoint operator opens/scans/types it in trusted native UI. Confirm host identity, endpoint fingerprint and durable enrollment receipt; cancel/expired/failure leave no authorized monitoring.
3. Endpoint displays what will be measured, duration, retention, destination, allowed interface, expected background behaviour. Host approves intake policy. OS permission dialogue where required. Collection does not start solely from pairing. If both consents and OS permission are granted, automatically establish authenticated telemetry and start observation. If only counters are supported, show counter-only scope and offer separate flow approval. If denied show paired/not monitoring.
4. Device shows monitored state, last committed observation, evidence scope, warm-up progress and graph/forecast availability. Learning state starts in shadow/warm-up, not “safe”. Baseline is versioned and per device and source profile; absent observations are gaps. Avoid learning anomalous data automatically.
5. On committed windows, derive behavioural features, calculate interpretable scores, apply evidence eligibility, threshold/persistence and dedup policy. A supported, mature detector opens an incident with device, observed interval, evidence and reason, not unsubstantiated malware claims.
6. Native notification and persistent alert inbox. Works offline on host if app/approved service running. Dismiss/acknowledge/resolve/mark legitimate with explicit meaning. Show actual delivery failures, dedup repeated signals, no external forwarding by default. Provide a separate connection/coverage warning if source disappears. Do not conflate data gap with attack.
7. Operator pauses/revokes on either side, source or host grant changes, OS permission is revoked, or workspace generation retires: cancel intake and monitoring per actual lifecycle. On reconnect, require the valid existing authorized policy and credentials or fresh consent as applicable. Existing app launch-scoped grants remain launch-scoped; persistent services/auto-start across reboot need a distinct approved capability, user opt-in and qualification.
8. On-device local scoring for off-LAN coverage is an optional later capability. Without a reachable user-controlled host or local scorer, mark alerts delayed/unavailable; no vendor relay or bypass of network isolation.

## Priorities

| Priority | User outcome | Acceptance summary |
|---|---|---|
| P0 | Deterministic model replay | Identical version/input yields identical scores/reasons/abstentions; source masks, no fabricated inputs. |
| P0 | Enroll securely | QR/code/file converge on existing native receipt and exact identity; expiry/replay/mismatch rejected. |
| P0 | Automatic authorized collection | End-to-end on two owned Macs: real measured intervals after consent, ACK durable, no collection when denied/revoked. |
| P0 | Actual abnormality alert | Approved controlled traffic variation produces reproducible rule/model result and persisted alert; negative cases and no-data cases pass. |
| P0 | Honest fleet state | Identity independent of IP, last seen/last committed, source coverage, paired/not monitoring, warming, paused, revoked, stale and unavailable. |
| P1 | Richer flow and graph | Separate flow approval, authenticated bounded metadata, time-aligned graph; no fake cross-device correlations. |
| P1 | Self-improving model | Isolated, explicitly approved candidate learning; independent validation, reject/approve/rollback, no auto policy changes. |
| P1 | Useful interface | Devices, Monitor, Alerts, model health, evidence details, privacy/retention and training review. |
| P2 | Platform expansion | Windows, Linux, Android, iOS and gateway adapters only after target-specific capability/permission evidence. |

## Non-goals and release wording

No payload retention, credential collection, hidden remote installation, arbitrary interception, automatic blocking or attack execution. No claim that an anomaly proves maliciousness or that encrypted content is known. No AGI promise. No hosted app backend, external telemetry upload, cloud requirement, billing or subscription. “Paired” is not “protected.” “Source implemented” is not “native verified.” “Alert generated” is not “incident confirmed.” Public marketing must state source coverage, platforms and research qualification honestly.

## Product success metrics (measure, do not invent)

- Enrollment success, denial/cancel/expiry correctness, time to first committed observation, actual supported source coverage.
- Capture and ingest loss, ACK latency, alert latency from event and from commit, dedup correctness, native notification delivery, alert review UX.
- False alerts per monitored benign device-hour/day, detection recall for explicitly labeled events, precision, PR-AUC, abstention fraction and detection delay; compare under identical coverage/operating point.
- Model stability across software updates, shifts, unseen devices and intentional missingness. No automatic contaminated adaptation.
- CPU, working-set memory, disk growth, queue depth, battery (mobile), startup, recovery; record hardware and observed load. Proposed budgets in evaluation spec must be measured.
