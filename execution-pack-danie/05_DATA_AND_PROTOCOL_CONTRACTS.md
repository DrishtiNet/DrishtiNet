# Versioned data, protocol and persistence contracts

## Reuse before introducing schemas

Inspect actual v11 SQLite migrations, recovery and broker routes. Preserve `endpoint_counter_wire.rs` v1 transcript, `endpoint_counter_contract.py`, `endpoint_counter_admission.py`, `endpoint_counter_store.py`, `live_flow_history.py` v10 and `endpoint_peer_registry.py`. Do not silently change v1 signature bytes, retry meaning, endpoint IDs, integer bounds or time semantics. New fields/operation types require a version bump with golden cross-language vectors, explicit negotiation and unsupported-version failure. Proposed names below are semantic contracts, not permission to create duplicate tables.

## A. Enrollment and policy

- Reuse `.drishti-pair` v1 file and one-use 5-minute invitation. Current bundle has endpoint address, port, invitation ID, 32-byte random secret, expiry, root DER, leaf SPKI digest, bounded to 16 KiB. Keep exact pin/identity validation, fresh P-256 challenge, native fingerprint confirmation and commit-gated acceptance. QR/manual transfer adapters must preserve this security, not accept arbitrary links or use the renderer for secrets.
- Separate `EnrollmentBinding`: workspace, endpoint UUID, canonical public key/fingerprint, key revision/rotation lineage, enrollment and revocation times. Stored key never used outside exact workspace. A rotated key preserves endpoint ID and retires old credential; replay watermark remains tied to key epoch as actual contract dictates. Recovery requires explicit reauthorization; do not copy grants from historical DB.
- `MonitoringPolicy` is independent: endpoint ID, source capability/version, approved interface/local address or VPN scope, measured fields, retention and sampling profile, destination host identity, allowed lifecycle (session-only default), policy revision, approval timestamp, expiration, storage permission. Both host and endpoint approve exact policy. Revocation invalidates session immediately at each boundary. A change of source, key, scope, workspace or generation must revalidate; current session-only semantics cannot be silently broadened.
- Secure QR/code: prototype by measuring encoded bundle density. If too large, use a bounded, reviewed versioned compact format carrying cryptographic binding (host endpoint, invitation ID, random secret, expiry and pinned identity/root digest or sufficient trust material) with a narrowly scoped retrieval of public certificate bytes verified against the pin before any secret is sent. No unpinned TLS, no unauthenticated trust bootstrap or arbitrary URL. If exact trust cannot be preserved, retain file transfer and mark QR blocked. Manual full-entropy code plus verified host identity can be long; short human codes require vetted authenticated PAKE or an independently authenticated OOB channel, strict rate limits, single use, expiry, transcript binding and explicit fingerprint verification. Do not invent cryptography, truncate a secret into an unauthenticated six-digit bearer token, or log QR/code data. QR shown/scanned in trusted native UI; a native-owned transfer buffer; no clipboard persistence by default. Native scanner camera permission is optional; file fallback works without camera.

## B. Post-enrollment transport

A separate peer listener is off unless explicitly approved, binds only the approved local interface/address, has bounded connections, deadlines, rate limits and a narrow protocol distinct from enrollment and sidecar. Reuse TLS 1.3 native identity/pinning and reviewed mutual authentication using enrolled keys (or existing challenge proof inside the authenticated TLS channel with equivalent transcript binding; document and independently verify peer authentication). Never expose sidecar token or API to LAN. Host authenticates enrolled device and verifies currently active key + policy + generation; device verifies exact host identity. Obtain trusted per-report challenge under authenticated session, bind to workspace/endpoint/key/nonce/expiry and required policy scope. Do not allow endpoint to self-assert organization/device/source without server binding. Counters use existing 1,024-byte signed frame contract; adapt transport without changing transcript unless versioned. Keep explicit pending, committed, denied, unknown-receipt states. Same exact bytes retry with same admissible challenge under documented existing semantics; on expired/replaced challenge or uncertain commit use authenticated receipt reconciliation, not sequence reset or unsafe replay.

## C. Unified committed evidence projection

Illustrative logical schema, not actual wire JSON:

```yaml
schema: danie-evidence-v1
workspace_id: scoped-by-broker
endpoint_id: enrolled-uuid-or-owned-local-source-id
source_kind: endpoint_counter_v1 | native_local_flow_v1 | endpoint_flow_v1 | imported_capture | authorized_gateway
source_contract: versioned
source_session_id: opaque
credential_revision: scope-bound-or-not-applicable
policy_revision: exact-approved-revision
sequence: nonnegative-int-as-exact-decimal
interval_start_ms: observed-half-open-start
interval_end_ms: observed-half-open-end
available_at_ms: actual-commit-availability
acquired_at_ms: source-receive-time-if-known
clock_quality: known | bounded_uncertainty | unknown
coverage: observed_complete | observed_partial | unavailable
coverage_reasons: bounded-enum-list
fields: measured-numeric-values-only
availability_mask: explicit-per-field
source_digest: canonical-digest
commit_evidence_id: immutable-scoped-id
```

Source adapters read only committed records through leased local workspace. `endpoint_counter_v1` exposes four counts and interval, not remote addresses. `native_local_flow_v1` describes one local approved interface, not arbitrary peer. `endpoint_flow_v1` is a new separately approved bounded metadata contract; cap initially at existing flow bounds, verify allowed endpoint addresses, timestamps, direction, exact tuple and source counters; use signature/domain separation/digest bound to full immutable frame and policy. Use coverage markers for kernel loss, partial read, unsupported link/protocol, tuple overflow, queue and clock gap. Imported files are historical evidence, never live enrolled telemetry. Gateway claims include trusted source, segment, time and identity mapping; otherwise unresolved. Keep source bytes/packet semantics explicit and deduplicate overlapping observations; never combine different layers as if independent events.

## D. Derived records and atomicity

Use additive migrations only for missing durable capabilities (e.g., committed detector cursor, baseline/model metadata, alert/incidents and delivery outbox); inspect existing stores first. New rows must be workspace scoped, referentially valid, bounded, indexed by device/time/cursor, versioned, retention-aware, and protected by canonical writer lease. Suggested logical identities:

- `FeatureWindow` = evidence IDs/digests + schema + source profile + eligible values/masks + cutoff + transform version. Unique per evidence identity/profile. Reconstruct when feasible; no duplicate payload.
- `ModelBundle` = model/schema/transform/policy version, training/reference snapshot IDs, code revision, candidate digest, calibration report, approved state and compatibility. Immutable on disk; no pickle/custom code loaded from untrusted input. Store model state/checkpoint under workspace authority, bounded files, checksum, atomic publication. Retention/deletion handles training reference dependencies explicitly.
- `DetectionDecision` = evidence ID, device, window/model/policy revision, components and reason codes, coverage, score or null, threshold or null, decision status (`warming`, `normal_score`, `anomaly_candidate`, `abstain`, `unavailable`), actual time. “normal_score” means no anomaly under this model, not guaranteed safe.
- `Incident` = stable incident key derived from workspace/device/detector/profile/reason group + open episode, first/last evidence IDs and timestamps, severity (policy), observed values, reference values, limits, lifecycle and feedback. A model version change can start a new comparable episode; record linkage, prevent repeated notification floods. Review states distinct from actual security remediation.
- `NotificationOutbox` = incident ID, delivery revision/channel, attempt and result; enqueue transactionally with incident. Retry bounded, respect quiet hours/permissions, keep UI inbox if OS notification unavailable. Native dispatch never transfers private addresses to external provider. Alert delivery semantics at-least-once where OS result uncertain; dedup local logical episodes.

Decision, cursor advance, reference-state transition and alert/outbox mutation must be consistent after crash/retry. Use single writer lease and one atomic transaction or a replay-safe prepared snapshot + transactional pointer; never double count training or alerts after process interruption. A deleted evidence record leaves explicit redacted/expired provenance, not a dangling claim. Recheck authorization and generation before writes and renderer publication. Model inference outside writer lock; use bounded read snapshot and recheck lease/cursor/model digest. Reject foreign scope, stale generation or revoked credential without processing.

## E. Bounds, retention and version compatibility

Start with existing v1 counter and v10 history bounds (512 retained endpoint intervals; 512 live windows and 32 sessions, actual quotas), model reference 2,048 values/feature maximum in v0.1 subject to policy. Do not extend retention automatically to accommodate training; require separate opt-in and fit measured storage. Implement capped pending decisions/outbox and incident history, source backpressure, loss reporting and fair admission. Never use an unbounded notification/flow queue or unique-destination dictionary. Raw payload not persisted. Avoid usernames, credentials, packet paths, full URLs/query, secrets and unnecessary IP metadata in logs, model files, notifications or exported reports. User can inspect/export redacted evidence, choose policy and delete scoped evidence/model state; preserve replay/tombstone security state independently where necessary and explain retention.

Before schema bump, test all known migrations and old recovery startup. Preserve exact authenticated paired rollback revision semantics and original source integrity. Older read-only recovery shows unsupported/unavailable derived state; never mutate to newer schema just to display data. No automatic restored peer authorization. Add feature/protocol/schema version to source audit and package evidence.
