# T06 — Extend to device-specific packet/flow metadata

Reuse live_flow_source/session/window and existing durable local flow storage; existing BPF only sees approved local scope. Endpoint flow delivery is distinct from counter delivery and requires new versioned signed metadata contract, exact source/coverage and consent. Do not forward full packets or intercept arbitrary devices.

## Requirements and acceptance criteria

### DN-F01 — Versioned endpoint flow envelope
**Depends on:** DN-C01, DN-D01.

Define `endpoint-flow-v1` contract with immutable scoped ID/key/policy/source/sequence/interval, bounded directional TCP/UDP tuples, measured byte/packet semantics, timestamp/coverage flags, domain-separated proof/signature and digest. Keep existing counter v1 transcript unchanged. Initially cap 256 tuples, 128 KiB/frame and 5s sampling (existing max 60s contract). Derive host scope from authenticated session, validate address/direction and data quality. Unknown source/unsupported protocol explicit.

**Acceptance:** Golden Rust/Python vectors and malformed, oversized, duplicate, stale, invalid coverage, foreign address/scope/time/key and loss cases reject or abstain; no payload retention.

### DN-F02 — Consent-bound endpoint source adapter
**Depends on:** DN-F01.

Wire existing filtered libpcap/BPF capture on authorized endpoint with explicit flow and storage consent, not just counters. Preserve 192-byte prefix handling and discard beyond required headers; do not export captured prefixes/payload. Source worker must stop on local address/interface changes, permission loss, pause/revoke, shutdown. Keep bounded queue and coverage flags.

**Acceptance:** Pure source fixtures verify TCP/UDP direction, IPv4/IPv6, truncation, loss, unsupported packets and retirement. Native permission absence produces counter-only/unavailable, no fallback to broad capture. Actual BPF qualification separate.

### DN-F03 — Authenticated durable flow ingestion
**Depends on:** DN-F02, DN-C03.

Extend narrow peer transport and canonical storage with new typed operation only for flow-approved sessions. Scope IDs, source/digest, immutable outbox, commit-before-ACK and explicit gaps. Reuse current local flow model where semantically compatible, keep local versus endpoint attribution distinct. Check lease and key/policy on commit, retire queued work on revoke.

**Acceptance:** Flow roundtrip under owned transport fixture; exact retry, conflict, dropped ACK, queue overflow, partial/unsupported coverage, revocation and migration tested. No arbitrary sidecar command or endpoint payload upload.

### DN-F04 — Flow feature profile and device history
**Depends on:** DN-F03, DN-E01.

Implement flow-specific features and mask-aware eligibility from math. Derive distinct destination and protocol stats only when coverage supports them; preserve unknown addresses and no false identity. Separate calibration from counter profile. Expose bounded per-device flow views with evidence IDs and observed direction/time.

**Acceptance:** Golden flow transformations and source-isolation tests; incomplete tuple set cannot be considered complete diversity. Counter and flow histories not double counted; UI shows real source and scope. Replay outputs deterministic.

### DN-F05 — Native flow journey qualification
**Depends on:** DN-F04, DN-C05.

On two authorized Macs with narrowly provisioned BPF, verify automatic flow collection after separate grants, known benign connections and measured directional metadata, durable history, UI, pause/revocation/permission loss, host sleep/restart. Test with VPN/interface changes and unsupported states under controlled lab conditions. No global permission changes.

**Acceptance:** Candidate-bound live capture and delivery observations, kernel loss/coverage and stop behavior documented; external denial confirmed. If BPF access/hardware unavailable mark native flow qualification blocked and continue counter path.

## Verification and evidence

Use existing live_flow_source/window/session/outbox/delivery and flow history suites; add endpoint envelope cross-language property/bounds and scope tests. Native qualification with controlled interface, authorized BPF, exact app digest; report source loss and real coverage. Distinguish cap, measured throughput and application-level packet visibility.

## Handoff

T07 alerts use D-only counters initially; enable richer flows only after compatible feature/profile calibration. T08 graph edges require eligible actual flow evidence, not placeholder adjacency.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
