# frontend/src/desktop/danie-device/

> L2 | Parent: [Desktop module](../AGENTS.md)

The DANIE Intelligence route groups served profile and artifact status beside the peer inspector at wide sizes. `IntelligenceWorkspace.tsx` opens an explicit ready-generation registry read and renders scoped forecast, retained flow, fusion and training controls for one selected identity. Revoked identities exclude fresh fusion and training controls. `IntelligenceWorkspace.test.tsx` verifies selection and retired registry reads.

The macOS Devices route reads the public peer registry through the parent module’s pairing client and mounts monitoring details for the expanded peer. The separate device, privacy and reachability previews use injected clients.

`FleetCoverage.tsx` checks a pinned workspace snapshot against its device records before returning coverage to desktop callers. Its view displays counter and flow status, native transport and recorded lease expiry independently. An explicit Twin read inspects the exact committed flow at the Fleet cutoff and shows its direction and clock provenance. Device navigation passes the snapshot generation, endpoint ID, credential and revocation time to the current registry. `FleetCoverage.test.tsx` verifies exact matches, source count consistency, omitted evidence, clock provenance, registry handoff and retired replies.

`PeerMonitoringDetails.tsx` binds status and linked evidence to the selected credential. Native confirmation controls host approval and reference admission for the exact authorization period and cutoff.

`PeerMonitoringDetails.test.tsx` covers credential changes, read failures, revocation, native host approval and reference admission for the selected cutoff.

`peerMonitoringClient.ts` validates V2 peer state and linked interval evidence, the V1 host approval acknowledgement, and V2 authorization-scoped reference receipts.

`peerMonitoringClient.test.ts` exercises invalid selectors, conflicting grants, malformed linked observations, and mismatched approval receipts.

`PeerCounterHistory.tsx` pages retained authenticated counters by one endpoint. It displays exact counts and stored grant provenance, and accepts current evidence selection for shadow fusion.

`peerCounterHistoryClient.ts` validates one generation and endpoint, bounded evidence, observation visibility, and exact decimal counts and cursors.

`PeerCounterHistory.test.tsx` exercises exact paging, retention visibility, historical selection and rejection of stale credentials or malformed evidence.

`PeerConnectionControls.tsx` scopes counter and flow actions, status and stop to the selected credential or local publisher. It offers either automatic renewal or explicit deferred D for a host counter listener. Consent choices clear with the scoped listener selection. Host rotation scopes the selected credential and refreshes the registry.

`peerConnectionClient.ts` validates per-credential status and stop selectors, listener interfaces and rotation receipts. The optional deferred flag is available only for explicit host counter opt-in. Native commands own descriptor files and signing keys.

`PeerConnectionControls.test.tsx` covers concurrent telemetry start, peer- and source-scoped stop, renewal and expiry, fresh opt-in after a credential or interface change, and retirement of late status or rotation replies.

`PeerFlowEvidence.tsx` loads retained directional windows and the UTC cutoff graph on demand for the expanded peer. It labels historical credentials and unknown remote identities.

`PeerTwinEvidence.tsx` reads a UTC-scoped snapshot with directional flow evidence and exact source provenance. Devices can inspect stored checkpoint records and select one stored source for inferred paths. Incident flow reads use their saved evidence cutoff.

`PeerTwinEvidence.test.tsx` verifies separate stored provenance, source-specific inferred reachability, checkpoint rejection and scope retirement.

`peerTwinClient.ts` scopes native replies to the selected generation, endpoint, cutoff and checkpoint. It validates each flow edge against its window and checks ordered, bounded inferred paths against exact stored connection IDs and directions.

`PeerCounterShadow.tsx` validates up to four retained forecasts for the current peer and generation. It explains the forecast ID, model digest, prior committed counter and UTC target slot. It passes the exact scored target to the fusion selector.

`PeerFusionShadow.tsx` reads one exact evidence ID for one of six profiles. It displays cutoff, alignment, coverage, clock bounds, model and reference provenance, and abstention. A peer or selector change and replacement or withdrawal of selected evidence retire pending and displayed results.

`peerFusionClient.ts` validates the typed fusion snapshot against the requested generation, credential, evidence ID, profile and UTC cutoff.

`PeerFusionShadow.test.tsx` verifies scoped shadow reads, signed-interval and reference display, abstention, and out-of-order reply retirement.

`PeerCounterShadow.test.tsx` verifies pending and scored displays, exact target handoff, malformed provenance rejection, and retirement of peer or generation replies.

`peerFlowClient.ts` validates endpoint scope, saved flow windows, lossless page cursors, and the observation and availability times of graph edges.

`PeerFlowEvidence.test.tsx` covers historical credential provenance, stale selections and rejection of future edges and invalid cursors.

`ModelHealthPanel.tsx` reads the primary Mac’s served DANIE profile, laboratory flag, graph mode and checkpoint status. The shell supplies phase and generation. Training authorization requires a separate native read.

`ModelHealthPanel.test.tsx` covers engine phases, invalid replies, retry and retirement of a previous generation.

`PeerTrainingControls.tsx` groups authorization, manifest, candidate and schedule controls for one enrolled credential. Its schedule view offers review only for an exact candidate and approved cohort pool. It stops only the displayed schedule.

`PeerTrainingControls.test.tsx` checks scoped native requests, the independent-cohort gate, native evaluation denial and exact scheduled stop.

`ModelArtifactPanel.tsx` validates exact artifact status and model change receipts. It keeps the receipt visible during status loss and compares it with the latest scoped served digest. It submits changes through native consent and reconciles uncertain writes by approval ID.

`ModelArtifactPanel.test.tsx` checks rollback reconciliation, receipt visibility during failed status reads, exact digest comparison and generation retirement.

`contracts.ts` defines the device, privacy, and host states and drops fields outside those states.

`DevicePanel.tsx` shows empty, pending, committed enrollment, monitoring, error, denied, revoked, and stale results. Start pairing, approve monitoring, and revoke wait for the client.

`PrivacyLearningPanel.tsx` starts with training off. Enable training opens an explicit confirm. The panel stores the persisted privacy view and does not turn training on from rollback.

`HostReachabilityPanel.tsx` shows sleep, quit, network loss, and reconnect. Scores outside a reachable session are stale. Revoke while disconnected queues a client intent. Persistent background support stays blocked.

`DanieDeviceExperience.tsx` stacks the three panels for the narrow-width presence test.

`DevicePanel.test.tsx`, `PrivacyLearningPanel.test.tsx`, `HostReachabilityPanel.test.tsx`, and `DanieDeviceExperience.test.tsx` use fake clients. Platform notes for DN-U04 and DN-U05 are in [the capability record](../../../../docs/danie/UX_AND_PLATFORMS.md).

[PROTOCOL]: Update this header on change, then check AGENTS.md
