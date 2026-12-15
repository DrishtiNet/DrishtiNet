# frontend/src/desktop/

> L2 | Parent: [Project map](../../../GEMINI.md)

`DesktopApp.tsx` opens Overview on macOS and owns ready-generation selection, native notification routing, endpoint handoff and same-generation stale evidence. Incidents, DANIE Intelligence and Security Copilot have separate destinations. Files and backups retains import, export and backup results within one ready generation. Recovery and AI settings also open before engine readiness. Windows retains the three read-only destinations.

[`DESIGN.md`](DESIGN.md) describes the desktop surfaces, semantic tokens, density, graph evidence and keyboard behavior.

`workspace.css` scopes desktop appearance, semantic states, density, typography, table, priority and focus rules to the workstation.

`workspaceViews.ts` defines supported platform routes and the classes of terms indexed for navigation. `WorkspaceNavigation.tsx` displays the same routes in a collapsible rail or compact disclosure.

`WorkspaceCommandPalette.tsx` opens only renderer routes with a local label index and keyboard selection. `WorkspaceSettings.tsx` stores appearance and sidebar preferences and hands real workflow navigation back to the shell.

`DeferredWorkspaceView.tsx` announces loading for Devices, Evidence and the Copilot evidence inspector. It presents a bounded load failure inside the selected view while desktop navigation remains available.

`CopilotWorkspace.tsx` loads the bundled evidence inspector and starts a stored-evidence read after an explicit request. Its explanation-only view omits checkpoint writes. It links to scoped incident, model, forecast, Twin and recovery explanations and opens provider settings separately.

`useWorkspaceFocus.ts` returns focus to the active view when a control disappears. It restores an identifiable control after the same engine reconnects and cancels restoration on navigation or user focus movement.

`DesktopApp.test.tsx` exercises enrollment, the notification shortcut, incident selection, exact endpoint navigation, asynchronous focus restoration, offline navigation, file results, the local imported forecast note, stale reads and the Windows IPC subset.

`SecurityOverview.tsx` combines independently refreshable registry, incident, served-profile, counter status, committed interval and diagnostics reads. Explicit Fleet coverage reports sources and transport independently. Incident counts cover the returned page. A successful empty registry opens enrollment. Each ready generation owns its snapshot and can share its newest interval with the shell for an interruption.

`overview.css` arranges committed counter charts, the activity ledger, source coverage and diagnostics at wide and compact sizes.

`SecurityOverview.test.tsx` covers stale data, source failures, partial incident counts, chart input and the empty-registry handoff.

`IntelligenceStatusPanel.tsx` discloses retention, counter and flow collection, diagnostics export, egress policy and seven native provider configurations. It links to the existing stored-finding workflow.

`IntelligenceStatusPanel.test.tsx` checks the ten read-only operations, independent failures and late replies after a generation change.

`pairingClient.ts` validates native file, QR, camera and text enrollment replies, private interface scopes and committed registry receipts. Revocation sends and verifies the selected endpoint and fingerprint. Invitation text stays in AppKit.

`pairingClient.test.ts` rejects malformed identities, sparse replies and mismatched or invalid receipts.

`flowClient.ts` validates native transient windows, stored windows and lossless cursor strings before rendering.

`flowClient.test.ts` covers the bounded flow schemas, exact counters, approved actions and paging boundaries.

`FlowRecords.tsx` filters and sorts one window, counts observed protocols within that window and links directional rows to keyboard-accessible details. Source time and coverage keep their original scope.

`MonitorHistory.test.tsx` covers intervals, multiple sessions, missing sequences, decimal precision, malformed pages and generation retirement.

`DesktopTopologyPanel.test.tsx` exercises pan, zoom, fit, reciprocal links, accessible selection and snapshot replacement.

`rendererVisualCheck.cjs` serves the release bundle on loopback for a standalone Playwright run. It checks each macOS destination, command navigation, investigation, source provenance, keyboard focus, token contrast and reduced motion. A blocked Devices module must leave Overview usable. The check writes labeled screenshots outside the workspace.

`rendererVisualFixture.cjs` installs disposable IPC replies, including current workspace diagnostics and scoped observations. It tracks commands outside the fixture contract and runs only in the browser verification harness.

[`ai-settings/`](ai-settings/AGENTS.md) presents the engine-independent Ollama workflow and the ready-workspace-scoped hosted and custom-compatible provider workflows.

[`recovery/`](recovery/AGENTS.md) displays the launch and next-launch selections, including paired activation results. It offers native confirmation for primary and ordinary recovery choices.

`desktopClient.ts` defines fixed typed Tauri operations for workspace views, the served prediction profile, snapshot-bound asset detail, pack actions, backup, legacy export import, and simulation.

`DesktopTopologyPanel.tsx` presents a bounded diagram and matching keyboard lists. Pan, zoom, fit and selection preserve direction. Snapshot replacement retires the selection. The empty state describes the available workspace intake workflow.

`CounterfactualPanel.tsx` resolves the echoed selector and modeled path hops against the current generation and snapshot. A complete recommendation includes fixed rationale, risks, prerequisites, approval boundaries, verification and reversal. Manual isolation offers no saved advisory decision. Eligible exposure and connection previews can offer native review and a separate local model suggestion.

`CounterfactualPanel.test.tsx` verifies exact before and after paths, scoped local suggestion citations, cancellation, selector-only handoff and scope retirement.

`LocalAdvisorySuggestion.tsx` presents one transient typed local Ollama suggestion for an exact eligible review offer. It checks the scoped finding, asset and stored connections before filling hypothetical preview selectors.

`AdvisoryReview.tsx` requests a native preview-bound decision and reads scoped review history. After an uncertain save, it checks the exact scoped receipt without reopening confirmation.

`AdvisoryReview.test.tsx` verifies explicit decisions, cancellation, exact receipt lookup, missing and mismatched receipts, and retired-generation replies.

`EvidenceGraphPanel.tsx` displays stored topology and coverage. It searches the loaded snapshot and renders bounded pages of assets and directional connections. Details and checkpoint controls bind to the ready generation. Explanation mode exposes read-only evidence and omits checkpoint controls.

`ScopedEvidenceView.tsx` wires the Evidence readers for the ready generation. It enables package review only when native selection confirms the active primary workspace. `ScopedEvidenceView.test.tsx` checks fresh primary selection, recovery scope and delayed engine replies.

`AssetPackageReview.tsx` submits the exact selected asset and explicit npm input to the native range-file review. It verifies echoed scope and displays signed-pack provenance and bounded advisory matches. `AssetPackageReview.test.tsx` checks picker arguments, stale and malformed results, unknown versions and in-flight scope retirement.

`AssetPackageObservations.tsx` requests explicit native consent for an npm statement and optional exact version and UTC observation time. It shows scoped history and reconciles an uncertain save by its approval receipt. `AssetPackageObservations.test.tsx` checks unknown values, exact IPC, invalid replies and scope retirement.

`assetPackageObservationClient.ts` validates closed native receipts and history replies and preserves lossless history cursors.

`EvidenceGraphPanel.test.tsx` covers typed initial selections, overlapping record IDs, counter references without a native resolver, stale read retirement, and bounded reachability with partial or unavailable results.

`TopologyCheckpoints.tsx` saves the current fingerprint and compares the loaded graph with a chosen saved topology. It explicitly replays the selected checkpoint using saved directed paths, asset valuations, save time and unknown observation time.

`TopologyCheckpoints.test.tsx` verifies explicit native calls, bounded comparisons, stale saves and replay rejection when returned paths or valuation contradict the saved topology.

`LocalEvidenceExplanation.tsx` uses the allowlisted graph resolver to cite stored observations and computed paths and explain coverage gaps in the loaded snapshot.

`LocalOperationalEvidence.tsx` explains matched incident references and selected cutoff-scoped flow, independently verified model status and receipts, startup or next-launch recovery selections, and prospective counter lineage and target slots. It projects bounded facts without provider or storage access.

`LocalOperationalEvidence.test.tsx` verifies local recovery report scope and excludes path text from the disclosure.

`ImportedForecastEvidence.tsx` uses the current imported forecast receipt and ready generation to explain one selected step locally. It reads no capture rows and sends no provider request.

`ImportedForecastEvidence.test.tsx` verifies explicit step selection and stale or invalid imported receipt behavior.

`LocalEvidenceExplanation.test.tsx` covers stale citations, path coverage, inferred connections, imported text and the Evidence view entries for explanations and scoped asset details.

`OfflineIntelPanel.tsx` displays pack trust and freshness and offers manual product catalog lookup through the native broker.

`OfflineAnalysisPanel.tsx` accepts explicit URL and configuration text and displays redacted diagnostic facts from generation-scoped native commands.

`OfflineAnalysisPanel.test.tsx` checks explicit submit, redacted rendering and rejection of retired generations.

`copilotEvidenceContext.ts` validates exact citations and projects allowlisted context from an immutable workspace snapshot. It shares bounded projections with local Twin comparisons and imported forecast notes.

`copilotEvidenceContext.test.ts` checks stale scope, ambiguous references, path provenance, unsafe fields, projection bounds, the echoed Twin selector and the imported forecast's exact native job and step.

`CapturePreviewPanel.tsx` presents cancellable native capture preview, file, packet and CSV row limits, transient directional packet flows and explicit packet summary history.

`capturePreviewClient.ts` binds preview, status and cancellation to fixed native IPC commands without accepting a renderer path.

`CapturePreviewPanel.test.tsx` covers progress, cancellation, unsupported formats, stale results, CSV counts, and transient packet flow disclosure.

`MonitorPanel.tsx` displays the approved interface, counters and telemetry gaps. The active non-loopback session exposes live flow controls and transient neighbor observations. Saved neighbor and flow history are available with capture off.

`MonitorPauseAction.tsx` previews the separately approved pause for the running monitor epoch. It asks native code for confirmation and reports the durable outcome. It retains one scoped audit lookup across navigation when completion is uncertain.

`MonitorPauseAction.test.tsx` tests preview and cancellation, exact receipt validation, uncertain readback and retired views.

`LiveFlowPanel.tsx` requests transient or recorded capture through native consent. It displays the latest scoped window, coverage and any storage delivery gap.

`LiveFlowHistory.tsx` reads one page of committed flow windows on request. It displays one selected window and its coverage. It drops replies from retired generations.

`LiveFlowHistory.test.tsx` exercises paging, retry, stale replies and the Monitoring entry point with capture off.

`EndpointPairingPanel.tsx` starts native file, QR, camera and text enrollment. It resolves the exact endpoint named by a host receipt, Fleet or saved incident and presents its credential and observation details in a separate inspector. The selected peer scopes monitoring, connections, retained flows and governed training. Revocation updates only the matching endpoint and fingerprint. Exact counter and flow targets scope the shadow fusion view.

`device-workspace.css` lays out a bounded device registry, selected record inspector, pairing controls and source-specific Fleet presentation. `network-workspace.css` connects monitor and capture layouts with filterable directions, native capture bounds and stored-source tables.

`EndpointPairingPanel.test.tsx` exercises native consent and cancellation, secret-free text commands, uncertain receipts, stale reads and revocation of the expanded peer.

`MonitorPanel.test.tsx` checks monitoring consent, lifecycle, coverage gaps, explicit snapshot saving, history filtering and live flow start and stop through native response fixtures.

`MonitorHistory.tsx` pages through committed, generation-scoped intervals and filters the loaded page by session. It shares IntervalChart with Overview. Each dot is one committed byte delta at its observed end. The table preserves exact decimal values.

`monitorClient.ts` validates local counter capabilities, status, committed history and neighbor records on fixed IPC commands. A save sends only the generation and snapshot ID.

`runtimeStatus.ts` polls supervisor phase and generation and reports readiness after engine replacement.

`WorkspaceDiagnosticsPanel.tsx` presents the current generation's local diagnostics and starts previewed file export.

[`danie-device/`](danie-device/AGENTS.md) serves the selected peer’s recorded monitoring state in Devices and the engine’s served profile in DANIE Intelligence. The device, privacy and reachability previews use injected clients.

[`danie-alerts/`](danie-alerts/AGENTS.md) lists persisted incidents and shows the selected incident’s recorded notification outcome. The original alert explanation preview uses explicit fixtures.

[PROTOCOL]: Update this header on change, then check AGENTS.md
