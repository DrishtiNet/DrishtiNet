# backend/app/local_runtime/

> L2 | Parent: [Project map](../../../GEMINI.md)

`__main__.py` runs explicitly selected import and recovery operations outside the read-only desktop shell.

`advisory_review_service.py` resolves one pending preview for native confirmation and commits against its exact evidence digest. A scoped read returns an existing receipt after restart.

`asset_package_observations.py` owns schema-21 operator attestations for a stored asset and canonical npm package. It binds the proposed asset snapshot and declared time to native confirmation. The leased writer assigns a durable receipt and save order. A historical read requires the declared observation and save times within its cutoff.

`asset_package_observation_routes.py` accepts bounded authenticated prepare, commit, receipt and history frames only for the active primary workspace. Pending offers expire in memory. A committed receipt stays readable without repeating approval.

`ai_evidence.py` reads owned findings and scoped stored topology, exposing only request-local aliases and permitted preview pairs to the future provider.

`ai_proposal.py` validates bounded provider frames against the offered aliases and read-only preview pairs.

`ai_proposal_review.py` defines schema v6 review records, revalidates the bound evidence before a new decision, and reads committed receipts in the current workspace.

`ai_summary.py` projects a deterministic local checklist and distinguishes committed counter observations from missing coverage.

`ollama_advisory.py` prepares one alias-only input for an owned finding and stored snapshot. It reprojects the same scoped evidence before resolving a model reply to an eligible read-only operation. The raw reply stays outside durable records.

`backup_archive.py` encrypts a consistent SQLite snapshot and validates authenticated recovery data before publication.

`backup_command.py` runs fixed maintenance modes over inherited pipes and publishes complete recovery directories from authenticated archives or validated legacy SQLite exports.

`backup_crypto.py` streams a bounded AES-256-GCM archive using the native backup key.

`broker_session.py` parses the inherited bootstrap and verifies generation-scoped requests without exposing the credential.

`desktop_forecast.py` validates the bundled benign preview from the shared verified CPU adapter. It saves no result.

`desktop_diagnostics.py` projects scoped storage, runtime, and recent telemetry status without copying workspace records.

`desktop_graph.py` projects organization-scoped stored topology and fills the bounded node list with connected assets first.

`desktop_import.py` shares bounded validation between an aggregate-only flow CSV preview and scoped CPU forecast import.

`desktop_import_routes.py` stages fixed authenticated CSV requests, signals preview cancellation on disconnect, and clears abandoned stages under the writer lease.

`desktop_inventory.py` projects bounded asset summaries for the workspace principal.

`desktop_monitor_identity.py` supplies the persistent installation UUID to authenticated native monitor sessions.

`device_observation_contract.py` validates bounded cache snapshot evidence and preserves conflicting address pairs and unknown observation time.

`device_observation_routes.py` authenticates fixed save and history operations and derives workspace scope from the active lease.

`device_observations.py` adds schema v8 and saves explicitly approved cache evidence with idempotent retries and a 32-snapshot retention limit.

`endpoint_peer_registry.py` stores scoped public-key bindings and durable revocations. A scoped revocation checks the live credential inside the writer transaction. Revision 13 retires monitoring periods when the key changes or the peer is revoked.

`endpoint_peer_routes.py` exposes authenticated register, resolve, revoke, list and rotation operations in the primary desktop workspace. Revocation binds the endpoint and fingerprint in the request and committed receipt. List rechecks the workspace and writer lease before returning summaries. Recovery copies require reauthorization before registry access.

`danie_peer_status.py` reads the registry and active authorization in one snapshot. V2 returns the first retained counter with a durable period link.

`endpoint_counter_contract.py` verifies bounded signed aggregate counter reports against the enrolled key, leased principal and a server-issued challenge.

`endpoint_counter_store.py` shares one counter and replay-checkpoint preflight between read snapshots and the standalone or caller-owned leased commit.

`endpoint_counter_admission.py` verifies one opted-in session report and submits its byte digest to the leased store for credential recheck and exact retry.

`live_flow_history.py` adds schema v10 for consent-scoped flow windows and the durable commit checkpoint. It validates bounded header metadata, returns receipts after commit and retains workspace history within policy limits.

[`danie_flows/`](danie_flows/AGENTS.md) encodes `danie-flow-v1` metadata frames, admits fixture headers, and stores them in a caller-supplied SQLite file. It is not registered on the desktop broker and does not open a BPF device.

[`danie_twin/`](danie_twin/AGENTS.md) exposes a private read-only snapshot of authenticated peer flow and a separate optional stored topology checkpoint. The checkpoint save time supplies no observation time.

[`danie_alerts/`](danie_alerts/AGENTS.md) keeps monitoring behind both approvals and stores advisory incidents. Schema 12 includes the inbox tables. A score does not change firewall rules, routes, processes, or policy. An outbox row is not delivery.

[`danie_counter_intake/`](danie_counter_intake/AGENTS.md) gates opted-in counter frames. The receipt journal stores verifier-accepted frames in its own SQLite file and does not open the leased workspace counter store. `loopback.py` is an in-process stand-in that admits through `CounterListener` and commits to a caller-supplied leased schema-12 connection. It does not open a socket or a BPF device. The package carries no sidecar token.

[`danie_evidence/`](danie_evidence/AGENTS.md) projects committed counter and flow records into `danie-evidence-v1` tables. Workspace revision 12 applies those tables. `apply_danie_tables` remains the disposable entry and does not set `user_version`.

[`danie_runtime/`](danie_runtime/AGENTS.md) verifies endpoint-signed counter permissions and commits scoring, incidents and notification outbox records on the leased workspace. The private broker also verifies separately approved signed endpoint flow and exposes scoped incident, dispatch and laboratory model operations.

`danie_model_receipts.py` stores the scope, approved digests, generation and timestamp for committed model changes. Its revision-14 table shares the transaction that writes the served model pointer.

`danie_reference_schema.py` adds revision-15 approval provenance. The authenticated counter link scopes each approval and cascades its deletion when retention removes the evidence.

`danie_renewal_schema.py` adds revision-19 monitoring policies, signed offers and durable per-source leases. Counter and flow grant retirement also retires the current lease.

`danie_alert_identity_schema.py` adds revision-20 credential-scoped alert decision keys. It copies the credential only from an exact retained counter decision and preserves prior incidents, receipts and outbox IDs.

`danie_deferred_counter_schema.py` adds revision-22 grant protocol bindings and pending and terminal D receipts. The revision retains all earlier signed intervals, evidence and decisions unchanged.

`danie_training_schema.py` adds revision-18 training consent, manifests and candidate records. Retention removes dependent candidate bytes.

`danie_flow_clock_schema.py` adds revision-17 clock proofs and post-commit availability for flow and counter fusion. Existing flow rows lack timing certificates.

`danie_forecast_schema.py` adds revision-16 counter timing and P shadow forecasts. Retiring dependent evidence removes derived predictions.

`danie_flow_schema.py` adds revision-14 flow grants, replay checkpoints and linked directional metadata. Peer revocation and rotation retire the grant.

`danie_workspace.py` freezes the schema-12 evidence and incident definitions. Revision 13 adds monitoring periods, counter authorization links and dispatch claims without rewriting historical evidence.

`live_flow_history_routes.py` serves bounded approve, commit, retire and history requests through the private desktop broker. It derives workspace scope from the lease and keeps write approval in the active engine generation.

`desktop_report.py` produces redacted standalone HTML from inventory, topology, and saved forecast summaries with available provenance.

`desktop_rollback_evidence.py` serves the private macOS broker POST `/desktop/v1/rollback/evidence`. Both requests have a 4 KiB limit. V2 with only `version` returns the leased source principal for replay. V1 takes `pack_roots` for capture. It binds the live leased workspace scope and schema to the active and prior verified pack identities. An empty role list records verified absence.

`desktop_routes.py` exposes fixed, uncached workspace reads and diagnostics to the authenticated Rust broker.

`capture_history.py` defines the schema v5 aggregate capture table, validates native summaries, and provides idempotent insertion and workspace-scoped pages.

`capture_history_routes.py` accepts bounded authenticated capture-save and history requests on the leased desktop workspace.

`forecast_topology.py` checks whether an organization has a stored connection with two owned assets. The forecast adapter uses this evidence to label temporal fallback.

`identity.py` verifies the local principal against the single workspace organization and removes legacy login and producer identities during adoption.

`migrations.py` validates the schema signature and immutable migration checksums through revision 22. Ordinary recovery does not migrate.

`monitor_pause_audit.py` records one native-approved pause and requires a scope-bound worker exit receipt to record completion. Admission and startup reconciliation prune up to 64 scoped terminal attempts after 30 days.

`monitor_pause_routes.py` binds private pause admission, receipt lookup and terminal outcomes to the primary workspace lease and broker generation. The desktop lifespan reconciles unfinished attempts before opening the route.

`offline_configuration_analysis.py` derives evidence-labeled defensive findings from an explicit bounded JSON snapshot.

`offline_analysis_routes.py` admits URL and configuration analysis under the current desktop lease. Both operations return redacted in-memory results without egress.

`offline_url_trust.py` returns canonical host and lexical URL observations from a bounded submitted URL without network access.

`software_advisory_projection.py` matches timestamped owned software evidence against exact package identities in a digest-bound source referenced by a verified local pack.

`asset_detail_projection.py` projects one selected owned asset, bounded incident connections and explicitly associated advisories from a stored graph. It derives bounded destinations and hop counts from the exact selected asset in that snapshot.

`endpoint_rotation_routes.py` issues a bounded host-side challenge and commits its exact dual-key proof. It reconstructs receipts from active bindings and retirement history after restart.

`endpoint_rotation_proof.py` binds both keys to one short-lived proof over the current endpoint, leased workspace and broker generation.

`orphan_watch.py` ties packaged workers to the native parent and bounds shutdown after reparenting.

[`paired_rollback/`](paired_rollback/AGENTS.md) verifies prior installer evidence and V2 capture pack roles, seals the manifest format selected by native release policy, publishes paired sets under a macOS writer lease, and restores signed packs before replay on the bound recovery target. Replay V2 issues the authenticated ticket for leased paired startup.

`paths.py` verifies private workspace paths and holds the writer lease.

`recovery_open.py` opens an ordinary backup-point database without migration. It verifies integrity, schema, and principal, gives the engine lifespan access to the held writer lease, and rejects paired recovery bindings on ordinary startup.

`recovered_journal_stage.py` plays back a hot SQLite journal inside private staging and validates the prior principal while preserving the original pair.

`schema_v1.py` freezes the existing legacy SQLite schema.

`schema_v2.py` adds the persistent local workspace identity.

`sidecar.py` serves the authenticated loopback app in primary, recovered, or macOS paired recovery mode and exposes an offline forecast evaluator. The paired mode verifies its ticket with the inherited backup key before reading the broker bootstrap and passing the activation to `app/main.py` for lifespan validation. Inherited pipes also carry broker-launched backup, workspace export import, and macOS rollback capture, manifest inspection, reverification, replay, and installer verification.

`sidecar_model_smoke.py` verifies checkpoint loading and the bundled CPU PyG operator on synthetic input.

`snapshots.py` copies a clean legacy export or takes a consistent SQLite backup from an open workspace connection.

`storage_quota.py` reads workspace policy and enforces the SQLite page cap and disk reserve.

`storage_retention.py` expires scoped terminal telemetry after spool replay and records deletion counts.

`storage_schema.py` freezes the v4 retention policy, expiry index, and deletion audit counters.

`telemetry_contract.py` validates bounded interval records and the commit acknowledgement shape.

`telemetry_coverage.py` reads scoped committed windows with cursor pagination and preserves exact counter values.

`telemetry_ingest.py` computes canonical receipt digests and commits interval windows, session state, and receipts in one transaction before ACK.

`telemetry_recovery.py` closes unfinished sessions at their last covered observation and fences delayed recovery retries.

`telemetry_routes.py` exposes authenticated telemetry operations using the leased workspace and installation scope.

`telemetry_schema.py` freezes the additive v3 sessions, receipts, and interval windows.

`workspace.py` opens the primary workspace and gives the engine lifespan access to its held writer lease. It provides leased SQLite reads and writes and publishes validated imports and recovery copies. It migrates existing workspaces at revision 4 or newer under their persisted quota after saving a verified backup.

`windows_parent_event.py` checks the inherited wait-only Windows event to shut down the loopback engine cleanly.

`windows_private_paths.py` holds private LocalAppData handles and the single Windows writer lease while validating a standalone primary database.

`windows_workspace_bootstrap.py` initializes a first-run SQLite workspace in private staging and publishes it under the Windows writer lease.

`counterfactual_budget.py` admits one simulation, retains bounded early cancellations, and supplies deadline checkpoints.

`counterfactual_compare.py` compares recorded reachability and conditional exposure on comparable snapshots. It resolves changed shortest paths to the original directed connection IDs and withholds them when coverage is partial.

`counterfactual_contract.py` parses bounded preview and cancel frames using opaque local IDs. The manual isolation variant stays outside the model advisory operation type.

`counterfactual_recommendations.py` links a comparable reduction to its recorded target. Asset isolation returns a manual recommendation only.

`counterfactual_scenario.py` copies the scoped baseline before removing recorded exposure, one directed link or all stored links incident to one connected asset.

`desktop_intelligence_routes.py` serves pack status, stored evidence, snapshot-bound asset details, simulation and advisory review under the desktop lease. The primary macOS proposal route prepares and validates local model evidence in a scoped read. The package comparison checks the stored asset and active verified pack without saving an association.

`evidence_graph_advisories.py` projects provenance-verified advisory associations for assets in the snapshot.

`evidence_graph_contract.py` validates and fingerprints immutable v1 evidence graph content.

`evidence_graph_coverage.py` distinguishes recorded topology, collection gaps, and offline pack freshness.

`evidence_graph_financial.py` rounds and sums conditional USD exposure once per reached priced asset.

`evidence_graph_paths.py` returns deterministic bounded reachability from exposed assets or one selected stored asset over recorded directed connections.

`evidence_graph_snapshot.py` reads scoped stored assets and links and projects canonical cents.

`topology_checkpoint.py` defines schema v7 and persists a bounded, fingerprint-verified workspace topology checkpoint on explicit save.

`topology_checkpoint_routes.py` admits authenticated save, list and read requests through the current workspace lease. Explicit replay computes bounded reachability and conditional valuation from the fingerprint-verified checkpoint alone.

`intel_pack_contract.py` validates the versioned normalized advisory payload.

`intel_pack_match.py` compares explicitly identified products and verified literal version evidence.

`intel_pack_normalize.py` turns approved local NVD and optional CISA KEV bytes into deterministic unsigned payloads.

`intel_pack_service.py` binds verified pack state and product catalog reads to the leased workspace. It supplies the verified active envelope for the package comparison and reports unavailable trust when packaged roots are missing or invalid.

`intel_pack_signature.py` verifies Ed25519 envelopes against release-controlled public roots before decoding payloads.

`intel_pack_status.py` projects pack provenance and validity against the caller's UTC clock.

`intel_pack_store.py` publishes versioned envelopes with a durable pointer, verified rollback, and revision high-water mark. Capture verifies both roles and reads their high-water mark under one pointer lock. Publication reclaims obsolete private stages and envelopes. Private paired restoration publishes authenticated roles and history together and reuses matching envelopes after interruption.

`intel_trust_roots.py` gives the engine spec and runtime one bounded UTF-8 JSON parser for advisory public roots.

[PROTOCOL]: Update this header on change, then check AGENTS.md
