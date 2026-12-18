# backend/tests/

> L2 | Parent: [Project map](../../GEMINI.md)

`test_legacy_session_tokens.py` checks access and refresh claims, expiry, signing keys and unsupported token contexts.

`test_forecast_artifact.py` checks Windows checkpoint handle transfer, metadata rejection and cleanup with a Win32 fixture. The frozen smoke verifies the real model.

`test_legacy_baseline.py` exercises the standalone backend runner in fresh processes. It verifies fixture success, caller configuration isolation, failed-check exit status, unattempted check reporting, and workspace cleanup. The runner uploads the committed benign capture to the pinned model.

`test_l02_boundaries.py` checks ingest identity and size, organization mutations and path scope, sample isolation, forecast staging, and collector authentication. The same disposable application verifies L03 preview isolation, forecast persistence, gradient failure, owned graph correlation, and deduplicated graph exposure.

`test_l04_runtime.py` starts each runtime fixture in a fresh process. It checks the fixed desktop route allowlist, exact evaluation selector and private broker authorization. The suite also checks developer grants, provider denial and stored-only inventory.

`test_l05_desktop.py` checks readiness, redacted storage errors, and lease ownership in isolated desktop app lifespans.

`test_l05_migrations.py` compares the frozen schema with legacy SQLAlchemy metadata and verifies history validation and interrupted transaction recovery.

`test_l05_workspace.py` verifies private paths, scoped legacy import, credential removal, writer exclusivity, quota-limited upgrades, and backup recovery.

`test_l06_sidecar.py` verifies configuration and bootstrap rejection, the held loopback socket, generation rotation, authenticated health, and shutdown in disposable subprocesses.

`test_recovery_workspace_startup.py` exercises backup-point readiness, writer exclusion, rejection of unsafe recovered databases, and isolated hot-journal staging.

`test_l07_broker.py` verifies bounded startup framing, credential redaction, and the fail-closed desktop request boundary.

`test_l08_desktop_features.py` compares desktop and browser topology and verifies broker admission, checkpoint save and read, and forecast availability in disposable workspaces.

`test_topology_checkpoint.py` verifies scope, unchanged retries, retained topology after updates, ordering, limits and payload rejection.

`test_topology_checkpoint_routes.py` exercises authenticated historical replay despite changes to live topology. It checks malformed and retired scope and verifies that workspace database and WAL bytes remain unchanged.

`test_device_observation_contract.py` checks bounded cache evidence, scope, idempotency, retention and storage pressure with disposable workspaces.

`test_endpoint_peer_registry.py` checks canonical keys, stable IDs, revocation, ordered peer lists, atomic rotation and retirement using disposable SQLite databases.

`test_endpoint_counter_contract.py` verifies signed aggregate reports against current scope and rejects altered or replayed reports.

`test_endpoint_counter_store.py` exercises leased counter admission, exact retries, credential retirement and retention.

`test_endpoint_counter_admission.py` exercises the signed report verifier and leased store together across reopen, expiry, revocation and rotation.

`test_danie_deferred_counter_queue.py` checks exact pending and terminal receipts, grant protocol continuity, scoped original-frame lookup, credential ordering, capacity and retention.

`test_danie_deferred_counter_scoring.py` parks the built-in scorer outside SQLite and exercises causal input rechecks, typed unavailability and exact retry after rollback.

`test_danie_deferred_counter_routes.py` verifies authenticated v2 capture and receipt reads while scoring is parked. It exercises challenge rollover, isolated v1 admission and queue saturation without evidence watermark changes.

`test_cutoff_graph_input.py` checks deterministic graph inputs for cutoff leakage, foreign evidence, conflicting observations and bounds.

`test_monitor_pause_audit.py` checks scope, worker exit receipts, interruption, commit reconciliation and atomic terminal expiry in 64-row batches.

`test_monitor_pause_routes.py` checks authenticated primary pause admission, scoped receipt reads, terminal replay, invalid scopes and restart interruption.

`test_windows_webview2_handoff.py` checks candidate-bound offline WebView2 input identity, full-script hashing and duplicate detection across large resource lists, size limits, redacted diagnostics and mismatch detection during tester review.

`test_offline_url_trust.py` checks lexical URL normalization, bounds and redaction without network access.

`test_offline_configuration_analysis.py` checks declared settings, unknown states and redacted schema errors.

`test_offline_analysis_routes.py` checks the registered broker entry points, scope and frame denial, redaction and unchanged workspace files.

`test_asset_detail_projection.py` checks selected asset identity, partial coverage, incident limits, explicit advisory associations and bounded directed destinations.

`test_asset_detail_routes.py` checks current lease, generation, frame bounds and exact topology selection through the private desktop broker. It verifies transient package comparison against digest-bound ranges without changing workspace or pack state.

`test_asset_package_observations.py` verifies revision-20 migration, exact receipt replay, bounded history and cutoff, lease and principal checks, capacity and ownership cascade.

`test_asset_package_observation_routes.py` exercises closed prepare, commit, receipt and history frames. It checks the historical cutoff, missing credential, stale generation, wrong digest, changed asset snapshot, expired offer and rejected recovery scope.

`test_evaluation_multiclass.py` checks class counts, abstentions, undefined rates and macro F1 against hand-computed fixtures.

`test_evaluation_class_labels.py` verifies v1 and v2 manifest admission, paired binary scoring and independent multiclass abstentions. It checks v3 cutoff proofs, chronology and embargo, frozen review, redacted identity, wrong-checkpoint refusal before scoring, paired leakage-group intervals and coverage-weighted device-hour uncertainty under fixed thresholds.

`test_danie_evaluation.py` checks locked-window results, device and time splits, contaminated approvals, and repeatable offline CLI output. V2 tests cover calibration-only policy selection, exact evidence digests, benign exposure, holdout isolation, and budget-driven abstention. V3 checks projected clock chronology, aligned exposure and supplemental delay from the first labeled interval.

`test_danie_evaluation_claim.py` exercises one-use holdout claims with a real leased writer. It checks independent scoring, restart and backup recovery, unchanged activation after interruption, and exact terminal replay.

`test_danie_evaluation_schedule.py` exercises exact native offer bindings, disjoint scheduled cohorts, worker wake and shutdown, lease and consent fences, cancellation before and after a claim, and unchanged model activation.

`test_danie_holdout_review.py` exercises the external counter preflight using disposable synthetic fixtures. It checks review pins, exact input binding, distinct references, chronology, unseen devices and redacted CLI output.

`test_internal_candidate_verifier.py` ties disposable artifact files to schema-scoped readiness, launch and reopen claims. It checks historical v10 compatibility, distinct lifecycle scope, missing observations and shared-only evidence.

`test_endpoint_rotation_proof.py` checks dual signatures, expiration and exact binding to the active endpoint and workspace.

`test_software_advisory_projection.py` checks exact version intervals, cutoff, scope and signed-range provenance.

`test_endpoint_peer_routes.py` checks generation authentication, primary workspace admission, bounded peer list frames, workspace and lease replacement, committed retries, rotation receipts across broker restart, and rollback. A revocation for the old credential conflicts after rotation and leaves the replacement active.

`test_live_flow_history.py` exercises privacy bounds, scoped approval, lost acknowledgments, durable retries, retirement, retention and rollback in disposable SQLite workspaces.

`test_l09_native_workflows.py` verifies broker-gated CSV preview and forecast import, scoped persistence, staging cleanup and recovery, and safe HTML report export in disposable workspaces.

`test_flow_csv_review.py` verifies aggregate CSV validation and cancels a staged worker on disconnect.

`test_l10_monitor_identity.py` verifies private broker access to the installation identity and its stability across engine generations.

`test_l11_telemetry.py` verifies commit and rollback, lost ACK replay, interrupted sessions, scoped coverage, and v2 upgrade and backup restore.

`test_l12_backup.py` verifies authenticated archive framing, wrong-key and tamper rejection, isolated SQLite recovery, and publication of a separate sanitized legacy import copy.

`test_l12_storage.py` verifies v3 migration, scoped cascading retention, transaction rollback, and quota enforcement.

`test_paired_rollback.py` verifies v1 capture and preflight, exact archive and spool binding, scoped receipt conflicts, and private staging cleanup.

`test_paired_rollback_publication.py` verifies read-only consent inspection and rejection of wrong keys, mismatched UUIDs, and unsafe paths. Publication fixtures cover the macOS writer lease, exclusive rename, interrupted-stage cleanup, and reverification after a lost result.

`test_paired_rollback_capture.py` captures disposable SQLite and spool bytes under one macOS writer lease and checks default V1 payloads, V2 revision history after rollback, watermark bounds, verified absence, evidence rejection before export, and source preservation.

`test_paired_rollback_pack_evidence.py` checks exact signed pack identities, missing and invalid references, prior-bundle trust, and read-only leased capture of pack roles and their pointer high-water mark.

`test_paired_rollback_pack_restore.py` exercises V2 role and history restoration, conflict rejection, retry after interruption or failed directory sync, and restore through replay with disposable signed envelopes. Completed targets permit verification only.

`test_rollback_release_evidence.py` checks exact signed L20 installer identity and rejects untrusted roots, approval mismatches, invalid installer types and tampering. New manifest authoring rejects a cross-paired or replaced CycloneDX input while preserving historical rollback fixtures.

`test_rollback_release_command.py` exercises the private sidecar mode, its bounded installer receipt, parent binding, independent trust, and malformed request rejection.

`test_l20_sbom_reconciliation.py` checks dependency-only CLI output and frozen evidence refusal without POSIX file flags. It checks both historical model and preview records against synthetic mounted paths. It verifies candidate binding, declared Cargo license provenance, path-safe app and outer installer SBOM records, exact loose Python notice RECORD provenance and pinned PYZ evidence linked to the mounted engine.

`test_l20_frozen_python_inventory.py` checks exact engine and archive pins, copied builder evidence, bounded parser behavior, source provenance and malformed or aliased source record denial.

`test_desktop_rollback_evidence.py` verifies private broker admission, live writer ownership, primary and recovery scope, replay principal after a pack signer change, exact signed pack roles, invalid evidence rejection, and platform exclusion.

`test_paired_rollback_command.py` exercises V1, V2, and V3 capture framing, V1 and V2 manifest selection, strict pack root validation, lease contention, exact spool bytes, interruption, and source preservation. V1 reverification fixtures cover lost replies, set and evidence identity mismatches, contention, tampering, and trailing input.

`test_paired_recovery_binding.py` verifies leased target identity, retry behavior, and replay completion proof.

`test_paired_recovery_activation.py` exercises V1 replay status, V2 ticket framing and authentication, trial readiness, and active reopen after in-place writes. It checks writer exclusion, source preservation, and rejection of pending bindings, substituted targets, and changed trial databases.

`test_paired_rollback_recovery_target.py` verifies exact backup-point publication, source preservation, leased retry, conflicting and partial target rejection, ordinary startup exclusion, and interruption around macOS rename.

`test_paired_rollback_recovery_replay.py` verifies rejection of a substituted digest or target before staging, source preservation, and one receipt on a completed target after retry. Worker fixtures cover leased replay, exact pack evidence and absence, V2 revision history, binding and receipt rejection, and retries after a process exit during SQLite writes, after database publication, and after completion.

`test_windows_primary_lifespan.py` verifies the Windows primary route set, first-run admission, root checks and lease lifetime with a substituted Win32 adapter.

`intel_pack_fixtures.py` supplies signed synthetic packs and clock, tamper, revision, and version-evidence inputs for L16.

`test_intel_pack_service.py` checks offline pack import, trust changes on reopen, expiry, package associations and rollback in disposable workspaces.

`test_intel_trust_roots.py` verifies optional build admission, exact-byte collection, schema limits, and unavailable runtime trust with disposable roots.

`evidence_graph_fixtures.py` seeds controlled topology, scope, and valuation cases for L17.

`counterfactual_fixtures.py` provides deterministic graph copies, selectors, and comparison expectations for L18.

`test_counterfactual_path_changes.py` verifies exact removed and rerouted paths, manual asset isolation, stable ordering, six-hop and fifty-pair bounds, and unchanged workspace bytes under the authenticated route.

`l19_capacity_fixtures.py` seeds explicitly disposable capacity profiles and provides synthetic telemetry batches for paced runs.

`test_l21_pilot_records.py` verifies digest-bound readiness, device scope, and redacted feedback authorization with synthetic records. It also invokes the feedback CLI by absolute path outside the checkout.

`test_ai_proposal_review.py` covers scoped decision admission, stale revisions, retry, rollback and paging.

`test_l22_local_ai.py` verifies owned evidence, bounded proposals and advisory preparation, exact commit and post-restart receipt recovery.

`test_ollama_advisory.py` verifies alias-only preparation, exact provider output scope, bounded input and output, stale evidence rejection and read-only workspace bytes.

`test_rollback_bundle_identity.py` covers media substitution, ambiguous apps and signature output, escaping links, and detach after rejection. The native fixture distinguishes two ad-hoc signed builds with one release approval and exercises production rejection of their signing identities. The installed arm64 slice accepts its own hash requirement and rejects the other build.

`test_danie_boundaries.py` checks the desktop sidecar listen literals, the source default of the macOS provider settings, and read-only ordinary recovery on a disposable workspace.

`test_danie_qualification.py` checks the DANIE manifest contract, the blocked empirical runner, measurement-record rejection, local negative controls, and the fail-closed release summary.

`test_danie_adaptation.py` checks consent admission, drift without promotion, a sealed candidate gate, disposable SQLite promotion and rollback, and two local adaptation cycles.

`test_danie_flows.py` checks the shared `danie-flow-v1` golden frame, permission denial, disposable intake, and separate counter and flow totals.

`test_danie_nano_contract.py` checks N01 rule coverage and exercises synthetic counter and flow examples against the existing v1 readers. It grants no endpoint authority.

`test_danie_graph.py` checks cutoff exclusion, order-independent rejection of contradictory categories, novelty, persistence abstention, shadow fusion, and the read-only twin projection on synthetic fixtures.

`test_danie_twin_observed.py` reads the production Twin using signed flow fixtures. It checks flow provenance, availability cutoff, tenant and runtime fencing, and bounded inference from a selected stored checkpoint without workspace writes. Retention removes flow from the same historical cutoff and preserves the independent saved checkpoint.

`test_danie_alerts.py` checks dual-consent monitoring, the lab 2-of-3 incident rule, disposable inbox retry, and the notification outbox cap.

`test_danie_counter_intake.py` checks session refusal, collector denial, the separate receipt journal, and two endpoint identities that share an address.

`test_danie_counter_loopback.py` uses one migrated workspace and signed counter fixtures. Exact retries preserve sequence, rotation and revocation fence old credentials, and addresses confer no device identity.

`test_danie_causal_reference.py` checks approval visibility at issuance, wall clock changes, exact source scope, interrupted schema upgrade and approval, and retention.

`test_danie_prospective_runtime.py` drives signed timing and counters through the broker using a controlled clock. It checks durable issuance, target matching, duplicate delivery, cutoff gaps, tampering, expiry-edge rollover, preserved exact receipts and retention. It exercises six aligned profiles and tests cutoff, partial coverage, scope, and reference eviction. Governed training fixtures cover final-write cancellation, time and consent limits, exact retry, chronological baseline and cohort reuse rejection, score lineage and rollback.

`test_danie_ecrnd.py` checks counter-feature rejection, median/MAD memory, D abstention, synthetic replay, and unsigned bundle refusal.

`test_danie_evidence.py` checks the evidence projection, decision cursor, worker restart, retention, and older-schema reads. Disposable `apply_danie_tables` still leaves `user_version` at 0.

`test_danie_notify_contract.py` checks generation-bound claims, accepted-notification reconciliation, uncertain outcomes, scoped navigation and durable receipt retries.

`test_danie_peer_permission.py` verifies endpoint signatures, period and generation scope, retirement and replay rejection. The private reference route rejects a prior period and accepts only a committed current-period cutoff.

`test_danie_runtime.py` checks schema-13 migration, signed broker intake, exact authorization linkage and concurrent or interrupted commits. A controlled fixture rejects training evidence that becomes available during validation. It tests seal substitution at approval, artifact-bound scoring, receipt reconciliation and exact rollback lineage after reactivation and restart without a cohort.

`test_danie_runtime_intelligence.py` checks cutoff visibility, exclusion of legacy local flow from peer attribution, shadow profiles, atomic retention rollback and repair of older scoped tombstones.

`test_danie_monitoring_renewal.py` checks scoped initial leases and signed renewal, durable exact retries, stale intake, independent source cancellation, generation replacement, absolute expiry and signing challenge rollover at the lease boundary.

`test_danie_fleet.py` checks scoped fleet counts, independent consent, cutoff and freshness, lease expiry, revocation, and the read-only private route.

`test_danie_counter_history.py` verifies bounded retained signed counter pages, provenance, the private route fence, and exact receipt replay through repeated laboratory incidents. It checks alert migration rollback, sequence reuse under a rotated credential and alert persistence across challenge rotation, missing observations and grant replacement.

`test_danie_counter_scoring_boundary.py` exercises signed private admission with unlocked built-in and custom D computation. It covers changed reference snapshots, predecessor changes, altered artifacts, missing seals, bounded retry, lease and pause fences, atomic rollback and exact receipt replay.

`test_danie_counter_coverage.py` verifies durable inbox-only health warnings from signed gaps, exact retries, preserved human review, scoped restart and rotation, and unchanged security decisions.

`test_danie_counter_admission_queue.py` exercises private signed routes under endpoint contention, bounded waiting, HTTP disconnect, grant retirement and challenge expiry. It checks exact receipt recovery after the active caller leaves.

`test_danie_endpoint_flow.py` exercises the authenticated flow broker, revision-14 migration, signed capture scope, bounded clocks, nonce replay, retained timing, retry, interrupted commit, rotation, retention, graph boundaries and cutoff-bound G shadow scoring.

`test_danie_runtime_flows.py` proves a local interface window cannot be assigned to either of two authorized peers. It covers stale runtime and partial windows.

`test_danie_runtime_review.py` checks scoped incident pagination, the v2 snapshot watermark and count, and review isolation from dispatch state.

`test_danie_runtime_reads.py` checks that endpoint status never reports an unlinked retained counter as its current authorization interval.

[PROTOCOL]: Update this header on change, then check AGENTS.md
