# Repository baseline and source reconciliation

Audit pinned to `81daee5995203e759061bb87062ca795675e2e5a`, commit “Extend local monitoring, endpoint pairing, and analyst workflows”, 2026-11-30 16:16:58 UTC. It is one commit ahead of `40a4497befcc8bf38891d406a071b5b018f04995`, 132 changed files, +19,161/-335 in the latest commit. GitHub releases returned empty. Source and recorded results reviewed; no application/test execution performed during this audit. A local working tree can differ.

## Reuse inventory

| Area | Existing path(s) relative to repository root | Reviewed state / remaining work |
|---|---|---|
| Native source | `frontend/src-tauri/src/live_flow_source.rs`, `live_flow_window.rs`, `live_flow_session.rs`, `desktop_live_flow.rs` | macOS system libpcap/BPF, scoped Ethernet capture, 192-byte prefix, max 256 tuples, actual 5-second in-memory windows; 60-second contract ceiling. Source and fixture evidence, real BPF permissions/native capture pending. |
| Flow durability | `backend/app/local_runtime/live_flow_history.py`, `live_flow_history_routes.py`, Rust `live_flow_delivery.rs`, `live_flow_outbox.rs` | v10 bounded store, committed ACK, retry, separate native storage approval, transient/recorded capture, four-window outbox, gap on overflow, history renderer. Do not restart this work. Real packaged capture-to-history pending. |
| Device observation | `device_observation_contract.py`, `device_observations.py` (local runtime) | v8 passive IPv4 cache snapshots, retained history, acquisition time but presence/observation time may be unknown. Do not use ARP or IP as stable endpoint identity. |
| Enrollment | Rust `desktop_pairing.rs`, `endpoint_enrollment*.rs`, `endpoint_invitation_bundle.rs`, `endpoint_pairing_*.rs`; React `EndpointPairingPanel.tsx` | macOS native host/join with .drishti-pair file, five-minute one-use invitation, pinned TLS 1.3, P-256 proof, operator fingerprint review, acceptance after registry commit, scoped socket retirement. QR/manual code not yet complete. Two authorized Macs qualification pending. |
| Peer state | `endpoint_peer_registry.py`, `endpoint_peer_routes.py`, `endpoint_rotation_proof.py`, Rust `endpoint_pairing_peer_key.rs`, `endpoint_peer_client.rs` | Durable enrolled device IDs, public keys, revocation, dual-key proof and v11 rotation storage; native rotation and recovery reauthorization still open. |
| Signed counter contract | Rust `endpoint_counter_wire.rs`; Python `endpoint_counter_contract.py`, `endpoint_counter_admission.py`, `endpoint_counter_store.py` | v1 signed endpoint intervals, challenge/principal/key binding, sequence/idempotency, four counters, 1,024-byte report, 512 retained intervals bound. Native authenticated opted-in counter transport still missing; no inference from full packet flows here. |
| Existing prediction | `backend/ml_engine/production_forecast.py`, `engine.py`, `forecast_contract.py`, `models/ensemble.py`, `feature_extraction/extractor.py` | Verified artifact loading; current served CPU inference temporal-only, 32 features, up to 10 consecutive flows/window, 512 windows, five model steps with no verified time horizon. Uncalibrated scores. No automatic feed from enrolled device telemetry. |
| Graph / evaluation | `backend/ml_engine/cutoff_graph_input.py`, `evaluation_cli.py`, `evaluation_manifest.py`, `evaluation_multiclass.py` | Cutoff-aligned graph projection with masks and rejection counts; graph-conditioned serving/artifact qualification pending. Multiclass evaluation v2 fixtures and disposable ten-capture source CPU smoke; no independently labeled holdout. |
| Legacy | `agent/drishti_watch.py`, `backend/app/services/endpoint_telemetry.py`, `backend/app/services/traffic/fleet_coordinator.py`, `fleet_graph.py`, `backend/ml/forecasting/fleet_engine.py` | Separate legacy browser/agent workflows. Inspect/reuse compatible pure logic, not legacy browser login or unrestricted LAN sidecar. Do not equate legacy capabilities with native qualification. |
| Advisory | `backend/app/local_runtime/monitor_pause_audit.py`, `ai_proposal_review.py`, `asset_detail_projection.py`, `offline_url_trust.py`, `offline_configuration_analysis.py`, `software_advisory_projection.py` | Existing review/analysis foundation. v11 pause audit storage is not a qualified auto-remediation action. Deterministic advisory only. |
| Packaging | `scripts/installer/build-internal.sh`, `scripts/sidecar/stage-sidecar.sh`, `packaging/engine/`, `scripts/qualification/` | v11 internal packaged-engine smoke and upgrade evidence. Earlier candidate predates last source changes. Clean installed launch/reopen, BPF and LAN tests still pending; no public release. |

### Existing bounded contracts

- One approved interface, local addresses and monitor epoch/generation; live source reports observed/partial/unavailable and delivery gaps. Live parser shares native TCP/UDP header decoder with PCAP preview.
- Existing source uses 192-byte captured prefix (can include bytes beyond headers; do not retain payload), 128 frames per read, 64 KiB capture buffer, scope recheck, max 64 local addresses. Existing persisted history max 512 windows and 32 sessions; adapt retention only with explicit reviewed policy.
- Native invitation is v1 capped 16 KiB binary document containing address/port, random secret, expiry, root DER and leaf SPKI digest. Do not simply place arbitrary-size bundle in a QR. See T04 for safe compact transfer.
- Peer registry has a 256-entry cap including revoked peers; stable endpoint UUID, fingerprint, generation/lease binding. Recovery workspaces deny peer writes pending reauthorization.
- Primary SQLite schema 11; historical recovery revisions 4–11 (exact revision for authenticated paired recovery). Read schema and migration code before adding revisions. Never assume a new schema constant without updating all exact readiness/backup contracts.

## Recorded verification (distinct checkpoints, not combined counts)

| Checkpoint | Repository record |
|---|---|
| V8 baseline | 197 Rust, 119 frontend, 262 Python across 36 modules, 17 legacy checks with six excluded workflows |
| Device observations | 198 Rust, 120 frontend, 288 Python across 38 modules; frozen schema-v8 engine smoke |
| v11 internal candidate | 315 Rust, 130 renderer, 238 focused Python; signed ad hoc bundle inventory, v10→v11 disposable migration and packaged CPU smoke |
| Latest integration | 327 Rust, 9 focused Evidence renderer, 53 focused Python; locked offline Apple Silicon release and renderer build |

Latest source review did not rerun any of these. The latest DMG record in the tracker is for a prior source state, SHA-256 `9a0fa2bc1c57c958b1bede25ddfd63018852bbc6236d271ebb675d0ef96f8444`; do not label it a final DANIE candidate. No independently verified accuracy, native remote telemetry, native notification delivery or RSI evidence exists at this baseline.

## Immediate gaps for the new program

1. Device-specific, versioned anomaly model and evidence contracts; replay and calibration, abstention, durable alert decisions.
2. Secure QR/code adapter over the existing invitation flow; prove actual consent and native two-device pairing.
3. Authenticated opted-in counter delivery and bounded device flow contract/transport; actual automatic start only after host/device capture consent, scoped permissions and durable enrollment.
4. Durable per-device behaviour history, continuous detection from committed evidence, native notifications and delivery/coverage health; no LLM needed.
5. Time-aligned graph and predictive residuals; independent model validation, candidate adaptation and rollback; not AGI.
6. Cross-platform collectors, clean-machine qualification and commercial gates remain V8 work. Do not supersede original scopes.

## Pinned source links

- [Implementation record](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/docs/IMPLEMENTATION_STATUS.md)
- [Monitoring and endpoint enrollment boundary](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/docs/L10_NATIVE_MONITOR.md)
- [Live flow source](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/frontend/src-tauri/src/live_flow_source.rs)
- [Flow delivery](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/frontend/src-tauri/src/live_flow_delivery.rs)
- [Peer host/join](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/frontend/src-tauri/src/desktop_pairing.rs)
- [Invitation contract](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/frontend/src-tauri/src/endpoint_invitation_bundle.rs)
- [Counter wire](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/frontend/src-tauri/src/endpoint_counter_wire.rs)
- [Counter admission](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/backend/app/local_runtime/endpoint_counter_admission.py)
- [Migrations](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/backend/app/local_runtime/migrations.py)
- [Cutoff graph builder](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/backend/ml_engine/cutoff_graph_input.py)
- [Forecast serving](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/backend/ml_engine/production_forecast.py)
- [Evaluation contract](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/docs/L15_OFFLINE_EVALUATION.md)
- [V8 execution manifest](https://github.com/soumyachk101/DrishtiNet/blob/81daee5995203e759061bb87062ca795675e2e5a/execution-pack/manifest.json)
