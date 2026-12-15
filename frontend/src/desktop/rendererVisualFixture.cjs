/**
 * [INPUT]: Uses the browser context supplied by rendererVisualCheck.
 * [OUTPUT]: Installs deterministic disposable IPC replies and reports unexpected command use.
 * [POS]: Tests the production desktop renderer without a workspace, provider credentials, or native side effects.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
function installSyntheticWorkspace() {
  window.isTauri = true;
  window.preview = "empty";
  window.unknownReads = [];
  window.forecastImports = 0;
  document.addEventListener("DOMContentLoaded", () => {
    const label = document.createElement("span");
    label.textContent = "Synthetic IPC fixture";
    label.setAttribute("aria-hidden", "true");
    Object.assign(label.style, {
      position: "fixed", zIndex: "99999", right: "8px", bottom: "6px", padding: "3px 6px",
      color: "#fff", background: "#253b4d", borderRadius: "3px", font: "11px system-ui", pointerEvents: "none",
    });
    document.body.append(label);
  }, { once: true });
  const time = Date.UTC(2026, 10, 30, 10, 0, 0),
    id = "047acb26-4753-4117-955b-b1b5277de381";
  const incident = { incident_id: "fe2f5c79-3788-59f3-8cfe-f10c916f1a18", device_id: id,
    status: "open", calibration_claim: "lab_only" };
  const assets = [
    "Workspace laptop",
    "Lab gateway",
    "Archive server",
    "Analysis station",
    "File server",
    "Office router",
    "Build worker",
    "Primary storage",
  ].map((label, i) => ({ id: "fixture-" + i, label, kind: i % 2 ? "network" : "host" }));
  const edges = [
    { source: "fixture-0", target: "fixture-1" },
    { source: "fixture-1", target: "fixture-2" },
    { source: "fixture-2", target: "fixture-1" },
    { source: "fixture-3", target: "fixture-4" },
    { source: "fixture-4", target: "fixture-5" },
    { source: "fixture-5", target: "fixture-7" },
  ];
  const journal = Array.from({ length: 12 }, (_, i) => ({
    session_id: id,
    seq: String(i < 6 ? 16 - i : 15 - i),
    observed_at_ms: time - i * 1000 - (i < 6 ? 0 : 12000),
    rx_bytes: String([21350, 17540, 14677, 13111, 23260, 18818, 3910, 4600, 6233, 5812, 7856, 4552][i]),
    tx_bytes: String([6100, 5450, 2310, 783, 1500, 980, 620, 2600, 870, 1050, 1450, 900][i]),
    rx_packets: String(140 - i),
    tx_packets: String(48 + i),
    session_status: "active",
  }));
  const flows = Array.from({ length: 16 }, (_, i) => ({
    source_address: "2001:db8:1234:5678:abcd:abcd:abcd:" + String(i + 1),
    source_port: 443 + i,
    destination_address: "2001:db8:1234:5678:abcd:abcd:abcd:1200",
    destination_port: 50487,
    protocol: i % 2 ? "TCP" : "UDP",
    direction: i % 2 ? "inbound" : "outbound",
    packets: String(340 - i),
    captured_bytes: i === 0 ? "9007199254740993" : String(30000 - i * 20),
  }));
  const windowData = { start_ms: time - 5000, end_ms: time, coverage: "partial", flows };
  const externalProvider = {
    enabled: false,
    phase: "off",
    credential_present: false,
    models: [],
    selected_model: null,
    request_id: null,
    reason: null,
  };
  const fleetEndpoint = "10000000-0000-4000-a000-000000000100";
  const fleetGrant = "00000000-0000-4000-8000-000000000001";
  const fleetCredential = "1".padStart(64, "0");
  const fleetFlow = { evidence_id: "c".repeat(64), source_session_id: "00000000-0000-4000-8000-000000000002",
    policy_revision: "lab-v1", sequence: "99", start_ms: time - 10000, end_ms: time - 5000,
    available_at_ms: time - 4950, coverage: "observed_complete" };
  const fleetObservation = { evidence_id: fleetFlow.evidence_id, source_kind: "endpoint_flow_v1",
    coverage: fleetFlow.coverage, authorization_id: fleetGrant, source_session_id: fleetFlow.source_session_id,
    credential_revision: fleetCredential, policy_revision: fleetFlow.policy_revision, runtime_generation: 1,
    writer_generation: 5, interval_start_ms: fleetFlow.start_ms, interval_end_ms: fleetFlow.end_ms,
    available_at_ms: time - 4918, observed_latest_end_ms: time - 4980,
    clock: { basis: "certified", lower_ms: 10, upper_ms: 20, committed_at_ms: time - 4918 } };
  window.__TAURI_INTERNALS__ = {
    invoke: async (cmd, args) => {
      const empty = window.preview === "empty";
      if (
        window.preview === "degraded" &&
        ["pairing_list_peers", "desktop_workspace_diagnostics", "desktop_telemetry_history"].includes(cmd)
      )
        throw Error("fixture unavailable");
      switch (cmd) {
        case "danie_fleet_coverage":
          if (args.generation !== 1) throw Error("invalid fleet generation");
          return { schema: "danie-fleet-coverage-v1", runtime_generation: 1, writer_generation: 5, cutoff_ms: time,
            coverage: { total_devices: 1, counters: { awaiting_observation: 1 }, flows: { monitoring: 1 } },
            devices: [{ endpoint_id: fleetEndpoint, credential_revision: fleetCredential,
              enrolled_at_ms: time - 43200000, revoked_at_ms: null,
              counters: { state: "awaiting_observation", authorization_id: null, lease_expires_at_ms: null,
                latest: null, transport_phase: "reconnecting" },
              flows: { state: "monitoring", authorization_id: fleetGrant,
                lease_expires_at_ms: time + 12000, latest: fleetFlow } }] };
        case "danie_peer_flow_twin": {
          const checkpointId = args.checkpointId;
          const assetId = args.checkpointAssetId;
          if (args.generation !== 1 || args.endpointId !== fleetEndpoint || args.cutoffMs !== time ||
              (checkpointId !== null && checkpointId !== "b".repeat(64)) || (assetId !== undefined &&
               (checkpointId !== "b".repeat(64) || assetId !== "saved-gateway")))
            throw Error("invalid Twin scope");
          const topology = checkpointId === null
            ? { state:"unavailable", reason:"no_checkpoint_selected", metadata:null, graph:null }
            : { state:"stored", reason:null,
              metadata:{snapshot_id:checkpointId,saved_at_ms:time-60000,observed_at_ms:null,node_count:2,edge_count:1,
                nodes_truncated:false,edges_truncated:false},
              graph:{schema_version:1,snapshot_id:checkpointId,nodes_truncated:false,edges_truncated:false,
                nodes:[{asset_id:"saved-gateway",label:"Prior gateway",kind:"host",recorded_exposed:true,asset_value_cents:null},
                       {asset_id:"saved-peer",label:"Historical peer",kind:"host",recorded_exposed:null,asset_value_cents:"12050"}],
                edges:[{connection_id:"saved-connection",source_id:"saved-gateway",target_id:"saved-peer",evidence:"stored_connection"}]} };
          const alias = { kind: "unknown_remote", stable_id: "1".repeat(64), ip_only: true };
          const local = { kind: "enrolled_endpoint", stable_id: fleetEndpoint, ip_only: false };
          const stamp = (ms) => new Date(ms).toISOString().slice(0, -1) + "000Z";
          return { version: 1, runtime_generation: 1, endpoint_id: fleetEndpoint, cutoff_ms: time,
            snapshot_digest: "e".repeat(64), observed: { state: "available", reason: null, complete: true,
              visible_ids: [fleetObservation.evidence_id], evidence: [fleetObservation], nodes: [local, alias],
              edges: [{ source: alias, target: local, relation: "observed", observation_id: "3".repeat(64),
                observation_end: stamp(fleetObservation.observed_latest_end_ms),
                available_at: stamp(fleetObservation.available_at_ms),
                evidence_kind: "flow", evidence_id: fleetObservation.evidence_id }],
              partial_count: 0, causal_state: "available", causal_reason: null },
            topology_checkpoint: topology,
            ...(assetId === undefined ? {} : { inferred_reachability: {
                checkpoint_id: checkpointId, source_asset_id: assetId, state:"complete", reason:null,
                paths:[{target_id:"saved-peer",asset_ids:["saved-gateway","saved-peer"],connection_ids:["saved-connection"]}],
            } }),
          };
        }
        case "desktop_import_forecast":
          window.forecastImports += 1;
          return { status: "imported", source: "imported_capture", forecast: {
            job_id: window.forecastImports.toString(16).padStart(32, "0"), evidence_status: "insufficient_evidence",
            model_contract: { schema_version: 1, model_id: "drishtinet-baseline-cpu", feature_schema: "drishtinet-temporal-v1",
              graph_schema: null, graph_mode: "temporal_only", graph_reason: "no_topology",
              score_semantics: "uncalibrated_score", artifact_sha256: "a".repeat(64) },
            input_coverage: { observed_flows: 12, flow_windows: 3 },
            rollout_steps: [{ step: 1, predicted_class: "NORMAL", prediction_confidence: 0.85, threat_score: 0.15 },
              { step: 2, predicted_class: "INITIAL_ACCESS", prediction_confidence: 0.7, threat_score: 0.3 }],
          }};
        case "runtime_status":
          return { phase: window.preview === "engineDown" ? "unavailable" : "ready", generation: 1 };
        case "danie_list_incidents": {
          const incidents = empty ? [] : [
            { ...incident, kind: "coverage_warning", reason: "gap", confirmed_attack: false, opened_at_ms: time },
          ];
          return args.version === 2 ? { version: 2, runtime_generation: args.generation, incidents, next: null,
            count: { value: incidents.length, complete: true } } : { runtime_generation: args.generation, has_more: false, incidents };
        }
        case "danie_notification_open": return null;
        case "danie_notification_permission": return "denied";
        case "danie_model_status": return { runtime_generation: args.generation, active_digest: "a".repeat(64),
          artifact_loaded: false, model_revision: 0, calibration_claim: "lab_only" };
        case "danie_incident_detail":
          if (args.incidentId !== incident.incident_id) throw Error("Unknown synthetic incident");
          return { ...incident, runtime_generation: args.generation, policy_revision: "lab-policy-v1",
            evidence_ref: "counter:session-1:seq-12", model_profile: "d_only_lab_fixture", notification_state: "denied", delivered: false };
        case "desktop_prediction_status":
          return { schema: "danie-prediction-status-v1", active_profile: "D", runtime_profile: "d_only_lab_fixture",
            graph_mode: "temporal_only", laboratory: true, gnn_active: false, checkpoint_loaded: false };
        case "desktop_inventory":
          return {
            assets: assets.map(({ id, label, kind }) => ({ id, name: label, kind, zone: null })),
            truncated: false,
          };
        case "desktop_graph":
          return { nodes: assets, edges, truncated: false };
        case "pairing_status":
          return { phase: "off", fingerprint: null };
        case "danie_peer_monitoring":
          return { endpoint_id: args.endpointId, runtime_generation: args.generation, grant_recorded: true,
            state: "warming", host_authorized: true, endpoint_authorized: true, os_permission: "granted",
            source_state: "counter_only", interval_state: "unlinked", first_interval: null,
            ...(args.version === 2 && { version: 2 }) };
        case "pairing_revoke_peer":
          if (args.generation !== 1 || args.endpointId !== fleetEndpoint || args.fingerprint !== fleetCredential) {
            throw Error("revocation did not send the selected credential");
          }
          window.revocationFixture = true;
          throw "pairing_peer_credential_changed";
        case "pairing_list_peers":
          return empty
            ? []
            : Array.from({ length: 16 }, (_, i) => ({
                endpoint_id: "10000000-0000-4000-a000-" + (256 - i).toString(16).padStart(12, "0"),
                fingerprint: i === 0 && window.revocationFixture ? "9".repeat(64) : (i + 1).toString(16).padStart(64, "0"),
                enrolled_at_ms: time - (i + 1) * 43200000,
                revoked_at_ms: i % 6 === 4 ? time - (i + 1) * 43200000 + 10000 : null,
              }));
        case "monitor_capabilities":
          return {
            supported: true,
            mode: "interface_counters",
            interfaces: [{ id: "4:en0", label: "en0", loopback: false }],
          };
        case "monitor_status":
          return {
            phase: empty ? "idle" : "running",
            running_epoch: empty ? null : "2",
            source_issue: null,
            interface_id: empty ? null : "4:en0",
            telemetry_ready: true,
            coverage_gap: null,
            recovered_interruption: false,
            last_sample_at_ms: empty ? null : time,
            totals: empty
              ? null
              : { rx_bytes: 26990331, tx_bytes: 7802231, rx_packets: 17221, tx_packets: 4567 },
          };
        case "desktop_workspace_diagnostics":
          return {
            profile: "desktop-release",
            egress: "offline",
            schema_version: 22,
            database_bytes: 8192,
            workspace_limit_bytes: 536870912,
            retention_days: 30,
            last_committed_interval_at_ms: empty ? null : time,
            latest_session_status: empty ? null : "active",
          };
        case "desktop_telemetry_history":
          return {
            source: "interface_counters",
            windows: empty ? [] : journal.slice(0, args.limit),
            next_cursor: null,
          };
        case "monitor_live_flow_status":
          return { phase: "active", window: windowData, saving_history: true, delivery_gap: false };
        case "monitor_live_flow_history":
          return {
            windows: [
              {
                ...windowData,
                version: 1,
                source: "macos_pcap_bpf",
                session_id: id,
                generation: 1,
                interface_index: 4,
                seq: 1,
                gaps: {
                  source_drops: true,
                  source_unconfirmed: false,
                  truncated: false,
                  capacity_loss: false,
                  counter_overflow: false,
                },
                flows: flows.map((flow) => ({
                  ...flow,
                  first_timestamp_ms: time - 4900,
                  last_timestamp_ms: time - 100,
                })),
              },
            ],
            next_cursor: null,
          };
        case "desktop_list_topology_checkpoints":
        case "desktop_read_topology_checkpoint": {
          const snapshot = "b".repeat(64);
          const metadata = { snapshot_id: snapshot, saved_at_ms: time - 60000, observed_at_ms: null,
            node_count: 2, edge_count: 1, nodes_truncated: false, edges_truncated: false };
          if (cmd === "desktop_list_topology_checkpoints") return { records: [metadata] };
          if (args.snapshotId !== snapshot || args.generation !== 1) throw Error("invalid checkpoint selector");
          if (args.replay === true) return { metadata,
            reachability: { paths: [{ source_id: "saved-gateway", target_id: "saved-peer",
              asset_ids: ["saved-gateway", "saved-peer"] }], truncated: true },
            financial: { currency: "USD", loss_fraction_bps: 10000, quantified_targets: 1,
              unvalued_targets: 0, exposure_cents: "12050" } };
          return { metadata, graph: { schema_version: 1, snapshot_id: snapshot, nodes_truncated: false, edges_truncated: false,
            nodes: [{ asset_id: "saved-gateway", label: "Prior gateway", kind: "host",
              recorded_exposed: true, asset_value_cents: null },
            { asset_id: "saved-peer", label: "Historical peer", kind: "host", recorded_exposed: null,
              asset_value_cents: "12050" }],
            edges: [{ connection_id: "saved-connection", source_id: "saved-gateway", target_id: "saved-peer",
              evidence: "stored_connection" }] } };
        }
        case "desktop_evidence_graph":
          return {
            graph: {
              schema_version: 1,
              snapshot_id: "a".repeat(64),
              nodes: assets.map((n) => ({
                asset_id: n.id,
                label: n.label,
                kind: n.kind,
                recorded_exposed: n.id === "fixture-0" ? true : null,
                asset_value_cents: null,
              })),
              edges: edges.map((e, i) => ({
                connection_id: "connection-" + i,
                source_id: e.source,
                target_id: e.target,
                evidence: "stored_connection",
              })),
              nodes_truncated: false,
              edges_truncated: false,
            },
            reachability: { paths: [], truncated: false },
            advisories: { items: [], truncated: false },
            coverage: {
              topology: "stored_connections",
              paths: "complete",
              counter_coverage: "unavailable",
              last_counter_interval_at_ms: null,
              intel_pack: "missing",
            },
            financial: {
              currency: "USD",
              loss_fraction_bps: 10000,
              quantified_targets: 0,
              unvalued_targets: 0,
              exposure_cents: null,
            },
          };
        case "desktop_counterfactual_preview": {
          const expected = args.request;
          const isolation = expected.operation === "isolate_recorded_asset" && expected.target_id === "fixture-1";
          if (expected.snapshot_id !== "a".repeat(64) || expected.schema_version !== 1 ||
              (!isolation && (expected.operation !== "remove_recorded_exposure" || expected.target_id !== "fixture-0")))
            throw Error("invalid counterfactual scope");
          return { ...expected,
            recommendation:{kind:isolation ? "review_recorded_asset_isolation" : "review_recorded_exposure",
              snapshot_id:expected.snapshot_id,target_id:expected.target_id,removed_pairs:2},
            ...(!isolation ? {advisory_review:{proposal_id:"7".repeat(32),finding_id:"fixture-finding",asset_id:"fixture-0"}} : {}),
            comparison: {
            status: "complete", baseline_pairs: 2, scenario_pairs: 0, removed_pairs: 2,
            baseline_exposure_cents: null, scenario_exposure_cents: null, exposure_reduction_cents: null,
            loss_fraction_bps: 10000, path_changes: [
              { before: {asset_ids:["fixture-0","fixture-1"], connection_ids:["connection-0"]}, after: null },
              { before: {asset_ids:["fixture-0","fixture-1","fixture-2"], connection_ids:["connection-0","connection-1"]}, after: null },
            ],
          }};
        }
        case "ai_ollama_propose":
          if (args.generation !== 1 || args.findingId !== "fixture-finding" || args.assetId !== "fixture-0" ||
              args.snapshotId !== "a".repeat(64) || !/^[a-f0-9]{32}$/.test(args.requestId)) throw Error("invalid local proposal scope");
          return {model:"fixture-local:latest",digest:"d".repeat(64),result:{
            status:"proposal",runtime_generation:1,evidence_digest:"e".repeat(64),
            finding_id:"fixture-finding",asset_id:"fixture-0",snapshot_id:args.snapshotId,
            operation_id:"block_recorded_connection",target_id:"connection-0",
            evidence_refs:[{kind:"finding",id:"fixture-finding"},{kind:"asset",id:"fixture-0"},{kind:"connection",id:"connection-0"}],
            limitation_codes:["product_version_unverified","advisory_pack_unavailable"]}};
        case "desktop_record_asset_package_observation": {
          if (args.generation !== 1 || args.snapshotId !== "a".repeat(64) || args.assetId !== "fixture-0" ||
              args.packageName !== "@example/attested" || args.version !== null || args.observedAtMs !== null)
            throw Error("invalid attestation scope");
          window.attestationChecks = 0;
          window.attestation = { approval_id: "2".repeat(32), proposal_digest: "3".repeat(64),
            asset_id: args.assetId, snapshot_id: args.snapshotId, source: "operator_attested", ecosystem: "npm",
            package_name: args.packageName, version: null, observed_at_ms: null, reviewed_at_ms: time - 200,
            saved_at_ms: time, committed_runtime_generation: 1 };
          return { status: "uncertain", approval_id: window.attestation.approval_id, proposal_digest: window.attestation.proposal_digest };
        }
        case "desktop_check_asset_package_observation":
          if (args.generation !== 1 || args.approvalId !== "2".repeat(32) || args.proposalDigest !== "3".repeat(64))
            throw Error("invalid attestation receipt");
          return { runtime_generation: 1, record: ++window.attestationChecks > 1 ? window.attestation : null };
        case "desktop_list_asset_package_observations":
          if (args.generation !== 1 || args.assetId !== "fixture-0" || args.before !== null)
            throw Error("invalid attestation history selector");
          return { runtime_generation: 1, asset_id: args.assetId, cutoff_ms: null, items: [window.attestation], next: null };
        case "desktop_asset_detail": {
          const node = assets.find((item) => item.id === args.assetId);
          if (!node || args.snapshotId !== "a".repeat(64) || args.generation !== 1) throw Error("bad evidence selector");
          return {
            status: "found", asset_id: node.id,
            asset: { asset_id: node.id, label: node.label, kind: node.kind, recorded_exposed: null, asset_value_cents: null },
            provenance: { snapshot_id: args.snapshotId, observed_at_ms: null },
            connections: [], connections_truncated: false, nodes_truncated: false, edges_truncated: false,
            advisories: { items: [], truncated: false },
          };
        }
        case "desktop_review_asset_package": {
          const input = args.request;
          if (input.generation !== 1 || input.asset_id !== "fixture-0" || input.snapshot_id !== "a".repeat(64)
              || input.package_name !== "@example/fixture" || input.version !== "1.2.3"
              || Object.keys(input).length !== 5) throw Error("bad package review selector");
          return {
            status: "reviewed", runtime_generation: input.generation, asset_id: input.asset_id, snapshot_id: input.snapshot_id,
            observation: { source: "operator_supplied", ecosystem: "npm", package_name: input.package_name,
                           version: input.version, reviewed_at_ms: time },
            pack: { pack_id: "fixture-pack", revision: "1", signing_key_id: "fixture-root", payload_sha256: "b".repeat(64),
                    status: "stale", range_source_sha256: "c".repeat(64) },
            advisories: [{ cve_id: "CVE-2026-1001", applicability: "range_match" }], truncated: false,
          };
        }
        case "desktop_intel_status":
          return { status: "missing", trust_configured: false };
        case "recovery_workspace_status":
          return {
            active_recovery_id: null,
            next_launch_recovery_id: null,
            active_paired_recovery_id: null,
            active_selection_invalid: false,
            next_selection_invalid: false,
            recovery_ids: [],
            listing_unavailable: false,
            truncated: false,
          };
        case "ai_ollama_status":
          return {
            enabled: false,
            phase: "off",
            host: "127.0.0.1",
            port: 11434,
            selected_model: null,
            models: [],
            reason: null,
            request_id: null,
            received_bytes: 0,
          };
        case "ai_gemini_status":
        case "ai_openai_status":
        case "ai_groq_status":
        case "ai_anthropic_status":
        case "ai_nvidia_status":
        case "ai_custom_status":
          return externalProvider;
        default:
          window.unknownReads.push(cmd);
          throw Error("Unexpected IPC " + cmd);
      }
    },
  };
}
module.exports = { installSyntheticWorkspace };
