/**
 * [INPUT]: Uses Tauri's core IPC and shared forecast step and provenance fields.
 * [OUTPUT]: Exports typed workspace and prediction-profile reads, native file actions, and an opaque workspace import receipt.
 * [POS]: Keeps native command names and response contracts at the desktop renderer boundary.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke, isTauri } from "@tauri-apps/api/core";
import type { ForecastResult, ForecastStep } from "../features/forecast/types";
import type { WorkspaceDiagnostics } from "./WorkspaceDiagnosticsPanel";
import type { AssetDetail, EvidenceGraphSnapshot } from "./EvidenceGraphPanel";
import type { OfflineIntelPanelProps, OfflineIntelPackStatus } from "./OfflineIntelPanel";
import type { CounterfactualPanelProps } from "./CounterfactualPanel";

export type RuntimeStatus = {
  phase: "starting" | "ready" | "restarting" | "unavailable" | "stopping";
  generation: number;
};

export type DesktopInventory = {
  assets: { id: string; name: string; kind: string; zone: string | null }[];
  truncated: boolean;
};

export type DesktopGraph = {
  nodes: { id: string; label: string; kind: string }[];
  edges: { source: string; target: string }[];
  truncated: boolean;
};

export type DesktopForecast = {
  source: "bundled_sample";
  forecast: Pick<ForecastResult, "model_contract" | "input_coverage" | "evidence_status"> & {
    rollout_steps: Pick<ForecastStep, "step" | "predicted_class" | "prediction_confidence" | "threat_score">[];
  };
};

export type DesktopForecastImport =
  | { status: "cancelled" }
  | {
      status: "imported";
      source: "imported_capture";
      forecast: DesktopForecast["forecast"] & { job_id: string };
    };

export type DesktopReportExport = { status: "cancelled" } | { status: "saved" };
export type DesktopBackup = DesktopReportExport | {
  status: "recovered";
  recovery_id: string;
  schema_version: number;
};

export type DesktopLegacyImport = { status: "cancelled" } | { status: "imported"; recovery_id: string };

export const isDesktopRuntime = isTauri;

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function unsigned(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export async function readRuntimeStatus(): Promise<RuntimeStatus> {
  const value = await invoke<unknown>("runtime_status");
  if (!object(value) || !unsigned(value.generation)) throw new Error("Invalid engine generation");
  const { phase, generation } = value;
  if (phase !== "starting" && phase !== "ready" && phase !== "restarting" && phase !== "stopping" && phase !== "unavailable") {
    throw new Error("Invalid engine status");
  }
  return { phase, generation };
}

export async function readPredictionStatus(generation: number) {
  const value = await invoke<unknown>("desktop_prediction_status", { generation });
  const identifier = (field: unknown): field is string =>
    typeof field === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(field);
  if (!object(value) || value.schema !== "danie-prediction-status-v1"
    || !identifier(value.active_profile) || !identifier(value.runtime_profile) || !identifier(value.graph_mode)
    || typeof value.gnn_active !== "boolean" || typeof value.laboratory !== "boolean" || typeof value.checkpoint_loaded !== "boolean") {
    throw new Error("Invalid DANIE prediction status");
  }
  return { activeProfile: value.active_profile, runtimeProfile: value.runtime_profile, graphMode: value.graph_mode,
    graphActive: value.gnn_active, laboratory: value.laboratory, checkpointLoaded: value.checkpoint_loaded };
}

export function readDesktopInventory(): Promise<DesktopInventory> {
  return invoke("desktop_inventory");
}

export function readDesktopGraph(): Promise<DesktopGraph> {
  return invoke("desktop_graph");
}

export async function readDesktopForecast(): Promise<DesktopForecast> {
  const result = await invoke<DesktopForecast>("desktop_forecast");
  if (result.source !== "bundled_sample") {
    throw new Error("Unexpected desktop forecast source");
  }
  return result;
}

export async function importDesktopForecast(): Promise<DesktopForecastImport> {
  const result = await invoke<DesktopForecastImport>("desktop_import_forecast");
  if (result.status === "cancelled" || (result.status === "imported" && result.source === "imported_capture")) {
    return result;
  }
  throw new Error("Unexpected desktop capture import result");
}

export async function exportDesktopReport(): Promise<DesktopReportExport> {
  const result = await invoke<DesktopReportExport>("desktop_export_report");
  if (result.status === "cancelled" || result.status === "saved") {
    return result;
  }
  throw new Error("Unexpected desktop report export result");
}

export function exportDesktopBackup(): Promise<DesktopBackup> {
  return invoke("desktop_backup_export");
}

export function recoverDesktopBackup(): Promise<DesktopBackup> {
  return invoke("desktop_backup_recover");
}

export function importDesktopLegacyCopy(): Promise<DesktopLegacyImport> {
  return invoke("desktop_import_legacy_copy");
}

export { readCommittedHistory as readTelemetryHistory } from "./monitorClient";

export async function readWorkspaceDiagnostics(): Promise<WorkspaceDiagnostics> {
  const value = await invoke<unknown>("desktop_workspace_diagnostics");
  if (!object(value)) throw new Error("Invalid workspace diagnostics");
  const { profile, egress, schema_version, database_bytes, workspace_limit_bytes, retention_days,
    last_committed_interval_at_ms, latest_session_status } = value;
  if (profile !== "desktop-release" || egress !== "offline" || !unsigned(schema_version)
    || !unsigned(database_bytes) || !unsigned(workspace_limit_bytes) || !unsigned(retention_days)
    || retention_days < 1 || retention_days > 365
    || !(last_committed_interval_at_ms === null || (unsigned(last_committed_interval_at_ms)
      && Number.isFinite(new Date(last_committed_interval_at_ms).getTime())))
    || !(latest_session_status === null || (typeof latest_session_status === "string"
      && ["active", "paused", "revoked", "unavailable", "quit", "interrupted"].includes(latest_session_status)))) {
    throw new Error("Invalid workspace diagnostics");
  }
  return { profile, egress, schema_version, database_bytes, workspace_limit_bytes, retention_days,
    last_committed_interval_at_ms, latest_session_status };
}

export function exportWorkspaceDiagnostics(): Promise<DesktopReportExport> {
  return invoke("desktop_export_diagnostics");
}

type IntelStatusWire = {
  status: OfflineIntelPackStatus["status"];
  pack_id: string | null;
  revision: string | null;
  signing_key_id: string | null;
  created_at: string | null;
  expires_at: string | null;
  advisory_count: number | null;
  rollback_available: boolean;
  trust_configured: boolean;
};

export async function readOfflineIntelStatus(): Promise<OfflineIntelPackStatus> {
  const result = await invoke<IntelStatusWire>("desktop_intel_status");
  const { status, trust_configured, pack_id, revision, signing_key_id, created_at, expires_at, advisory_count } = result;
  if (status === "missing") return { status, trust_configured };
  if (status === "unavailable") return { status, trust_configured, can_rollback: result.rollback_available };
  if (!pack_id || !revision || !signing_key_id || !created_at || !expires_at || advisory_count === null) {
    return { status: "unavailable", trust_configured };
  }
  return {
    status, trust_configured, can_rollback: result.rollback_available,
    pack: { pack_id, revision, key_id: signing_key_id, created_at, expires_at, advisory_count },
  };
}

export const importOfflineIntel: OfflineIntelPanelProps["importPack"] = () => invoke("desktop_intel_import");
export const rollbackOfflineIntel: OfflineIntelPanelProps["rollbackPack"] = () => invoke("desktop_intel_rollback");
export const readOfflineIntelMatches: OfflineIntelPanelProps["readMatches"] = ({ product_id }) =>
  invoke("desktop_intel_catalog", { product: product_id });

export function readEvidenceGraph(): Promise<EvidenceGraphSnapshot> {
  return invoke("desktop_evidence_graph");
}

export function readAssetDetail(generation: number, assetId: string, snapshotId: string): Promise<AssetDetail> {
  return invoke("desktop_asset_detail", { generation, assetId, snapshotId });
}

export const previewCounterfactual: CounterfactualPanelProps["preview"] = (request) =>
  invoke("desktop_counterfactual_preview", { request });
export const cancelCounterfactual: CounterfactualPanelProps["cancel"] = () => invoke("desktop_counterfactual_cancel");
