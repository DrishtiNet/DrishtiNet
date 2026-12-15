/**
 * [INPUT]: Uses Tauri core IPC and the generation supplied by the desktop workspace.
 * [OUTPUT]: Exports capture status, outcome, summary, and error types with fixed native calls.
 * [POS]: Keeps native file selection, progress, and cancellation at the desktop IPC boundary.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export type CapturePreviewStatus = {
  phase: "idle" | "choosing" | "reading";
  request_id: string | null;
  bytes_read: number;
  total_bytes: number | null;
};

export type CapturePreviewSummary = {
  source: "imported_pcap";
  format: "pcap" | "pcapng";
  packet_count: number;
  captured_bytes: number;
  original_bytes: number;
  truncated_packets: number;
  first_timestamp_ms: number | null;
  last_timestamp_ms: number | null;
  protocols: { name: string; packet_count: number }[];
};

export type CaptureFlowEndpoint = { address: string; port: number };

export type CaptureFlowMetadata = {
  flows_omitted: boolean;
  flows: {
    source: CaptureFlowEndpoint;
    destination: CaptureFlowEndpoint;
    protocol: "TCP" | "UDP";
    packet_count: number;
    captured_bytes: number;
    first_timestamp_ms: number;
    last_timestamp_ms: number;
  }[];
};

export type CapturePreviewOutcome =
  | { outcome: "cancelled" }
  | { outcome: "flow_csv"; summary: FlowCsvSummary }
  | { outcome: "completed"; summary: CapturePreviewSummary; preview_id?: string; flow_metadata?: CaptureFlowMetadata };

export type FlowCsvSummary = {
  format: "flow_csv";
  row_count: number;
  protocols: { name: string; flow_count: number }[];
};

const errorMessages = {
  preview_expired: "This preview expired. Open the capture again to save its summary.",
  history_unavailable: "Capture history is unavailable in this workspace.",
  busy: "Another native file action is active. Try again after it finishes.",
  engine_unavailable: "The local engine is unavailable. Try again when the workspace is ready.",
  stale_generation: "The workspace changed during the preview. Choose the capture again.",
  request_id_unavailable: "The capture preview could not be started.",
  picker_failed: "The file picker could not be opened.",
  invalid_file: "Choose a regular local capture file.",
  read_failed: "The selected capture could not be read.",
  file_changed: "The capture changed while it was being read. Choose a complete copy.",
  file_too_large: "The selected capture exceeds the preview size limit.",
  too_many_interfaces: "A PCAPNG section contains more than 256 interfaces.",
  too_many_packets: "The selected capture exceeds the preview packet limit.",
  invalid_pcap: "The selected file is damaged or has invalid capture records.",
  invalid_flow_csv: "Choose a valid flow CSV with source, destination and flow measurement columns. Preview supports up to 5,120 rows.",
  csv_preview_unavailable: "The flow CSV preview could not be completed. Try choosing the file again.",
  csv_workspace_full: "There is insufficient workspace storage to preview this CSV.",
  truncated_capture: "The capture file ends before its recorded data is complete.",
  unsupported_format: "This capture format or packet block type is unsupported. Choose a classic PCAP or PCAPNG with Enhanced Packet Blocks.",
  unsupported_version: "This capture version is unsupported. Choose PCAP 2.4 or PCAPNG 1.0 or 1.2.",
  unsupported_link_type: "This PCAP link type is unsupported. Choose a capture recorded with Ethernet headers.",
} as const;

export type CapturePreviewErrorCode = keyof typeof errorMessages;

function isPreviewErrorCode(code: unknown): code is CapturePreviewErrorCode {
  return typeof code === "string" && Object.prototype.hasOwnProperty.call(errorMessages, code);
}

export function capturePreviewErrorMessage(error: unknown): string {
  const code = error instanceof Error ? error.message
    : typeof error === "object" && error !== null && "code" in error ? error.code
    : error;
  return isPreviewErrorCode(code) ? errorMessages[code] : "The capture preview could not be completed.";
}

export function readCapturePreviewStatus(): Promise<CapturePreviewStatus> {
  return invoke("desktop_capture_preview_status");
}

export async function previewCapture(generation: number): Promise<CapturePreviewOutcome> {
  const result = await invoke<CapturePreviewOutcome>("desktop_capture_preview", { generation });
  if (result.outcome === "flow_csv" && result.summary.format === "flow_csv") return result;
  if (result.outcome === "completed" && result.summary.format !== "pcap" && result.summary.format !== "pcapng") {
    throw new Error("unsupported_format");
  }
  if (result.outcome === "cancelled" || (result.outcome === "completed" && result.summary.source === "imported_pcap")) {
    return result;
  }
  throw new Error("Unexpected capture preview outcome");
}

export function cancelCapturePreview(requestId: string): Promise<void> {
  return invoke("desktop_capture_preview_cancel", { requestId });
}

export type CaptureHistoryRecord = Omit<CapturePreviewSummary, "source"> & {
  record_id: string;
  imported_at_ms: number;
};

export type CaptureHistoryPage = {
  records: CaptureHistoryRecord[];
  next_cursor: string | null;
};

export function saveCaptureSummary(generation: number, previewId: string): Promise<CaptureHistoryRecord> {
  return invoke("desktop_save_capture", { generation, previewId });
}

export function readCaptureHistory(generation: number, after: string | null): Promise<CaptureHistoryPage> {
  return invoke("desktop_capture_history", { generation, after });
}
