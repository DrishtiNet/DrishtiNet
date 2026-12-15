/**
 * [INPUT]: Uses Tauri core IPC and the selection types from RecoveredWorkspacePanel.
 * [OUTPUT]: Exports readRecoverySelection and selectRecoveryWorkspace with typed responses.
 * [POS]: Defines the desktop renderer boundary for workspace selection on the next launch.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import type { RecoveredWorkspaceSelection, RecoveredWorkspaceSelectionResult } from "./RecoveredWorkspacePanel";

export function readRecoverySelection(): Promise<RecoveredWorkspaceSelection> {
  return invoke("recovery_workspace_status");
}

export function selectRecoveryWorkspace(recoveryId: string | null): Promise<RecoveredWorkspaceSelectionResult> {
  return invoke("recovery_select_workspace", { recoveryId });
}
