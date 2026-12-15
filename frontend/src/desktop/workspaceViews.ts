/**
 * [INPUT]: Uses Lucide icons and the renderer's build-time Windows tester flag.
 * [OUTPUT]: Defines workspace destinations, search terms and platform-specific navigation groups.
 * [POS]: Gives the sidebar and command palette the same allowlisted route inventory.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import {
  Activity, ArchiveRestore, ClipboardList, FileSearch, FolderOpen, GitFork, Inbox,
  Laptop, LayoutDashboard, MessageSquareText, Network, ScanLine, Server, Settings, Shield, SlidersHorizontal, Stethoscope,
} from "lucide-react";

export const isWindowsTester = import.meta.env.DRISHTI_WINDOWS_TESTER === "true";

export const workspaceViews = {
  overview: { id: "overview", label: "Overview", icon: LayoutDashboard, group: "Operations", keywords: "status activity workspace" },
  incidents: { id: "incidents", label: "Incidents", icon: Inbox, group: "Operations", keywords: "alerts investigation inbox review notifications" },
  devices: { id: "devices", label: "Devices", icon: Laptop, group: "Operations", keywords: "fleet peers enrollment pairing approval" },
  monitor: { id: "monitor", label: "Monitoring", icon: Activity, group: "Operations", keywords: "network interface counters flows history" },
  capture: { id: "capture", label: "Capture review", icon: FileSearch, group: "Operations", keywords: "pcap pcapng csv preview packets" },
  intelligence: { id: "intelligence", label: "DANIE Intelligence", icon: ScanLine, group: "Analysis", keywords: "model learning training calibration privacy projection forecast" },
  evidence: { id: "evidence", label: "Evidence", icon: GitFork, group: "Analysis", keywords: "digital twin reachability simulation copilot explanation" },
  copilot: { id: "copilot", label: "Security Copilot", icon: MessageSquareText, group: "Analysis", keywords: "local explanation citations recovery forecast advice" },
  graph: { id: "graph", label: "Graph", icon: Network, group: "Analysis", keywords: "topology nodes links" },
  inventory: { id: "inventory", label: "Inventory", icon: Server, group: "Analysis", keywords: "assets devices stored inventory" },
  intel: { id: "intel", label: "Offline intelligence", icon: Shield, group: "Analysis", keywords: "advisories signed pack vulnerabilities" },
  analysis: { id: "analysis", label: "Offline analysis", icon: ClipboardList, group: "Analysis", keywords: "url configuration inspection" },
  files: { id: "files", label: "Files and backups", icon: FolderOpen, group: "Workspace", keywords: "export report import forecast backup" },
  diagnostics: { id: "diagnostics", label: "Diagnostics", icon: Stethoscope, group: "Workspace", keywords: "runtime health storage retention" },
  recovery: { id: "recovery", label: "Recovery", icon: ArchiveRestore, group: "Workspace", keywords: "restore next launch workspace backup" },
  settings: { id: "settings", label: "Settings", icon: SlidersHorizontal, group: "Workspace", keywords: "appearance theme preferences about" },
  aiSettings: { id: "ai-settings", label: "AI settings", icon: Settings, group: "Workspace", keywords: "providers local ollama BYOK credentials copilot" },
} as const;

export type WorkspaceDestination = (typeof workspaceViews)[keyof typeof workspaceViews];

export const availableViews: readonly WorkspaceDestination[] = isWindowsTester
  ? [workspaceViews.inventory, workspaceViews.graph, workspaceViews.diagnostics]
  : Object.values(workspaceViews);

export const workspaceGroups = isWindowsTester
  ? [{ label: "", items: availableViews }]
  : Array.from(new Set(availableViews.map(({ group }) => group)), (label) => ({
    label, items: availableViews.filter(({ group }) => group === label),
  }));
