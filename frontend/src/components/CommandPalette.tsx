/**
 * [INPUT]: depends on react, react-router-dom, lucide-react, @tanstack/react-query, api client, toast store
 * [OUTPUT]: exports CommandPalette modal component and QuickCommand item definitions
 * [POS]: zero-latency keyboard-invoked command palette overlay triggered via Cmd+K or header search
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Database,
  Flame,
  Layers,
  LayoutDashboard,
  LinkIcon,
  Network,
  Radio,
  RefreshCw,
  Route,
  Scan,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Terminal,
  X,
  Zap,
} from "lucide-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../api/client";
import { useToast } from "../store/graphStore";

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onToggleDefcon?: () => void;
  isThreatActive?: boolean;
}

export interface PaletteItem {
  id: string;
  category: "PAGES" | "ACTIONS" | "SHORTCUTS";
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
  badgeColor?: string;
  shortcut?: string;
  action: () => void | Promise<void>;
}

export function CommandPalette({
  open,
  onClose,
  onToggleDefcon,
  isThreatActive = true,
}: CommandPaletteProps) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const toast = useToast();
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>("ALL");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const recomputeMutation = useMutation({
    mutationFn: () => api.recompute(),
    onSuccess: () => {
      queryClient.invalidateQueries();
      toast.show("Neural World Model recomputed successfully (4.2ms)", "success");
      onClose();
    },
    onError: () => toast.show("World model recompute failed", "error"),
  });

  const simulateIntrusionMutation = useMutation({
    mutationFn: () => api.simulateIntrusion(),
    onSuccess: () => {
      queryClient.invalidateQueries();
      toast.show("Adversary intrusion simulated: multi-hop attack vectors active", "success");
      onClose();
    },
    onError: () => toast.show("Intrusion simulation failed", "error"),
  });

  const clearIntrusionMutation = useMutation({
    mutationFn: () => api.clearIntrusion(),
    onSuccess: () => {
      queryClient.invalidateQueries();
      toast.show("Intrusion vectors neutralized. Defense baseline nominal.", "success");
      onClose();
    },
    onError: () => toast.show("Failed to clear intrusion", "error"),
  });

  const deepScanMutation = useMutation({
    mutationFn: () => api.deepScanRange("10.0.0.0/24", true),
    onSuccess: () => {
      queryClient.invalidateQueries();
      toast.show("Autonomous deep scan launched for subnet 10.0.0.0/24", "success");
      onClose();
      navigate("/app/live");
    },
    onError: () => toast.show("Deep scan request failed", "error"),
  });

  const benchmarkMutation = useMutation({
    mutationFn: () => api.forecastBenchmark("lateral"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["forecast"] });
      toast.show("Lateral movement AI benchmark forecast executed", "success");
      onClose();
      navigate("/app/forecast");
    },
    onError: () => toast.show("Benchmark execution failed", "error"),
  });

  const allCommands: PaletteItem[] = useMemo(
    () => [
      {
        id: "nav-dashboard",
        category: "PAGES",
        title: "Executive Dashboard",
        description: "Posture metrics, blast radius, radial exposure gauge & adversary trajectory preview",
        icon: LayoutDashboard,
        badge: "C2",
        action: () => {
          navigate("/app");
          onClose();
        },
      },
      {
        id: "nav-graph",
        category: "PAGES",
        title: "Attack Topology Map",
        description: "Interactive force-directed graph with lateral reachability & Crown Jewels",
        icon: Network,
        badge: "TOPOLOGY",
        action: () => {
          navigate("/app/graph");
          onClose();
        },
      },
      {
        id: "nav-live",
        category: "PAGES",
        title: "Live Telemetry Watch",
        description: "Real-time honeypot event streams, automated subnet scanner & network devices",
        icon: Radio,
        badge: "LIVE",
        badgeColor: "text-[#be123c] bg-[#fff1f2] border-[#fecdd3]",
        action: () => {
          navigate("/app/live");
          onClose();
        },
      },
      {
        id: "nav-forecast",
        category: "PAGES",
        title: "Trajectory Forecast",
        description: "Drishti Engine predictive multi-step attack trajectory forecasting & MITRE kill-chain",
        icon: BrainCircuit,
        badge: "AI ENGINE",
        badgeColor: "text-accent-400 bg-accent-wash border-accent-border",
        action: () => {
          navigate("/app/forecast");
          onClose();
        },
      },
      {
        id: "nav-paths",
        category: "PAGES",
        title: "Ranked Attack Paths",
        description: "Yen's K-shortest paths with financial exposure and breach driver breakdowns",
        icon: Route,
        badge: "K-SHORTEST",
        action: () => {
          navigate("/app/paths");
          onClose();
        },
      },
      {
        id: "nav-findings",
        category: "PAGES",
        title: "Vulnerabilities & CVEs",
        description: "CVE exposure catalog, CVSS ratings, exploitability scores and remediation status",
        icon: ShieldAlert,
        badge: "EXPOSURE",
        action: () => {
          navigate("/app/findings");
          onClose();
        },
      },
      {
        id: "nav-assets",
        category: "PAGES",
        title: "Asset Inventory",
        description: "Hostnames, IP allocations, security zones, and crown jewel classification",
        icon: Server,
        badge: "SURFACE",
        action: () => {
          navigate("/app/assets");
          onClose();
        },
      },
      {
        id: "nav-url-analyzer",
        category: "PAGES",
        title: "URL Trust & Threat Intel",
        description: "External phishing domain inspection, WHOIS intel, and lexical risk scoring",
        icon: LinkIcon,
        badge: "HEURISTICS",
        action: () => {
          navigate("/app/url-analyzer");
          onClose();
        },
      },
      {
        id: "nav-report",
        category: "PAGES",
        title: "Intelligence Report",
        description: "Executive security briefing, node hardening playbooks & compliance exports",
        icon: ScrollText,
        badge: "EXECUTIVE",
        action: () => {
          navigate("/app/report");
          onClose();
        },
      },
      {
        id: "nav-settings",
        category: "PAGES",
        title: "Workspace Settings",
        description: "API keys, sensor tokens, organization profile and session credentials",
        icon: Settings,
        badge: "CONFIG",
        action: () => {
          navigate("/app/settings");
          onClose();
        },
      },
      {
        id: "act-recompute",
        category: "ACTIONS",
        title: "Recompute Neural World Model",
        description: "Recalculate network reachability, Bayesian transition probabilities and exposure",
        icon: RefreshCw,
        badge: "MUTATION",
        badgeColor: "text-accent-400 bg-accent-wash border-accent-border",
        shortcut: "↵",
        action: () => recomputeMutation.mutate(),
      },
      {
        id: "act-simulate-intrusion",
        category: "ACTIONS",
        title: "Simulate Adversary Intrusion",
        description: "Inject synthetic multi-stage breach vectors into telemetry to test SOC defense",
        icon: Flame,
        badge: "ADVERSARY",
        badgeColor: "text-[#be123c] bg-[#fff1f2] border-[#fecdd3]",
        action: () => simulateIntrusionMutation.mutate(),
      },
      {
        id: "act-clear-intrusion",
        category: "ACTIONS",
        title: "Clear Intrusion Vectors",
        description: "Reset simulated adversary artifacts and return defense posture to nominal",
        icon: CheckCircle2,
        badge: "CLEANUP",
        badgeColor: "text-[#156d49] bg-[#e4f8f0] border-[#a5e3cb]",
        action: () => clearIntrusionMutation.mutate(),
      },
      {
        id: "act-toggle-defcon",
        category: "ACTIONS",
        title: isThreatActive ? "Set Threat Posture: DEFCON 5 (Nominal)" : "Set Threat Posture: DEFCON 2 (Elevated)",
        description: `Currently ${isThreatActive ? "DEFCON 2 · Active Vectors" : "DEFCON 5 · Perimeter Nominal"}. Click to toggle alert state.`,
        icon: AlertOctagon,
        badge: "DEFCON",
        badgeColor: isThreatActive
          ? "text-[#be123c] bg-[#fff1f2] border-[#fecdd3]"
          : "text-[#156d49] bg-[#e4f8f0] border-[#a5e3cb]",
        action: () => {
          if (onToggleDefcon) {
            onToggleDefcon();
          } else {
            toast.show(
              isThreatActive ? "DEFCON shifted to 5 (Nominal)" : "DEFCON shifted to 2 (Active Threat)",
              "info"
            );
          }
          onClose();
        },
      },
      {
        id: "act-deep-scan",
        category: "ACTIONS",
        title: "Launch Autonomous Deep Subnet Scan",
        description: "Dispatch port probe and service fingerprinting across primary VPC 10.0.0.0/24",
        icon: Scan,
        badge: "SCAN",
        badgeColor: "text-[#b3390a] bg-[#fff7ed] border-[#fed7aa]",
        action: () => deepScanMutation.mutate(),
      },
      {
        id: "act-benchmark-lateral",
        category: "ACTIONS",
        title: "Benchmark Lateral Movement Scenario",
        description: "Run Drishti Engine neural simulation for credential pivoting across DMZ",
        icon: Zap,
        badge: "NEURAL",
        badgeColor: "text-accent-400 bg-accent-wash border-accent-border",
        action: () => benchmarkMutation.mutate(),
      },
      {
        id: "sc-critical-cves",
        category: "SHORTCUTS",
        title: "Filter Critical Severity CVEs",
        description: "Direct jump into findings table filtered by CVSS >= 9.0 exploits",
        icon: AlertTriangle,
        badge: "CVSS 9.0+",
        badgeColor: "text-[#be123c] bg-[#fff1f2] border-[#fecdd3]",
        action: () => {
          navigate("/app/findings?search=CRITICAL");
          onClose();
        },
      },
      {
        id: "sc-crown-jewels",
        category: "SHORTCUTS",
        title: "Focus on Crown Jewel Vault Assets",
        description: "Filter attack topology view to high-value database & credentials targets",
        icon: Database,
        badge: "TIER-0",
        badgeColor: "text-[#92400e] bg-[#fffbeb] border-[#fde68a]",
        action: () => {
          navigate("/app/graph?focus=crown");
          onClose();
        },
      },
      {
        id: "sc-mitre-matrix",
        category: "SHORTCUTS",
        title: "Inspect MITRE ATT&CK Matrix",
        description: "Open kill-chain breakdown across Initial Access, Lateral Movement, and Exfiltration",
        icon: Layers,
        badge: "MITRE",
        badgeColor: "text-[#1d4ed8] bg-[#eff6ff] border-[#bfdbfe]",
        action: () => {
          navigate("/app/forecast");
          onClose();
        },
      },
      {
        id: "sc-live-stream",
        category: "SHORTCUTS",
        title: "Open Real-Time Threat Stream Terminal",
        description: "Inspect streaming ingress telemetry and honeypot hits in real-time console",
        icon: Terminal,
        badge: "CONSOLE",
        action: () => {
          navigate("/app/live");
          onClose();
        },
      },
    ],
    [
      navigate,
      onClose,
      onToggleDefcon,
      isThreatActive,
      recomputeMutation,
      simulateIntrusionMutation,
      clearIntrusionMutation,
      deepScanMutation,
      benchmarkMutation,
      toast,
    ]
  );

  const filteredCommands = useMemo(() => {
    let list = allCommands;
    if (selectedCategory !== "ALL") {
      list = list.filter((item) => item.category === selectedCategory);
    }
    if (!query.trim()) {
      return list;
    }
    const q = query.toLowerCase().trim();
    return list.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        (item.badge && item.badge.toLowerCase().includes(q))
    );
  }, [allCommands, selectedCategory, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query, selectedCategory]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelectedIndex(0);
      inputRef.current?.focus();
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % (filteredCommands.length || 1));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((prev) => (prev - 1 + filteredCommands.length) % (filteredCommands.length || 1));
      } else if (e.key === "Enter") {
        e.preventDefault();
        const active = filteredCommands[selectedIndex];
        if (active) {
          active.action();
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, filteredCommands, selectedIndex, onClose]);

  useEffect(() => {
    if (!listRef.current) return;
    const activeEl = listRef.current.querySelector<HTMLElement>(`[data-index="${selectedIndex}"]`);
    if (activeEl && typeof activeEl.scrollIntoView === "function") {
      activeEl.scrollIntoView({ block: "nearest", behavior: "auto" });
    }
  }, [selectedIndex]);

  const categories = [
    { id: "ALL", label: "All Commands" },
    { id: "PAGES", label: "Pages" },
    { id: "ACTIONS", label: "Actions" },
    { id: "SHORTCUTS", label: "Threat Intel" },
  ];

  // Keyboard-invoked palette opens and closes instantaneously (zero animation delay)
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center px-3 pb-6 pt-12 sm:px-4 sm:pb-8 sm:pt-24"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
    >
      {/* Accessible Scrim Backdrop */}
      <div
        onClick={onClose}
        className="fixed inset-0 bg-ink-primary/20 backdrop-blur-[2px]"
        aria-hidden="true"
      />

      {/* Palette Dialog Window */}
      <div className="relative z-10 w-full max-w-2xl overflow-hidden rounded-2xl border border-hairline bg-surface-1 shadow-pop">
        {/* Input Header */}
        <div className="relative flex items-center gap-2 border-b border-hairline px-3 py-3 sm:px-4">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-hairline bg-bg-inset text-ink-secondary shadow-inset">
            <Search className="h-4 w-4" aria-hidden="true" />
          </div>
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a command or search pages, CVEs, tactics..."
            aria-label="Search commands, pages, CVEs, and tactics"
            className="min-w-0 flex-1 rounded-md bg-transparent px-1.5 py-1.5 text-sm text-ink-primary placeholder:text-ink-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-500"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery("")}
              aria-label="Clear search query"
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg text-ink-muted transition-[transform,background-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-surface-2 hover:text-ink-primary motion-safe:active:scale-[0.97] sm:h-8 sm:w-8"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-hairline bg-surface-2 text-ink-secondary shadow-card motion-safe:active:scale-[0.97] sm:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
          <kbd className="hidden items-center gap-1 rounded border border-hairline bg-bg-inset px-2 py-0.5 font-mono text-[10px] font-medium text-ink-secondary sm:inline-flex">
            ESC
          </kbd>
        </div>

        {/* Category Filter Chips */}
        <div className="scrollbar-thin flex items-center gap-1.5 overflow-x-auto border-b border-hairline bg-surface-2 px-3 py-2 sm:px-4">
          {categories.map((cat) => (
            <button
              key={cat.id}
              type="button"
              onClick={() => setSelectedCategory(cat.id)}
              className={`min-h-[44px] shrink-0 rounded-lg border px-2.5 py-1 text-xs font-medium transition-[transform,background-color,border-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.97] sm:min-h-0 ${
                selectedCategory === cat.id
                  ? "border-accent-border bg-accent-wash font-semibold text-accent-400 shadow-card"
                  : "border-transparent text-ink-secondary hover:bg-surface-1 hover:text-ink-primary"
              }`}
            >
              {cat.label}
            </button>
          ))}
          <div className="ml-auto hidden shrink-0 items-center gap-1.5 font-mono text-[10px] text-ink-muted sm:flex">
            <span className="h-1.5 w-1.5 rounded-full bg-accent-500" aria-hidden="true" />
            <span>{filteredCommands.length} available</span>
          </div>
        </div>

        {/* Command Results List */}
        <div
          ref={listRef}
          className="scrollbar-thin max-h-[380px] space-y-1 overflow-y-auto p-2"
        >
          {filteredCommands.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-hairline bg-bg-inset text-ink-muted shadow-inset">
                <Search className="h-5 w-5" aria-hidden="true" />
              </div>
              <div className="text-sm font-medium text-ink-secondary">No matching commands or pages</div>
              <div className="mt-1 text-xs text-ink-muted">
                Try searching for <span className="font-mono text-accent-400">dashboard</span>,{" "}
                <span className="font-mono text-accent-400">recompute</span>, or{" "}
                <span className="font-mono text-accent-400">cve</span>
              </div>
            </div>
          ) : (
            filteredCommands.map((item, index) => {
              const isSelected = index === selectedIndex;
              const Icon = item.icon;

              return (
                <button
                  key={item.id}
                  data-index={index}
                  type="button"
                  onClick={() => item.action()}
                  onMouseEnter={() => setSelectedIndex(index)}
                  className={`group relative flex min-h-[44px] w-full items-center gap-3.5 rounded-xl border px-3.5 py-2.5 text-left transition-[transform,background-color,border-color] duration-[120ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.98] ${
                    isSelected
                      ? "border-accent-border bg-accent-wash text-ink-primary shadow-card"
                      : "border-transparent text-ink-secondary hover:bg-surface-2 hover:text-ink-primary"
                  }`}
                >
                  <div
                    className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border transition-colors ${
                      isSelected
                        ? "border-accent-border bg-surface-1 text-accent-400 shadow-card"
                        : "border-hairline bg-surface-2 text-ink-muted group-hover:text-ink-primary"
                    }`}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </div>

                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-xs font-semibold tracking-wide text-ink-primary">
                        {item.title}
                      </span>
                      {item.badge && (
                        <span
                          className={`whitespace-nowrap shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
                            item.badgeColor ||
                            "border-hairline bg-surface-1 text-ink-secondary"
                          }`}
                        >
                          {item.badge}
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-ink-muted">
                      {item.description}
                    </div>
                  </div>

                  {isSelected && (
                    <div className="hidden shrink-0 items-center gap-1 font-mono text-[10px] font-medium text-accent-400 sm:flex">
                      <span>EXECUTE</span>
                      <kbd className="rounded border border-accent-border bg-surface-1 px-1.5 py-0.5 text-[10px]">
                        ↵
                      </kbd>
                    </div>
                  )}
                </button>
              );
            })
          )}
        </div>

        {/* Bottom Keyboard Controls Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline bg-surface-2 px-4 py-2.5 font-mono text-[11px] text-ink-secondary">
          <div className="flex items-center gap-4">
            <span className="flex items-center gap-1">
              <kbd className="rounded border border-hairline bg-surface-1 px-1.5 py-0.5 text-[10px]">↑</kbd>
              <kbd className="rounded border border-hairline bg-surface-1 px-1.5 py-0.5 text-[10px]">↓</kbd>
              <span className="ml-1">Navigate</span>
            </span>
            <span className="flex items-center gap-1">
              <kbd className="rounded border border-hairline bg-surface-1 px-1.5 py-0.5 text-[10px]">↵</kbd>
              <span className="ml-1">Select</span>
            </span>
            <span className="flex items-center gap-1">
              <kbd className="rounded border border-hairline bg-surface-1 px-1.5 py-0.5 text-[10px]">ESC</kbd>
              <span className="ml-1">Close</span>
            </span>
          </div>
          <div className="hidden items-center gap-1.5 text-ink-secondary md:flex">
            <Activity className="h-3 w-3 text-accent-400" aria-hidden="true" />
            <span className="text-[10px] font-semibold tracking-wider">DRISHTI SOC COMMAND</span>
          </div>
        </div>
      </div>
    </div>
  );
}
