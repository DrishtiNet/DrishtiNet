/**
 * [INPUT]: depends on react, react-router-dom, framer-motion, lucide-react, @tanstack/react-query, api client, auth context, toast store, CommandPalette, NotificationsMenu
 * [OUTPUT]: exports Shell application container, Shell navigation groups, and UserMenu
 * [POS]: top-level Mint-Pearl & Lighter SeaGreen SOC command console layout shell with viewport-pinned sidebar, 3-zone frosted header, and command palette
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// Drishti Mint-Pearl & Lighter SeaGreen SOC Command Console Shell
import clsx from "clsx";
import {
  Activity,
  BrainCircuit,
  Clock,
  Command,
  LayoutDashboard,
  LinkIcon,
  LogOut,
  Menu,
  Network,
  Radio,
  RefreshCw,
  Route,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Wrench,
  X,
} from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { api } from "../api/client";
import { useAuth } from "../auth";
import { useToast } from "../store/graphStore";
import { Button } from "./Button";
import { CommandPalette } from "./CommandPalette";
import { NotificationsMenu, type ThreatNotification } from "./NotificationsMenu";

export interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  end?: boolean;
  badge?: string;
  badgeColor?: string;
}

export interface NavGroup {
  label: string;
  shortLabel?: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Command & Control",
    shortLabel: "Command",
    items: [
      { to: "/app", label: "Executive Dashboard", icon: LayoutDashboard, end: true },
      { to: "/app/graph", label: "Attack Topology Map", icon: Network },
      {
        to: "/app/live",
        label: "Live Telemetry Watch",
        icon: Radio,
        badge: "LIVE",
        badgeColor: "border border-[#fecdd3] bg-[#fff1f2] text-[#be123c]",
      },
    ],
  },
  {
    label: "Predictive AI Defense",
    shortLabel: "Predictive AI",
    items: [
      {
        to: "/app/forecast",
        label: "Trajectory Forecast",
        icon: BrainCircuit,
        badge: "AI",
        badgeColor: "border border-[#a5e3cb] bg-[#e4f8f0] text-[#187a5b]",
      },
      { to: "/app/paths", label: "Ranked Attack Paths", icon: Route },
    ],
  },
  {
    label: "Exposure & Surface",
    shortLabel: "Exposure",
    items: [
      { to: "/app/findings", label: "Vulnerabilities & CVEs", icon: ShieldAlert },
      { to: "/app/assets", label: "Asset Inventory", icon: Server },
      { to: "/app/url-analyzer", label: "URL Trust & Intel", icon: LinkIcon },
    ],
  },
  {
    label: "Governance & Operations",
    shortLabel: "Governance",
    items: [
      { to: "/app/report", label: "Intelligence Report", icon: ScrollText },
      { to: "/app/settings", label: "Workspace Settings", icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];

export function Shell({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const toast = useToast();
  const location = useLocation();
  const navigate = useNavigate();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [manualDefconOverride, setManualDefconOverride] = useState<boolean | null>(null);
  const [notifications, setNotifications] = useState<ThreatNotification[]>([]);

  const dashboardQuery = useQuery({
    queryKey: ["dashboard"],
    queryFn: api.dashboard,
    staleTime: 15_000,
  });

  const statsQuery = useQuery({
    queryKey: ["stats"],
    queryFn: api.stats,
    staleTime: 15_000,
  });

  const recompute = useMutation({
    mutationFn: () => api.recompute(),
    onSuccess: () => {
      qc.invalidateQueries();
      toast.show("Neural World Model recomputed", "success");
    },
    onError: () => toast.show("Recompute failed. Please retry.", "error"),
  });

  const detectedThreats = (dashboardQuery.data?.open_findings ?? 0) > 0;
  const isThreatActive = manualDefconOverride !== null ? manualDefconOverride : detectedThreats;

  const handleToggleDefcon = () => {
    const next = !isThreatActive;
    setManualDefconOverride(next);
    toast.show(
      next ? "DEFCON 2 · Elevated Alert Active" : "DEFCON 5 · Defense Nominal Restored",
      next ? "info" : "success"
    );
  };

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setMobileOpen(false);
        setCommandPaletteOpen((prev) => !prev);
      } else if (e.key === "Escape" && mobileOpen && !commandPaletteOpen) {
        setMobileOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [mobileOpen, commandPaletteOpen]);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const currentNav = ALL_NAV_ITEMS.find((item) =>
    item.end ? location.pathname === item.to : location.pathname.startsWith(item.to)
  );

  return (
    <MotionConfig reducedMotion="user">
      <div className="flex min-h-screen flex-col overflow-x-clip bg-canvas text-ink-primary selection:bg-accent-500/20 selection:text-ink-primary">
        {/* Top Frosted Mint-Pearl Header (3 Non-Colliding Zones) */}
        <header className="sticky top-0 z-30 flex h-16 shrink-0 items-center justify-between gap-2 border-b border-hairline bg-surface-1/90 px-3 backdrop-blur-md sm:px-5">
          {/* Zone 1: Brand & Active Route */}
          <div className="flex shrink-0 items-center gap-2.5 whitespace-nowrap sm:gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen((o) => !o)}
              aria-label={mobileOpen ? "Close menu" : "Open menu"}
              aria-expanded={mobileOpen}
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-hairline bg-surface-1 text-ink-primary shadow-card transition-[transform,background-color,border-color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-edge-strong hover:bg-surface-2 motion-safe:active:scale-[0.97] lg:hidden"
            >
              {mobileOpen ? (
                <X className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Menu className="h-5 w-5" aria-hidden="true" />
              )}
            </button>

            <NavLink
              to="/app"
              className="group flex shrink-0 items-center gap-2.5 whitespace-nowrap transition-transform duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.98]"
            >
              <div className="hidden min-[420px]:flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-accent-border bg-accent-wash text-accent-400 shadow-card transition-[border-color,background-color] duration-[160ms] [transition-timing-function:var(--ease-out)] group-hover:border-accent-500">
                <Activity className="h-[17px] w-[17px] stroke-[2.2]" aria-hidden="true" />
              </div>
              <span className="font-display text-[15px] font-bold tracking-tight text-ink-primary sm:text-[17px]">
                Drishti
              </span>
              <span className="hidden shrink-0 rounded-md border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-ink-secondary sm:inline-flex">
                SOC v1.0
              </span>
            </NavLink>

            {currentNav && (
              <>
                <span className="hidden h-4 w-px shrink-0 bg-hairline md:block" aria-hidden="true" />
                <span className="hidden max-w-[190px] truncate whitespace-nowrap text-body-sm font-semibold text-ink-primary md:flex lg:max-w-none">
                  {currentNav.label}
                </span>
              </>
            )}
          </div>

          {/* Zone 2: Recessed Soft-Neumorphic Command Search Bar */}
          <div className="hidden min-w-0 max-w-md flex-1 justify-center px-3 md:flex">
            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              className="group flex h-9 w-full max-w-[320px] items-center gap-2.5 rounded-lg border border-hairline bg-bg-inset px-3 text-small text-ink-secondary shadow-inset transition-[transform,background-color,border-color,box-shadow] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-edge-strong hover:bg-surface-1 hover:text-ink-primary hover:shadow-card motion-safe:active:scale-[0.98]"
            >
              <Search className="h-3.5 w-3.5 shrink-0 text-ink-muted transition-colors group-hover:text-ink-primary" aria-hidden="true" />
              <span className="truncate text-ink-secondary group-hover:text-ink-primary">
                Search CVEs, paths, actions...
              </span>
              <kbd className="ml-auto inline-flex shrink-0 items-center gap-0.5 rounded border border-hairline bg-surface-1 px-1.5 py-0.5 font-mono text-[10px] font-medium text-ink-secondary shadow-[0_1px_2px_rgba(15,45,38,0.06)]">
                <Command className="h-2.5 w-2.5" aria-hidden="true" />K
              </kbd>
            </button>
          </div>

          {/* Zone 3: Clock, Telemetry, DEFCON, Notifications, Recompute & Account */}
          <div className="flex shrink-0 items-center gap-1.5 whitespace-nowrap sm:gap-2">
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false);
                setCommandPaletteOpen(true);
              }}
              aria-label="Search commands and CVEs"
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-hairline bg-surface-1 text-ink-secondary shadow-card transition-[transform,background-color,border-color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-edge-strong hover:bg-surface-2 hover:text-ink-primary motion-safe:active:scale-[0.97] md:hidden"
            >
              <Search className="h-4 w-4" aria-hidden="true" />
            </button>

            <LiveSocClock />

            {statsQuery.data?.recompute_ms != null && (
              <div className="hidden shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border border-hairline bg-bg-inset px-2.5 py-1.5 font-mono text-[11px] tabular-nums shadow-inset xl:flex">
                <span className="font-semibold text-[#156d49]">
                  {statsQuery.data.recompute_ms}ms
                </span>
              </div>
            )}

            <button
              type="button"
              onClick={handleToggleDefcon}
              title="Click to toggle DEFCON alert state"
              aria-label={isThreatActive ? "DEFCON 2 Active, click to toggle" : "DEFCON 5 Nominal, click to toggle"}
              className={clsx(
                "flex min-h-[44px] shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-1.5 font-mono text-[10px] font-semibold uppercase tracking-wide shadow-card transition-[transform,background-color,border-color] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.97] sm:text-[11px] lg:min-h-[36px]",
                isThreatActive
                  ? "border-[#fecdd3] bg-[#fff1f2] text-[#be123c] hover:bg-[#ffe4e6]"
                  : "border-[#a5e3cb] bg-[#e4f8f0] text-[#156d49] hover:bg-[#d1fae5]"
              )}
            >
              <span
                className={clsx(
                  "h-2 w-2 shrink-0 rounded-full",
                  isThreatActive ? "bg-[#be123c]" : "bg-[#156d49]"
                )}
                aria-hidden="true"
              />
              <span className="hidden sm:inline">
                {isThreatActive ? "DEFCON 2 · ACTIVE" : "DEFCON 5 · NOMINAL"}
              </span>
              <span className="sm:hidden">{isThreatActive ? "DEFCON 2" : "DEFCON 5"}</span>
            </button>

            <NotificationsMenu
              notifications={notifications}
              onDismiss={(id) => setNotifications((n) => n.filter((item) => item.id !== id))}
              onMarkAllRead={() => setNotifications((n) => n.map((item) => ({ ...item, read: true })))}
              onNavigate={(link) => navigate(link)}
            />

            <Button
              variant="ghost"
              size="sm"
              loading={recompute.isPending}
              onClick={() => recompute.mutate()}
              aria-label="Recompute world model"
              className="hidden shrink-0 whitespace-nowrap md:inline-flex md:min-h-[44px] lg:min-h-[36px]"
            >
              <RefreshCw
                className={clsx(
                  "h-3.5 w-3.5 text-ink-secondary",
                  recompute.isPending && "animate-spin motion-reduce:animate-none"
                )}
                aria-hidden="true"
              />
              <span className="hidden 2xl:inline">Recompute</span>
            </Button>

            <UserMenu />
          </div>
        </header>

        {/* Mobile Drawer Sheet */}
        <AnimatePresence>
          {mobileOpen && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto", transition: { duration: 0.2, ease: EASE_OUT } }}
              exit={{ opacity: 0, height: 0, transition: { duration: 0.14, ease: EASE_OUT } }}
              className="relative z-20 overflow-hidden border-b border-hairline bg-surface-1 px-4 py-4 shadow-card lg:hidden"
            >
              <div className="mb-4 flex items-center justify-between border-b border-hairline pb-3">
                <div className="flex items-center gap-2 font-mono text-xs text-ink-muted">
                  <Clock className="h-3.5 w-3.5 text-ink-secondary" aria-hidden="true" />
                  <span>Live SOC Clock</span>
                </div>
                <button
                  type="button"
                  onClick={handleToggleDefcon}
                  className={clsx(
                    "min-h-[44px] rounded-lg border px-3 py-1.5 font-mono text-[11px] font-semibold shadow-card transition-[transform,background-color] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.97]",
                    isThreatActive
                      ? "border-[#fecdd3] bg-[#fff1f2] text-[#be123c]"
                      : "border-[#a5e3cb] bg-[#e4f8f0] text-[#156d49]"
                  )}
                >
                  {isThreatActive ? "DEFCON 2 ACTIVE" : "DEFCON 5 NOMINAL"}
                </button>
              </div>

              <nav aria-label="Mobile navigation" className="space-y-3">
                {NAV_GROUPS.map((group) => (
                  <div key={group.label} className="space-y-1">
                    <div className="px-2 text-[11px] font-medium text-ink-muted">
                      <span className="sr-only">{group.label}</span>
                      <span aria-hidden="true">{group.shortLabel ?? group.label}</span>
                    </div>
                    <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                      {group.items.map((item) => {
                        const NavIcon = item.icon;
                        return (
                          <NavLink
                            key={item.to}
                            to={item.to}
                            end={item.end}
                            onClick={() => setMobileOpen(false)}
                            className={({ isActive }) =>
                              clsx(
                                "group flex min-h-[44px] items-center justify-between rounded-xl border px-2.5 py-2 text-small transition-[transform,background-color,border-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.98]",
                                isActive
                                  ? "border-[#a5e3cb] bg-gradient-to-r from-[#e4f8f0] to-[#f4fbf8] font-semibold text-[#092b21] shadow-card"
                                  : "border-transparent font-medium text-ink-secondary hover:bg-surface-2 hover:text-ink-primary"
                              )
                            }
                          >
                            {({ isActive }) => (
                              <>
                                <div className="flex min-w-0 items-center gap-2.5">
                                  <span
                                    aria-hidden="true"
                                    className={clsx(
                                      "flex h-7 w-7 shrink-0 items-center justify-center rounded-lg transition-colors duration-[160ms]",
                                      isActive
                                        ? "bg-[#45b592] text-[#06281e] shadow-[inset_0_1px_0_rgba(255,255,255,0.45)]"
                                        : "bg-bg-inset/75 text-ink-muted group-hover:bg-accent-wash group-hover:text-accent-400"
                                    )}
                                  >
                                    <NavIcon className="h-3.5 w-3.5" />
                                  </span>
                                  <span className="truncate">{item.label}</span>
                                </div>
                                {item.badge && (
                                  <span
                                    className={clsx(
                                      "whitespace-nowrap shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                                      item.badgeColor || "border border-hairline bg-surface-1 text-ink-secondary"
                                    )}
                                  >
                                    {item.badge}
                                  </span>
                                )}
                              </>
                            )}
                          </NavLink>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </nav>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Main Workspace Frame */}
        <div className="flex min-w-0 flex-1">
          {/* Desktop Viewport-Pinned Categorized Sidebar */}
          <aside className="sticky top-16 hidden h-[calc(100vh-4rem)] shrink-0 flex-col border-r border-hairline bg-surface-1/90 py-3 backdrop-blur-md lg:flex lg:w-64">
            {/* Compact Top Workspace Identity Card */}
            <div className="mx-3 mb-2 shrink-0 rounded-xl border border-hairline/80 bg-bg-inset/85 px-3 py-2 shadow-inset">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={clsx(
                      "h-2 w-2 shrink-0 rounded-full",
                      isThreatActive ? "bg-[#be123c]" : "bg-[#156d49]"
                    )}
                    aria-hidden="true"
                  />
                  {user?.org_name && (
                    <span className="truncate text-[12px] font-semibold text-ink-primary">
                      {user.org_name}
                    </span>
                  )}
                </div>
                {statsQuery.data?.nodes != null && (
                  <span className="shrink-0 font-mono text-[10px] font-medium text-ink-muted tabular-nums">
                    {statsQuery.data.nodes} nodes
                  </span>
                )}
              </div>
            </div>

            {/* Scrollable Nav Only */}
            <nav aria-label="Primary navigation" className="scrollbar-thin flex flex-1 flex-col gap-3 overflow-y-auto px-3">
              {NAV_GROUPS.map((group) => (
                <div key={group.label} className="space-y-1">
                  <div className="px-2.5 text-[11px] font-medium text-ink-muted">
                    <span className="sr-only">{group.label}</span>
                    <span aria-hidden="true">{group.shortLabel ?? group.label}</span>
                  </div>
                  <div className="flex flex-col gap-0.5">
                    {group.items.map((item) => {
                      const NavIcon = item.icon;
                      return (
                        <NavLink
                          key={item.to}
                          to={item.to}
                          end={item.end}
                          className={({ isActive }) =>
                            clsx(
                              "group relative flex items-center justify-between rounded-xl border px-2.5 py-1.5 text-small transition-[transform,background-color,border-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.98]",
                              isActive
                                ? "border-[#a5e3cb] bg-gradient-to-r from-[#e4f8f0] to-[#f4fbf8] font-semibold text-[#092b21] shadow-card"
                                : "border-transparent font-medium text-ink-secondary hover:bg-surface-2 hover:text-ink-primary"
                            )
                          }
                          title={item.label}
                        >
                          {({ isActive }) => (
                            <>
                              <div className="flex min-w-0 items-center gap-2.5">
                                <span
                                  aria-hidden="true"
                                  className={clsx(
                                    "flex h-7 w-7 shrink-0 items-center justify-center rounded-lg transition-colors duration-[160ms]",
                                    isActive
                                      ? "bg-[#45b592] text-[#06281e] shadow-[inset_0_1px_0_rgba(255,255,255,0.45)]"
                                      : "bg-bg-inset/75 text-ink-muted group-hover:bg-accent-wash group-hover:text-accent-400"
                                  )}
                                >
                                  <NavIcon className="h-3.5 w-3.5" />
                                </span>
                                <span className="truncate">{item.label}</span>
                              </div>
                              {item.badge && (
                                <span
                                  className={clsx(
                                    "whitespace-nowrap shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                                    item.badgeColor || "border border-hairline bg-surface-1 text-ink-secondary"
                                  )}
                                >
                                  {item.badge}
                                </span>
                              )}
                            </>
                          )}
                        </NavLink>
                      );
                    })}
                  </div>
                </div>
              ))}
            </nav>

            {/* Compact Bottom Engine Posture Footer */}
            <div className="mx-3 mt-2 shrink-0 rounded-xl border border-hairline bg-surface-2 p-2.5 shadow-card">
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span className="font-semibold uppercase tracking-wider text-ink-muted">DEFENSE POSTURE</span>
                <span
                  className={clsx(
                    "flex items-center gap-1.5 font-semibold",
                    isThreatActive ? "text-[#be123c]" : "text-[#156d49]"
                  )}
                >
                  <span
                    className={clsx(
                      "h-1.5 w-1.5 rounded-full",
                      isThreatActive ? "bg-[#be123c]" : "bg-[#156d49]"
                    )}
                    aria-hidden="true"
                  />
                  {isThreatActive ? "DEFCON 2" : "ACTIVE"}
                </span>
              </div>

              <div className="mt-1.5 flex items-center justify-between font-mono text-micro font-medium text-ink-primary">
                <span className="flex items-center gap-1.5">
                  <BrainCircuit className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                  <span>Drishti Engine</span>
                </span>
                <button
                  type="button"
                  onClick={() => recompute.mutate()}
                  title="Recompute Neural Engine"
                  aria-label="Recompute Neural Engine"
                  className="rounded p-1.5 text-ink-muted transition-[transform,background-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-surface-1 hover:text-ink-primary motion-safe:active:scale-[0.97]"
                >
                  <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>

              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-bg-inset shadow-inset">
                <div
                  className={clsx(
                    "h-full rounded-full transition-[width] duration-300 [transition-timing-function:var(--ease-out)]",
                    isThreatActive ? "w-4/5 bg-[#be123c]" : "w-full bg-[#45b592]"
                  )}
                />
              </div>
            </div>
          </aside>

          {/* Content Viewport */}
          <main className="min-w-0 flex-1 overflow-x-clip bg-canvas">
            <AnimatePresence mode="wait">
              <motion.div
                key={location.pathname}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0, transition: { duration: 0.18, ease: EASE_OUT } }}
                exit={{ opacity: 0, y: -4, transition: { duration: 0.12, ease: EASE_OUT } }}
                className="h-full w-full"
              >
                {children}
              </motion.div>
            </AnimatePresence>
          </main>
        </div>

        {/* Global Command Palette Modal */}
        <CommandPalette
          open={commandPaletteOpen}
          onClose={() => setCommandPaletteOpen(false)}
          onToggleDefcon={handleToggleDefcon}
          isThreatActive={isThreatActive}
        />
      </div>
    </MotionConfig>
  );
}

function LiveSocClock() {
  const [clockStr, setClockStr] = useState<string>("");

  useEffect(() => {
    const update = () => {
      const now = new Date();
      const pad = (n: number) => n.toString().padStart(2, "0");
      setClockStr(`${pad(now.getUTCHours())}:${pad(now.getUTCMinutes())}:${pad(now.getUTCSeconds())} UTC`);
    };
    update();
    const interval = setInterval(update, 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="hidden shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-hairline bg-bg-inset px-2.5 py-1.5 font-mono text-[11px] tabular-nums shadow-inset xl:flex">
      <Clock className="h-3.5 w-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
      <span className="font-semibold text-ink-primary">{clockStr || "00:00:00 UTC"}</span>
    </div>
  );
}

function UserMenu() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onClick);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onClick);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const initial = (user?.name || user?.email || "A").charAt(0).toUpperCase();

  const signOut = () => {
    setOpen(false);
    logout();
    navigate("/");
  };

  return (
    <div className="relative shrink-0" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-label="Account menu"
        aria-expanded={open}
        className="relative flex h-11 w-11 items-center justify-center rounded-full border border-hairline bg-surface-1 font-display text-small font-semibold text-ink-primary shadow-card transition-[transform,background-color,border-color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-accent-border hover:bg-surface-2 motion-safe:active:scale-[0.97] lg:h-9 lg:w-9"
      >
        {initial}
        <span className="absolute bottom-0 right-0 h-2 w-2 rounded-full border border-surface-1 bg-[#156d49]" aria-hidden="true" />
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 4 }}
            animate={{ opacity: 1, scale: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
            exit={{ opacity: 0, scale: 0.95, y: 4, transition: { duration: 0.14, ease: EASE_OUT } }}
            className="origin-top-right absolute right-0 top-full z-50 mt-2 w-64 max-w-[calc(100vw-1.5rem)] rounded-xl border border-hairline bg-surface-1 p-2 text-ink-primary shadow-pop"
          >
            <div className="border-b border-hairline px-3 py-2.5">
              {user?.name && (
                <div className="truncate text-sm font-semibold text-ink-primary">{user.name}</div>
              )}
              {user?.email && (
                <div className="truncate font-mono text-micro text-ink-muted">{user.email}</div>
              )}
              <div className="mt-2 flex items-center justify-between gap-2">
                {user?.role && (
                  <span className="rounded border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-ink-secondary">
                    {user.role}
                  </span>
                )}
                <span className="flex items-center gap-1 font-mono text-[10px] font-semibold text-[#156d49]">
                  <span className="h-1.5 w-1.5 rounded-full bg-[#156d49]" aria-hidden="true" />
                  AUTHENTICATED
                </span>
              </div>
            </div>

            <div className="py-1">
              <NavLink
                to="/app/settings"
                onClick={() => setOpen(false)}
                className="flex min-h-[44px] items-center gap-2.5 rounded-lg px-3 py-2 text-small text-ink-secondary transition-[transform,background-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-surface-2 hover:text-ink-primary motion-safe:active:scale-[0.97] lg:min-h-0"
              >
                <Settings className="h-4 w-4 text-ink-muted" aria-hidden="true" /> Workspace Settings
              </NavLink>
              <NavLink
                to="/app/report"
                onClick={() => setOpen(false)}
                className="flex min-h-[44px] items-center gap-2.5 rounded-lg px-3 py-2 text-small text-ink-secondary transition-[transform,background-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-surface-2 hover:text-ink-primary motion-safe:active:scale-[0.97] lg:min-h-0"
              >
                <ScrollText className="h-4 w-4 text-ink-muted" aria-hidden="true" /> Executive Briefings
              </NavLink>
            </div>

            <div className="border-t border-hairline pt-1">
              <button
                type="button"
                onClick={signOut}
                className="flex min-h-[44px] w-full items-center gap-2.5 rounded-lg px-3 py-2 text-small font-medium text-[#be123c] transition-[transform,background-color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-[#fff1f2] motion-safe:active:scale-[0.97] lg:min-h-0"
              >
                <LogOut className="h-4 w-4" aria-hidden="true" /> Sign out session
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
