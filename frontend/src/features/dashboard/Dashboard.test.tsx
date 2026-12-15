/**
 * [INPUT]: depends on @testing-library/react, vitest, Dashboard component, react-query, react-router-dom
 * [OUTPUT]: test suite verifying Executive Dashboard metrics, DEFCON banner, attack canvas, and MITRE matrix
 * [POS]: unit test for Executive SOC Dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach, beforeAll } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Dashboard } from "./Dashboard";
import { api } from "../../api/client";

beforeAll(() => {
  class MockIntersectionObserver {
    observe = vi.fn();
    unobserve = vi.fn();
    disconnect = vi.fn();
  }
  window.IntersectionObserver = MockIntersectionObserver as any;
});

vi.mock("../../api/client", () => ({
  api: {
    dashboard: vi.fn(),
    networkThreats: vi.fn(),
    mitreKillchain: vi.fn(),
    simulateIntrusion: vi.fn(),
    clearIntrusion: vi.fn(),
    recompute: vi.fn(),
  },
}));

const mockDashboardData = {
  total_exposure_usd: 1250000,
  open_findings: 14,
  critical_assets: 3,
  top_path_risk: 9.4,
  top_paths: [
    {
      id: "path-1",
      entry_label: "0.0.0.0/0 Global Ingress",
      target_asset_id: "target-db-01",
      target_hostname: "prod-customer-db-01",
      hop_count: 5,
      path_risk: 9.4,
      likelihood: 0.88,
      impact_usd: 1250000,
      narrative: "Reachable multi-hop adversary attack route to customer vault",
    },
  ],
  zone_summary: [
    { name: "DMZ Zone", kind: "dmz", asset_count: 4, worst_risk: 8.8 },
    { name: "Production VPC", kind: "vpc", asset_count: 8, worst_risk: 9.4 },
  ],
  severity_breakdown: {
    critical: 4,
    high: 5,
    medium: 3,
    low: 2,
  },
};

function renderDashboard() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/app"]}>
        <Dashboard />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Executive Dashboard", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (api.dashboard as any).mockResolvedValue(mockDashboardData);
    (api.networkThreats as any).mockResolvedValue([]);
    (api.mitreKillchain as any).mockResolvedValue([]);
  });

  it("renders tactical DEFCON banner and action dock buttons", async () => {
    renderDashboard();

    expect(await screen.findByText(/DEFCON 2 · Active Threat Vector Detected/i)).toBeInTheDocument();
    expect(screen.getByText("Simulate Intrusion")).toBeInTheDocument();
    expect(screen.getByText("Recompute")).toBeInTheDocument();
    expect(screen.getByText("AI Forecast")).toBeInTheDocument();
    expect(screen.getByText("Attack Map")).toBeInTheDocument();
  });

  it("renders 4 executive KPI cards", async () => {
    renderDashboard();

    expect(await screen.findByText("Global Exposure Index")).toBeInTheDocument();
    expect(screen.getByText("Financial Blast Radius")).toBeInTheDocument();
    expect(screen.getByText("Breach Trajectories")).toBeInTheDocument();
    expect(screen.getByText("Open Vulnerabilities")).toBeInTheDocument();
  });

  it("renders the interactive attack trajectory canvas and MITRE heatmap", async () => {
    renderDashboard();

    expect(await screen.findByText("Interactive Attack Vector Topology & Lateral Movement Path")).toBeInTheDocument();
    expect(screen.getByText("Live SOC Telemetry Stream")).toBeInTheDocument();
    expect(screen.getByText("MITRE ATT&CK Tactical Matrix")).toBeInTheDocument();
  });

  it("renders ranked adversary trajectories table", async () => {
    renderDashboard();

    expect(await screen.findByText("Ranked Adversary Attack Trajectories")).toBeInTheDocument();
    expect(screen.getByText("prod-customer-db-01")).toBeInTheDocument();
  });
});
