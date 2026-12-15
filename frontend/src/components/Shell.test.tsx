/**
 * [INPUT]: depends on @testing-library/react, vitest, Shell component
 * [OUTPUT]: test suite verifying Shell header, sidebar categories, DEFCON badge, and brand elements
 * [POS]: unit test for Shell application container
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Shell } from "./Shell";

function renderShell(ui: React.ReactElement) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/app"]}>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Shell Component", () => {
  it("renders the Drishti product name", () => {
    renderShell(
      <Shell>
        <div>Content Viewport</div>
      </Shell>
    );

    expect(screen.getByText("Drishti")).toBeInTheDocument();
    expect(screen.getByText("SOC v1.0")).toBeInTheDocument();
  });

  it("renders all four enterprise navigation categories", () => {
    renderShell(
      <Shell>
        <div>Content Viewport</div>
      </Shell>
    );

    // Navigation groups in desktop sidebar
    expect(screen.getAllByText("Command & Control").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Predictive AI Defense").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Exposure & Surface").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Governance & Operations").length).toBeGreaterThan(0);

    // Nav items
    expect(screen.getAllByText("Executive Dashboard").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Attack Topology Map").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Live Telemetry Watch").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Trajectory Forecast").length).toBeGreaterThan(0);
  });

  it("renders live telemetry and Drishti Engine defense posture card", () => {
    renderShell(
      <Shell>
        <div>Content Viewport</div>
      </Shell>
    );

    expect(screen.getByText("DEFENSE POSTURE")).toBeInTheDocument();
    expect(screen.getByText("Drishti Engine")).toBeInTheDocument();
    expect(screen.getAllByText(/DEFCON/).length).toBeGreaterThan(0);
    expect(screen.getByText("Content Viewport")).toBeInTheDocument();
  });
});
