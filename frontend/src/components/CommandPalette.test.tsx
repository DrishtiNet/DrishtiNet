/**
 * [INPUT]: depends on @testing-library/react, vitest, CommandPalette component
 * [OUTPUT]: test suite verifying CommandPalette rendering, keyboard shortcuts, and filtering
 * [POS]: unit test for global CommandPalette modal component
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { CommandPalette } from "./CommandPalette";

function renderWithProviders(ui: React.ReactElement) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("CommandPalette", () => {
  it("renders when open is true", () => {
    const onClose = vi.fn();
    renderWithProviders(<CommandPalette open={true} onClose={onClose} />);

    expect(
      screen.getByPlaceholderText("Type a command or search pages, CVEs, tactics...")
    ).toBeInTheDocument();
    expect(screen.getByText("Executive Dashboard")).toBeInTheDocument();
    expect(screen.getByText("Attack Topology Map")).toBeInTheDocument();
  });

  it("does not render content when open is false", () => {
    const onClose = vi.fn();
    renderWithProviders(<CommandPalette open={false} onClose={onClose} />);

    expect(
      screen.queryByPlaceholderText("Type a command or search pages, CVEs, tactics...")
    ).not.toBeInTheDocument();
  });

  it("filters items based on user search query", () => {
    const onClose = vi.fn();
    renderWithProviders(<CommandPalette open={true} onClose={onClose} />);

    const input = screen.getByPlaceholderText(
      "Type a command or search pages, CVEs, tactics..."
    );
    fireEvent.change(input, { target: { value: "Recompute" } });

    expect(screen.getByText("Recompute Neural World Model")).toBeInTheDocument();
    expect(screen.queryByText("Asset Inventory")).not.toBeInTheDocument();
  });

  it("filters items by category chip", () => {
    const onClose = vi.fn();
    renderWithProviders(<CommandPalette open={true} onClose={onClose} />);

    const actionsTab = screen.getByRole("button", { name: "Actions" });
    fireEvent.click(actionsTab);

    expect(screen.getByText("Recompute Neural World Model")).toBeInTheDocument();
    expect(screen.queryByText("Executive Dashboard")).not.toBeInTheDocument();
  });
});
