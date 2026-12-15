/**
 * [INPUT]: depends on ForecastPage, mocked forecast API methods, React Query, and Testing Library
 * [OUTPUT]: tests read-only preview state and explicit capture submission
 * [POS]: verifies the forecast page keeps sample and capture results separate
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { ForecastPage } from "./ForecastPage";
import type { ForecastResult } from "./types";

vi.mock("../../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../api/client")>();
  return {
    ...actual,
    api: {
      forecastBenchmark: vi.fn(),
      forecastUpload: vi.fn(),
    },
  };
});

vi.mock("./MitreKillchain", () => ({ MitreKillchain: () => null }));

const preview: ForecastResult = {
  job_id: null,
  status: "completed",
  risk_score: 0.2,
  threat_probability: null,
  prediction_confidence: 0.8,
  calibration_status: "uncalibrated",
  graph_coverage: "unavailable",
  risk_level: "LOW",
  predicted_tactic: "Normal Traffic",
  rollout_steps: [{
    step: 1,
    predicted_class: "NORMAL",
    probability: 0.8,
    prediction_confidence: 0.8,
    confidence_raw: 0.8,
    threat_score: 0.2,
    latent_vector: [],
    mitre: null,
  }],
  attribution: { method: "gradient_saliency", status: "unavailable", step: 1, features: [] },
  recommended_action: "NONE",
  affected_hosts: ["192.0.2.8"],
  unresolved_hosts: [],
  mitre_techniques: [],
  matched_assets: [],
  matched_paths: [],
  graph_exposure_usd: null,
  recalculated_exposure_usd: 0,
  remediation_action_id: null,
};

function renderForecast() {
  const client = new QueryClient();
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ForecastPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ForecastPage", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("shows a read-only normal sample with separate confidence and unavailable attribution", async () => {
    vi.mocked(api.forecastBenchmark).mockResolvedValue(preview);
    renderForecast();

    fireEvent.click(screen.getByRole("button", { name: /Benign Traffic/i }));

    expect(await screen.findByText("Read-only sample preview")).toBeInTheDocument();
    expect(api.forecastBenchmark).toHaveBeenCalledWith("normal");
    expect(api.forecastUpload).not.toHaveBeenCalled();
    expect(screen.getByText("Uncalibrated threat score 20/100")).toBeInTheDocument();
    expect(screen.getAllByText("80%")).toHaveLength(2);
    expect(screen.getByText("Feature attribution unavailable.")).toBeInTheDocument();
    expect(screen.queryByText("Workspace Graph Correlation")).not.toBeInTheDocument();
  });

  it("submits the selected capture once on Run Forecast and resets the result when the file changes", async () => {
    vi.mocked(api.forecastUpload).mockResolvedValue({
      ...preview,
      job_id: "test-job-id",
      unresolved_hosts: ["192.0.2.8"],
    });
    renderForecast();

    const input = screen.getByLabelText("Upload PCAP or flow telemetry file");
    const first = new File(["first"], "capture.csv", { type: "text/csv" });
    const second = new File(["second"], "capture.csv", { type: "text/csv" });
    fireEvent.change(input, { target: { files: [first] } });
    expect(api.forecastUpload).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Run Forecast" }));
    expect(await screen.findByText("Unresolved endpoints: 192.0.2.8")).toBeInTheDocument();
    expect(api.forecastUpload).toHaveBeenCalledTimes(1);
    expect(vi.mocked(api.forecastUpload).mock.calls[0][0]).toBe(first);

    fireEvent.change(input, { target: { files: [second] } });
    expect(screen.queryByText("Workspace Graph Correlation")).not.toBeInTheDocument();
    expect(api.forecastUpload).toHaveBeenCalledTimes(1);
  });
});
