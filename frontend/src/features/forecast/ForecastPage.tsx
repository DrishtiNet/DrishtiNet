/**
 * [INPUT]: depends on the forecast API, React Query, and forecast results components including ForecastModelDetails
 * [OUTPUT]: exports ForecastPage for file forecasts and read-only sample previews
 * [POS]: presents model confidence, input sensitivity, and workspace graph evidence at /app/forecast
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useState, useRef } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  CloudUpload,
  ShieldCheck,
  Zap,
  Network,
  ArrowRight,
  Waves,
  Search,
  KeyRound,
  ArrowLeftRight,
  UploadCloud,
  FileCode2,
  BrainCircuit,
  Crosshair,
  Activity,
  Radio,
  X,
  RotateCcw,
  CheckCircle2,
  Cpu,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import { ErrorState } from "../../components/primitives";
import { Panel } from "../../components/ui/console";
import type { ForecastResult, ForecastScenario } from "./types";
import { ForecastTimeline } from "./ForecastTimeline";
import { ForecastModelDetails } from "./ForecastModelDetails";
import { GradientAttributionChart } from "./GradientAttributionChart";
import { MitreKillchain } from "./MitreKillchain";

interface ScenarioConfig {
  key: ForecastScenario;
  label: string;
  mitreId?: string;
  desc: string;
  Icon: React.ComponentType<{ className?: string }>;
  color: string;
  badgeColor: string;
  severity: "CRITICAL" | "HIGH" | "BENIGN";
}

const SCENARIOS: ScenarioConfig[] = [
  {
    key: "ddos",
    label: "DDoS Flood",
    mitreId: "T1498",
    desc: "High-volume traffic sample",
    Icon: Waves,
    color: "text-risk-critical",
    badgeColor: "border-[#fecdd3] bg-[#fff1f2] text-risk-critical",
    severity: "CRITICAL",
  },
  {
    key: "portscan",
    label: "Port Sweep",
    mitreId: "T1046",
    desc: "Service discovery traffic sample",
    Icon: Search,
    color: "text-risk-high",
    badgeColor: "border-[#fed7aa] bg-[#fff7ed] text-risk-high",
    severity: "HIGH",
  },
  {
    key: "bruteforce",
    label: "Brute Force",
    mitreId: "T1110",
    desc: "Repeated authentication attempt sample",
    Icon: KeyRound,
    color: "text-risk-high",
    badgeColor: "border-[#fed7aa] bg-[#fff7ed] text-risk-high",
    severity: "HIGH",
  },
  {
    key: "lateral",
    label: "Lateral Movement",
    mitreId: "T1021",
    desc: "Internal network movement sample",
    Icon: ArrowLeftRight,
    color: "text-risk-critical",
    badgeColor: "border-[#fecdd3] bg-[#fff1f2] text-risk-critical",
    severity: "CRITICAL",
  },
  {
    key: "exfil",
    label: "Data Exfiltration",
    mitreId: "T1048",
    desc: "Data transfer traffic sample",
    Icon: UploadCloud,
    color: "text-risk-critical",
    badgeColor: "border-[#fecdd3] bg-[#fff1f2] text-risk-critical",
    severity: "CRITICAL",
  },
  {
    key: "normal",
    label: "Benign Traffic",
    desc: "Standard enterprise baseline packet flow",
    Icon: ShieldCheck,
    color: "text-risk-safe",
    badgeColor: "border-[#a5e3cb] bg-[#e4f8f0] text-risk-safe",
    severity: "BENIGN",
  },
];

const exposureUSD = new Intl.NumberFormat(undefined, { style: "currency", currency: "USD", currencyDisplay: "code" });

export function ForecastPage() {
  const [selected, setSelected] = useState<ForecastScenario | null>(null);
  const [file, setFile] = useState<File | null>(null);

  const benchmarkQ = useQuery({
    queryKey: ["forecast", "benchmark", selected],
    queryFn: () => api.forecastBenchmark(selected!),
    enabled: !!selected,
    staleTime: Infinity,
    retry: false,
  });

  const upload = useMutation({ mutationFn: api.forecastUpload, retry: false });

  const data = selected ? benchmarkQ.data : upload.data;
  const isLoading = selected ? benchmarkQ.isFetching : upload.isPending;
  const error = selected ? benchmarkQ.error : upload.error;

  const handleClear = () => {
    setSelected(null);
    setFile(null);
    upload.reset();
  };

  const selectScenario = (scenario: ForecastScenario) => {
    setSelected(scenario);
    setFile(null);
    upload.reset();
  };

  const runUpload = () => {
    if (file && !upload.isPending) upload.mutate(file);
  };

  return (
    <div className="console-atmos min-h-screen pb-16">
      <div className="mx-auto max-w-[1600px] p-4 sm:p-6 lg:p-8 xl:px-12 space-y-7">
        {/* Operational Header Bar */}
        <header className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between border-b border-hairline pb-6">
          <div className="space-y-2">
            <h1 className="font-display text-display font-bold tracking-tight text-ink-primary">
              Attack Trajectory Forecast
            </h1>

            <p className="max-w-2xl text-body-sm text-ink-secondary">
              Analyze a capture you select or preview the experimental model on a benchmark sample.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {(selected || file) && (
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 rounded-lg border border-hairline bg-surface-1 px-3 py-2 font-mono text-small text-ink-secondary shadow-card transition-[transform,color,background-color,border-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] hover:border-edge-strong hover:bg-surface-2 hover:text-ink-primary"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Reset View
              </button>
            )}
          </div>
        </header>

        {/* Capture and Sample Inputs */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Panel
            title="Upload PCAP or Network Flow"
            icon={CloudUpload}
            className="flex flex-col justify-between"
          >
            <div className="space-y-4">
              <UploadArea
                file={file}
                onFile={(f) => {
                  setFile(f);
                  setSelected(null);
                  upload.reset();
                }}
                onClear={() => {
                  setFile(null);
                  upload.reset();
                }}
              />

              {file && !selected && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-accent-border bg-accent-wash p-3">
                  <div className="flex items-center gap-2.5">
                    <CheckCircle2 className="h-4 w-4 text-accent-400" aria-hidden="true" />
                    <span className="font-mono text-small text-ink-primary">
                      Capture selected
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={runUpload}
                    disabled={upload.isPending}
                    className="inline-flex items-center gap-2 rounded-lg bg-accent-500 px-4 py-2 font-mono text-small font-semibold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] transition-[transform,background-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] hover:bg-accent-600 disabled:opacity-50"
                  >
                    <Zap className="h-4 w-4" aria-hidden="true" />
                    {upload.isPending ? "Analyzing Capture…" : "Run Forecast"}
                  </button>
                </div>
              )}

              {!file && !selected && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3 text-micro">
                  <span className="font-mono text-ink-muted">Need sample network telemetry?</span>
                  <button
                    type="button"
                    onClick={() => selectScenario("lateral")}
                    className="inline-flex items-center gap-1.5 font-mono font-medium text-accent-400 hover:text-ink-primary hover:underline transition-colors motion-safe:active:scale-[0.97]"
                  >
                    <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" /> Preview Lateral Movement Sample
                  </button>
                </div>
              )}
            </div>
          </Panel>

          <Panel
            title="Benchmark Sample Previews"
            icon={Crosshair}
            className="flex flex-col justify-between"
          >
            <div className="space-y-3">
              <p className="text-body-sm text-ink-secondary">Read-only previews use sample traffic.</p>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {SCENARIOS.map((s) => {
                  const isSelected = selected === s.key;
                  return (
                    <button
                      key={s.key}
                      type="button"
                      aria-pressed={isSelected}
                      onClick={() => selectScenario(s.key)}
                      className={`group relative flex flex-col justify-between rounded-xl border p-3.5 text-left transition-[transform,color,background-color,border-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
                        isSelected
                          ? "border-accent-500 bg-accent-wash ring-1 ring-accent-500/40 shadow-sm"
                          : "border-hairline bg-surface-1 shadow-card hover:border-edge-strong hover:bg-surface-2"
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between">
                          <div
                            className={`flex h-8 w-8 items-center justify-center rounded-lg border ${
                              isSelected
                                ? "border-accent-border bg-surface-1 text-accent-400"
                                : "border-hairline bg-bg-inset shadow-inset text-ink-muted group-hover:text-ink-primary"
                            }`}
                          >
                            <s.Icon className={`h-4 w-4 ${isSelected ? s.color : ""}`} aria-hidden="true" />
                          </div>
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase whitespace-nowrap shrink-0 ${s.badgeColor}`}
                          >
                            {s.severity}
                          </span>
                        </div>

                        <div className="mt-2.5">
                          <div className="font-display text-small font-semibold tracking-tight text-ink-primary">
                            {s.label}
                          </div>
                          <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-ink-secondary">
                            {s.desc}
                          </p>
                        </div>
                      </div>

                      <div className="mt-3 flex items-center justify-between border-t border-hairline pt-2 font-mono text-[11px]">
                        <span className="text-ink-muted">Scenario tag</span>
                        <span className="font-semibold text-accent-400 whitespace-nowrap">{s.mitreId ?? "Baseline"}</span>
                      </div>
                    </button>
                  );
                })}
              </div>

              {selected && (
                <div className="flex items-center justify-between border-t border-hairline pt-2.5">
                  <div className="flex items-center gap-2 font-mono text-micro text-accent-400 font-medium">
                    <span>Preview: {SCENARIOS.find((s) => s.key === selected)?.label}</span>
                  </div>
                  <button
                    type="button"
                    onClick={handleClear}
                    className="font-mono text-micro text-ink-secondary hover:text-ink-primary"
                  >
                    Clear selection
                  </button>
                </div>
              )}
            </div>
          </Panel>
        </div>

        {/* Loading Spinner */}
        {isLoading && (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-hairline bg-surface-1 shadow-card py-24">
            <div className="relative flex h-16 w-16 items-center justify-center">
              <div className="absolute inset-0 rounded-full border-2 border-hairline border-t-accent-500 animate-spin" />
              <BrainCircuit className="h-7 w-7 text-accent-400" aria-hidden="true" />
            </div>
            <span className="mt-5 font-display text-base font-semibold tracking-tight text-ink-primary">
              {selected ? "Analyzing Benchmark Sample…" : "Analyzing Selected Capture…"}
            </span>
            <p className="mt-1 font-mono text-small text-ink-secondary">
              Running the model and computing first-step input sensitivity
            </p>
          </div>
        )}

        {/* Error State */}
        {error && !isLoading && (
          <ErrorState
            message={forecastErrorMessage(error)}
            onRetry={selected ? () => void benchmarkQ.refetch() : runUpload}
          />
        )}

        {/* STANDBY STATE: When no attack or file has been run yet */}
        {!data && !isLoading && !error && (
          <div className="space-y-6">
            <section className="rounded-2xl border border-hairline bg-surface-1 p-6 shadow-card">
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between border-b border-hairline pb-5">
                <div>
                  <h2 className="font-display text-h2 font-semibold tracking-tight text-ink-primary">
                    Forecast Inputs and Outputs
                  </h2>
                  <p className="mt-1 text-body-sm text-ink-secondary">
                    Run a selected capture or open a benchmark preview to see model output.
                  </p>
                </div>
              </div>

              <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset p-4 transition-colors hover:border-edge-strong">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-micro font-medium text-ink-secondary">
                      Inputs
                    </span>
                    <BrainCircuit className="h-4 w-4 text-accent-400" aria-hidden="true" />
                  </div>
                  <div className="mt-3 font-display text-xl font-bold text-ink-primary">
                    Traffic Sequences
                  </div>
                  <p className="mt-1 text-micro leading-relaxed text-ink-secondary">
                    The experimental model uses flow features extracted from the capture.
                  </p>
                </div>

                <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset p-4 transition-colors hover:border-edge-strong">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-micro font-medium text-ink-secondary">
                      Output
                    </span>
                    <Crosshair className="h-4 w-4 text-risk-critical" aria-hidden="true" />
                  </div>
                  <div className="mt-3 font-display text-xl font-bold text-ink-primary">
                    Model Rollout
                  </div>
                  <p className="mt-1 text-micro leading-relaxed text-ink-secondary">
                    Each step reports a predicted class and its model confidence. The step duration is unverified.
                  </p>
                </div>

                <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset p-4 transition-colors hover:border-edge-strong">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-micro font-medium text-ink-secondary">
                      Attribution
                    </span>
                    <Activity className="h-4 w-4 text-accent-400" aria-hidden="true" />
                  </div>
                  <div className="mt-3 font-display text-xl font-bold text-ink-primary">
                    Gradient Saliency
                  </div>
                  <p className="mt-1 text-micro leading-relaxed text-ink-secondary">
                    Relative input sensitivity for the first predicted class.
                  </p>
                </div>
              </div>

              <div className="mt-5 flex flex-wrap items-center justify-between gap-4 rounded-xl border border-hairline bg-bg-inset shadow-inset px-4 py-3 font-mono text-micro text-ink-secondary">
                <div className="flex flex-wrap items-center gap-4">
                  <span className="flex items-center gap-1.5">
                    <Radio className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                    Source: <strong className="text-ink-primary">{file ? "Selected capture" : "Capture or benchmark sample"}</strong>
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span>Quick test:</span>
                  <button
                    type="button"
                    onClick={() => selectScenario("lateral")}
                    className="rounded border border-accent-border bg-surface-1 px-2.5 py-1 text-accent-400 font-medium transition-[transform,color,background-color,border-color] duration-[160ms] motion-safe:active:scale-[0.97] hover:border-accent-500 hover:bg-accent-wash"
                  >
                    Preview Lateral Movement
                  </button>
                </div>
              </div>
            </section>

            <Panel title="MITRE ATT&CK Enterprise Matrix">
              <MitreKillchain />
            </Panel>
          </div>
        )}

        {/* RESULTS: When a scenario or file is computed */}
        {data && !isLoading && !error && (
          <div className="space-y-6">
            <ForecastModelDetails {...data} />
            <RiskGauge
              result={data}
              source={selected ? "Read-only sample preview" : file?.name ?? "Selected capture"}
            />

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
              <div className="lg:col-span-2">
                <Panel title="Model Rollout" icon={Crosshair}>
                  <ForecastTimeline steps={data.rollout_steps} />
                </Panel>
              </div>

              <div>
                <Panel title="Gradient Saliency" icon={Activity}>
                  <GradientAttributionChart attribution={data.attribution} />
                </Panel>
              </div>
            </div>

            <Panel title="Traffic and Technique Context" icon={Cpu}>
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <p className="break-all font-mono text-small text-ink-secondary">
                  {data.affected_hosts.length > 0
                    ? `Observed endpoints: ${data.affected_hosts.join(", ")}`
                    : "No endpoints reported in this capture."}
                </p>

                {data.mitre_techniques.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-micro text-ink-muted mr-1">Model-mapped techniques:</span>
                    {data.mitre_techniques.map((t) => (
                      <span
                        key={t}
                        className="rounded border border-accent-border bg-accent-wash px-2 py-0.5 font-mono text-[11px] font-semibold text-accent-400 whitespace-nowrap shrink-0"
                      >
                        {t}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </Panel>

            {!selected && <WorkspaceCorrelation result={data} />}

            <Panel title="MITRE ATT&CK Kill Chain Stage">
              <MitreKillchain predicted={data.predicted_tactic} />
            </Panel>
          </div>
        )}
      </div>
    </div>
  );
}

function forecastErrorMessage(error: unknown) {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 400:
        return "The selected input did not contain valid flow data.";
      case 404:
        return "The selected benchmark sample is unavailable.";
      case 413:
        return "The selected capture exceeds the upload limit.";
      case 503:
        return "The forecast model is unavailable.";
    }
  }
  return "Forecast inference failed. Check the input or retry.";
}

/* ------------------------------------------------------------- Forecast Summary */
function RiskGauge({ result, source }: { result: ForecastResult; source: string }) {
  const riskHex: Record<string, string> = {
    LOW: "#187a5b",
    MEDIUM: "#92400e",
    HIGH: "#b3390a",
    CRITICAL: "#be123c",
    MAXIMUM: "#be123c",
  };
  const hex = riskHex[result.risk_level] || "#187a5b";
  const score = Math.round(result.risk_score * 100);
  const confidence = Math.round(result.prediction_confidence * 100);
  const topClass = result.rollout_steps[0]?.predicted_class.replace(/_/g, " ") ?? result.predicted_tactic;

  return (
    <Panel title="Experimental Forecast Summary">
      <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-6">
          <div
            className="relative flex h-24 w-24 shrink-0 items-center justify-center rounded-2xl border-2 bg-bg-inset shadow-inset"
            style={{ borderColor: hex }}
          >
            <div className="text-center">
              <span className="font-display text-3xl font-bold tabular-nums" style={{ color: hex }}>
                {score}
              </span>
              <span className="block font-mono text-[10px] uppercase tracking-wider text-ink-secondary">
                / 100
              </span>
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span
                className="font-display text-h1 font-bold tracking-tight"
                style={{ color: hex }}
              >
                {topClass}
              </span>
            </div>
            <p className="max-w-xl font-mono text-small text-ink-secondary">
              Uncalibrated threat score
            </p>
            <p className="break-all text-micro text-ink-muted">
              {source}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset px-4 py-3">
            <div className="font-mono text-micro text-ink-secondary uppercase">Top-Class Confidence</div>
            <div className="mt-1 font-display text-xl font-bold text-ink-primary tabular-nums">
              {confidence}%
            </div>
          </div>

          <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset px-4 py-3">
            <div className="font-mono text-micro text-ink-secondary uppercase">Threat Probability</div>
            <div className="mt-1 font-display text-xl font-bold text-accent-400 tabular-nums">
              {result.threat_probability ?? "Unavailable"}
            </div>
          </div>

          <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset px-4 py-3">
            <div className="font-mono text-micro text-ink-secondary uppercase">Model Graph Input</div>
            <div className="mt-1 font-display text-xl font-bold text-ink-primary">
              {result.graph_coverage === "unavailable" ? "Unavailable" : result.graph_coverage}
            </div>
          </div>
        </div>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------- Workspace Correlation */
function WorkspaceCorrelation({ result }: { result: ForecastResult }) {
  const topPath = result.matched_paths[0];
  return (
    <Panel title="Workspace Graph Correlation" icon={Network}>
      {result.matched_assets.length > 0 ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset p-4">
            <div className="font-mono text-micro text-ink-secondary">Graph Exposure Estimate</div>
            <div className="mt-2">
              {result.graph_exposure_usd == null
                ? <span className="text-small text-ink-muted">Unavailable</span>
                : <span className="font-mono text-h3 font-semibold tabular-nums">{exposureUSD.format(result.graph_exposure_usd)}</span>}
            </div>
            <p className="mt-1.5 text-micro text-ink-secondary">Uses the highest graph estimate per matched path target.</p>
          </div>
          <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset p-4">
            <div className="font-mono text-micro text-ink-secondary">Exact Asset Matches</div>
            <ul className="mt-2 space-y-2">
              {result.matched_assets.map((asset) => (
                <li key={asset.id} className="flex flex-wrap items-center justify-between gap-2 break-all font-mono text-small">
                  <span className="font-medium text-ink-primary">{asset.name}</span>
                  {asset.ip && (
                    <span className="rounded border border-hairline bg-surface-1 px-1.5 py-0.5 text-micro text-ink-secondary">
                      {asset.ip}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </div>
          <div className="flex flex-col justify-center gap-2 rounded-xl border border-hairline bg-bg-inset shadow-inset p-4">
            {topPath ? (
              <Link
                to={`/app/graph?highlight=${encodeURIComponent(topPath.path_id)}`}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-surface-1 border border-accent-border px-3 py-2 font-mono text-small font-semibold text-accent-400 transition-[transform,color,background-color] duration-[160ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] hover:bg-accent-wash"
              >
                View Matched Path <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            ) : (
              <p className="font-mono text-small text-ink-muted">No workspace paths matched.</p>
            )}
          </div>
        </div>
      ) : (
        <p className="font-mono text-small text-ink-muted">No unique workspace assets matched the observed endpoints.</p>
      )}
      {result.unresolved_hosts.length > 0 && (
        <p className="mt-3 break-all font-mono text-small text-ink-secondary">
          Unresolved endpoints: {result.unresolved_hosts.join(", ")}
        </p>
      )}
    </Panel>
  );
}

/* ------------------------------------------------------------- Upload Area */
function UploadArea({
  file,
  onFile,
  onClear,
}: {
  file: File | null;
  onFile: (f: File) => void;
  onClear: () => void;
}) {
  const [drag, setDrag] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const formatFileSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div>
      <input
        ref={inputRef}
        type="file"
        accept=".pcap,.pcapng,.cap,.csv"
        aria-label="Upload PCAP or flow telemetry file"
        onChange={(e) => {
          if (e.target.files?.[0]) onFile(e.target.files[0]);
          e.target.value = "";
        }}
        className="hidden"
      />

      {file ? (
        <div className="flex items-center justify-between rounded-xl border border-accent-border bg-accent-wash p-4 transition-colors">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-surface-1 border border-accent-border text-accent-400">
              <FileCode2 className="h-6 w-6" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="font-mono text-small font-bold text-ink-primary truncate">
                {file.name}
              </div>
              <div className="mt-0.5 flex items-center gap-2 font-mono text-[11px] text-ink-secondary">
                <span>{formatFileSize(file.size)}</span>
                <span className="text-edge-strong" aria-hidden="true">·</span>
                <span className="text-ink-secondary font-medium">File selected</span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              className="rounded-lg border border-hairline bg-surface-1 px-3 py-1.5 font-mono text-micro text-ink-secondary hover:text-ink-primary hover:border-edge-strong transition-colors motion-safe:active:scale-[0.97]"
            >
              Change
            </button>
            <button
              type="button"
              onClick={onClear}
              aria-label="Remove uploaded file"
              className="rounded-lg border border-hairline bg-surface-1 p-2 text-ink-secondary hover:text-risk-critical hover:border-[#fecdd3] transition-colors motion-safe:active:scale-[0.97]"
              title="Remove file"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>
      ) : (
        <button
          type="button"
          onDragOver={(e) => {
            e.preventDefault();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDrag(false);
            if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
          }}
          onClick={() => inputRef.current?.click()}
          className={`group flex w-full flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed p-8 text-center transition-[transform,color,background-color,border-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.99] ${
            drag
              ? "border-accent-500 bg-accent-wash"
              : "border-hairline bg-bg-inset shadow-inset hover:border-accent-500/60 hover:bg-accent-wash/50"
          }`}
        >
          <span className="flex h-12 w-12 items-center justify-center rounded-full bg-surface-1 shadow-card border border-hairline text-ink-secondary group-hover:text-accent-400 transition-colors">
            <UploadCloud className="h-6 w-6" aria-hidden="true" />
          </span>

          <div>
            <p className="font-display text-small font-semibold text-ink-primary">
              Drop PCAP or Flow telemetry here, or{" "}
              <span className="text-accent-400 group-hover:underline">browse files</span>
            </p>
            <p className="mt-1 text-micro text-ink-secondary">
              Supports packet captures and CSV flow exports.
            </p>
          </div>

          <span className="font-mono text-[11px] text-ink-muted">
            Accepted formats: .pcap, .pcapng, .cap, .csv
          </span>
        </button>
      )}
    </div>
  );
}
