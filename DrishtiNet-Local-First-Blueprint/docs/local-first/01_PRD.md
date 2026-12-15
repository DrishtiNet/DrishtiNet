# 01 / Product requirements

## Product thesis

DrishtiNet is a local-first predictive cyber exposure desktop application for security practitioners and small IT teams. Core analysis and prediction use local evidence and a bundled predictor. Optional generation helps users review defensive proposals. The initial product focuses on the monitored endpoint, authorized inventory and offline imported evidence. Broader enterprise and multi-device capability is a subsequent validated increment. Buildathon selection is founder-provided context, not a product endorsement or validation of operational security.

### Primary jobs to be done

| Persona | Job | Success condition |
|---|---|---|
| Security analyst | Inspect owned endpoint, findings and risk paths | Understand evidence, freshness, confidence and a safe next action |
| Small IT administrator | Understand approved network assets | Know what is observed vs inferred and what is out of coverage |
| Researcher | Analyze an authorized CSV/PCAP offline | Reproduce versioned results and export a local report |

## MVP functional requirements

| ID | Requirement | Acceptance |
|---|---|---|
| PR-01 | Installable desktop application | Launch on clean supported OS without separate developer tools; desktop shell displays real engine readiness |
| PR-02 | Offline onboarding | Open a local workspace without email, vendor account or network access; no demo credentials |
| PR-03 | Explicit monitoring permission | Preview selected interfaces/scope, sources, data types, retention; deny or revoke without preventing offline import |
| PR-04 | Live endpoint visibility | Display actual connection/flow metadata and last observed timestamps; distinguish active, stale, unsupported, paused and permission-denied |
| PR-05 | Inventory and findings | Reuse asset graph and CVE correlation with versioned offline database; confidence and unknown software versions visible |
| PR-06 | Independent offline prediction | Run the bundled predictor on supported local evidence with outbound networking blocked, generation disabled and no provider credentials or Ollama installation. Report model identity, horizon, evidence, confidence and limitations. Label unqualified forecasts experimental and show unavailable when required inputs, model artifacts or resources are missing. Keep benign results distinct from threat findings. |
| PR-07 | Attack path graph | Evidence-linked topology and ranked paths; no fabricated edges or financial claims; isolate demo mode |
| PR-08 | Local import | Stream supported files through bounded parser, show errors and data coverage, clean temporary files |
| PR-09 | Local reports | Export chosen snapshot with scope, timestamps, limitations, redaction and model/data versions |
| PR-10 | Local data controls and recovery | Pause monitoring, delete or export the workspace, choose retention and restore a verified local backup. Confirm and audit destructive actions. Recover from interrupted writes or updates and preserve the original workspace during restore. |
| PR-11 | Native UX | Navigation, loading/error/recovery states, accessible graphs, tray/quit semantics and local notifications |
| PR-12 | Reliable operation | Restart without data loss beyond documented bounded queue; no mandatory network traffic; resource limits enforced |
| PR-13 | Optional generation modes | Default to Disabled. Let the user select local Ollama or an authorized external provider using their own API key (BYOK). Disabling generation, revoking consent or losing a provider leaves core analysis, forecasts, reports and recovery usable. Show provider failures in the active mode and require the user to select any change of mode, provider or model. |
| PR-14 | Native AI settings | Show the active mode, provider, exact model, connection and capability status, and what data can leave the device. Let the user select a model, explicitly check readiness, cancel a pending request, disable generation and remove a provider credential or revoke its authorization. Store keys in OS-protected credential storage and keep them out of workspace exports and diagnostics. |
| PR-15 | Evidence-linked defensive proposals | Each proposal identifies its source, affected assets within authorized scope, supporting evidence and freshness, assumptions, limitations and expected outcome. Users can inspect the evidence and approve or dismiss the specific proposal. Proposal approval permits only the indicated read-only preview within authorized scope. A supported local action requires separate native approval under the deterministic [action policy](../../../docs/SAFE_ACTION_EXECUTION.md). Unsupported changes stay advisory-only. |
| PR-16 | Coverage and unavailable states | In views and exports, label observations, inferences, simulations and generated proposals distinctly. Show what sources, assets and time intervals were covered, where coverage is missing or stale, and why a result is unavailable. Distinguish an observed empty result from an unsupported, paused, denied or insufficiently observed scope. |

## Generation mode requirements

| Mode | Acceptance |
|---|---|
| Disabled | Make no generation requests. Keep the user’s core offline workflows available. |
| Local Ollama | Use an explicitly selected model on local loopback. Show unavailable if Ollama, the model or required capability is unavailable, and show resource limits when they prevent generation. A generation request makes no external call and starts no model download. |
| Authorized external BYOK | Scope authorization to the selected provider and model. Preview the exact destination, operation and explicitly entered redacted task input in trusted native UI. Keep workspace evidence on-device. Require fresh approval for connection checks, discovery and generation. Block egress if authorization is missing or revoked. |

Treat generated text as untrusted. Check proposal structure, evidence references and workspace scope before display. If generation fails or a proposal cannot be substantiated, show the reason and retain access to the underlying findings. Keep generation advisory and give providers no authority to run commands, invoke tools or change workspace state.

## Platform qualification and commercial release

macOS Apple Silicon is the reference desktop target. Existing verification covers specific internal build-host workflows. Clean-target and signed-release qualification is pending. The generation and AI settings requirements describe planned product behavior. Each new mode requires qualification of the exact platform, provider and model combination before it is advertised. Windows x64, Linux x64 and broader collector coverage remain future qualification targets.

Qualify the exact release artifact on clean supported desktop configurations. Include offline install and operation, local backup and recovery, and measured workload capacity with published limits and graceful degradation. Commercial release requires signed distribution, notarization where applicable, redistribution rights, privacy and security review, and the applicable pilot and release gates. See [performance budgets](16_PERFORMANCE_BUDGET.md), [release gates](19_TESTING_RELEASE_GATES.md) and [commercial release readiness](22_RELEASE_COMPLIANCE.md).

PR-04 flow visibility, PR-05 asset-specific CVE correlation, and PR-07 ranked path parity remain implementation and qualification work. Current internal desktop coverage includes interface counters, bounded stored reachability, and an unkeyed advisory candidate. Full production parity requires the corresponding feature evidence. Any narrower internal or pilot scope requires an explicit decision and accurate claims. [Production plan](../../../docs/PRODUCTION_PLAN.md) · [Feature parity](../../../docs/FEATURE_PARITY_MATRIX.md)

## Later increments (not release blockers unless specifically promoted)

- Versioned Cyber Digital Twin snapshots and read-only counterfactual simulations.
- Additional OS collectors and approved LAN inventory; per-device helper only if real use cases require it.
- Signed offline intelligence and model pack import; manual application update delivery. Optional explicit update check only after policy and release gate.
- Native background service after tray-only monitoring proves reliable; multi-user sharing and peer network ingest are separate security designs, not MVP assumptions.

## User journey

1. Install verified signed release (or clearly labelled internal unsigned dev build).
2. Launch, see local engine readiness, create/open workspace.
3. Choose import-only or monitoring mode. Review privacy policy and grant only necessary permissions.
4. Inspect discovered assets and coverage; see first real finding or honest empty state.
5. Run local analysis and inspect forecast and graph evidence. If generation is enabled, review any proposal and its cited evidence. Explicitly approve a read-only preview or local simulation before running it.
6. Export local report or backup, pause collection, review storage, quit with explicit lifecycle choice.

## Non-goals and truthfulness

Not an antivirus replacement, remote management platform, guaranteed breach predictor, full enterprise SOC or packet visibility across arbitrary switched LANs. No automated containment, arbitrary remote scans, kernel-level interception, hidden browser/application surveillance or guaranteed financial savings. No mandatory vendor network dependency. No need to design centralized customer administration. Preserve useful legacy features only if they can be safely adapted to the local model; otherwise disable and explain.

## Validation and pilot

Interview five prospective practitioners; use their actual authorized workflows to prioritize onboarding, exposure evidence and report quality. Run at least three controlled design-partner evaluations after release gates. Record time to first useful insight, successful offline session, false alerts per device-day, crash/restart behavior, and task completion. These are proposed pilot targets, not existing traction. No customer data collected by default; obtain consent and use sanitized artifacts for feedback. A functioning demo does not substitute for permission, reliability and data isolation tests.
