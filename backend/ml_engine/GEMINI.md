# ml_engine/
> L2 | Parent: GEMINI.md

Member list
engine.py: Runs temporal forecasts with request-local capture metadata. Reports model confidence, uncalibrated threat scores, input coverage, and first-step gradient saliency.
artifact_integrity.py: Verifies the exact bundled baseline bytes before model deserialization. Windows opens the final component without following reparse points, checks the opened descriptor and transfers only verified bytes. POSIX retains no-follow, nonblocking access.
forecast_contract.py: Defines the first temporal feature order, model identity, and topology fallback reasons.
cutoff_graph_input.py: Projects owned, cutoff-qualified observations into deterministic graph features and indexed edges. Returns explicit unavailable evidence when a graph cannot be formed.
production_forecast.py: Shares one verified CPU model, bounded Torch threads, and one inference slot across desktop and developer forecasts.
inference_budget.py: Sets the Torch intra-op thread cap and measures CPU time, elapsed time, and process peak resident memory for offline evaluation.
evaluation_cli.py: Evaluates the served CPU model and last-window ablation. Chronological scoring requires a frozen review of the exact manifest, split and thresholds. The evaluator verifies the bundled checkpoint before scoring. Scored reports bind observed numerical runtime versions, default forecast configuration, feature order and the frozen executable digest.
evaluation_manifest.py: Verifies digest-checked CSV bytes, v1 binary labels, v2 aligned class labels and v3 observation, availability and future label bounds.
evaluation_split.py: Assigns complete leakage groups to development, calibration, and holdout. V3 uses frozen time boundaries and an embargo.
evaluation_baselines.py: Supplies development prevalence and a last-window input to the same checkpoint.
evaluation_calibration.py: Fits versioned isotonic score mappings using calibration labels only.
evaluation_metrics.py: Computes per-step ranking and reliability evidence on paired labels.
evaluation_uncertainty.py: Resamples whole leakage groups with deterministic schedules across model steps. Reports paired intervals, exact cohort identities and reasons for unavailable results. Device-hour draws retain each group's joint alert difference and covered time.
evaluation_exposure.py: Pins optional v3 device coverage attestations to the frozen manifest and split. Reports paired alert rates and leakage-group intervals over the common benign exposure under one fixed served calibration and threshold.
evaluation_multiclass.py: Computes ordered confusion counts, class precision and recall, macro F1 and benign false-alert rates with explicit abstentions.
evaluation_gate.py: Revalidates split assignments and chronological seals. Blocks unsupported promotion and marks qualifying evidence for maintainer review.
danie_qualification/: Validates local DANIE manifests and runs pinned, chronological counter comparisons with explicit abstention. Independent qualification and model promotion remain separate.
danie_adaptation/: Admits approved windows, flags drift without changing the active bundle, seals one gate result per test-id set, and promotes only after a separate approval. Rollback restores the previous compatible bundle.
danie_graph/: Builds a cutoff-bounded relation snapshot, a vocabulary novelty score, a persistence residual, and separate D versus shadow fusion profiles. It does not call the served forecast checkpoint.
adaptive_network/: Scores `danie-counter-v1` windows with a causal median/MAD D profile, abstains when evidence is missing, and loads an unsigned JSON bundle. It does not change the served forecast checkpoint.
api_router.py: Re-exports the app forecast router for older imports. The registered API owns upload limits, workspace scope, and sample previews.
feature_extraction/extractor.py: FeatureExtractor converting PCAP/CSV network telemetry into 46 flow features and 32D state vectors.
mitre_mapper/mapper.py: MitreMapper resolving predicted threat classes and technique IDs to MITRE ATT&CK enterprise tactics.
explainability/gradient_saliency.py: Ranks first-step logit sensitivity to normalized inputs without accumulating model parameter gradients.
models/ensemble.py: Combines LSTM, Transformer, and optional GNN inputs with learned weights. Returns the raw class scores from each rollout step.
utils/config.py: ForecastConfig holding hyperparameters, dimensions, and weights for the ML forecasting engine.

### Windows checkpoint verification (#60)

On `bce8b8d3e391f0df8c82d895a67174b9f6295358`, Windows job
[150775756600](https://github.com/soumyachk101/DrishtiNet/actions/runs/49018969528/job/150775756600)
reached the frozen model smoke and reported `ProductionForecastUnavailable`.
Without the POSIX open flags, the old loader refused every checkpoint before
reading it. The Windows path now checks the same handle it reads, without a
path-based fallback. Size, read bound and SHA-256 are unchanged.

From `backend/` on Linux x64 CPython 3.12.16, the Win32 boundary fixture
`python3 -B -m unittest discover -s tests -p test_forecast_artifact.py -v`
failed all four methods before the change and passed all four after it.
`python3 -B -m unittest discover -s tests -p test_windows_webview2_handoff.py -v`
also passed four tests. These checks do not load weights or establish native
qualification. The Windows frozen-engine smoke must still verify the real
checkpoint and CPU forward pass before bundling.

[PROTOCOL]: Update this header on change, then check GEMINI.md
