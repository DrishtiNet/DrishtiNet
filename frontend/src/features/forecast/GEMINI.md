# forecast/
> L2 | Parent: [Project map](../../../../GEMINI.md)

Member list
ForecastPage.tsx: stages captures for explicit submission and shows read-only sample previews, experimental predictions, and exact workspace matches.
ForecastPage.test.tsx: verifies explicit capture submission and read-only sample rendering with synthetic results.
ForecastTimeline.tsx: presents indexed model steps, unverified step duration, class confidence, uncalibrated threat score, and optional MITRE mapping.
ForecastModelDetails.tsx: presents temporal mode, topology fallback reason, capture coverage, and exact checkpoint provenance for browser and desktop results.
MitreKillchain.tsx: renders the ATT&CK tactic reference and highlights the predicted tactic.
GradientAttributionChart.tsx: shows first-step relative gradient magnitudes or an unavailable state.
types.ts: re-exports forecast and ATT&CK contracts from the shared API types.
index.ts: re-exports the forecast module types.

[PROTOCOL]: Update this header on change, then check GEMINI.md
