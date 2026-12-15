# backend/app/api/
> L2 | Parent: [Project map](../../../GEMINI.md)

The legacy app mounts these routers. Desktop startup registers its liveness route in `app/main.py`.

`__init__.py` marks the legacy routes package.
`ai.py` exposes legacy advice and impact analysis. Provider calls use the egress policy.
`assets.py` exposes workspace asset inventory and details.
`auth.py` issues legacy analyst sessions and rolls refresh tokens.
`dashboard.py` exposes workspace posture metrics and graph recomputation.
`deps.py` defines the legacy HTTP bearer and administrator dependencies.
`findings.py` reads workspace findings and updates their status.
`forecast.py` stages bounded capture uploads and stores scoped forecasts from the shared verified CPU adapter. Sample previews are read-only.
`graph.py` exposes the workspace graph.
`health.py` reports legacy database connectivity.
`ingest.py` authenticates machines and limits telemetry intake.
`live.py` reads stored device inventory and threat data. Explicit discovery and telemetry intake use developer grants.
`net.py` exposes stored network topology, subnets, and VLANs.
`netconfig.py` exposes legacy network configuration analysis and its stored result.
`org.py` reads organization data and restricts reset, sample refresh, and token rotation to administrators.
`paths.py` exposes ranked paths, path details, blast radius, and recomputation. Legacy path reads require owned targets and suppress details from out-of-scope steps through `read_service.py`.
`report.py` exposes workspace CVE, distribution, model, and hardening reports.
`scan.py` exposes stored scan results and consented developer scan requests.
`tracking.py` exposes legacy tracking and fleet data. Starting collection requires a developer monitoring grant.
`urltrust.py` exposes stored URL history and receives analyses authorized by the URL network policy.

[PROTOCOL]: Update this header on change, then check AGENTS.md
