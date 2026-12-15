# L04 runtime and outbound network inventory

This inventory records the L04 boundary. L05 added startup validation of the local workspace. L07 introduced authenticated supervision. L08 added a bundled React workspace with fixed feature reads. [Current desktop workspace](L08_DESKTOP_WORKSPACE.md).

## Profile boundary

Select desktop settings with the exact process environment value `APP_ENV=desktop-release`. The desktop profile ignores the legacy dotenv file and inherited database URL, provider credentials, egress grants, registration, and seed settings. It imports no legacy routers, database bootstrap, or providers at startup. The in-memory SQLite settings value is inert. No desktop database opens in L04. [Settings](../backend/app/config.py), [ASGI registration](../backend/app/main.py).

| Desktop operation | Policy |
|---|---|
| `GET /health` | Requires ASGI peer address `127.0.0.1` and one numeric `Host` of `127.0.0.1` with an optional valid port. Rejects browser-origin and supported proxy forwarding metadata with HTTP 403. Replies with `status: ok`, `profile: desktop-release`, `ready: false`, `egress: offline`, `Cache-Control: no-store`, and false `workspace`, `forecast`, and `monitoring` flags. |

All legacy API operations and documentation routes are absent from the desktop router. The desktop app has no CORS middleware. The health guard checks the request scope supplied by the ASGI server. L07 owns the authenticated broker and the actual sidecar bind. [Desktop app](../backend/app/main.py), [authenticated readiness and renderer status](L07_BROKER_BOUNDARY.md#authenticated-readiness-and-renderer-status).

The Vite `desktop-release` mode builds a static status page at `frontend/build/desktop-release`. It excludes React console scripts and legacy browser authentication and REST, and sets `connect-src 'none'`. Its preview is configured for numeric loopback with no API proxy. The ordinary browser build retains local development transport and uses system font fallbacks. [Build configuration](../frontend/vite.config.ts), [developer HTML](../frontend/index.html).

## Development grants

`LEGACY_EGRESS` takes comma-separated names in `development` only. Empty grants deny all named capabilities. Unknown names fail development startup. Both `production` and `desktop-release` deny all named capabilities even when grants are inherited. The legacy production database, JWT, CORS, and seeding checks still apply. Grant only the required capability on authorized systems. [Central policy](../backend/app/core/egress.py), [settings validation](../backend/app/config.py).

| Grant | Outbound path and default behavior |
|---|---|
| `external-inference` | The AI client checks before provider construction, dispatch, and SDK calls to NVIDIA, Anthropic, or Groq. Denied calls use the existing local fallback. `AI_MOCK=true` keeps the fallback even with the grant. [AI client](../backend/app/services/ai/client.py). |
| `external-intelligence` | Controls NVD, Vulners, OSV, and CISA KEV lookup entry points and direct clients. Cached CVE data remain usable. The unresolved OSV and CISA helper import is tracked separately. Google Safe Browsing and VirusTotal require both this grant and `url-network` plus their credentials. [CVE client](../backend/app/services/deepscan/cve_lookup.py), [NVD](../backend/app/services/vuln_intel/sources/nvd.py), [OSV](../backend/app/services/vuln_intel/sources/osv.py), [CISA KEV](../backend/app/services/vuln_intel/sources/cisa_kev.py), [reputation providers](../backend/app/services/urltrust/providers.py). |
| `external-alerts` | Controls Telegram worker startup, scheduled scans of stored alerts, paired-device notices, and the outbound send. The worker stays off by default. [Startup](../backend/app/main.py), [Telegram integration](../backend/app/services/telegram_alerts.py). |
| `url-network` | Controls new URL analysis and leaf DNS, TLS, HTTP, and WHOIS requests. The default denies new network analysis and retains stored history. URL syntax and suffix heuristics are local. [Analyzer](../backend/app/services/urltrust/analyzer.py), [network adapters](../backend/app/services/urltrust/network.py), [WHOIS](../backend/app/services/urltrust/whois_lookup.py), [structural checks](../backend/app/services/urltrust/checks.py). |
| `legacy-monitoring` | Controls telemetry intake, device and fleet tracking starts, capture initialization, and system collection. History and stop operations remain available in the legacy API. Scoped device reads no longer launch collection. Tracking requires the separate URL and alert grants for those integrations. [Inventory and intake](../backend/app/services/live.py), [capture](../backend/app/services/traffic/capture_adapter.py), [tracking](../backend/app/services/traffic/session_manager.py), [fleet](../backend/app/services/traffic/fleet_coordinator.py). |
| `legacy-active-scan` | Controls explicit legacy discovery, deep scan subprocess adapters, autoscan configuration updates, and scheduler start and ticks. Existing per-request deep scan consent still applies. Tracking reachability checks require both monitoring and active scan grants. Fallback capture sends no synthetic DNS or periodic ICMP traffic. [Discovery](../backend/app/services/live.py), [scan service](../backend/app/services/deepscan/service.py), [scanner](../backend/app/services/deepscan/scanner.py), [scheduler](../backend/app/services/autoscan.py), [capture](../backend/app/services/traffic/capture_adapter.py). |

### Separate transports

- SQLAlchemy connects to the configured legacy database. Compose supplies PostgreSQL/TimescaleDB and Redis for the legacy stack. The desktop runtime imports no database engine in L04. [Database initialization](../backend/app/db.py), [Compose configuration](../docker-compose.yml).
- The developer browser uses a configured REST base or Vite proxy. Its shared API client and direct legacy browser refresh and logout calls stay outside the desktop bundle. External reference links require user navigation in the developer browser. Google Fonts stylesheet and preconnect tags were removed from the browser entry. [API client](../frontend/src/api/client.ts), [legacy auth](../frontend/src/auth.tsx), [Vite configuration](../frontend/vite.config.ts), [forecast references](../frontend/src/features/forecast/ForecastTimeline.tsx).
- The standalone Watch script authenticates and reports to its configured legacy server. The script's server connection is separate from the backend grant policy. Its reporting endpoints still apply backend policy. The standalone ARP helper reads the host's neighbor table. Both tools stay outside the desktop runtime. [Watch](../agent/drishti_watch.py), [ARP helper](../agent/refresh_arp.sh).
- Local legacy forecasts use bundled model files and an uploaded capture or local scenario. The PCAP reader uses Scapy to read a file and can fall back to PyShark's local file reader, which can invoke an installed analyzer. This input path is separate from live capture and has no desktop route in L04. [Capture parser](../backend/ml_engine/feature_extraction/extractor.py), [forecast route](../backend/app/api/forecast.py).

## Legacy operation inventory

OpenAPI reports 78 operations across 71 paths in the legacy app. The tags below match the legacy registration. The legacy Swagger, ReDoc, and OpenAPI pages are framework routes outside this operation count. Desktop uses the separate liveness route above. [Legacy registration](../backend/app/main.py), [router map](../backend/app/api/GEMINI.md).

| Router | Operations | Legacy policy |
|---|---|---|
| Health | `GET /health` | Reports configured database connectivity. |
| Auth | `POST /api/auth/login`<br>`POST /api/auth/register`<br>`POST /api/auth/refresh`<br>`POST /api/auth/logout`<br>`GET /api/auth/me`<br>`PATCH /api/auth/me` | Legacy credentials, session, and registration policy. |
| Org | `GET /api/org`<br>`GET /api/org/members`<br>`POST /api/org/load-sample`<br>`POST /api/org/reset`<br>`POST /api/org/agent-token` | Workspace-scoped. Sample refresh, reset, and token issuance require admin. Sample refresh requires the explicitly seeded development sandbox. |
| Assets | `GET /api/assets`<br>`GET /api/assets/{asset_id}` | Workspace inventory. |
| Findings | `GET /api/findings`<br>`PATCH /api/findings/{finding_id}` | Workspace read and update. |
| Graph | `GET /api/graph` | Workspace graph read. |
| Paths | `GET /api/paths`<br>`GET /api/paths/{path_id}`<br>`GET /api/assets/{asset_id}/blast-radius`<br>`GET /api/attack-paths`<br>`GET /api/attack-paths/{asset_id}`<br>`POST /api/attack-paths/recompute` | Graph reads and local recomputation. Legacy ranked reads and details require an owned target. The by-asset lookup returns the same 404 for missing and out-of-scope assets. Unavailable path steps expose no asset details. [Phase 0 follow-up](IMPLEMENTATION_STATUS.md#production-directive-phase-0-follow-up) |
| Live | `GET /api/live/threats`<br>`DELETE /api/live/threats`<br>`POST /api/live/block/{threat_id}`<br>`POST /api/live/threats/{threat_id}/resolve`<br>`GET /api/live/coverage`<br>`GET /api/live/network-threats` | Stored workspace reads and writes. Block advice uses the AI fallback unless external inference is granted. |
| Live | `GET /api/live/devices`<br>`DELETE /api/live/devices`<br>`POST /api/live/devices`<br>`POST /api/live/discover`<br>`POST /api/live/check`<br>`POST /api/live/observe`<br>`POST /api/live/sync-active` | Device GET is stored-only. Device and activity intake require monitoring. Explicit discovery requires active scan. Manual domain checks require URL network. Domain intake requires monitoring and URL network. |
| Live | `POST /api/live/simulate-intrusion`<br>`DELETE /api/live/simulate-intrusion`<br>`POST /api/live/demo-attack`<br>`DELETE /api/live/demo-attack`<br>`GET /api/live/autoscan`<br>`PUT /api/live/autoscan` | Simulation routes operate on local synthetic state. Autoscan GET initializes a disabled configuration when absent. Configuration updates require active scan. |
| Tracking | `POST /api/live/tracking/start`<br>`POST /api/live/tracking/stop`<br>`GET /api/live/tracking/{session_id}`<br>`GET /api/live/tracking/results/{session_id}`<br>`GET /api/live/tracking/{session_id}/results`<br>`POST /api/live/fleet/track-all`<br>`GET /api/live/fleet/status`<br>`POST /api/live/fleet/stop-all`<br>`GET /api/live/fleet/lateral-graph` | Starts require monitoring. Reads and stops remain available. Stored counters remain available when collection is denied. |
| URL analyzer | `POST /api/url-analyzer/analyze`<br>`GET /api/url-analyzer/history` | New analysis requires URL network. History reads stored data. |
| Scan | `POST /api/live/deep-scan`<br>`POST /api/live/deep-scan/{ip}`<br>`POST /api/live/deep-scan-range`<br>`GET /api/live/deep-scan/{asset_id}` | Scan starts require the active scan grant and consent. Results read stored data. |
| Report | `GET /api/report/cves`<br>`GET /api/report/distribution`<br>`GET /api/report/ml`<br>`GET /api/report/hardening`<br>`POST /api/report/summary` | Stored workspace data and local model information. |
| Net | `GET /api/net/subnets`<br>`GET /api/net/vlans`<br>`GET /api/net/topology` | Stored workspace network topology. |
| Forecast | `POST /api/v1/forecast`<br>`GET /api/v1/forecast/benchmark/{scenario}`<br>`GET /api/v1/forecast/demo/{scenario}`<br>`GET /api/v1/mitre` | Local capture or sample processing. Sample GETs are read-only. |
| Dashboard | `GET /api/dashboard`<br>`GET /api/stats`<br>`POST /api/recompute` | Workspace status and local recomputation. |
| AI | `POST /api/remediate`<br>`POST /api/impact`<br>`POST /api/predict` | Workspace analysis and advice. External inference requires a grant and respects mock mode. |
| Ingest | `POST /api/ingest` | Bounded machine-authenticated telemetry intake. |
| Netconfig | `POST /api/netconfig/analyze`<br>`GET /api/netconfig/last` | Consented analysis of stored topology and declared settings. Reads stored results. |

## Evidence and rollback

The operation count comes from in-process OpenAPI inspection on an in-memory SQLite configuration with OS network access denied. Inspection did not execute route handlers or start workers. Runtime checks and build evidence are recorded in the implementation status. Native socket binding, broker authentication, a packaged offline renderer, and clean-machine behavior require later verification. [Implementation status](IMPLEMENTATION_STATUS.md).

Remove developer grants and restart the legacy process to disable those integrations. The runtime policy, guards, and static desktop build add no data migration. An L04 code rollback does not require a database restore. Keep the legacy browser build separate from desktop artifacts. L05 adds workspace readiness, L06 builds the supervisor, L07 authenticates the sidecar boundary, and L08 connects the renderer. [L05 workspace readiness](IMPLEMENTATION_STATUS.md#l05-implementation-on-2026-11-28), [L06 launcher](L06_NATIVE_SPIKE.md#launcher-and-historical-l06-readiness), [L07 authenticated readiness](L07_BROKER_BOUNDARY.md#authenticated-readiness-and-renderer-status), [L08 desktop workspace](L08_DESKTOP_WORKSPACE.md).
