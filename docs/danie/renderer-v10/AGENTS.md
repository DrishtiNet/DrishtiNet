# V10 desktop visual record

> L2 | Parent: [DANIE documentation](../AGENTS.md)

On 2026-12-01, the built desktop renderer opened 14 macOS destinations in Chromium 158.0.8127.38 and WebKit 27.2. Each browser exercised widths of 320, 375, 768, 1160, 1440 and 1920 px in both appearances with reduced motion. The 336 route and viewport combinations stayed within one CSS pixel of the document and main content widths. Wide tables and diagrams scroll inside their own regions. Both runs completed with zero page errors and zero unexpected IPC operations.

| Screenshot | State exercised |
| --- | --- |
| [Devices · 320 px · light](devices-320-light.png) | WebKit, first page of 16 public registry records, expanded endpoint identity |
| [Enrollment · 375 px · light](enrollment-375-light.png) | WebKit, new workspace, Add device opens host and join methods |
| [Peer monitoring · 375 px · dark](peer-monitoring-375-dark.png) | WebKit, expanded peer with recorded bilateral approval, counter-only coverage and a counter from an unknown grant period |
| [Saved flows · 375 px · dark](flows-375-dark.png) | Chromium, 16 IPv6 records, committed source and time, partial coverage and keyboard-selectable detail |
| [Selected incident · 375 px · dark](incident-375-dark.png) | WebKit, persisted coverage warning with a counter reference and an inbox-only permission outcome |
| [Intelligence and privacy · 768 px · light](intelligence-768-light.png) | WebKit, saved incident with its opening time, served laboratory profile and unknown training authorization |
| [Degraded overview · 768 px · light](degraded-768-light.png) | WebKit after an appearance switch, three independent read failures and available local counter status |
| [Graph · 1160 px · dark](graph-1160-dark.png) | Chromium, fit to view, directed connections and selected asset with its neighbor list |
| [Overview · 1440 px · light](overview-1440-light.png) | WebKit, registry counts and a gap between committed counter samples |
| [Evidence · 1920 px · dark](evidence-1920-dark.png) | Chromium, stored snapshot, evidence coverage and unknown values |

The driver served the release build on loopback. The in-page IPC fixture supplied every identity, address, timestamp and counter. It exercised the enrollment chooser without creating an invitation, inspected stored flows and graph selection, opened an incident detail, returned focus to its row, retried failed reads and opened Recovery and AI settings with the engine unavailable. The check waits for WebKit to apply the new palette before taking a screenshot.

## Repeat the renderer check

Build with `npm --prefix frontend run build -- --mode desktop-release`. Run `node frontend/src/desktop/rendererVisualCheck.cjs` with Playwright Core and its Chromium and WebKit browsers available. The runner prints the temporary screenshot directory. When using an existing tooling installation, set `PLAYWRIGHT_CORE_PATH` to its playwright-core module. `CHROMIUM_CHANNEL` and `WEBKIT_EXECUTABLE` select the installed browser builds. The recorded run used the Chrome channel and the Playwright WebKit 2388 launcher. [Visual test](../../../frontend/src/desktop/rendererVisualCheck.cjs)

The installed two-device enrollment, capture permission, OS notifications, and Windows installer journeys need native qualification. [Implementation checkpoint](../../IMPLEMENTATION_STATUS.md#v10-desktop-renderer)

[PROTOCOL]: Update this header on change, then check AGENTS.md
