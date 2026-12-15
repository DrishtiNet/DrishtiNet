# 04 / Native desktop shell

## Tauri integration

Create a Tauri 2 application around existing `frontend/`; do not scaffold a second design system. Pin Rust toolchain, Cargo.lock, package manager, frontend lockfile and Tauri versions. Production embeds the Vite static output and starts the native broker, not Vite or a remote web URL. Keep `npm run dev` as explicit browser-development transport where useful. Set app identifier and user-data path once with maintainer approval; changing it later may orphan user data. Store runtime paths using platform APIs, not cwd, repository location or hardcoded home directories.

Proposed Rust modules: `app_state`, `commands`, `engine_supervisor`, `engine_transport`, `workspace`, `secrets`, `permissions`, `collector`, `egress`, `diagnostics`, `release_artifacts`. Use small modules and dependency injection for tests. Do not expose general-purpose commands (`execute`, `http_request`, `read_file`, `write_file`, `open_url`) to renderer. Native dialogs issue bounded file handles or short-lived opaque grants; verify paths again at use time. No arbitrary process spawning by JavaScript. Tauri capability scope limited to trusted main window; shell/network/fs plugins denied unless specific documented capability needed. Use a restrictive CSP for compiled assets; evaluate framework needs rather than turning CSP off. Deny remote navigation, external drag-and-drop HTML and untrusted inline scripts; external docs opened by explicit user action in browser after validation.

## Frontend transport

Refactor `frontend/src/api/client.ts` behind `ApiTransport` with `DesktopTransport` (typed Tauri invoke) and `DevHttpTransport` (existing fetch). Desktop uses a fixed command mapping and typed responses, never a caller-supplied arbitrary path or headers. `AuthProvider` becomes local workspace session provider in desktop profile; preserve developer auth path separately. Route guard waits for workspace/engine readiness, not remote login. Map existing feature APIs incrementally, with real empty/unsupported states. No access token in WebView storage. Remove 1-click demo login from release assets; samples only in separate workspace.

Progress events use bounded channels; UI applies snapshot/delta with sequence, coalescing and cursor resync. Never push every packet to renderer. Poll fallback only at bounded cadence and stop when hidden. Use cancellation on route change, timeout and engine generation; reject stale response after restart/workspace switch. Distinguish engine unavailable, initializing, ready, degraded, busy and stopping. Render useful recovery options without fake data.

The planned AI Settings view reads provider status independently of engine readiness. Rust owns native configuration, credential entry, approval, bounded requests and cancellation on a separate provider transport. The WebView keeps its IPC-only connection policy. The core Python sidecar keeps its offline contract. [Provider architecture](../../../docs/AI_PROVIDER_ARCHITECTURE.md)

## Lifecycle and tray

Single-instance guard per OS user; focus existing window on duplicate launch; do not start second writer or engine. User chooses quit (stop collection/engine and flush) or explicitly keep monitoring in tray. Default quit stops monitoring. Tray shows capture state, pause, resume, open app, quit. Do not hide persistent collection or silently autostart. First release user-session monitoring only; a persistent OS service is separate consent and security milestone. On sleep/suspend mark coverage gap, resume revalidate interfaces, rotate stale session where needed. Handle network change, permission revocation, engine crash and app update.

## Acceptance

- Compiled shell works without browser/dev server; no remote assets; no blank white screen while engine starts.
- Dev and desktop transport parity for inventory, graph, forecast and reports using fixtures; desktop is not allowed to fall back to dev URL.
- Unsupported command, stale generation, revoked file grant and wrong workspace denied.
- Duplicate launch cannot produce second database writer. Quit leaves no unintended collector/sidecar. Tray state accurate on permission change and crash.
- Keyboard, screen reader labels, reduced motion and OS scaling; large graph uses virtualization and remains responsive.

Reference: [Tauri v2 capabilities](https://v2.tauri.app/security/capabilities/) and [sidecar integration](https://v2.tauri.app/develop/sidecar/). Validate APIs with pinned versions and platform build output.
