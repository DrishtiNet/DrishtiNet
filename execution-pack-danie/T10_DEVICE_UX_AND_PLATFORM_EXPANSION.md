# T10 — Finish device-first product experience and qualified platform plan

Extend current premium native desktop rather than redesigning unrelated website. Use existing styles and source capabilities. All controls must be real and capability-gated. First macOS host+endpoint mode. Windows and mobile are not promised by this pack without OS permission/driver/entitlement and target evidence.

## Requirements and acceptance criteria

### DN-U01 — Device-centric navigation and enrollment UX
**Depends on:** DN-P05, DN-A05.

Add or refine Devices, pairing, Monitor, Alerts, device detail and model-health surfaces. Show QR/code/file, verified peer identity, scope policy, warm-up, last seen vs commit, counter/flow coverage, no fake live metrics. Native trusted consent for sensitive actions. Keyboard navigation, compact data density, neutral light/dark, readable tables/charts and accessible status semantics.

**Acceptance:** Real renderer interactions tied to typed IPC and committed state, pending/error/empty/denied/revoked/stale paths tested; actual render review narrow and desktop widths, no placeholder buttons.

### DN-U02 — Policy, privacy and learning review controls
**Depends on:** DN-A03, DN-R04.

Add source/retention controls, device and host pause/revoke, redacted export, alert preferences, authorized training selection, candidate review and rollback. Do not expose credentials or native listener controls as arbitrary user input. Explain scope changes, exact consent and what data is missing. Distinguish notified vs inbox-only.

**Acceptance:** End-to-end state and denial/rollback UI tests; no hidden auto training, no secrets in renderer state; actual selection and persisted outcomes verified.

### DN-U03 — Host-unreachable and background behavior
**Depends on:** DN-A01.

Default to current session-only monitoring; on host loss show stale and follow bounded approved buffering or stop policy. Evaluate separate user-approved persistent service and optional on-device scoring only if actual platform lifecycle/permissions allow. Design reconnection with current identity, grant and sequence reconciliation. No developer relay or forced remote tunnel.

**Acceptance:** Sleep/quit/network loss/reconnect fixtures, no stale publication, visible and revocable behavior, no unsupported claim of off-LAN continuous alerts. Persistent/background support remains blocked until qualified.

### DN-U04 — Windows and Linux capability expansion
**Depends on:** DN-C03, DN-B03.

Map to V8 Windows tester and feature parity. Verify native installer/toolchain before broader claim. Start least-privilege counter collection and platform secure keys; evaluate WFP/libpcap/eBPF only with authorization/rights. Reuse same wire and fixtures. Implement achievable pure/shared logic independent of hardware. No kernel driver install or unsupported permission assumption.

**Acceptance:** Capability and denial states, native toolchain and installed-app evidence when available, exact target tests. Unsupported targets clearly unavailable. Do not count cross-build or shared fixtures as Windows/Linux native.

### DN-U05 — Mobile and gateway expansion
**Depends on:** DN-P01, DN-F01.

Use 08 platform constraints. Design Android companion using secure keys, approved QR enrollment and source selection; VPN only with OS consent and tested user-controlled forwarding, no takeover/hidden monitoring. iOS investigate actual approved entitlement/deployment first. Gateway sources require authorized visibility and explicit time/segment identity evidence; never assume router discovery provides packets. Build portable codecs/contract tests and capability UI where native tooling blocked.

**Acceptance:** Platform-specific permission/lifecycle/visibility and actual device evidence required for advertised collectors. No fake support, no background bypass, no external telemetry relay. A native platform lacking prerequisites recorded BLOCKED or not advertised per explicit scope.

## Verification and evidence

Run renderer suites, desktop build, accessibility checks, actual native click-through when available, portability/golden codec tests. Review website docs and supported capability labels if product UI changes. Record V8 W/UX/release dependencies; no new billing.

## Handoff

T11 uses exact candidate and actual tests. Continue original V8 UI/parity/website backlog where independent.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
