# 06 / Native monitoring and authorized endpoint collection

## Scope and capability model

Existing `agent/drishti_watch.py` is a macOS-oriented prototype using shell/AppleScript collection and analyst auth; `backend/app/services/traffic/` has capture, flow, session and fleet logic. Preserve flow normalization and valuable detectors, not unsafe collection assumptions. First release monitors its own endpoint using OS-native metadata APIs or a proven limited adapter. Passive local inventory and import remain useful without packet capture. No implicit visibility into every device behind a switch, encrypted payload, Wi-Fi client isolation or VPN. Display actual source and coverage.

Define `CollectorCapability` (source, supported, permission_required, permission_granted, scope, data_types, granularity, reason); negotiate per OS at launch. Define `CapturePolicy` (workspace, allowed interfaces, owned device IDs, optional explicitly approved CIDRs, mode, data fields, cadence, max rate, expiry, revision). Authorization derives from current local principal and policy, not renderer flags. Default paused until user opts in. Clear status and pause/stop; changing scope requires confirmation. Active inventory is a distinct opt-in with limited rate, size, time and approved ranges; no public-range discovery by default. No hidden startup, persistence, browser tab scraping, keylogging, decrypted content or arbitrary remote commands.

## Native collector design

Rust collector or small audited existing adapter sends versioned metadata to broker/engine. Start with unprivileged socket/connection/interface observations; represent unavailable fields as null with coverage reasons. For authorized richer capture use least-privileged platform-specific mechanism; never run GUI or analysis engine elevated. Validate native calls and timeouts; subprocesses use fixed argv, no shell string interpolation and explicit executable resolution. Cancel promptly; bound event rate and memory. Clock UTC + monotonic sequence; record observed vs received time and boot/generation. Stable random install/device identity, not hostname or MAC alone. Record address observations over time; same IP across VLANs/sites is not same device. Optional process attribution off by default.

Local producer authentication uses broker-issued scoped capability, restricted to its own device/session; no human account password or shared org token. Verify identity/generation and schema at ingestion, deduplicate sequence, enforce policy server-side. Heartbeat includes capability and state, not personal content. Never silently continue unauthenticated. Offline bounded spool only in user-private location; stop/revoke closes handles and stops admission. Capture loss, dropped batch counts and stale status surface in UI.

## Optional paired LAN helper (later, separate gate)

Only if customer needs multi-device visibility, add customer-managed helper on expressly authorized devices. Default app does not listen on LAN. Prefer manual evidence import or user-approved direct pairing; never require central relay. Specify local authenticated encrypted connection (e.g. mutually authenticated TLS), per-device keys, explicit short-lived pairing grant, fingerprint verification, renewal/revocation, allowlisted bind interface and local firewall consent. No shared demo identity, no Internet discovery, no automatic remote command path. If peer transport cannot be secured on target OS, do not ship it. Store incoming device data with workspace identity and provenance. Revoke stops ingest immediately; disable network listener when feature is off. Detailed protocol requires an ADR and review before implementation.

## Acceptance

- Permission-denied, unsupported and revoked states do not fake traffic; import-only remains operational.
- Capture cannot exceed approved interface/device/range or continue after quit by default. Permission and policy tests use an owned lab, not third-party networks.
- Known local test connection produces expected metadata and no payload/browser history; rate limits and drop counters verified.
- Sleep, interface removal, VPN, DHCP/address change and restart do not merge unrelated identities or invent visibility.
- No collector uploads to vendor destinations. Local-only credentials cannot invoke destructive or analysis-admin operations.
