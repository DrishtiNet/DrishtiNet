# 14 / Cross-platform implementation and support matrix

Initial reference target proposed: macOS Apple Silicon. This is an engineering sequencing recommendation, not a founder-confirmed OS decision. Confirm at ticket L00. Windows x64 is next for commercial reach; Linux x64 follows when distribution/capture compatibility is proven. Do not claim support from compilation alone. Choose minimum supported OS versions based on actual Tauri/WebView, Python/runtime, security updates and native collector requirements; document tested versions at release rather than promise untested ranges.

| Concern | macOS | Windows | Linux |
|---|---|---|---|
| Native shell | WKWebView | WebView2 | WebKitGTK, distro-dependent |
| User directories | Application Support / Caches APIs | LocalAppData API | XDG data/config/cache |
| Secrets | Keychain | OS credential protection | Secret Service where available; fail closed if unavailable |
| Default capture | Unprivileged interface/socket metadata where available | Supported IP/connection APIs, per-field permissions | Supported proc/netlink or equivalent APIs, per-field permissions |
| Optional richer capture | BPF/approved least-privileged mechanism after testing | Approved capture driver or OS mechanism only if required and licensed | Scoped libpcap/capabilities if needed |
| Installer candidate | Signed notarized DMG with app bundle | Signed MSI or NSIS installer | AppImage or distro package; verify runtime dependencies |
| Service option (later) | User-authorized launch agent/helper | Explicit Windows service/task | User systemd service when supported |

All entries are candidates, not assertions of already implemented capability. Native collector must expose feature-by-feature probes; connection table metadata is not PCAP, and permission for one source does not imply another. Do not bypass system protection or require disabling security tools. Avoid requesting Accessibility, browser automation or full disk access for basic network monitoring. No elevated GUI or engine. If optional Windows capture requires Npcap or another driver, review licensing, install consent, signatures and uninstall behavior before bundling; do not auto-install. On Linux, AppImage may depend on installed system libraries or FUSE; test the exact distribution and provide documented alternative where needed.

## Platform adapter interface

Expose `probe()`, `preview_scope()`, `start(policy, sink)`, `pause()`, `stop()`, `health()` with uniform events and per-field availability. Use compile-time target guards and runtime capability checks. No parsing assumptions from macOS `route`, `ifconfig en0`, AppleScript, Linux `ip`, or platform-specific ping flags carried into other OSs. Fixed native APIs preferred. Local IPC and child-process cleanup use tested platform primitives. Handle path Unicode, spaces, case sensitivity, reserved names, long paths, sleep/resume, no network, interface change, firewall and restricted user profiles. Timezone/clock changes must not corrupt ordering.

## Per-target qualification

- Build actual installer on supported native runner/architecture; verify correct target triple and dependency closure.
- Clean OS user without Python/Node/Docker: offline install/launch, create workspace, import fixture, graph/forecast when compatible, report, backup/restore, quit/reopen.
- Permission denied/revoked, collector visible pause/stop, tray and restart, network/sleep transitions, corrupt pack, sidecar crash, update/uninstall preserving or explicitly removing data.
- Measure memory, CPU, startup, disk and capture throughput; verify code-signature checks and no external data egress.
- Record OS version, architecture, hardware, installer hash, exact commands and known issues. Feature matrix uses `verified`, `limited`, `unsupported`, `not_tested`. Do not ship or advertise target until its specific release gates pass.
