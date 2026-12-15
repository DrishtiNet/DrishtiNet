# 15 | Windows x64 native tester and staged feature parity

**IDs:** W01–W06. **Depends on:** 02 packaged runtime and applicable feature contracts. Baseline Windows tester exposes only engine status, Inventory, Graph and read-only Diagnostics. Previous cross-check lacked `llvm-rc`; verify current toolchain. Use `docs/MASTER.md`, `INSTALL.md`, `scripts/installer/build-internal-windows.ps1`, Windows capabilities and native lifecycle modules.

## Execute

- **W01 Build feasibility:** inspect native x64 host or authorized build environment, MSVC/SDK/resource tooling, locked dependencies, offline WebView2 packaging and frozen CPU engine recipe. Fix independently achievable source/build issues. Do not install system dependencies or acquire hardware without authorization. Cross-check is not linking or installation.
- **W02 Qualify existing tester:** on authorized Windows x64, build the documented per-user NSIS installer, verify artifact digest, install offline on disposable standard-user profile without development runtimes, test account-free startup, scoped reads, ACLs, single instance, normal/forced quit, engine cleanup, workspace reopen and interrupted publication.
- **W03 Platform adapters:** port native permissions, file grants, workspace recovery, telemetry sources and secure Credential Manager under the shared typed contracts. Keep missing platform capabilities disabled. Never reuse macOS-only permission assumptions or grant broad Windows capabilities indiscriminately.
- **W04 Incremental parity:** qualify each slice before enabling it: import/export and forecast, capture review, evidence/Twin/advisory reads, authorized monitoring, pairing/fleet, backup/recovery and optional AI providers. Respect exact Windows-native credential and egress qualification. Use platform-independent fixtures where possible, not mocked Win32 calls as installed-app evidence.
- **W05 Tests:** validate ACL failures, path safety, process ownership/Job Object lifecycle, stale generation, writer lease, recovery, permission-denied state and offline isolation. Re-run affected cross-target, native and renderer checks with actual commands and report warnings/failures.
- **W06 Scope:** update parity matrix and Windows documentation to reflect only qualified capabilities. macOS Intel, Linux x64 and Windows ARM64 remain unqualified unless the owner explicitly expands target scope and appropriate evidence exists.

## Acceptance

- Windows tester builds/installs/runs on native supported x64 or precise native prerequisites are recorded as blocked.
- Each exposed command has Windows-native authorization, lifecycle and verification; missing features remain visible in parity tracker, not falsely complete.
- Windows standalone install needs no customer Python/Node/database server; core is account-free and offline.
- Source/fixture work continues if native hardware is unavailable. Commercial Windows claims require candidate-specific native evidence.

**Handoff:** 16_RELEASE_QUALIFICATION.md. Do not let a missing Windows host block macOS product improvements.
