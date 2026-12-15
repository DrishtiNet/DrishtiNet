# 15 / Packaging, signed releases and distribution

## Build strategy

Deliver a native installer containing compiled React assets, Tauri broker, packaged local Python engine, required runtime libraries and validated redistributable baseline intelligence artifacts. Optional larger models provided as signed manual packs. No end-user developer tools or hosted service. Distinguish offline installation from an installer that downloads prerequisites; first release must document and validate clean offline install including any legally redistributable prerequisites. If an OS webview/runtime is required and unavailable, include approved offline installer or clearly list requirement before download. Do not claim completely self-contained when platform requirements remain.

Use target-specific sidecar binary names with Tauri `externalBin` and target triple as required by [Tauri documentation](https://v2.tauri.app/develop/sidecar/). A launcher plus runtime resources may be needed for one-dir Python packaging; verify resource paths and native dynamic library lookup. Pin Python version and dependencies including binary wheels per target, Cargo.lock, frontend lockfile and build images. Record model and license manifests. Build native dependencies on supported runner; verify actual architecture; don't rename incompatible executable to fake support. Avoid packaging training datasets, developer docs, secrets, tests containing credentials, demo seed DB, unneeded SDKs and raw data. Include third-party notices and SBOM.

## Release pipeline (build infrastructure only)

1. Clean tagged source; lint, type checks, unit/integration tests, secret and dependency scans; check lockfile changes.
2. Build native and sidecar artifacts reproducibly to extent possible; generate per-target inventory and SHA-256 hashes. Validate artifact contents and load required ML operators offline.
3. Sign all platform-required nested executables/libraries and final package with appropriate verified developer identity; macOS notarization/stapling, Windows code signing/timestamping, Linux detached signatures/checksums as applicable. Secrets only in protected release environment; never commit signing keys. Signing/notarization may need network during release building, not customer runtime. Treat absence of identities as blocker for signed public release; internal builds clearly labelled.
4. Run clean-machine offline smoke, resource budget, malicious-input and update/rollback gates. Keep actual evidence. Promote only passing target artifacts; do not mark unsigned dev output public-ready.
5. Publish immutable static release files, signed manifest, release notes, checksums, SBOM and minimum OS/architecture. A static download page or user-managed file distribution is optional; no backend needed. Verify distribution rights and authenticity before publishing.

## Update and uninstall

Initial release supports manual signed installer updates and offline pack imports. Do not require an update server or check Internet at launch. Optional future update check may read signed static manifest only after user opt-in; no device identifiers, evidence or analytics. Validate signature against trusted key, expected publisher, architecture, version and hash before installation. Pin/rotate update keys through documented trusted channel. Prevent downgrade to known vulnerable version; allow explicit compatible rollback only after review. Do not implement custom insecure auto-updater. See [Tauri updater](https://v2.tauri.app/plugin/updater/) when evaluating optional future support.

Before upgrade stop capture, drain jobs, close DB, create validated backup, check space and compatibility. Installer must not wipe workspace. If schema migration fails, preserve old DB and safe recovery; binary downgrade may not read newer schema, restore paired backup only with explicit confirmation. Uninstall stops services, removes binaries and opt-in helper/driver where safe, lets user choose retain/export/delete data; never silently delete evidence. Document how to revoke permissions and delete keychain entries on user request.

## Acceptance

Verify exact installer and sidecar hashes, signed nested artifacts, model provenance, offline clean installation, launch without dev tools, no network egress, no untrusted binary loads, space checks, repair, interrupted update, rollback and uninstall on each supported target. Record package size, installation time, signature status and any prerequisite. CI success alone is not proof of an installable release.
