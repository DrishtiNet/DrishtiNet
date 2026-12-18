# scripts/release/

> L2 | Parent: [Project map](../../GEMINI.md)

`build_signed_macos.sh` checks the approved Developer ID identity before staging and builds the signed app and installer.

`assess_macos_app.sh` checks a mounted app's Apple Silicon executables, Developer ID team, bundle identifier, and nested signatures.

`generate_sbom.py` creates an incomplete CycloneDX inventory from pinned dependencies and freeze metadata. It can incorporate locked Cargo license declarations and candidate-matched mounted app and outer installer records. It reports missing, symlinked and mismatched model and preview files against the historical L20 inventory. It matches loose frozen Python notices to unique freeze RECORD entries and links a pinned PYZ inventory to the exact mounted engine and its versioned distribution source records.

`inventory_macos_bundle.py` inventories relative paths and SHA-256 digests for file-level bundle reconciliation. `--dmg-root` inventories the verified mounted installer outside the app and recognizes the canonical Applications link.

`inventory_embedded_renderer.py` binds the mounted ARM64 broker to its bundle inventory, then matches each release renderer file against a unique Tauri Brotli payload in `__TEXT,__const`. JavaScript and CSS must match byte for byte. HTML must match after parsing the builder and Tauri serializations.

`inventory_frozen_python.py` pins the engine and separate builder PYZ archive and table. It checks the table against the original PYZ path when the archive was copied. It matches archived members to unique installed wheel RECORD entries or explicit source roots.

`release_manifest.py` encodes release metadata and verifies local artifacts through bounded, symlink-free reads.

`manifest_signature.py` authenticates exact manifest bytes using independently provisioned Ed25519 trust and signs with a caller-owned key.

`release_artifacts.py` shares L20 signature, artifact, approval, and platform checks between the operator CLI and the rollback installer evidence producer. The producer returns the authenticated DMG entry's fingerprint and signed workspace schema. Gatekeeper, notarization, signed app identity, and prior-bundle replay qualification require separate evidence. Invoke the CLI by path or as `scripts.release.release_artifacts`.

The manifest author's `generate` command reads the exact hashed CycloneDX bytes and checks the SBOM subject against the installer digest before emitting a manifest. The same check remains independent of composition and rights review.

`rollback_bundle_identity.py` exposes `verify_rollback_bundle_identity(directory, *, installer, trusted_root, approval)`. Pass the DMG basename as `installer`. It pins the L20-approved bytes, mounts the private copy read-only, verifies the signed DrishtiNet.app and returns `release_id`, `byte_count`, `sha256`, `architecture`, `cdhash`, and `hash_algorithm`. Compare the first three with the authenticated prior installer and the last three with the independently verified installed app. The release ID limit is 1024 UTF-8 bytes. The arm64 CDHash is the 20-byte truncated SHA-256 CodeDirectory digest in lowercase hex.

## Windows dependency inventory (#60)

[Windows job 150924023844](https://github.com/soumyachk101/DrishtiNet/actions/runs/49064655477/job/150924023844)
at `442a68ad277adc28458dca93d11b26c695ee0996` failed importing the macOS
manifest reader because Windows lacks `os.O_DIRECTORY`. The Windows build
uses a candidate digest, installed Python metadata and Cargo metadata. Only
frozen evidence reads load the bounded POSIX reader; they do not fall back
to ordinary reads when the required flags are missing.

On Linux x64 CPython 3.12.16, the new isolated CLI fixture reproduced that
import failure on the original code. With the fix, the command below passed
all 21 tests. Without the POSIX flags, dependency output stays incomplete
and frozen evidence is refused. Require a hosted Windows rerun to verify the
actual candidate inventory and receipt upload. This is not install evidence.

```sh
python3 -B -m unittest backend/tests/test_l20_sbom_reconciliation.py backend/tests/test_l20_frozen_python_inventory.py -v
```

[PROTOCOL]: Update this header on change, then check AGENTS.md
