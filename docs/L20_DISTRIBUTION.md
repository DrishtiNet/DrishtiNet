# L20 signed-release distribution gate

**L20 and G5 are blocked.** The release tooling targets macOS Apple Silicon (`aarch64-apple-darwin`). The current build keychain has no usable Developer ID Application identity. Release version, signed artifact, independently provisioned manifest trust, supported macOS versions, redistribution approval, and qualification remain open. Apply this gate to each installer digest and supported target before promotion. [Production plan](PRODUCTION_PLAN.md#dependency-order) · [Implementation status](IMPLEMENTATION_STATUS.md#l20-distribution-tooling).

## Prepare the signed artifact set

Build from clean, tagged source with pinned toolchains and target dependencies. Retain the release checks and secret and dependency scan results. Verify the target architecture and offline loading of required runtime libraries and model operators. Include only the approved release payload. Exclude secrets, developer tools and docs, test material, demo databases and unneeded SDKs. Document OS-provided prerequisites and qualify any separately supplied offline prerequisites for the exact target.

On the approved Apple Silicon release builder, freeze the engine with the approved pack trust configuration. Pass the prepared engine directory to the signed build. Use an approved signing identity installed in the build keychain and a new destination. Supply the public certificate identity string and Team ID. Keep the private key in the protected release environment.

```sh
bash scripts/release/build_signed_macos.sh "$DEVELOPER_ID_APPLICATION" "$TEAM_ID" \
  "$FROZEN_ARM64_ENGINE_DIRECTORY" "$NEW_OUTPUT_DIRECTORY"
```

Complete Apple notarization and stapling through the approved release process before recording the final DMG digest. Inspect the app from that final DMG when generating the bundle inventory. Use the exact package JSON, Cargo lock and Python freeze environment from that build. Run these commands with the release operator's Python 3.11+ environment. The app installer has no separate Python requirement.

```sh
python3 -B scripts/release/inventory_macos_bundle.py "$VERIFIED_MOUNTED_APP" \
  --artifact-sha256 "$FINAL_DMG_SHA256" > "$EVIDENCE_DIRECTORY/bundle-inventory.json"
python3 -B scripts/release/inventory_macos_bundle.py "$VERIFIED_MOUNT_ROOT" --dmg-root \
  --artifact-sha256 "$FINAL_DMG_SHA256" > "$EVIDENCE_DIRECTORY/installer-inventory.json"
cargo metadata --format-version 1 --locked --offline --filter-platform aarch64-apple-darwin \
  --features custom-protocol --manifest-path frontend/src-tauri/Cargo.toml > "$EVIDENCE_DIRECTORY/cargo-metadata.json"
python3 -B scripts/release/generate_sbom.py --artifact-sha256 "$FINAL_DMG_SHA256" \
  --python-site-packages "$FROZEN_PYTHON_SITE_PACKAGES" \
  --bundle-inventory "$EVIDENCE_DIRECTORY/bundle-inventory.json" \
  --installer-inventory "$EVIDENCE_DIRECTORY/installer-inventory.json" \
  --cargo-metadata "$EVIDENCE_DIRECTORY/cargo-metadata.json" > "$RELEASE_DIRECTORY/$SBOM_BASENAME"
```

The draft binds mounted app and installer file and symlink records to the candidate digest and records declared Cargo licenses. It links a loose frozen Python distribution notice to its versioned component when one freeze RECORD entry matches the file's exact path, size and SHA-256. Ambiguous records, symlinks and mismatches remain unmatched. The outer inventory identifies the app tree, the standard Applications alias and other mounted files without following the alias. The SBOM records outer files separately from the app and requires both inventories to identify the same candidate. Reconcile embedded components, installer file origins and redistribution notices before approval. The Cargo resolve graph describes dependencies for the selected build inputs. Trace actual packaged bytes and static linkage separately. Generate the manifest after the artifacts are final. Use the release build's supported minimum macOS and target workspace schema.

Retain the exact PyInstaller builder `PYZ-00.pyz` and `PYZ-00.toc` and their digests. Use `inventory_frozen_python.py` with the verified mounted `drishtinet-engine`, those builder records and the exact freeze source roots. When the archived bytes and provenance match, pass the inventory to the SBOM generator with `--frozen-python-inventory` and `--frozen-python-inventory-sha256`. The generator checks the regular mounted engine's size and digest and the exact versioned freeze METADATA and RECORD matches. This adds PYZ membership and source attribution. Embedded native files, renderer provenance and license closure remain separate. [Inventory tool](../scripts/release/inventory_frozen_python.py)

The internal macOS builder preserves those files in `.builder-evidence/` with their checksums and the exact DMG and engine digests. Verify the checksums, then pass the path recorded in `PYZ-ORIGIN.txt` as `--original-builder-pyz` when inventorying the copied archive. Keep the TOC and original path with local build evidence. Retain the redacted inventory in the artifact review record. [Internal builder](../scripts/installer/build-internal.sh)

```sh
python3 -B scripts/release/release_artifacts.py generate "$RELEASE_DIRECTORY" \
  --release-id "$APPROVED_RELEASE_ID" --version "$APPROVED_VERSION" \
  --min-macos "$MINIMUM_MACOS" --workspace-schema "$TARGET_WORKSPACE_SCHEMA" \
  --source-revision "$SOURCE_COMMIT" --team-id "$TEAM_ID" --bundle-id "$BUNDLE_ID" \
  --installer "$DMG_BASENAME" --sbom "$SBOM_BASENAME" --release-notes "$NOTES_BASENAME" \
  > "$RELEASE_DIRECTORY/release-manifest.json"
```

Use `manifest_signature.sign_manifest` in the protected signing environment with the approved Ed25519 key object. Save the raw 64-byte result as `release-manifest.sig` and preserve the exact manifest bytes. Verify all three artifacts with the independently provisioned release publisher root before installation. The manual verification helper requires the existing `cryptography` dependency. [Offline update verification](L20_OFFLINE_UPDATE.md#verify-the-release-offline) · [Tool map](../scripts/release/AGENTS.md).

The authoring command requires the CycloneDX subject reference and its SHA-256 field to identify the same installer as the manifest. It rereads the SBOM under the hashed size and digest before accepting the binding. Composition completeness and redistribution rights remain separate release decisions.

## Artifact and evidence chain

| Required record | Acceptance evidence | State |
| --- | --- | --- |
| Final installer | Record the exact filename, byte count and full SHA-256 of the final DMG after signing, notarization and stapling. Tie it to the release version, source tag and commit, build provenance, pinned toolchain and lockfiles, app and engine versions, bundle ID, workspace schema and supported macOS versions. Inventory the complete app and record the sidecar and checkpoint digests. Confirm that qualification and proposed distribution use the same DMG bytes. | `pending` |
| Apple signing and notarization | Identify the approved Apple Developer ID signing identity, Team ID and certificate fingerprint. Retain verification output for the final installer, app and required nested code, including the sidecar and native libraries. Retain Apple's accepted notarization result with submission ID and the record tying the submitted artifact to the final stapled DMG. Retain ticket validation and clean-machine Gatekeeper acceptance with normal macOS security settings enabled. | `pending` |
| Authenticated artifact manifest | Sign the exact manifest bytes. Provision the expected publisher and manifest verification root through an independently authenticated release channel before using the release media. Record the key ID and offline signature verification. Bind the release and target to the installer filename, byte count and SHA-256, expected Team ID and bundle ID, and the identities and digests of companion artifacts. Verify the manifest before trusting its entries, then compare the local DMG byte count and digest before mounting. Record authenticated previous-release artifacts for rollback. [Offline update procedure](L20_OFFLINE_UPDATE.md#verify-the-release-offline). | `pending` |
| SBOM and notices | Retain a versioned SBOM and third-party notices for the exact packaged target. Reconcile the SBOM against both the extracted payload and pinned inputs, including the renderer, broker, frozen Python engine, bundled native dependencies and model components. Cross-reference data and other non-software assets in the release inventory. Record the version, provenance, license and applicable obligations for each component. Resolve unexplained additions, omissions and version discrepancies before approval. | `pending` |
| License and IP approval | Retain the reviewer, decision and provenance for code, dependencies, bundled assets, model weights, intelligence snapshots and datasets used for training or evaluation where applicable. Record applicable use and redistribution rights, terms, and required notices or attribution. Match approvals to the versions or digests actually used and identify what ships. Exclude raw or training data unless its inclusion and redistribution are approved. [Redistribution review](#redistribution-review) · [Offline evaluation](L15_OFFLINE_EVALUATION.md). | `pending` |
| Release notes | Approve notes for the exact version and target. State supported macOS and architecture, offline prerequisites, workspace compatibility, update and rollback limits, uninstall data choices, and known issues. Limit claims to the measured capacity and qualified features. [Release notes](L20_RELEASE_NOTES.md). | `pending` |

Any change to final installer bytes creates a new candidate identity. Bind evidence to the new digest and repeat affected qualification. Use separate records for keyed and unkeyed builds.

For an Apple Silicon candidate, run [the embedded renderer inventory](../scripts/release/inventory_embedded_renderer.py) against the read-only mounted app, the matching bundle inventory, the exact Vite release output and that build's Cargo `release/build` tree. Retain the output under the installer digest. It covers eager and deferred renderer files and checks the installed broker digest. Record bundled module ownership, license and notice closure separately.

## Redistribution review

Confirm founder and contributor rights, applicable hackathon or program terms, and permissions for artwork, the product name and trademarks. Use only approved claims of endorsement. For each redistributed component record the source URL or provenance reference, exact version or digest, applicable license or grant, commercial use and redistribution scope, restrictions, and required notices. Review dataset permissions and trained-weight permissions separately. Include the DMG contents, the nested application and embedded components, any supplied offline prerequisites or update media, and each separately published model or intelligence pack. Obtain a dated maintainer decision and have qualified counsel review unresolved rights and commercial release terms. Withhold artifacts with unresolved rights. [Redistribution inventory](L20_REDISTRIBUTION_INVENTORY.md#release-gate).

## Qualification prerequisites and outcomes

| Required record | Acceptance evidence | State |
| --- | --- | --- |
| L19 handoff | Require a completed L19 handoff bound to the signed candidate. Retain candidate identity, reference-hardware measurements with stable Fixture A and visible bounded degradation for B/C, both offline observation runs, native end-to-end and recovery outcomes, and the defensive security review. Resolve every high or critical security finding. [L19 qualification](L19_QUALIFICATION.md). | `pending` |
| L16 distribution prerequisites | For shipped or advertised offline intelligence, require approved Ed25519 public roots from the authenticated release channel, publisher-signed qualification revisions, and approved provenance and redistribution rights for the exact source snapshots and packs. Qualify the keyed candidate offline for signed import, tamper and unknown-key rejection, freshness, unknown installed versions, and prior-pack rollback. Missing provisioning blocks the affected release. Record any approved scope that excludes pack capability and verify its unavailable state. [L16 pack qualification](L16_OFFLINE_INTEL_PACK.md). | `pending` |
| Clean offline install and update | On each supported clean Apple Silicon configuration, use local media, provisioned public trust, normal Gatekeeper enforcement, no developer tools, and OS-enforced external network denial with authenticated loopback available. Record exact macOS build, install time, package size, signature status and prerequisites. Verify fresh launch and manual update from the supported prior release on a populated synthetic workspace. Confirm native code loads only from approved locations. Exercise bad manifest and artifact inputs, incompatible versions, insufficient space, repair, and interrupted replacement and migration. Verify backup and separate restore, schema and record integrity, and pack state where applicable. [Offline update cases](L20_OFFLINE_UPDATE.md#qualification-cases). | `pending` |
| Offline rollback | Reverify and install the complete compatible previous signed bundle. Restore the verified pre-update workspace into a separate private root with its matching spool and applicable signed packs. Open the recovered root through the authenticated paired selection and verify the backup-point records and retained upgraded state. Record both installer digests, schema versions, and observed recovery outcome. [Paired rollback procedure](PAIRED_ROLLBACK.md#open-the-completed-copy-on-the-next-launch) · [L19 recovery](L19_RECOVERY.md) | `blocked` pending qualification with the exact compatible signed prior bundle and owner-approved recovery material |
| Offline uninstall | Confirm the app, engine and helpers exit and their listeners close on quit. Confirm bundle removal preserves workspace data, spool, packs, exports, backups and Keychain access by default. Verify compatible reinstall with retained data and recovery with the retained Keychain key. Exercise explicitly approved cleanup and Keychain deletion with disposable data. [Uninstall qualification](L20_UNINSTALL.md#qualification). | `pending` |

## Gate decision and evidence retention

- `pending` means a required result awaits qualification or review. Every row starts here.
- `pass` requires approved evidence for every applicable row on the exact candidate and supported target, with zero unresolved high or critical security issues. Record the basis and approval for each inapplicable row.
- `blocked` means a required prerequisite is unavailable, such as the Developer ID identity, approved rights, clean target, signed previous release, L19 handoff, or applicable L16 provisioning. Record the owner and missing prerequisite.
- `fail` means observed evidence violates a requirement, such as a digest or identity mismatch, rejected notarization, unauthorized redistribution, unreconciled SBOM, data loss, or an unresolved high or critical finding. Record the outcome and owner. Missing or unusable evidence prevents a pass in every state.

Retain the immutable release artifacts, manifest and signature, provenance, verification outputs, legal and security decisions, and redacted qualification records in approved release storage indexed by release version, target and final installer SHA-256. Record the reviewer, decision date, evidence references, run IDs, commands with sensitive values redacted, observed outcomes and known gaps. Keep credentials and private signing keys in the protected release environment. A G5 pass supports approved release review. Private beta and public launch require their respective approvals. [L21 signed release handoff](L21_RELEASE_HANDOFF.md) · [Private beta and public-launch decisions](L21_BETA_GATE.md#founders-public-launch-decision).

For public launch review, retain the measured platform, capacity and served-model evidence, the threat model and security review, and a customer-facing privacy notice grounded in the observed data collection and egress inventory. Identify the data fields and purpose, permission scope, retention, backup and deletion limits, optional online operations and consent for support diagnostics. Limit terms of use to authorized devices and networks. Publish supported versions, a security contact, coordinated disclosure and the signed patch process. Require an independent security assessment before higher-risk deployments. [Validated claims](L21_VALIDATED_CLAIMS.md) · [Support and recovery](L21_SUPPORT_GUIDE.md).

## Ad hoc internal path

The existing `.internal-ad-hoc.dmg` path is for authorized internal testing. Preserve its full digest, provenance and evidence in approved internal storage. Developer ID signing, notarization and clean-machine evidence for the final signed artifact remain required for G5. [Internal installer](L09_INTERNAL_INSTALLER.md) · [L19 candidate](IMPLEMENTATION_STATUS.md#l19-testing-team-build-on-2026-11-28).
