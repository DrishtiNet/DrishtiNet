# L20 manual offline update and rollback

The workspace owner installs the complete macOS app from verified local media. A release operator uses independently provisioned trust material to check the release before installation. Updates are manual and work without an update server or a launch-time Internet check. The current app opens the workspace for its bundle identifier. Recovery creates a separate copy, and opening that copy requires a supported operator procedure. [L20 distribution gate](L20_DISTRIBUTION.md#qualification-prerequisites-and-outcomes) · [Uninstall and data retention](L20_UNINSTALL.md#data-that-survives-bundle-removal).

## Verify the release offline

1. Obtain the manifest, detached signature, DMG, SBOM, and release notes. Provision the raw 32-byte Ed25519 public root and approved release ID, version, target workspace schema, Apple Team ID, and bundle identifier through an independently authenticated channel. Keep the root separate from the release directory and L16 pack trust. Approve root rotation through the authenticated channel. [L16 pack trust roots](L16_OFFLINE_INTEL_PACK.md#approved-sources-and-trust-roots).
2. Verify the signature over the exact manifest bytes before reading artifact metadata. Preserve the original byte stream for verification. Stop if the root is unavailable or unknown, the signature fails, or the manifest format is unsupported.
3. Select the authenticated entry for the intended release and target. Before mounting, compare the local DMG's full SHA-256 and exact byte count with the authenticated entry. Both must match. Use the verified copy for installation.
4. Confirm that the release supports the Mac's architecture and macOS version and that it can open the current workspace schema or explicitly migrate it from that version. Review release notes for prerequisites and known vulnerable versions. Stop on a known vulnerable version, an unsupported or unknown version, or an unsupported or unknown migration path. Use the rollback procedure for an owner-approved return to a compatible prior release.
5. Verify the signed app bundle from the verified DMG, including its nested signed components and the expected Apple Team ID and bundle identifier. Keep normal macOS Gatekeeper enforcement and require the release's notarization and stapling evidence for offline installation. Stop on an identity mismatch, invalid signature, or macOS rejection.

The release operator runs step 2 through step 4 with the approved offline Python and `cryptography` environment. Point `RELEASE_DIRECTORY` and `INDEPENDENT_PUBLIC_ROOT` at canonical local paths. `TARGET_WORKSPACE_SCHEMA` is the schema declared for the approved release. Compare the actual existing workspace version separately against the supported migration path before replacing the app.

```sh
python3 -B scripts/release/release_artifacts.py verify "$RELEASE_DIRECTORY" \
  --trusted-root "$INDEPENDENT_PUBLIC_ROOT" --release-id "$APPROVED_RELEASE_ID" \
  --version "$APPROVED_VERSION" --workspace-schema "$TARGET_WORKSPACE_SCHEMA" \
  --team-id "$TEAM_ID" --bundle-id "$BUNDLE_ID"
```

After verification, mount the approved DMG with normal macOS controls. Use the app from that mount and the independently approved IDs for step 5.

```sh
bash scripts/release/assess_macos_app.sh "$VERIFIED_MOUNTED_APP" "$BUNDLE_ID" "$TEAM_ID"
```

The operator attaches separate notarization and clean-target acceptance evidence. The packaged macOS worker includes the L20 verifier for the native parent. Its receipt covers the authenticated release and exact installer fingerprint. Signed app identity and paired replay qualification require separate evidence. [Private installer verification](PAIRED_ROLLBACK.md#private-installer-verification).

## Prepare and install

1. Pause capture, drain jobs and pending spool records as far as the app permits, and quiesce writes. Create a verified private L12 backup at a consistent point. Retain matching spool state for any unacknowledged records, and close the app, bundled engine, and database before replacing the bundle. Confirm there is space for the install, migration staging, and recovery copies. [L12 backup and recovery](L12_STORAGE_RECOVERY.md#backup-and-recovery).
2. Verify that the backup authenticates with the original Keychain key and can recover a separate private workspace with the expected schema, principal, integrity, and records. Record the app and schema versions and the backup point. Keep the pre-upgrade workspace and spool paired with the verified previous signed installer and manifest. Retain the signed intelligence pack files needed to restore the previous pack state, including the active and retained prior envelopes where present. Record their identities and digests. The SQLite archive excludes the spool and signed pack files. [L12 migration and rollback](L12_STORAGE_RECOVERY.md#migration-and-rollback) · [L16 pack staging and rollback](L16_OFFLINE_INTEL_PACK.md#staging-lineage-and-rollback).
3. Install the complete verified app bundle together, including the desktop shell, broker, engine, native libraries, checkpoint, and bundled resources. Keep workspace and recovery data outside the app replacement. Verify the installed bundle's signature and identity before launch.
4. Open the intended workspace by explicit owner choice. For a schema change, follow the supported versioned migration with private staging and preserve the pre-upgrade recovery set. Apply schema changes transactionally where supported and record the source and resulting schema versions and validation results. Verify readiness, resulting schema, database integrity, foreign keys, expected records, and pack availability before resuming capture. If installation or migration is interrupted or validation fails, stop writes and preserve the pre-upgrade recovery set and the attempted workspace. Verify a complete bundle and the workspace state before retrying or rolling back. [L12 migration and rollback](L12_STORAGE_RECOVERY.md#migration-and-rollback).

## Roll back

1. Stop capture, jobs, the app, and its engine. Preserve the upgraded workspace and spool privately for later recovery of records created after the backup point.
2. Reverify the retained previous release using the same offline checks, including its allowed version, signature, Team ID, bundle ID, and compatibility with the rollback schema. Install the complete previous bundle.
3. Recover the verified pre-upgrade snapshot and matching spool into a separate private workspace root. Check the schema, integrity, principal, and expected pre-upgrade records. Restore the matching signed packs through the supported recovery procedure and verify their signatures, compatibility, and recorded identities. Stop if any required recovery material is missing or fails verification. [L12 staged recovery](L12_STORAGE_RECOVERY.md#backup-and-recovery) · [Complete-bundle rollback](L18_COUNTERFACTUAL_SIMULATION.md#complete-bundle-rollback).
4. Explicitly select the recovered root using the supported workspace-opening procedure. If no supported selection procedure is available, leave the recovered copy staged and stop. Verify that the previous app opens the matching schema and records, and that the pack identity and freshness are reported correctly. The recovered workspace reflects the backup point.

The macOS **Recovery** panel opens a verified SQLite backup-point copy using its own telemetry spool. Full rollback with paired pending telemetry requires a previous bundle that supports a verified procedure for opening the paired spool. Keep that rollback set staged until the procedure is available and qualified. [Open a SQLite recovery copy](L12_STORAGE_RECOVERY.md#backup-and-recovery) · [Proposed authenticated pairing](PAIRED_ROLLBACK.md).

## Qualification cases

Use a clean supported Apple Silicon Mac, an isolated offline session with local broker loopback available, and disposable synthetic workspaces. Tie each result to the exact candidate and rollback artifact SHA-256 and byte counts, app and workspace schema versions, macOS build, and redacted evidence. Exact commands and observed results belong in the release lead's qualification record.

| Case | Expected result | Outcome |
| --- | --- | --- |
| Wrong manifest key | A manifest signed with an unprovisioned key is rejected before artifact metadata is used. A supplied key cannot add trust. | Pending |
| Altered manifest | Changing the signed bytes while retaining the original signature causes rejection before artifact selection. | Pending |
| Altered DMG | A same-size byte change fails SHA-256 verification. A truncated copy fails the byte-count requirement. Both are rejected before mounting. | Pending |
| Incompatible version | Exercise unsupported macOS, architecture, workspace schema, and a disallowed downgrade. Stop at preflight before replacement or migration. | Pending |
| Wrong app identity | A manifest-approved fixture with a different Apple Team ID or bundle ID is rejected before launch. | Pending |
| Interrupted update | Interrupt bundle replacement and schema migration in separate runs. Preserve the recovery set and attempted workspace, reject an incomplete bundle, and verify that a retry or explicit rollback can proceed from validated state. | Pending |
| Offline install and update | Install on a clean supported target and update a populated compatible workspace. Normal macOS verification succeeds, the complete bundle starts offline, and the schema, records, and pack state pass validation. | Pending |
| Rollback | Reinstall the verified previous bundle and explicitly open the separately recovered matching workspace with its spool and signed packs. Confirm the backup-point records and pack state, and retain the upgraded workspace for later recovery. A missing or invalid recovery component stops the rollback. | Pending |
