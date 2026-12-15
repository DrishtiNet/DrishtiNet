# DrishtiNet private beta support guide

## Safe first use

Use the candidate supplied through your approved private beta channel on the Apple Silicon Mac and macOS version authorized for your session. Keep normal macOS security settings enabled. If the installer identity differs from the handoff or macOS blocks it, stop and contact support. [Signed offline install procedure](L20_OFFLINE_UPDATE.md#prepare-and-install)

If forecasting is in scope, use **Import flow CSV** with a capture you have permission to use in this workspace. Monitoring starts off. Approve native consent only for an interface you are authorized to monitor. Sampling collects byte and packet counts for the selected interface. Use **Pause monitoring** to stop sampling or **Revoke consent** to end the grant. [Partner first-use checklist](L21_PARTNER_FIRST_USE.md) · [Monitoring scope](L10_NATIVE_MONITOR.md#monitoring-scope)

## Engine restarting or unavailable

If the engine is restarting, wait for **Local workspace ready** and for any telemetry recovery to finish. Treat an interrupted forecast or simulation as incomplete. Monitoring requires fresh consent and a new baseline. An interruption can leave a coverage gap even after queued records replay. If the engine stays unavailable or recovery stalls, leave the workspace and spool in place and escalate. [Engine restart behavior](L07_BROKER_BOUNDARY.md#single-instance-restart-and-quit) · [Crash and replay recovery](L19_RECOVERY.md#interruption-restart-and-storage)

## Advisory packs, evidence, and forecasts

- **Missing or untrusted advisory pack.** `Missing` means no pack is installed. If trust is unavailable or an import is rejected, ask support for the approved signed pack and a compatible candidate with the release-provisioned trust root. Use only approved local pack files. Treat a `stale` pack as historical. A catalog lookup marked `version_unknown` leaves applicability to your installed software unresolved. [Pack trust and import](L16_OFFLINE_INTEL_PACK.md#approved-sources-and-trust-roots) · [Freshness and matching](L16_OFFLINE_INTEL_PACK.md#freshness-and-match-limits)
- **Bounded or unavailable evidence.** The graph shows recorded connections in the active workspace. A truncated view covers only the returned records. An absent path leaves reachability unresolved. A sampled zero is one committed interval. A gap or unavailable coverage leaves activity unknown. USD exposure is conditional on the displayed loss assumption and the priced targets in the returned paths. [Evidence graph](L17_EVIDENCE_GRAPH.md#evidence-contract)
- **Simulation.** Scenarios preview changes to recorded exposure or connections in memory. Use recommendations for manual review. A partial or unavailable comparison provides no recommendation or financial reduction. If a run is busy, wait for it to finish or cancel it before retrying. After an engine restart, use the current snapshot for a fresh run. [Simulation and manual review](L18_COUNTERFACTUAL_SIMULATION.md#simulation-and-manual-review)
- **Forecast limits.** The experimental CPU model uses temporal flow inputs. Its uncalibrated scores and five model steps can guide human review. They cannot establish an intrusion, benign traffic, threat probability, or time to an event. Keep decisions and remediation under human control. If the model is unavailable, escalate with the displayed status. [Model card](L15_MODEL_CARD.md#intended-use-and-evidence-limits)

## Storage, local backup, and rollback

Storage pressure pauses sampling and leaves a coverage gap. Free space on the workspace volume while preserving the database, spool, and recovery files. If pressure persists, leave monitoring paused and escalate. After pressure clears and replay finishes, resume with fresh consent. [Retention and storage limits](L12_STORAGE_RECOVERY.md#retention-and-storage-pressure)

Pause monitoring before using **Save encrypted backup**. Save the `.dnbackup` to private local storage outside the app data directory and retain its original macOS Keychain key. **Recover workspace copy** saves a separate copy. Relaunch opens the current workspace. The archive covers committed SQLite data at the snapshot point. For rollback, also preserve the matching spool and signed pack files. Keep a private copy of the complete `workspace-data` directory with the app and engine stopped. [Backup and recovery](L12_STORAGE_RECOVERY.md#backup-and-recovery)

For an offline update or rollback, use the approved complete bundle and follow the L20 procedure. Preserve the current workspace for later records. Pair the compatible previous bundle with a separate copy of the pre-upgrade workspace, matching spool, and signed packs. If required recovery material or a supported way to select the recovered workspace is unavailable, leave the copy staged and escalate. To uninstall and retain local data, remove only the app bundle after quitting. [Offline update and rollback](L20_OFFLINE_UPDATE.md) · [Uninstall with data retained](L20_UNINSTALL.md#uninstall-on-macos-and-keep-your-data)

## Private support

Manually contact **[Approved private support contact]** during **[Support hours and time zone]** through the private channel in your beta handoff. Include the full installer SHA-256 from that handoff, app version, macOS version and build, approximate time in UTC, the action you took, and the visible status or safe error code. For a pack issue, add its ID and revision if displayed.

If the status needs context, use the diagnostics preview to select a short redacted reference. Share only the relevant safe fields or a tightly cropped, redacted screenshot. Keep captures, workspace files, reports, backup archives, full diagnostics exports, credentials, Keychain material, host identifiers, and private paths local. [Diagnostics preview and redaction](L13_NATIVE_WORKSPACE.md#l13-checklist)
