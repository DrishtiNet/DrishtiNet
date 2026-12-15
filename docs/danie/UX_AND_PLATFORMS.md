# Device UX and platform capability record

## V10 desktop routes

On macOS, Overview reads the public peer registry, local monitoring status, the served DANIE profile, workspace diagnostics, up to 50 incident records and up to 12 committed counter intervals. Add device opens native invitation-file enrollment and shows the invitation’s expiry. The host opens the exact committed peer after pairing. A joining Mac directs the operator to the host’s registry.

Expanding a peer reads its recorded host and endpoint approvals, OS permission and observation source. Devices distinguishes a credential with no committed counter from one whose counter cannot be tied to a grant period. Monitor this Mac opens the separate local interface consent workflow. Local counters and passive flow records have distinct approval and coverage states.

The notification shortcut opens the first 50 saved incidents. Selecting a row shows the saved policy, model profile, first evidence reference and recorded notification outcome. Intelligence and privacy also reads the served DANIE profile, local retention policy and optional provider configuration. Evidence opens stored findings, asset detail, checkpoints and defensive previews. Windows retains Inventory, Graph and read-only Diagnostics. [Renderer checkpoint](../IMPLEMENTATION_STATUS.md#v10-desktop-renderer) · [Private backend contracts](../DANIE_BACKEND_API.md)

## Earlier injected-client fixtures

The DN-U01 through DN-U05 notes below describe the separate `frontend/src/desktop/danie-device/` fixture panels and the hardware available for their original qualification.

Host observed while writing this record: `uname -sm` reported `Darwin arm64`. No Windows, Linux, mobile, or gateway device was attached. No installed-app run and no BPF or other capture-permission check was performed for this record.

## DN-U01 — Device enrollment

`DevicePanel` is driven by `DeviceCommittedState`. The phases are empty, pending, committed enrollment, monitoring, error, denied, revoked, and stale. Start pairing, approve monitoring, and revoke call the injected client and render the parsed result after the promise settles. A thrown call leaves the previous phase in place and shows that the action was not committed.

The panel is not wired to Tauri pairing or monitoring commands. A fake client covers the phases in `DevicePanel.test.tsx`. That is not a native dialog or LAN enrollment run.

## DN-U02 — Privacy and learning

`PrivacyLearningPanel` renders training off before the privacy read returns. Turning training on requires Enable training, then Confirm training, then a client payload whose parsed `trainingEnabled` value is true. A false or thrown confirm leaves training off. Rollback calls `client.rollback` and shows the returned active bundle id. Rollback cannot change training from off to on.

The stored view has six fields: `trainingEnabled`, `activeBundleId`, `retention`, `alertDelivery`, `source`, and `missingData`. Key, token, password, credential, authorization, and raw secret fields on a client payload are not copied into that view. Alert copy distinguishes notified and inbox-only delivery and does not describe an off-LAN continuous alert. No training job is started by these tests.

## DN-U03 — Host unreachable

`HostReachabilityPanel` has session states for sleep, quit, network loss, reconnect, and a reachable session. Sleep, quit, network loss, and reconnect mark an observed score stale. The reconnect handler also marks a score stale when the client labels the result reachable and current. A reachable read can show a current session score. The panel states that monitoring is limited to the current session and that off-LAN continuous alerts are not provided.

Revoke stays visible for the disconnected states. The control calls `queueRevoke`. The queued receipt is shown after the client returns a queued intent id. The tests record that call on the fake client.

Persistent background support is BLOCKED until qualified. Qualification would need a reviewed platform lifecycle, a user-approved persistent service, and permission evidence for that service. This change does not add a launch agent, background sampler, or off-LAN alert path.

## DN-U04 — Windows and Linux

Windows and Linux desktop collectors are unavailable for qualification on this Apple Silicon host (`Darwin arm64`). This change did not run either collector and did not produce native toolchain or installed-app evidence. Shared fixtures and a cross-build, if one were run, would not count as native Windows or Linux qualification. None was run here.

A Windows claim would require, on a Windows machine: the native toolchain used to build the desktop collector, an installed-app run of that collector, and permission evidence for the capture path under test, such as a WFP callout or Npcap/libpcap rights recorded from that run.

A Linux claim would require, on a Linux machine: the native toolchain, an installed-app run, and BPF or eBPF permission evidence from that host, such as a recorded `CAP_BPF` or `CAP_NET_ADMIN` grant or an explicit permission denial. That evidence was not collected.

## DN-U05 — Mobile and gateway

Mobile and gateway collectors are not advertised. No Android, iOS, or gateway device evidence was collected.

Advertising an Android collector would require device evidence of secure key storage, approved QR enrollment, and VPN behavior limited to OS consent with tested user-controlled forwarding. Advertising an iOS collector would require an approved entitlement and a deployment on device. Advertising a gateway collector would require authorized visibility plus explicit time and segment identity for the packets. Router discovery is not packet evidence. Those prerequisites are unmet, so the collectors stay unadvertised. No background bypass or external telemetry relay was added.

## Verification

Renderer checks for this directory:

```bash
cd frontend && npx vitest run src/desktop/danie-device --reporter=dot
```

Observed from that command on this host: Vitest 2.1.9, 4 files, 24 tests, exit 0.

`DanieDeviceExperience.test.tsx` renders the three panels in a 320px frame and asserts that Start pairing, Enable training, Roll back learning bundle, Reconnect, and Revoke device are present and not hidden. Tailwind was not applied by that run, and no screenshot or browser layout review was taken. A desktop-width screenshot was not taken. A native click-through was not run.

## Blockers

- Native Windows collector: blocked. Needs a Windows native toolchain, an installed-app run, and capture-permission evidence.
- Native Linux collector: blocked. Needs a Linux native toolchain, an installed-app run, and BPF or equivalent permission evidence.
- Mobile collectors: not advertised. Android secure-key, QR, and consented-forwarding evidence is absent. iOS entitlement and device deployment evidence is absent.
- Gateway collector: not advertised. Authorized visibility and time or segment identity evidence is absent.
- Persistent background monitoring: BLOCKED until a qualified lifecycle and permission review exists.
