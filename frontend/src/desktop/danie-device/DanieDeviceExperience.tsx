/**
 * [INPUT]: Receives the device, privacy, and host clients from the caller.
 * [OUTPUT]: Exports DanieDeviceExperience, the three DN-U panels stacked together.
 * [POS]: Composition for tests. DesktopApp does not mount it.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import type { DeviceUxClient, HostUxClient, PrivacyUxClient } from "./contracts";
import { DevicePanel } from "./DevicePanel";
import { HostReachabilityPanel } from "./HostReachabilityPanel";
import { PrivacyLearningPanel } from "./PrivacyLearningPanel";

export function DanieDeviceExperience({
  deviceClient,
  privacyClient,
  hostClient,
}: {
  deviceClient: DeviceUxClient;
  privacyClient: PrivacyUxClient;
  hostClient: HostUxClient;
}) {
  return (
    <div className="space-y-4">
      <DevicePanel client={deviceClient} />
      <PrivacyLearningPanel client={privacyClient} />
      <HostReachabilityPanel client={hostClient} />
    </div>
  );
}
