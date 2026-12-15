/**
 * [INPUT]: Renders the three device panels inside a 320px frame with fake clients.
 * [OUTPUT]: Checks that the required controls are present at that width.
 * [POS]: Narrow-width presence check for DN-U01 through DN-U03. It is not a screenshot.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { render, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import type { DeviceUxClient, HostUxClient, PrivacyUxClient } from "./contracts";
import { DanieDeviceExperience } from "./DanieDeviceExperience";

const requiredControls = [
  "Start pairing",
  "Enable training",
  "Roll back learning bundle",
  "Reconnect",
  "Revoke device",
] as const;

it("keeps required controls present in a 320px frame", async () => {
  const deviceClient: DeviceUxClient = {
    readDevice: async () => ({ phase: "empty" }),
    startPairing: async () => ({ phase: "empty" }),
    approveMonitoring: async () => ({ phase: "denied", action: "approveMonitoring" }),
    revoke: async () => ({ phase: "empty" }),
  };
  const privacyClient: PrivacyUxClient = {
    readPrivacy: async () => ({
      trainingEnabled: false,
      activeBundleId: "bundle-a",
      retention: "session",
      alertDelivery: "inbox-only",
      source: "none",
      missingData: "training-off",
    }),
    confirmTraining: async () => ({ trainingEnabled: false, activeBundleId: "bundle-a" }),
    rollback: async () => ({ trainingEnabled: false, activeBundleId: "bundle-a" }),
  };
  const hostClient: HostUxClient = {
    readHost: async () => ({ condition: "network_loss", observedScore: "87" }),
    reconnect: async () => ({ condition: "reconnect", observedScore: "87" }),
    queueRevoke: async () => ({ queued: true, intentId: "intent-narrow" }),
  };
  render(
    <div data-testid="narrow-frame" style={{ width: "320px", maxWidth: "320px" }}>
      <DanieDeviceExperience
        deviceClient={deviceClient}
        privacyClient={privacyClient}
        hostClient={hostClient}
      />
    </div>,
  );
  const frame = screen.getByTestId("narrow-frame");
  expect(frame).toHaveStyle({ width: "320px" });
  expect(await within(frame).findByRole("button", { name: "Start pairing" })).toBeInTheDocument();
  expect(await within(frame).findByRole("button", { name: "Reconnect" })).toBeInTheDocument();
  for (const name of requiredControls) {
    const control = within(frame).getByRole("button", { name });
    expect(control).toBeInTheDocument();
    expect(control).not.toHaveAttribute("hidden");
    expect(control.closest("[hidden]")).toBeNull();
  }
});
