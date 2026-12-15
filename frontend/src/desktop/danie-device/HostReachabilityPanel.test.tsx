/**
 * [INPUT]: Supplies host fixtures for sleep, quit, network loss, reconnect, and queued revoke.
 * [OUTPUT]: Checks stale scores, session-only copy, and revoke intents recorded by the fake client.
 * [POS]: Exercises DN-U03 without a host process, network, or background service.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import type { HostCondition, HostUxClient } from "./contracts";
import { HostReachabilityPanel } from "./HostReachabilityPanel";

const LOSS_COPY: Record<Exclude<HostCondition, "reachable" | "reconnect">, string> = {
  sleep: "The host is asleep. Monitoring for this session has stopped.",
  quit: "The host has quit. Monitoring for this session has stopped.",
  network_loss: "The network connection was lost. The host is unreachable.",
};

function deferred<T>() {
  let resolve: (value: T) => void = () => {};
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function lossFixture(condition: keyof typeof LOSS_COPY) {
  return {
    condition,
    observedScore: "87",
    scoreMarked: "current",
    token: "tok-secret",
  };
}

function renderHost(value: unknown, methods: Partial<HostUxClient> = {}) {
  const reconnect = vi.fn(methods.reconnect ?? (async () => { throw new Error("unexpected reconnect"); }));
  const queueRevoke = vi.fn(methods.queueRevoke ?? (async () => { throw new Error("unexpected queueRevoke"); }));
  const client: HostUxClient = {
    readHost: async () => value,
    reconnect,
    queueRevoke,
  };
  render(<HostReachabilityPanel client={client} />);
  return { reconnect, queueRevoke };
}

function expectSessionLimits() {
  expect(screen.getByText("Monitoring is limited to the current session.")).toBeVisible();
  expect(screen.getByText("Off-LAN continuous alerts are not provided.")).toBeVisible();
  expect(screen.getByText("Persistent background support is BLOCKED until qualified.")).toBeVisible();
  expect(screen.queryByText(/continuous alerts are active/i)).not.toBeInTheDocument();
  expect(screen.queryByText(/Current session score/)).not.toBeInTheDocument();
}

it("marks a score stale while the host is asleep", async () => {
  const { reconnect, queueRevoke } = renderHost(lossFixture("sleep"));
  expect(await screen.findByText(LOSS_COPY.sleep)).toBeVisible();
  expect(screen.getByText("Score 87 is stale and is not current.")).toBeVisible();
  expectSessionLimits();
  expect(reconnect).not.toHaveBeenCalled();
  expect(queueRevoke).not.toHaveBeenCalled();
  expect(screen.getByRole("button", { name: "Reconnect" })).toBeVisible();
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeVisible();
});

it("marks a score stale after the host quits", async () => {
  renderHost(lossFixture("quit"));
  expect(await screen.findByText(LOSS_COPY.quit)).toBeVisible();
  expect(screen.getByText("Score 87 is stale and is not current.")).toBeVisible();
  expectSessionLimits();
});

it("marks a score stale when the network is lost", async () => {
  renderHost(lossFixture("network_loss"));
  expect(await screen.findByText(LOSS_COPY.network_loss)).toBeVisible();
  expect(screen.getByText("Score 87 is stale and is not current.")).toBeVisible();
  expectSessionLimits();
});

it("marks reconnect scores stale even when the client labels them current", async () => {
  const gate = deferred<unknown>();
  const { reconnect } = renderHost(lossFixture("network_loss"), { reconnect: () => gate.promise });
  fireEvent.click(await screen.findByRole("button", { name: "Reconnect" }));
  expect(reconnect).toHaveBeenCalledTimes(1);
  expect(screen.getByRole("status")).toHaveTextContent(LOSS_COPY.network_loss);
  expect(screen.getByRole("status")).not.toHaveTextContent("The host reconnected to this session. Scores from before the loss are stale.");
  expect(screen.queryByText("Current session score 91.")).not.toBeInTheDocument();
  gate.resolve({
    condition: "reachable",
    observedScore: "91",
    scoreMarked: "current",
    token: "tok-secret",
  });
  expect(await screen.findByText("The host reconnected to this session. Scores from before the loss are stale.")).toBeVisible();
  expect(screen.getByText("Score 91 is stale and is not current.")).toBeVisible();
  expect(screen.queryByText("Current session score 91.")).not.toBeInTheDocument();
  expect(screen.queryByText("tok-secret")).not.toBeInTheDocument();
  const stored = screen.getByRole("region", { name: "Host reachability" }).getAttribute("data-renderer-state") ?? "";
  const parsed = JSON.parse(stored) as { host: { scoreMarked: string; background: string; continuousOffLanAlerts: boolean } };
  expect(parsed.host.scoreMarked).toBe("stale");
  expect(parsed.host.background).toBe("blocked");
  expect(parsed.host.continuousOffLanAlerts).toBe(false);
  expect(stored).not.toContain("tok-secret");
});

it("queues a visible revoke while the host is disconnected and waits for the receipt", async () => {
  const gate = deferred<unknown>();
  const recorded: string[] = [];
  const queueRevoke = vi.fn(() => {
    recorded.push("requested");
    return gate.promise;
  });
  renderHost(lossFixture("network_loss"), { queueRevoke });
  fireEvent.click(await screen.findByRole("button", { name: "Revoke device" }));
  expect(recorded).toEqual(["requested"]);
  expect(queueRevoke).toHaveBeenCalledTimes(1);
  expect(screen.queryByText(/Revoke intent queued/)).not.toBeInTheDocument();
  gate.resolve({ queued: true, intentId: "intent-7", token: "tok-secret", raw_secret: "raw-secret-value" });
  expect(await screen.findByText("intent-7")).toBeVisible();
  expect(screen.getByText(/Revoke intent queued/)).toBeVisible();
  expect(screen.queryByText("tok-secret")).not.toBeInTheDocument();
  expect(screen.queryByText("raw-secret-value")).not.toBeInTheDocument();
  const stored = screen.getByRole("region", { name: "Host reachability" }).getAttribute("data-renderer-state") ?? "";
  expect(stored).toContain("intent-7");
  expect(stored).not.toContain("tok-secret");
  expect(stored).not.toContain("raw_secret");
});

it("does not show a queued revoke when the client rejects it", async () => {
  const recorded: string[] = [];
  renderHost(lossFixture("sleep"), {
    queueRevoke: async () => {
      recorded.push("requested");
      throw new Error("disconnected");
    },
  });
  fireEvent.click(await screen.findByRole("button", { name: "Revoke device" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The revoke intent was not queued.");
  expect(recorded).toEqual(["requested"]);
  expect(screen.queryByText(/Revoke intent queued/)).not.toBeInTheDocument();
});

it("shows a current score only for a reachable session and still blocks background alerts", async () => {
  renderHost({ condition: "reachable", observedScore: "12", scoreMarked: "stale" });
  expect(await screen.findByText("The host is reachable for this session only.")).toBeVisible();
  expect(screen.getByText("Current session score 12.")).toBeVisible();
  expect(screen.getByText("Off-LAN continuous alerts are not provided.")).toBeVisible();
  expect(screen.getByText("Persistent background support is BLOCKED until qualified.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Reconnect" })).not.toBeInTheDocument();
  expect(screen.queryByText("Score 12 is stale and is not current.")).not.toBeInTheDocument();
});
