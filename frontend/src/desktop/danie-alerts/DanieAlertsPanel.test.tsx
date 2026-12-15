/**
 * [INPUT]: DanieAlertsPanel, committed fixtures, and Testing Library.
 * [OUTPUT]: Checks every fixture state, keyboard focus, stale replies, and counts taken from the fixture.
 * [POS]: Exercises the advisory alerts panel without a device session.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { DanieAlertsPanel } from "./DanieAlertsPanel";
import { projectExplanation, type AlertFixtureState } from "./explain";
import { committedFixtures, confirmedFixture, verifiedFixture } from "./fixtures";

afterEach(cleanup);

const STATUS: Record<AlertFixtureState, string> = {
  empty: "No advisory incidents are in this committed fixture.",
  warming: "Warm-up is recording windows. No security alert is open.",
  normal: "The eligible window is inside the fixture baseline.",
  anomaly: "A security anomaly is open for review. It is not a verified threat indicator.",
  abstain: "The detector abstained. This is not a security anomaly.",
  gap: "A coverage gap reset persistence. This is a coverage warning, not a security anomaly.",
  revoked: "Monitoring is revoked. Intake is stopped.",
  error: "The committed fixture could not be read.",
  stale: "This result is stale and was not committed.",
};

const BUTTONS = ["Acknowledge incident", "Dismiss incident", "Mark legitimate", "Resolve incident"];

function renderFixture(fixture = committedFixtures.anomaly, generation = 1, fixtureGeneration = generation) {
  return render(<DanieAlertsPanel fixture={fixture} generation={generation} fixtureGeneration={fixtureGeneration} />);
}

it("orders contributions and keeps anomaly, indicator, and confirmation distinct", () => {
  const projected = projectExplanation(committedFixtures.anomaly);
  expect(projected.topContributions.map((item) => item.name)).toEqual(["tx_bytes", "tx_packets", "rx_bytes"]);
  expect(projected.observedCount).toBe(committedFixtures.anomaly.observedCount);
  expect(projected.referenceCount).toBe(committedFixtures.anomaly.referenceCount);
  expect(projected.windowCount).toBe(committedFixtures.anomaly.windowCount);
  expect(projected.contributionCount).toBe(3);
  expect(projected.classification).toBe("anomaly");
  expect(projected.limitation).toBe("This score is not an attack probability.");
  expect(projectExplanation(verifiedFixture).classification).toBe("verified_threat_indicator");
  expect(projectExplanation(confirmedFixture).classification).toBe("confirmed_incident");
  expect(projectExplanation({ ...committedFixtures.gap, verifiedThreatIndicator: true }).classification).toBe("coverage");
  expect(projectExplanation(committedFixtures.abstain).classification).toBe("abstain");
});

it.each(Object.entries(committedFixtures))("renders the %s committed fixture", (state, fixture) => {
  renderFixture(fixture);
  expect(screen.getByRole("heading", { name: "Advisory alerts" })).toBeVisible();
  expect(screen.getByText("Committed fixture")).toBeVisible();
  expect(screen.getByText(STATUS[state as AlertFixtureState])).toBeVisible();
  for (const name of BUTTONS) {
    expect(screen.getByRole("button", { name })).toBeInTheDocument();
  }
  if (state === "error") {
    expect(screen.getByRole("alert")).toHaveTextContent(STATUS.error);
    expect(screen.queryByText(/Source kind/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Observed count/)).not.toBeInTheDocument();
    return;
  }
  expect(screen.getByText(`Observed count ${fixture.observedCount}`)).toBeVisible();
  expect(screen.getByText(`Reference count ${fixture.referenceCount}`)).toBeVisible();
  expect(screen.getByText(`Window count ${fixture.windowCount}`)).toBeVisible();
  expect(screen.getByText(`Contribution count ${fixture.contributions.length}`)).toBeVisible();
  expect(screen.getByText(`Baseline ${fixture.baselineLabel}`)).toBeVisible();
  expect(screen.getByText(`Coverage ${fixture.coverage}`)).toBeVisible();
  expect(screen.getByText(`Source kind ${fixture.sourceKind}`)).toBeVisible();
});

it("reads counts and contributions from the fixture object", () => {
  const fixture = {
    ...committedFixtures.anomaly,
    observedCount: 11,
    referenceCount: 4,
    windowCount: 6,
    contributions: [{ name: "rx_packets", magnitude: 0.125 }],
  };
  const { container } = renderFixture(fixture);
  expect(screen.getByText("Observed count 11")).toBeVisible();
  expect(screen.getByText("Reference count 4")).toBeVisible();
  expect(screen.getByText("Window count 6")).toBeVisible();
  expect(screen.getByText("Contribution count 1")).toBeVisible();
  expect(screen.getByText("rx_packets 0.125")).toBeVisible();
  expect(container.querySelector("canvas")).toBeNull();
  expect(container.querySelector("svg")).toBeNull();
  expect(container.textContent?.toLowerCase().includes("live")).toBe(false);
  expect(screen.queryByText(/chart/i)).not.toBeInTheDocument();
});

it("moves keyboard focus across the named review buttons", () => {
  const onAction = vi.fn();
  render(
    <DanieAlertsPanel
      fixture={committedFixtures.anomaly}
      generation={3}
      fixtureGeneration={3}
      onAction={onAction}
    />,
  );
  const acknowledge = screen.getByRole("button", { name: "Acknowledge incident" });
  const dismiss = screen.getByRole("button", { name: "Dismiss incident" });
  expect(acknowledge).toBeEnabled();
  expect(acknowledge).toHaveAttribute("type", "button");
  acknowledge.focus();
  expect(acknowledge).toHaveFocus();
  fireEvent.keyDown(acknowledge, { key: "ArrowDown" });
  expect(dismiss).toHaveFocus();
  fireEvent.keyDown(dismiss, { key: "ArrowUp" });
  expect(acknowledge).toHaveFocus();
  fireEvent.click(acknowledge);
  expect(onAction).toHaveBeenCalledWith("acknowledge", committedFixtures.anomaly.incidentId);
});

it("disables review buttons when the fixture has no incident", () => {
  const onAction = vi.fn();
  render(<DanieAlertsPanel fixture={committedFixtures.empty} generation={1} fixtureGeneration={1} onAction={onAction} />);
  const acknowledge = screen.getByRole("button", { name: "Acknowledge incident" });
  expect(acknowledge).toBeDisabled();
  fireEvent.click(acknowledge);
  expect(onAction).not.toHaveBeenCalled();
});

it("distinguishes a verified indicator and a confirmed incident from the anomaly score", () => {
  const { unmount } = renderFixture(verifiedFixture);
  expect(screen.getByRole("status")).toHaveTextContent(
    "A verified threat indicator is on record. It is separate from the behavioural anomaly.",
  );
  expect(screen.getByText("Classification verified_threat_indicator")).toBeVisible();
  unmount();
  renderFixture(confirmedFixture);
  expect(screen.getByRole("status")).toHaveTextContent(
    "A person confirmed this incident locally. Confirmation is not remediation.",
  );
  expect(screen.getByText("Classification confirmed_incident")).toBeVisible();
});

it("hides a stale reply and reports an unreadable fixture", () => {
  const { unmount } = renderFixture(committedFixtures.anomaly, 2, 1);
  expect(screen.getByRole("status")).toHaveTextContent("This reply is stale.");
  expect(screen.queryByText(committedFixtures.anomaly.incidentId!)).not.toBeInTheDocument();
  expect(screen.queryByText("Observed count 3")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Resolve incident" })).toBeDisabled();
  unmount();
  render(<DanieAlertsPanel fixture={null} generation={1} fixtureGeneration={1} />);
  expect(screen.getByRole("alert")).toHaveTextContent("The committed fixture could not be read.");
  expect(screen.getByRole("button", { name: "Mark legitimate" })).toBeDisabled();
});
