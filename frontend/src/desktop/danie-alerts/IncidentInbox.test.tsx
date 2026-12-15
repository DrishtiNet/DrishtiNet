/**
 * [INPUT]: IncidentInbox, native page fixtures, and deferred first-page reads.
 * [OUTPUT]: Regression cases for bounded pages, keyboard selection, loaded-record filters, retry and scope changes.
 * [POS]: Exercises the embeddable inbox without the shell or a native engine.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { IncidentInbox, type IncidentPage, type IncidentSummary } from "./IncidentInbox";

afterEach(cleanup);

const device = "a81a9756-758a-4b21-b724-67eb831dea71";

function row(index: number): IncidentSummary {
  return {
    incident_id: `064402b2-1175-5341-8e57-${String(index).padStart(12, "0")}`,
    device_id: device,
    kind: "security_anomaly",
    reason: "lab_k_of_n",
    status: "open",
    calibration_claim: "lab_only",
    confirmed_attack: false,
    opened_at_ms: 1000 + index,
  };
}

function page(incidents: IncidentSummary[], hasMore = false, generation = 3): IncidentPage {
  return { runtime_generation: generation, incidents, has_more: hasMore };
}

it("preserves producer order and lets keyboard users focus each selection button", async () => {
  const first = row(1);
  const second: IncidentSummary = { ...row(2), kind: "coverage_warning", reason: "gap", status: "acknowledged" };
  const readPage = vi.fn().mockResolvedValue(page([first, second]));
  const onSelectIncident = vi.fn();
  render(<IncidentInbox generation={3} readPage={readPage} onSelectIncident={onSelectIncident} />);

  const list = await screen.findByRole("list", { name: "Saved incidents" });
  const [anomaly, warning] = within(list).getAllByRole("button");
  expect(readPage.mock.calls).toEqual([[3, 50]]);
  expect(anomaly).toHaveAccessibleName(/Security anomaly open Laboratory persistence threshold Opened/);
  expect(warning).toHaveAccessibleName(/Coverage warning acknowledged Observation gap Opened/);
  expect(anomaly.querySelector("time")).toHaveAttribute("datetime", new Date(first.opened_at_ms).toISOString());
  expect(warning).toHaveTextContent(`Device ${device}`);
  expect(anomaly).toBeInstanceOf(HTMLButtonElement);
  expect(warning.tabIndex).toBe(0);

  anomaly.focus();
  fireEvent.keyDown(anomaly, { key: "ArrowDown" });
  expect(warning).toHaveFocus();
  fireEvent.keyDown(warning, { key: "ArrowUp" });
  expect(anomaly).toHaveFocus();
  fireEvent.keyDown(anomaly, { key: "End" });
  expect(warning).toHaveFocus();
  fireEvent.keyDown(warning, { key: "Home" });
  expect(anomaly).toHaveFocus();
  expect(onSelectIncident).not.toHaveBeenCalled();
  fireEvent.click(anomaly);
  expect(onSelectIncident.mock.calls).toEqual([[first.incident_id, first]]);
  expect(anomaly).toHaveAttribute("aria-current", "true");
});

it("filters only loaded incidents and reflects the committed review state", async () => {
  const first = row(1);
  const second: IncidentSummary = { ...row(2), kind: "coverage_warning", reason: "gap" };
  const readPage = vi.fn().mockResolvedValue(page([first, second]));
  const reviewed = new Map([[second.incident_id, "acknowledged"]] as const);
  render(<IncidentInbox generation={3} readPage={readPage} reviewed={reviewed} onSelectIncident={vi.fn()} />);

  const search = await screen.findByRole("searchbox", { name: "Search loaded incidents" });
  fireEvent.change(search, { target: { value: "OBSERVATION GAP" } });
  fireEvent.change(screen.getByLabelText("Incident type"), { target: { value: "coverage_warning" } });
  fireEvent.change(screen.getByLabelText("Review status"), { target: { value: "acknowledged" } });
  const list = screen.getByRole("list", { name: "Saved incidents" });
  expect(within(list).getAllByRole("listitem")).toHaveLength(1);
  expect(within(list).getByRole("button")).toHaveAccessibleName(/Coverage warning acknowledged Observation gap/);
  expect(screen.getByText("1 match in 2 loaded incidents.")).toBeVisible();

  fireEvent.change(screen.getByLabelText("Review status"), { target: { value: "open" } });
  expect(screen.getByText("No loaded incidents match these filters.")).toBeVisible();
  expect(screen.queryByRole("list", { name: "Saved incidents" })).toBeNull();
  expect(readPage.mock.calls).toEqual([[3, 50]]);
});

it("retains the native snapshot cursor and bounds each displayed page to 50 matching rows", async () => {
  const rows = Array.from({ length: 51 }, (_, index) => row(index + 1));
  const cursor = { after: rows[49].incident_id, snapshot_rowid: 77, runtime_generation: 3 };
  const readPage = vi.fn().mockResolvedValueOnce({ ...page(rows.slice(0, 50), true), next: cursor, count: 51 })
    .mockResolvedValueOnce({ ...page(rows.slice(50)), next: null, count: 51 });
  render(<IncidentInbox generation={3} readPage={readPage} onSelectIncident={vi.fn()} />);

  const firstList = await screen.findByRole("list", { name: "Saved incidents" });
  expect(within(firstList).getAllByRole("listitem")).toHaveLength(50);
  fireEvent.click(screen.getByRole("button", { name: "Load more incidents" }));
  await screen.findByText("Loaded 51 of 51 saved incidents.");
  expect(within(firstList).getAllByRole("listitem")).toHaveLength(50);
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(within(firstList).getAllByRole("listitem")).toHaveLength(1);
  expect(within(firstList).getByRole("button")).toHaveTextContent(rows[50].incident_id);

  fireEvent.change(screen.getByRole("searchbox"), { target: { value: rows[0].incident_id } });
  expect(within(firstList).getByRole("button")).toHaveTextContent(rows[0].incident_id);
  expect(readPage.mock.calls).toEqual([[3, 50], [3, 50, cursor]]);
});

it.each([true, false])("labels a full page only when has_more is true (%s)", async hasMore => {
  const rows = Array.from({ length: 50 }, (_, index) => row(index));
  const readPage = vi.fn().mockResolvedValue(page(rows, hasMore));
  render(<IncidentInbox generation={3} readPage={readPage} onSelectIncident={vi.fn()} />);

  const list = await screen.findByRole("list", { name: "Saved incidents" });
  expect(within(list).getAllByRole("listitem")).toHaveLength(50);
  expect(Boolean(screen.queryByText("Showing the first 50 saved incidents."))).toBe(hasMore);
  expect(screen.queryByText(/unread|unreviewed/i)).toBeNull();
  expect(screen.queryByRole("button", { name: /load more|next/i })).toBeNull();
  expect(readPage.mock.calls).toEqual([[3, 50]]);
});

it("shows an empty inbox only after a successful read and retries a failed read", async () => {
  const readPage = vi.fn().mockRejectedValueOnce(new Error("read failed")).mockResolvedValueOnce(page([]));
  render(<IncidentInbox generation={3} readPage={readPage} onSelectIncident={vi.fn()} />);

  expect(screen.getByRole("status")).toHaveTextContent("Loading incidents");
  expect(await screen.findByRole("alert")).toHaveTextContent("unavailable");
  expect(screen.queryByText(/no saved incidents/i)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Retry incident read" }));
  expect(await screen.findByText("No saved incidents in this workspace.")).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
  expect(readPage.mock.calls).toEqual([[3, 50], [3, 50]]);
});

it.each([
  page([row(1)], false, 2),
  page(Array.from({ length: 51 }, (_, index) => row(index))),
])("withholds a mis-scoped or oversized page", async reply => {
  render(<IncidentInbox generation={3} readPage={vi.fn().mockResolvedValue(reply)} onSelectIncident={vi.fn()} />);
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(screen.queryByRole("list")).toBeNull();
  expect(screen.getByRole("button", { name: "Retry incident read" })).toBeVisible();
});

it.each([["workspace-b", 3], ["workspace-a", 4]] as const)(
  "retires the pending read when switching to %s at generation %s", async (workspaceId, generation) => {
    let finish!: (reply: IncidentPage) => void;
    const pending = new Promise<IncidentPage>(resolve => { finish = resolve; });
    const readPage = vi.fn().mockReturnValueOnce(pending).mockResolvedValueOnce(page([row(2)], false, generation));
    const onSelectIncident = vi.fn();
    const { rerender } = render(<IncidentInbox workspaceId="workspace-a" generation={3}
      readPage={readPage} onSelectIncident={onSelectIncident} />);

    rerender(<IncidentInbox workspaceId={workspaceId} generation={generation}
      readPage={readPage} onSelectIncident={onSelectIncident} />);
    const current = await screen.findByRole("button", { name: new RegExp(row(2).incident_id) });
    await act(async () => { finish(page([row(1)])); });
    expect(screen.queryByText(`Incident ${row(1).incident_id}`)).toBeNull();
    expect(current).toBeVisible();
    expect(readPage.mock.calls).toEqual([[3, 50], [generation, 50]]);
  },
);
