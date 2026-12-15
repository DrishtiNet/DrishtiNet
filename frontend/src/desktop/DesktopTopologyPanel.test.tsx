/**
 * [INPUT]: Uses synthetic desktop graphs and the diagram and list controls.
 * [OUTPUT]: Checks zoom and fit, shared directed selection, and selection after graph replacement.
 * [POS]: Exercises the Graph panel without native IPC.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import type { DesktopGraph } from "./desktopClient";
import { DesktopTopologyPanel } from "./DesktopTopologyPanel";

afterEach(cleanup);

const graph: DesktopGraph = {
  nodes: [
    { id: "hub-04", label: "Hub", kind: "router" },
    { id: "log-09", label: "Logger", kind: "server" },
    { id: "probe-12", label: "Probe", kind: "sensor" },
  ],
  edges: [
    { source: "hub-04", target: "log-09" },
    { source: "log-09", target: "hub-04" },
    { source: "probe-12", target: "hub-04" },
  ],
  truncated: false,
};

it("zooms the diagram and restores the fitted size and scroll origin with Fit or Home", () => {
  render(<DesktopTopologyPanel graph={graph} canRecover={false} />);
  const frame = screen.getByRole("region", { name: "Scrollable topology diagram" });
  const diagram = screen.getByRole("img", { name: "Stored topology diagram" });
  const level = screen.getByLabelText("Diagram zoom level");
  const zoomOut = screen.getByRole("button", { name: "Zoom out" });
  const fittedLevel = level.textContent;
  const fittedWidth = Number(diagram.getAttribute("width"));
  expect(zoomOut).toBeDisabled();

  fireEvent.click(screen.getByRole("button", { name: "Zoom in" }));
  fireEvent.click(zoomOut);
  expect(level.textContent).toBe(fittedLevel);
  expect(zoomOut).toBeDisabled();

  for (const reset of ["Fit", "Home"]) {
    if (reset === "Fit") fireEvent.click(screen.getByRole("button", { name: "Zoom in" }));
    else fireEvent.keyDown(frame, { key: "+" });
    expect(level.textContent).not.toBe(fittedLevel);
    expect(Number(diagram.getAttribute("width"))).toBeGreaterThan(fittedWidth);
    expect(zoomOut).toBeEnabled();
    fireEvent.keyDown(frame, { key: "ArrowRight" });
    fireEvent.keyDown(frame, { key: "ArrowDown" });
    expect(frame.scrollLeft).toBeGreaterThan(0);
    expect(frame.scrollTop).toBeGreaterThan(0);

    if (reset === "Fit") fireEvent.click(screen.getByRole("button", { name: "Fit to view" }));
    else fireEvent.keyDown(frame, { key: "Home" });
    expect(level.textContent).toBe(fittedLevel);
    expect(Number(diagram.getAttribute("width"))).toBe(fittedWidth);
    expect(frame.scrollLeft).toBe(0);
    expect(frame.scrollTop).toBe(0);
    expect(zoomOut).toBeDisabled();
  }
});

it("shares the selected asset and its incoming and outgoing neighbors between diagram and list", () => {
  render(<DesktopTopologyPanel graph={graph} canRecover={false} />);
  const diagram = within(screen.getByRole("img", { name: "Stored topology diagram" }));
  const hub = screen.getByRole("button", { name: /Hub router · hub-04/ });
  fireEvent.click(diagram.getByText("Hub (hub-04)", { selector: "title" }).parentElement!);
  expect(hub).toHaveAttribute("aria-pressed", "true");
  const details = within(screen.getByRole("region", { name: "Topology selection" }));
  expect(details.getByRole("heading", { name: /Selected asset.*Hub \(hub-04\)/ })).toBeVisible();
  const incoming = within(details.getByRole("list", { name: "Incoming from" }));
  expect(incoming.getByText("Logger (log-09)")).toBeVisible();
  expect(incoming.getByText("Probe (probe-12)")).toBeVisible();
  const outgoing = within(details.getByRole("list", { name: "Outgoing to" }));
  expect(outgoing.getAllByRole("listitem")).toHaveLength(1);
  expect(outgoing.getByText("Logger (log-09)")).toBeVisible();
  hub.focus();
  expect(hub).toHaveFocus();
  expect(hub).toBeInstanceOf(HTMLButtonElement);
  fireEvent.click(hub, { detail: 0 });
  expect(hub).toHaveAttribute("aria-pressed", "false");
  expect(screen.queryByRole("region", { name: "Topology selection" })).not.toBeInTheDocument();
});

it("selects reciprocal links independently from the diagram and the native list buttons", () => {
  render(<DesktopTopologyPanel graph={graph} canRecover={false} />);
  const diagram = within(screen.getByRole("img", { name: "Stored topology diagram" }));
  const links = within(screen.getByRole("list", { name: "Topology connections" }));
  const forward = links.getByRole("button", { name: /Hub to Logger/ });
  const reverse = links.getByRole("button", { name: /Logger to Hub/ });

  fireEvent.click(diagram.getByText("Hub (hub-04) to Logger (log-09)", { selector: "title" }).parentElement!);
  expect(forward).toHaveAttribute("aria-pressed", "true");
  expect(reverse).toHaveAttribute("aria-pressed", "false");
  const details = screen.getByRole("region", { name: "Topology selection" });
  expect(within(details).getAllByRole("definition").map(item => item.textContent)).toEqual(["Hub (hub-04)", "Logger (log-09)"]);

  reverse.focus();
  expect(reverse).toHaveFocus();
  expect(reverse).toBeInstanceOf(HTMLButtonElement);
  fireEvent.click(reverse, { detail: 0 });
  expect(reverse).toHaveAttribute("aria-pressed", "true");
  expect(forward).toHaveAttribute("aria-pressed", "false");
  expect(within(details).getAllByRole("definition").map(item => item.textContent)).toEqual(["Logger (log-09)", "Hub (hub-04)"]);
  fireEvent.click(diagram.getByText("Logger (log-09) to Hub (hub-04)", { selector: "title" }).parentElement!);
  expect(reverse).toHaveAttribute("aria-pressed", "false");
  expect(screen.queryByRole("region", { name: "Topology selection" })).not.toBeInTheDocument();
});

it("labels provenance and clears the selected stored edge without changing the graph", () => {
  render(<DesktopTopologyPanel graph={graph} canRecover={false} />);
  expect(screen.getByText("Stored connection from source to target")).toBeVisible();
  expect(screen.getByText("Live traffic is outside this view.")).toBeVisible();

  const connection = screen.getByRole("button", { name: /Hub to Logger/ });
  fireEvent.click(connection);
  expect(connection).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
  expect(screen.queryByRole("region", { name: "Topology selection" })).toBeNull();
  expect(connection).toHaveAttribute("aria-pressed", "false");
  expect(screen.getByRole("searchbox", { name: "Search topology" })).toHaveFocus();
  expect(screen.getByRole("list", { name: "Topology connections" }).children).toHaveLength(graph.edges.length);
});

it.each([/Hub router · hub-04/, /Hub to Logger/])("retires the selection on graph replacement even when %s is retained", (name) => {
  const { rerender } = render(<DesktopTopologyPanel graph={graph} canRecover={false} />);
  fireEvent.click(screen.getByRole("button", { name }));
  expect(screen.getByRole("region", { name: "Topology selection" })).toBeVisible();

  const replacement = { ...graph, nodes: [...graph.nodes, { id: "relay-18", label: "Relay", kind: "router" }] };
  rerender(<DesktopTopologyPanel graph={replacement} canRecover={false} />);
  expect(screen.getByRole("button", { name: /Relay router · relay-18/ })).toBeVisible();
  expect(screen.getByRole("button", { name })).toHaveAttribute("aria-pressed", "false");
  expect(screen.queryByRole("region", { name: "Topology selection" })).not.toBeInTheDocument();
});
