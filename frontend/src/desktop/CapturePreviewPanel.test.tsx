/**
 * [INPUT]: Uses CapturePreviewPanel, synthetic Tauri responses, and Testing Library.
 * [OUTPUT]: Exercises fixed IPC, progress, cancellation, generation scoping, and empty metadata.
 * [POS]: Tests the desktop capture review without opening a picker or reading a file.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { CapturePreviewPanel } from "./CapturePreviewPanel";
import type { CapturePreviewOutcome, CapturePreviewStatus, CapturePreviewSummary } from "./capturePreviewClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.mocked(invoke).mockReset();
});

const choosing: CapturePreviewStatus = {
  phase: "choosing", request_id: "capture-fixture-1", bytes_read: 0, total_bytes: null,
};
const reading: CapturePreviewStatus = {
  ...choosing, phase: "reading", bytes_read: 64, total_bytes: 128,
};
const emptySummary: CapturePreviewSummary = {
  source: "imported_pcap",
  format: "pcap",
  packet_count: 0,
  captured_bytes: 0,
  original_bytes: 0,
  truncated_packets: 0,
  first_timestamp_ms: null,
  last_timestamp_ms: null,
  protocols: [],
};
const populatedSummary: CapturePreviewSummary = {
  ...emptySummary,
  packet_count: 2,
  captured_bytes: 84,
  original_bytes: 104,
  truncated_packets: 1,
  first_timestamp_ms: 0,
  last_timestamp_ms: Date.UTC(2026, 0, 1),
  protocols: [{ name: "TCP", packet_count: 2 }],
};

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((complete) => { resolve = complete; });
  return { promise, resolve };
}

it("starts on explicit choice, polls while active, and cancels the reported native request", async () => {
  vi.useFakeTimers();
  const preview = deferred<CapturePreviewOutcome>();
  let status: CapturePreviewStatus = { ...choosing, phase: "idle", request_id: null };
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "desktop_capture_preview": return preview.promise;
      case "desktop_capture_preview_status": return status;
      case "desktop_capture_preview_cancel": return;
      default: throw new Error(`Unexpected native command ${command}`);
    }
  });
  render(<CapturePreviewPanel generation={17} />);

  await act(() => vi.advanceTimersByTimeAsync(1000));
  expect(invoke).not.toHaveBeenCalled();
  expect(screen.getByText("No capture selected.")).toBeVisible();
  const limits = screen.getByLabelText("Capture preview limits");
  expect(limits).toHaveTextContent("32 MiB");
  expect(limits).toHaveTextContent("250,000 packets");
  expect(limits).toHaveTextContent("5,120 rows");
  const choose = screen.getByRole("button", { name: "Choose capture file" });
  await act(async () => { fireEvent.click(choose); });

  expect(invoke).toHaveBeenNthCalledWith(1, "desktop_capture_preview", { generation: 17 });
  expect(invoke).toHaveBeenNthCalledWith(2, "desktop_capture_preview_status");
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for file choice");
  const cancel = screen.getByRole("button", { name: "Cancel preview" });
  expect(choose).toBeDisabled();
  expect(cancel).toBeDisabled();

  status = choosing;
  await act(() => vi.advanceTimersByTimeAsync(250));
  expect(cancel).toBeEnabled();

  status = { ...reading, total_bytes: null };
  await act(() => vi.advanceTimersByTimeAsync(250));
  expect(screen.getByRole("status")).toHaveTextContent("Reading capture");
  expect(screen.getByRole("progressbar", { name: "Capture read progress" })).not.toHaveAttribute("value");

  status = reading;
  await act(() => vi.advanceTimersByTimeAsync(250));
  const progress = screen.getByRole("progressbar", { name: "Capture read progress" });
  expect(progress).toHaveAttribute("value", "64");
  expect(progress).toHaveAttribute("max", "128");
  await act(async () => { fireEvent.click(cancel); });
  expect(invoke).toHaveBeenLastCalledWith("desktop_capture_preview_cancel", { requestId: "capture-fixture-1" });
  expect(screen.getByRole("status")).toHaveTextContent("Cancelling preview");
  expect(choose).toBeDisabled();

  await act(async () => { preview.resolve({ outcome: "cancelled" }); });
  expect(screen.getByRole("status")).toHaveTextContent("Preview cancelled.");
  expect(choose).toBeEnabled();
  const calls = vi.mocked(invoke).mock.calls.length;
  await act(() => vi.advanceTimersByTimeAsync(1000));
  expect(invoke).toHaveBeenCalledTimes(calls);
});

it("shows imported file coverage and distinguishes empty metadata from an unchosen file", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview") return { outcome: "completed", summary: emptySummary };
    if (command === "desktop_capture_preview_status") return choosing;
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={4} />);
  expect(screen.queryByRole("heading", { name: "Capture summary" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));

  expect(await screen.findByRole("heading", { name: "Capture summary" })).toBeVisible();
  expect(screen.getByText("Imported PCAP")).toBeVisible();
  expect(screen.getByText(/coverage is limited to packets recorded in this file/i)).toBeVisible();
  expect(screen.getByText("This capture contains no packet records.")).toBeVisible();
  expect(screen.getByText("No protocol counts available.")).toBeVisible();
  expect(screen.getAllByText("No timestamp recorded")).toHaveLength(2);
  expect(screen.queryByText("No capture selected.")).not.toBeInTheDocument();
});

it("ignores a completed outcome from the previous workspace generation", async () => {
  const oldPreview = deferred<CapturePreviewOutcome>();
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    if (command === "desktop_capture_preview_status") return choosing;
    if (command === "desktop_capture_preview") {
      return typeof args === "object" && "generation" in args && args.generation === 5
        ? oldPreview.promise : { outcome: "completed", summary: populatedSummary };
    }
    throw new Error(`Unexpected native command ${command}`);
  });
  const { rerender } = render(<CapturePreviewPanel generation={5} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  rerender(<CapturePreviewPanel generation={6} />);
  expect(screen.getByText("No capture selected.")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  expect(await screen.findByText("TCP")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_capture_preview", { generation: 6 });

  await act(async () => { oldPreview.resolve({ outcome: "completed", summary: emptySummary }); });
  expect(screen.getByText("TCP")).toBeVisible();
  expect(screen.queryByText("This capture contains no packet records.")).not.toBeInTheDocument();
  expect(screen.getByText("First packet timestamp").parentElement?.querySelector("time"))
    .toHaveAttribute("datetime", "1970-01-01T00:00:00.000Z");
});

it("drops in-flight progress and completion on unmount", async () => {
  vi.useFakeTimers();
  const preview = deferred<CapturePreviewOutcome>();
  const status = deferred<CapturePreviewStatus>();
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview") return preview.promise;
    if (command === "desktop_capture_preview_status") return status.promise;
    throw new Error(`Unexpected native command ${command}`);
  });
  const { unmount } = render(<CapturePreviewPanel generation={7} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  expect(invoke).toHaveBeenCalledWith("desktop_capture_preview_status");
  unmount();

  await act(async () => {
    status.resolve(reading);
    preview.resolve({ outcome: "completed", summary: populatedSummary });
    await vi.advanceTimersByTimeAsync(1000);
  });
  expect(invoke).toHaveBeenCalledTimes(2);
});

it.each([
  ["unsupported_format", /capture format or packet block type is unsupported/i],
  ["unsupported_link_type", /link type is unsupported/i],
  ["file_too_large", /exceeds the preview size limit/i],
] as const)("shows a typed %s error without displaying native details", async (code, message) => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview") throw { code, message: "native file details" };
    if (command === "desktop_capture_preview_status") return choosing;
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={3} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));

  expect(await screen.findByRole("alert")).toHaveTextContent(message);
  expect(screen.queryByText("native file details")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Choose capture file" })).toBeEnabled();
});

it("shows native picker dismissal without a cancel command or a summary", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview") return { outcome: "cancelled" };
    if (command === "desktop_capture_preview_status") return choosing;
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={2} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));

  expect(await screen.findByText("Preview cancelled.")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Capture summary" })).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).not.toContain("desktop_capture_preview_cancel");
});

it("labels an accepted PCAPNG preview with its actual format", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview") {
      return { outcome: "completed", summary: { ...populatedSummary, format: "pcapng" } };
    }
    if (command === "desktop_capture_preview_status") return choosing;
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={4} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  expect(await screen.findByText("PCAPNG", { exact: true })).toBeVisible();
  expect(screen.getByText("TCP")).toBeVisible();
});

it("shows counts for flow CSV without offering a packet-history save", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview_status") return choosing;
    if (command === "desktop_capture_preview") return { outcome: "flow_csv", summary: {
      format: "flow_csv", row_count: 3, protocols: [{ name: "UDP", flow_count: 2 }, { name: "Unknown", flow_count: 1 }],
    } };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={4} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  expect(await screen.findByRole("heading", { name: "Flow CSV summary" })).toBeVisible();
  expect(screen.getByText("UDP")).toBeVisible();
  expect(screen.getByText("Unknown")).toBeVisible();
  expect(screen.getByText("3")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Save summary" })).not.toBeInTheDocument();
});

it("saves only after an explicit action and reads the persisted summary", async () => {
  const id = "a".repeat(32);
  const record = { ...populatedSummary, record_id: id, imported_at_ms: Date.UTC(2026, 0, 1) };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview") return { outcome: "completed", summary: populatedSummary, preview_id: id };
    if (command === "desktop_capture_preview_status") return choosing;
    if (command === "desktop_save_capture") return record;
    if (command === "desktop_capture_history") return { records: [record], next_cursor: null };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={19} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  const save = await screen.findByRole("button", { name: "Save summary" });
  expect(invoke).not.toHaveBeenCalledWith("desktop_save_capture", expect.anything());
  fireEvent.click(save);
  expect(await screen.findByText("Capture summary saved locally.")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_save_capture", { generation: 19, previewId: id });
  fireEvent.click(screen.getByRole("button", { name: "View capture history" }));
  expect(await screen.findByRole("cell", { name: "PCAP" })).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_capture_history", { generation: 19, after: null });
});

it("discloses preview-only flow endpoints and reports omitted flows", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_capture_preview_status") return choosing;
    if (command === "desktop_capture_preview") return {
      outcome: "completed",
      summary: populatedSummary,
      flow_metadata: { flows_omitted: true, flows: [{
        source: { address: "2001:db8::1", port: 5000 },
        destination: { address: "2001:db8::2", port: 53 },
        protocol: "UDP", packet_count: 2, captured_bytes: 84,
        first_timestamp_ms: 0, last_timestamp_ms: 1000,
      }] },
    };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<CapturePreviewPanel generation={19} />);
  fireEvent.click(screen.getByRole("button", { name: "Choose capture file" }));
  const summary = await screen.findByText("Captured flows (1)");
  expect(summary.closest("details")).not.toHaveAttribute("open");
  fireEvent.click(summary);
  expect(screen.getByText("[2001:db8::1]:5000")).toBeInTheDocument();
  expect(screen.getByText("[2001:db8::2]:53")).toBeInTheDocument();
  expect(screen.getByText(/Additional flows were omitted/)).toBeInTheDocument();
  const filter = screen.getByRole("searchbox", { name: "Filter captured flows" });
  fireEvent.change(filter, { target: { value: "TCP" } });
  expect(screen.getByText("No flows match this filter in the preview.")).toBeVisible();
  expect(screen.queryByText("[2001:db8::2]:53")).not.toBeInTheDocument();
  fireEvent.change(filter, { target: { value: ":53" } });
  expect(screen.getByText("[2001:db8::2]:53")).toBeVisible();
  expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === "desktop_capture_preview")).toHaveLength(1);
});
