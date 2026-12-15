/**
 * [INPUT]: IncidentReview and injected responses for review submissions and saved incident reads.
 * [OUTPUT]: Cases for receipt binding, duplicate submissions, cancellation, rejection, and stale replies.
 * [POS]: Exercises the review form independently of native transport.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import {
  IncidentReview, type IncidentReviewAction, type IncidentReviewProps, type IncidentReviewReceipt,
  type IncidentReviewResult,
} from "./IncidentReview";

afterEach(cleanup);

const receipt: IncidentReviewReceipt = {
  incident_id: "incident-a",
  status: "acknowledged",
  feedback_id: "7f7cf06a-d336-4e3a-a8ba-aefe7d880aa7",
  applied_to_model: false,
  notification_state: "pending",
};

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function setup() {
  const submit = vi.fn(async (): Promise<IncidentReviewResult> => ({ kind: "committed", receipt }));
  const read = vi.fn(async () => ({ incident_id: receipt.incident_id, status: "open" as const }));
  const props: IncidentReviewProps = {
    generation: 3, incidentId: receipt.incident_id, actions: { submit, read }, onCommitted: vi.fn(),
  };
  const view = render(<IncidentReview {...props} />);
  return { ...view, props, submit, read };
}

function choose(action: IncidentReviewAction = "acknowledge") {
  fireEvent.change(screen.getByRole("combobox", { name: "Review decision" }), { target: { value: action } });
}

function record() {
  fireEvent.click(screen.getByRole("button", { name: "Record review" }));
}

it.each([
  ["acknowledge", "acknowledged"], ["dismiss", "dismissed"], ["legitimate", "legitimate"], ["resolve", "resolved"],
] as const)("records %s only after explicit confirmation and a matching %s receipt", async (action, status) => {
  const { props, submit } = setup();
  const committed = { ...receipt, status };
  submit.mockResolvedValue({ kind: "committed", receipt: committed });
  choose(action);
  expect(screen.getByText(status, { selector: "strong" }).parentElement).toHaveTextContent(props.incidentId);
  expect(submit).not.toHaveBeenCalled();
  record();
  expect(submit).toHaveBeenCalledWith(3, props.incidentId, action);
  expect(await screen.findByText(`Recorded as ${status}. Feedback ID ${receipt.feedback_id}.`)).toBeVisible();
  expect(props.onCommitted).toHaveBeenCalledTimes(1);
  expect(props.onCommitted).toHaveBeenCalledWith(committed);
});

it("offers no recording controls without a trusted review path", () => {
  render(<IncidentReview generation={3} incidentId={receipt.incident_id} onCommitted={vi.fn()} />);
  expect(screen.getByText("Incident review is unavailable.")).toBeVisible();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
});

it("cancels a prepared review before submission", () => {
  const { submit, props } = setup();
  choose("dismiss");
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("status")).toHaveTextContent("Review cancelled.");
  expect(submit).not.toHaveBeenCalled();
  expect(props.onCommitted).not.toHaveBeenCalled();
});

it.each([
  ["cancelled", "Review cancelled."], ["rejected", "The review was rejected."],
] as const)("shows a definite %s outcome and allows another decision", async (kind, message) => {
  const { props, submit } = setup();
  submit.mockResolvedValue({ kind });
  choose();
  record();
  expect(await screen.findByText(message)).toBeVisible();
  expect(screen.getByRole("combobox")).toBeEnabled();
  expect(props.onCommitted).not.toHaveBeenCalled();
});

it("submits once across duplicate clicks while awaiting a receipt", async () => {
  const { props, submit } = setup();
  const reply = deferred<IncidentReviewResult>();
  submit.mockReturnValue(reply.promise);
  choose();
  const button = screen.getByRole("button", { name: "Record review" });
  act(() => { button.click(); button.click(); });
  expect(screen.getByRole("status")).toHaveTextContent("Recording incident incident-a as acknowledged");
  expect(screen.getByRole("combobox")).toBeDisabled();
  expect(submit).toHaveBeenCalledTimes(1);
  expect(props.onCommitted).not.toHaveBeenCalled();
  await act(async () => { reply.resolve({ kind: "committed", receipt }); });
  expect(props.onCommitted).toHaveBeenCalledTimes(1);
});

it.each([
  { incident_id: "incident-b" }, { status: "dismissed" }, { feedback_id: "" },
  { applied_to_model: true }, { notification_state: "sent" },
])("treats a mismatched receipt as uncertain (%j)", async (mismatch) => {
  const { props, submit, read } = setup();
  submit.mockResolvedValue({ kind: "committed", receipt: { ...receipt, ...mismatch } as IncidentReviewReceipt });
  choose();
  record();
  const refresh = await screen.findByRole("button", { name: "Read saved incident" });
  expect(screen.getByRole("combobox")).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Record review" })).toBeNull();
  expect(read).not.toHaveBeenCalled();
  fireEvent.click(refresh);
  expect(read).toHaveBeenCalledWith(3, receipt.incident_id);
  expect(await screen.findByText("Saved inbox status is open.")).toBeVisible();
  expect(screen.getByRole("combobox")).toBeEnabled();
  expect(props.onCommitted).not.toHaveBeenCalled();
});

it("keeps submissions locked after a lost response and an unsuccessful or mismatched read", async () => {
  const { props, submit, read } = setup();
  submit.mockRejectedValue(new Error("Disconnected"));
  read.mockRejectedValueOnce(new Error("Unavailable"))
    .mockResolvedValueOnce({ incident_id: "incident-b", status: "open" });
  choose();
  record();
  const refresh = await screen.findByRole("button", { name: "Read saved incident" });
  fireEvent.click(refresh);
  expect(await screen.findByText(/Could not verify/)).toBeVisible();
  await act(async () => { refresh.click(); });
  expect(screen.getByRole("combobox")).toBeDisabled();
  expect(screen.getByRole("status")).toHaveTextContent("Could not verify");
  fireEvent.click(refresh);
  expect(await screen.findByText("Saved inbox status is open.")).toBeVisible();
  expect(submit).toHaveBeenCalledTimes(1);
  expect(props.onCommitted).not.toHaveBeenCalled();
});

it.each([{ incidentId: "incident-b" }, { generation: 4 }])("retires a pending receipt on a scope change (%j)", async (scope) => {
  const { submit, props, rerender } = setup();
  const reply = deferred<IncidentReviewResult>();
  submit.mockReturnValue(reply.promise);
  choose();
  record();
  rerender(<IncidentReview {...props} {...scope} />);
  expect(screen.getByRole("combobox")).toBeEnabled();
  await act(async () => { reply.resolve({ kind: "committed", receipt }); });
  expect(props.onCommitted).not.toHaveBeenCalled();
  expect(screen.getByRole("status")).toBeEmptyDOMElement();
});

it("discards a reconciliation read from a retired generation", async () => {
  const { props, submit, read, rerender } = setup();
  submit.mockResolvedValue({ kind: "uncertain" });
  const detail = deferred<{ incident_id: string; status: "open" }>();
  read.mockReturnValue(detail.promise);
  choose();
  record();
  fireEvent.click(await screen.findByRole("button", { name: "Read saved incident" }));
  expect(screen.getByRole("status")).toHaveTextContent("Reading the saved incident");
  rerender(<IncidentReview {...props} generation={4} />);
  await act(async () => { detail.resolve({ incident_id: receipt.incident_id, status: "open" }); });
  expect(screen.getByRole("status")).toBeEmptyDOMElement();
  expect(props.onCommitted).not.toHaveBeenCalled();
});
