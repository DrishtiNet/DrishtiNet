/**
 * [INPUT]: Supplies a fake PrivacyUxClient, including denial and secret-bearing payloads.
 * [OUTPUT]: Checks default-off training, explicit confirm, rollback, and renderer state fields.
 * [POS]: Exercises DN-U02 without a credential store or training job.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import type { PrivacyUxClient } from "./contracts";
import { PrivacyLearningPanel } from "./PrivacyLearningPanel";

const secretPayload = {
  apiKey: "sk-live-secret",
  token: "tok-secret",
  raw_secret: "raw-secret-value",
  password: "hunter2",
  credential: "cred-secret",
  authorization: "Bearer secret",
};

const persistedOff = {
  trainingEnabled: false,
  activeBundleId: "bundle-a",
  retention: "session",
  alertDelivery: "inbox-only",
  source: "none",
  missingData: "training-off",
  ...secretPayload,
};

function deferred<T>() {
  let resolve: (value: T) => void = () => {};
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function rendererState() {
  const raw = screen.getByRole("region", { name: "Privacy and learning" }).getAttribute("data-renderer-state");
  if (!raw) throw new Error("missing renderer state");
  return { raw, parsed: JSON.parse(raw) as Record<string, unknown> };
}

function expectNoSecretFields(raw: string, parsed: Record<string, unknown>) {
  expect(Object.keys(parsed).sort()).toEqual([
    "activeBundleId",
    "alertDelivery",
    "missingData",
    "retention",
    "source",
    "trainingEnabled",
  ]);
  const forbidden = /key|token|secret|password|credential|authorization/i;
  expect(Object.keys(parsed).some((key) => forbidden.test(key))).toBe(false);
  expect(raw).not.toContain("sk-live-secret");
  expect(raw).not.toContain("tok-secret");
  expect(raw).not.toContain("raw-secret-value");
  expect(raw).not.toContain("hunter2");
  expect(raw).not.toContain("cred-secret");
  expect(raw).not.toContain("Bearer secret");
  expect(screen.queryByText("sk-live-secret")).not.toBeInTheDocument();
  expect(screen.queryByText("tok-secret")).not.toBeInTheDocument();
  expect(screen.queryByText("raw-secret-value")).not.toBeInTheDocument();
}

it("defaults training off, ignores secrets, and leaves training off when confirm is denied", async () => {
  const read = deferred<unknown>();
  const confirmGate = deferred<unknown>();
  const rollbackGate = deferred<unknown>();
  const confirmTraining = vi.fn(() => confirmGate.promise);
  const rollback = vi.fn(() => rollbackGate.promise);
  const client: PrivacyUxClient = {
    readPrivacy: () => read.promise,
    confirmTraining,
    rollback,
  };
  render(<PrivacyLearningPanel client={client} />);

  expect(screen.getByRole("status")).toHaveTextContent("Training is off.");
  expect(screen.queryByRole("button", { name: "Confirm training" })).not.toBeInTheDocument();
  expect(confirmTraining).not.toHaveBeenCalled();
  expect(rollback).not.toHaveBeenCalled();

  read.resolve(persistedOff);
  expect(await screen.findByText("Active bundle bundle-a.")).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("Training is off.");
  expect(screen.getByText("Alert delivery for this session is inbox-only. Inbox-only delivery is not an off-LAN continuous alert.")).toBeVisible();
  expect(confirmTraining).not.toHaveBeenCalled();
  expectNoSecretFields(rendererState().raw, rendererState().parsed);

  fireEvent.click(screen.getByRole("button", { name: "Enable training" }));
  expect(confirmTraining).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Keep training off" }));
  expect(screen.queryByRole("button", { name: "Confirm training" })).not.toBeInTheDocument();
  expect(confirmTraining).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole("button", { name: "Enable training" }));
  fireEvent.click(screen.getByRole("button", { name: "Confirm training" }));
  expect(confirmTraining).toHaveBeenCalledTimes(1);
  expect(screen.getByRole("status")).toHaveTextContent("Training is off.");
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for the persisted training outcome.");
  expect(screen.queryByText("Training is on for the persisted outcome.")).not.toBeInTheDocument();

  confirmGate.resolve({ ...persistedOff, trainingEnabled: false });
  expect(await screen.findByText("Training remains off. The client did not persist an enabled outcome.")).toBeVisible();
  expect(screen.getByRole("status")).not.toHaveTextContent("Training is on for the persisted outcome.");
  expectNoSecretFields(rendererState().raw, rendererState().parsed);
  expect(rendererState().parsed.trainingEnabled).toBe(false);

  fireEvent.click(screen.getByRole("button", { name: "Roll back learning bundle" }));
  expect(rollback).toHaveBeenCalledTimes(1);
  expect(screen.getByText("Active bundle bundle-a.")).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for the persisted bundle.");
  rollbackGate.resolve({
    ...persistedOff,
    ...secretPayload,
    trainingEnabled: true,
    activeBundleId: "bundle-rolled-back",
  });
  expect(await screen.findByText("Active bundle bundle-rolled-back.")).toBeVisible();
  expect(screen.getByRole("status")).not.toHaveTextContent("Training is on for the persisted outcome.");
  expect(rendererState().parsed.trainingEnabled).toBe(false);
  expect(rendererState().parsed.activeBundleId).toBe("bundle-rolled-back");
  expectNoSecretFields(rendererState().raw, rendererState().parsed);
});

it("shows training on only after confirm returns a persisted enabled outcome", async () => {
  const gate = deferred<unknown>();
  const confirmTraining = vi.fn(() => gate.promise);
  const client: PrivacyUxClient = {
    readPrivacy: async () => persistedOff,
    confirmTraining,
    rollback: async () => persistedOff,
  };
  render(<PrivacyLearningPanel client={client} />);
  await screen.findByText("Active bundle bundle-a.");
  expect(confirmTraining).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Enable training" }));
  fireEvent.click(screen.getByRole("button", { name: "Confirm training" }));
  gate.resolve({
    ...persistedOff,
    trainingEnabled: true,
    missingData: "payloads-excluded",
  });
  expect(await screen.findByText("Training is on for the persisted outcome.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Enable training" })).not.toBeInTheDocument();
  expect(screen.getByText("Packet payloads are not stored.")).toBeVisible();
  expect(confirmTraining).toHaveBeenCalledTimes(1);
});

it("leaves training off when confirm throws", async () => {
  const confirmTraining = vi.fn(async () => { throw new Error("denied"); });
  render(<PrivacyLearningPanel client={{
    readPrivacy: async () => persistedOff,
    confirmTraining,
    rollback: async () => persistedOff,
  }} />);
  await screen.findByText("Active bundle bundle-a.");
  fireEvent.click(screen.getByRole("button", { name: "Enable training" }));
  fireEvent.click(screen.getByRole("button", { name: "Confirm training" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Training was not enabled.");
  expect(screen.getByRole("status")).not.toHaveTextContent("Training is on for the persisted outcome.");
  expect(rendererState().parsed.trainingEnabled).toBe(false);
  expect(confirmTraining).toHaveBeenCalledTimes(1);
});

it("displays a persisted enabled record without sending a new training request", async () => {
  const confirmTraining = vi.fn(async () => persistedOff);
  render(<PrivacyLearningPanel client={{
    readPrivacy: async () => ({ ...persistedOff, trainingEnabled: true, missingData: "payloads-excluded" }),
    confirmTraining,
    rollback: async () => persistedOff,
  }} />);
  expect(screen.getByRole("status")).toHaveTextContent("Training is off.");
  expect(await screen.findByText("Training is on for the persisted outcome.")).toBeVisible();
  expect(confirmTraining).not.toHaveBeenCalled();
  expectNoSecretFields(rendererState().raw, rendererState().parsed);
});

it("keeps training off when the privacy read fails", async () => {
  const confirmTraining = vi.fn(async () => ({ ...persistedOff, trainingEnabled: true }));
  render(<PrivacyLearningPanel client={{
    readPrivacy: async () => { throw new Error("unavailable"); },
    confirmTraining,
    rollback: async () => persistedOff,
  }} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("The privacy state could not be read. Training stays off.");
  expect(screen.getByRole("status")).toHaveTextContent("Training is off.");
  expect(confirmTraining).not.toHaveBeenCalled();
  expect(rendererState().parsed.trainingEnabled).toBe(false);
});
