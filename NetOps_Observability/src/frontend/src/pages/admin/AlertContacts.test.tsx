// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// AlertContacts.test.tsx — the workspace's email / SMS alert contacts: list,
// add (the body carries kind/address/label only — never a tenant), send test,
// turn off, remove, and the provider readiness chips.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";

const alertContacts = vi.fn();
const createAlertContact = vi.fn();
const updateAlertContact = vi.fn();
const deleteAlertContact = vi.fn();
const testAlertContact = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    alertContacts: (...a: unknown[]) => alertContacts(...a),
    createAlertContact: (...a: unknown[]) => createAlertContact(...a),
    updateAlertContact: (...a: unknown[]) => updateAlertContact(...a),
    deleteAlertContact: (...a: unknown[]) => deleteAlertContact(...a),
    testAlertContact: (...a: unknown[]) => testAlertContact(...a),
  },
}));

import AlertContacts from "./AlertContacts";

const VIEW = {
  contacts: [
    { tenant_id: "acme", id: "ac-1", kind: "email", address: "noc@acme.example", label: "NOC", enabled: true, created_at: "", updated_at: "" },
    { tenant_id: "acme", id: "ac-2", kind: "sms", address: "+14155550100", enabled: true, created_at: "", updated_at: "", last_test: "sent", last_test_at: "2026-12-03T10:00:00Z" },
  ],
  providers: { email: true, sms: "twilio" },
  limits: { email: 25, sms: 10 },
};

afterEach(cleanup);
beforeEach(() => {
  for (const f of [alertContacts, createAlertContact, updateAlertContact, deleteAlertContact, testAlertContact]) f.mockReset();
  alertContacts.mockResolvedValue(VIEW);
  createAlertContact.mockResolvedValue({});
  updateAlertContact.mockResolvedValue({});
  deleteAlertContact.mockResolvedValue({ deleted: true });
  testAlertContact.mockResolvedValue({ status: "sent" });
});

describe("Alert contacts", () => {
  it("lists contacts with what each kind receives and the providers' readiness", async () => {
    render(<AlertContacts />);
    expect(await screen.findByText("NOC (noc@acme.example)")).toBeTruthy();
    expect(screen.getByText("+14155550100")).toBeTruthy();
    expect(screen.getByText("Critical, warnings, digest")).toBeTruthy();
    expect(screen.getByText("Critical only")).toBeTruthy();
    expect(screen.getByText("Email ready")).toBeTruthy();
    expect(screen.getByText("SMS ready (Twilio)")).toBeTruthy();
    expect(screen.getByText("Test sent")).toBeTruthy();
    expect(screen.getByText(/1 of 25 email/)).toBeTruthy();
  });

  it("adds an SMS contact with only kind, address and label", async () => {
    render(<AlertContacts />);
    await screen.findByText("NOC (noc@acme.example)");
    fireEvent.change(screen.getByLabelText("Contact kind"), { target: { value: "sms" } });
    fireEvent.change(screen.getByLabelText("Phone number"), { target: { value: "+14155550123" } });
    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "On-call" } });
    fireEvent.click(screen.getByText("Add contact"));
    await waitFor(() => expect(createAlertContact).toHaveBeenCalledTimes(1));
    expect(createAlertContact.mock.calls[0][0]).toEqual({ kind: "sms", address: "+14155550123", label: "On-call" });
    expect(await screen.findByText("Contact added.")).toBeTruthy();
  });

  it("refuses an empty address without calling the API", async () => {
    render(<AlertContacts />);
    await screen.findByText("NOC (noc@acme.example)");
    fireEvent.click(screen.getByText("Add contact"));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(createAlertContact).not.toHaveBeenCalled();
  });

  it("sends a test, turns a contact off keeping its label, and removes one", async () => {
    render(<AlertContacts />);
    await screen.findByText("NOC (noc@acme.example)");
    fireEvent.click(screen.getAllByText("Send test")[0]);
    await waitFor(() => expect(testAlertContact).toHaveBeenCalledWith("ac-1"));
    expect(await screen.findByText("Test sent to NOC (noc@acme.example).")).toBeTruthy();
    fireEvent.click(screen.getAllByText("Turn off")[0]);
    await waitFor(() => expect(updateAlertContact).toHaveBeenCalledWith("ac-1", { enabled: false, label: "NOC" }));
    fireEvent.click(screen.getAllByText("Remove")[1]);
    await waitFor(() => expect(deleteAlertContact).toHaveBeenCalledWith("ac-2"));
  });

  it("shows the server's refusal (no provider) as an alert", async () => {
    testAlertContact.mockRejectedValue(new Error("this platform has no SMS provider configured"));
    render(<AlertContacts />);
    await screen.findByText("NOC (noc@acme.example)");
    fireEvent.click(screen.getAllByText("Send test")[1]);
    expect((await screen.findByRole("alert")).textContent).toContain("no SMS provider");
  });

  it("says when the platform has no providers", async () => {
    alertContacts.mockResolvedValue({ ...VIEW, contacts: [], providers: { email: false, sms: "" } });
    render(<AlertContacts />);
    expect(await screen.findByText("Email not set up")).toBeTruthy();
    expect(screen.getByText("SMS not set up")).toBeTruthy();
    expect(screen.getByText("No alert contacts yet.")).toBeTruthy();
  });
});
