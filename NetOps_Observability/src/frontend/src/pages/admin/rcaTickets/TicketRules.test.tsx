// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TicketRules.test.tsx — the rules list, the guided rule pop-up and the test
// pop-up. What has to hold: the built-in ServiceNow rule is shown while it
// governs; the wizard refuses to advance without a name and saves exactly the
// rule (never a tenant); a held destination is said; read-only callers get no
// write controls; the test pop-up asks the server and says when the tested
// rule is not the one in use.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";
import type { IncidentPolicy } from "../../../services/api";

const api = vi.hoisted(() => ({
  incidentPolicies: vi.fn(),
  permissions: vi.fn(),
  incidentPolicyCreate: vi.fn(),
  incidentPolicyUpdate: vi.fn(),
  incidentPolicyDelete: vi.fn(),
  incidentPolicyTest: vi.fn(),
}));
vi.mock("../../../services/api", () => ({ api }));
vi.mock("../../../components/AskIris", () => ({ default: () => null }));

import TicketRules, { duration, ruleProblems, ruleSummary, blankRule } from "./TicketRules";

const pol = (o: Partial<IncidentPolicy>): IncidentPolicy => ({ ...blankRule(), id: "p1", name: "Customer outages", ...o });

afterEach(cleanup);
beforeEach(() => {
  for (const f of Object.values(api)) f.mockReset();
  api.incidentPolicies.mockResolvedValue({ policies: [], ticketing_running: true });
  api.permissions.mockResolvedValue({ permissions: { administration: 3 } });
  api.incidentPolicyCreate.mockResolvedValue({});
  api.incidentPolicyUpdate.mockResolvedValue({});
  api.incidentPolicyTest.mockResolvedValue({ create: true, reason: "confirmed + critical", runtime_state: "active" });
});

describe("TicketRules — list", () => {
  it("shows the built-in ServiceNow rule while no ServiceNow rule exists", async () => {
    render(<TicketRules />);
    expect(await screen.findByTestId("rule-built-in")).toHaveTextContent("Built-in rule");
  });

  it("hides the built-in rule once a ServiceNow rule exists — even a turned-off one (an opt-out)", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [pol({ enabled: false })], ticketing_running: true });
    render(<TicketRules />);
    await screen.findByTestId("rule-p1");
    expect(screen.queryByTestId("rule-built-in")).toBeNull();
  });

  it("marks both rules Held when two are on for one destination", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [pol({ id: "a" }), pol({ id: "b" })], ticketing_running: true });
    render(<TicketRules />);
    expect(await screen.findByTestId("rule-a")).toHaveTextContent("Held");
    expect(screen.getByTestId("rule-b")).toHaveTextContent("Held");
  });

  it("says when the platform switch is off", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [], ticketing_running: false });
    render(<TicketRules />);
    expect(await screen.findByText(/Ticketing is off for the platform/)).toBeTruthy();
  });

  it("a read-only caller gets no write controls", async () => {
    api.permissions.mockResolvedValue({ permissions: { administration: 1 } });
    api.incidentPolicies.mockResolvedValue({ policies: [pol({})], ticketing_running: true });
    render(<TicketRules />);
    const row = await screen.findByTestId("rule-p1");
    await waitFor(() => expect(screen.getByText(/Read-only/)).toBeTruthy());
    expect(screen.queryByTestId("rule-new")).toBeNull();
    expect(within(row).queryByRole("button", { name: "Edit" })).toBeNull();
    expect(within(row).getByText("On")).toBeTruthy();
  });

  it("the switch turns a rule off through an update of that rule", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [pol({})], ticketing_running: true });
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-toggle-p1"));
    await waitFor(() => expect(api.incidentPolicyUpdate).toHaveBeenCalledWith("p1", expect.objectContaining({ enabled: false })));
  });

  it("a refused switch (second rule on) says the server's reason", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [pol({ enabled: false })], ticketing_running: true });
    api.incidentPolicyUpdate.mockRejectedValue(new Error('409 Conflict: {"error":"another policy is already enabled for servicenow"}'));
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-toggle-p1"));
    expect(await screen.findByText(/another policy is already enabled/i)).toBeTruthy();
  });
});

describe("TicketRules — the guided rule pop-up", () => {
  it("refuses to advance without a name, then creates exactly the rule", async () => {
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-new"));
    const wiz = await screen.findByTestId("rule-wizard");
    const next = within(wiz).getByRole("button", { name: /Next/ });
    expect(next).toBeDisabled();
    fireEvent.change(within(wiz).getByLabelText("Rule name"), { target: { value: "  Core outages  " } });
    fireEvent.change(within(wiz).getByLabelText("Destination"), { target: { value: "servicenow" } });
    fireEvent.click(within(wiz).getByRole("button", { name: /Next/ }));
    fireEvent.change(await within(wiz).findByLabelText("Open for"), { target: { value: "confirmed" } });
    fireEvent.click(within(wiz).getByRole("button", { name: /Next/ }));
    fireEvent.change(await within(wiz).findByLabelText("Assignment group"), { target: { value: "Network Ops L2" } });
    fireEvent.click(within(wiz).getByRole("button", { name: "Create rule" }));
    await waitFor(() => expect(api.incidentPolicyCreate).toHaveBeenCalledTimes(1));
    const body = api.incidentPolicyCreate.mock.calls[0][0] as Record<string, unknown>;
    expect(body).toMatchObject({ name: "Core outages", external_system: "servicenow", min_verdict: "confirmed", assignment_group: "Network Ops L2", enabled: true });
    expect(Object.keys(body).some((k) => /tenant/i.test(k))).toBe(false);
  });

  it("a non-ServiceNow rule ends on a review instead of ServiceNow priority", async () => {
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-new"));
    const wiz = await screen.findByTestId("rule-wizard");
    fireEvent.change(within(wiz).getByLabelText("Destination"), { target: { value: "pagerduty" } });
    fireEvent.change(within(wiz).getByLabelText("Rule name"), { target: { value: "Page on-call" } });
    fireEvent.click(within(wiz).getByRole("button", { name: /Next/ }));
    expect(within(wiz).queryByLabelText("Don't reopen within")).toBeNull();
    fireEvent.click(within(wiz).getByRole("button", { name: /Next/ }));
    expect(await within(wiz).findByText("PagerDuty")).toBeTruthy();
    expect(within(wiz).queryByLabelText("Assignment group")).toBeNull();
  });

  it("a refused save keeps the pop-up open with the server's reason", async () => {
    api.incidentPolicyCreate.mockRejectedValue(new Error('409 Conflict: {"error":"another policy is already enabled for servicenow"}'));
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-new"));
    const wiz = await screen.findByTestId("rule-wizard");
    fireEvent.change(within(wiz).getByLabelText("Rule name"), { target: { value: "X" } });
    fireEvent.click(within(wiz).getByRole("button", { name: /Next/ }));
    fireEvent.click(within(wiz).getByRole("button", { name: /Next/ }));
    fireEvent.click(within(wiz).getByRole("button", { name: "Create rule" }));
    expect(await within(wiz).findByText(/another policy is already enabled/i)).toBeTruthy();
    expect(screen.getByTestId("rule-wizard")).toBeTruthy();
  });
});

describe("TicketRules — the test pop-up", () => {
  it("asks the server's dry run for the chosen rule and shows its verdict", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [pol({})], ticketing_running: true });
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-test-open"));
    const dlg = await screen.findByTestId("rule-test");
    fireEvent.click(within(dlg).getByTestId("rule-test-run"));
    await waitFor(() => expect(api.incidentPolicyTest).toHaveBeenCalledWith("p1", expect.objectContaining({ verdict: "confirmed" })));
    expect(await within(dlg).findByTestId("rule-test-result")).toHaveTextContent("Would open a ticket");
  });

  it("says when the tested rule is not the one in use", async () => {
    api.incidentPolicies.mockResolvedValue({ policies: [pol({})], ticketing_running: true });
    api.incidentPolicyTest.mockResolvedValue({ create: true, reason: "ok", runtime_state: "shadowed", runtime_policy_name: "Other rule" });
    render(<TicketRules />);
    fireEvent.click(await screen.findByTestId("rule-test-open"));
    const dlg = await screen.findByTestId("rule-test");
    fireEvent.click(within(dlg).getByTestId("rule-test-run"));
    expect(await within(dlg).findByText(/Other rule governs this destination/)).toBeTruthy();
  });
});

describe("TicketRules — pure helpers", () => {
  it("summarises a rule in plain words", () => {
    expect(ruleSummary(pol({ min_verdict: "confirmed", require_customer_facing: true }))).toBe("Confirmed causes · affected entity named");
    expect(ruleSummary(pol({ min_verdict: "suspected", suspected_requires_critical: true, require_customer_facing: false, require_persistence_seconds: 300 })))
      .toBe("Confirmed, or suspected and critical · after 5 min");
  });
  it("durations read as people say them", () => {
    expect(duration(0)).toBe("at once");
    expect(duration(120)).toBe("2 min");
    expect(duration(3600)).toBe("1 h");
    expect(duration(45)).toBe("45 s");
  });
  it("validates name and number ranges", () => {
    expect(ruleProblems(pol({ name: " " })).name).toBeTruthy();
    expect(ruleProblems(pol({ require_persistence_seconds: 90000 })).numbers).toBeTruthy();
    expect(ruleProblems(pol({ default_impact: 5 })).numbers).toBeTruthy();
    expect(ruleProblems(pol({}))).toEqual({});
  });
});
