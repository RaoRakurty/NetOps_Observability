// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RcaTicketCard.test.tsx — the live external-ticket card (#78): honest empty
// state (no ticket), an open ticket's number → deep link, the Create vs Sync
// action by state, and the permission gate (no buttons without write).

import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import type { CorrelationTickets } from "../../services/api";

const NONE: CorrelationTickets = { status: { state: "not_created" }, audit: [] };
const OPEN: CorrelationTickets = {
  status: {
    state: "open", system: "servicenow", ticket_number: "INC0012345", sys_id: "abc",
    instance_url: "https://acme.service-now.com", url: "https://acme.service-now.com/nav_to.do?uri=incident.do?sys_id=abc",
    last_verdict: "confirmed", last_synced_at: "2026-06-27T12:00:00Z",
  },
  audit: [{ action: "create", actor: "system", result: "ok", at: "2026-06-27T12:00:00Z" }],
};

const PAGED: CorrelationTickets = {
  status: { state: "not_created" },
  destinations: [
    { state: "open", system: "pagerduty", ticket_number: "corrA1" },
    { state: "resolved", system: "servicenow", ticket_number: "INC2" },
    { state: "open", system: "slack", ticket_number: "corrA1" },
  ],
  audit: [
    { action: "resolve_requested", actor: "user:ana", result: "queued", basis: "operator", reason: "ISP confirmed the repair", at: "2026-12-20T15:00:00Z" },
  ],
};
const resolveSpy = vi.fn((_b: unknown) => Promise.resolve({ queued: true, already_queued: false }));

function mockApi(tickets: CorrelationTickets, infra: number) {
  vi.doMock("../../services/api", () => ({
    api: {
      ticketLinkResolve: resolveSpy,
      correlationTickets: vi.fn(() => Promise.resolve(tickets)),
      permissions: vi.fn(() => Promise.resolve({ role: "operator", permissions: { infrastructure: infra } })),
      correlationTicketCreate: vi.fn(() => Promise.resolve({ enqueued: "create", corr_object_id: "x", system: "servicenow" })),
      correlationTicketSync: vi.fn(() => Promise.resolve({ enqueued: "update", corr_object_id: "x", system: "servicenow" })),
    },
  }));
}

afterEach(() => { cleanup(); vi.resetModules(); });

describe("RcaTicketCard", () => {
  it("shows an honest empty state + a Create button when no ticket and writer", async () => {
    mockApi(NONE, 2);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    expect(await screen.findByText("No ticket")).toBeTruthy();
    expect(screen.getByText(/No external ticket opened for this RCA yet\./)).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Create ticket" })).toBeTruthy();
  });

  it("renders an open ticket's number as a deep link and offers Sync", async () => {
    mockApi(OPEN, 2);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    const link = (await screen.findByText(/INC0012345/)).closest("a") as HTMLAnchorElement;
    expect(link?.getAttribute("href")).toContain("service-now.com");
    expect(await screen.findByRole("button", { name: "Sync ticket" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Create ticket" })).toBeNull();
  });

  it("hides all action buttons without infrastructure:write", async () => {
    mockApi(NONE, 1);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    expect(await screen.findByText("No ticket")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Create ticket" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Sync ticket" })).toBeNull();
  });

  // Governance policy 1 (P1-3): a person resolves on the record.
  it("offers Resolve only on a live ticket or page that can be resolved", async () => {
    mockApi(PAGED, 2);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    expect(await screen.findByRole("button", { name: "Resolve in PagerDuty" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Resolve in ServiceNow" })).toBeNull(); // already resolved
    expect(screen.queryByRole("button", { name: "Resolve in Slack" })).toBeNull();      // a message, not a ticket
  });

  it("needs a reason and what was checked, then sends them without any identity", async () => {
    resolveSpy.mockClear();
    mockApi(PAGED, 2);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    fireEvent.click(await screen.findByRole("button", { name: "Resolve in PagerDuty" }));
    const submit = screen.getByRole("button", { name: "3. Resolve" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "  ISP confirmed the repair  " } });
    expect(submit.disabled).toBe(true); // still nothing checked
    fireEvent.click(screen.getByLabelText(/did not check the service/));
    expect(submit.disabled).toBe(false);
    fireEvent.click(submit);
    await waitFor(() => expect(resolveSpy).toHaveBeenCalledTimes(1));
    expect(resolveSpy.mock.calls[0][0]).toEqual({
      corr_object_id: "x", external_system: "pagerduty", reason: "ISP confirmed the repair", verification: "component_recovered",
    });
    expect(await screen.findByText(/recorded under your name/)).toBeTruthy();
  });

  it("shows who resolved and why in the history", async () => {
    mockApi(PAGED, 2);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    expect(await screen.findByText("Resolve requested")).toBeTruthy();
    expect(screen.getByText("by ana")).toBeTruthy();
    expect(screen.getByText("— ISP confirmed the repair")).toBeTruthy();
  });

  it("offers no Resolve without infrastructure:write", async () => {
    mockApi(PAGED, 1);
    const { default: Card } = await import("./RcaTicketCard");
    render(<Card correlationId="x" />);
    expect(await screen.findByText("Resolve requested")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Resolve in/ })).toBeNull();
  });
});
