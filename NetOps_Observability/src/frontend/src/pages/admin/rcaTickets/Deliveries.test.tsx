// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Deliveries.test.tsx — what has to hold (carried from TicketDelivery, plus the
// 2026-11-30 review): failures lead; the outbox is read from the END up to the
// server's ceiling and a sample never reads as a total; a failed read is
// unknown, never empty; Retry calls the route that works for THAT row and is
// not offered where the server has no manual path; the history filter refuses
// a malformed id client-side; remote text renders as text.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";

const ticketsOutbox = vi.fn();
const ticketsAudit = vi.fn();
const ticketLinks = vi.fn();
const correlationTicketCreate = vi.fn();
const correlationTicketSync = vi.fn();
vi.mock("../../../services/api", () => ({
  api: {
    ticketsOutbox: (...a: unknown[]) => ticketsOutbox(...a),
    ticketsAudit: (...a: unknown[]) => ticketsAudit(...a),
    ticketLinks: (...a: unknown[]) => ticketLinks(...a),
    correlationTicketCreate: (...a: unknown[]) => correlationTicketCreate(...a),
    correlationTicketSync: (...a: unknown[]) => correlationTicketSync(...a),
  },
}));
vi.mock("../../../components/AskIris", () => ({ default: () => null }));

import Deliveries, { OUTBOX_CEILING, auditResult, retryFor } from "./Deliveries";

const A = "11111111-2222-4333-8444-555555555555";
const B = "66666666-7777-4888-8999-aaaaaaaaaaaa";
const row = (o: Record<string, unknown>) => ({
  tenant_id: "acme", id: "ob", corr_object_id: A, external_system: "servicenow", action: "create",
  idempotency_key: "k", status: "sent", retry_count: 0, max_retries: 5, next_retry_at: "", last_error: "",
  created_at: "2026-11-30T10:00:00Z", updated_at: "2026-11-30T10:00:00Z", ...o,
});
const DEAD = row({ id: "dead", status: "dead_letter", retry_count: 5, last_error: "401 Unauthorized <b>x</b>", updated_at: "2026-11-30T12:00:00Z", payload: { short_description: "BGP down" } });
const UPD = row({ id: "upd", corr_object_id: B, action: "update", status: "failed", last_error: "503" });
const PD = row({ id: "pd", external_system: "pagerduty", status: "dead_letter", last_error: "400 bad key" });
const SENT = row({ id: "ok1" });
const QUEUED = row({ id: "q1", status: "pending" });

afterEach(cleanup);
beforeEach(() => {
  for (const m of [ticketsOutbox, ticketsAudit, ticketLinks, correlationTicketCreate, correlationTicketSync]) m.mockReset();
  ticketsOutbox.mockResolvedValue({ outbox: [SENT, QUEUED, DEAD, UPD, PD], total: 5, limit: OUTBOX_CEILING, offset: 0, has_more: false });
  ticketsAudit.mockResolvedValue({ audit: [], total: 0 });
  ticketLinks.mockResolvedValue({ links: [{ corr_object_id: A, system: "servicenow", state: "open", ticket_number: "INC0012", url: "https://acme.service-now.com/x" }], complete: true });
  correlationTicketCreate.mockResolvedValue({ enqueued: "create" });
  correlationTicketSync.mockResolvedValue({ enqueued: "update" });
});

describe("Deliveries — failures first", () => {
  it("opens on Failed when anything failed, with counts on every tab", async () => {
    render(<Deliveries />);
    const failedTab = await screen.findByTestId("deliveries-tab-failed");
    await waitFor(() => expect(failedTab).toHaveTextContent("3"));
    expect(failedTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByTestId("deliveries-tab-queued")).toHaveTextContent("1");
    expect(screen.getByTestId("deliveries-tab-delivered")).toHaveTextContent("1");
    expect(screen.getByTestId("delivery-dead")).toHaveTextContent("Gave up");
    expect(screen.queryByTestId("delivery-ok1")).toBeNull();
  });

  it("opens on All when nothing failed", async () => {
    ticketsOutbox.mockResolvedValue({ outbox: [SENT, QUEUED], total: 2 });
    render(<Deliveries />);
    await waitFor(() => expect(screen.getByTestId("deliveries-tab-all")).toHaveAttribute("aria-selected", "true"));
    expect(screen.getByTestId("delivery-ok1")).toHaveTextContent("Delivered");
  });

  it("reports its counts to the page", async () => {
    const onCounts = vi.fn();
    render(<Deliveries onCounts={onCounts} />);
    await waitFor(() => expect(onCounts).toHaveBeenLastCalledWith({ failed: 3, total: 5 }));
  });

  it("renders the provider's refusal as text, never markup", async () => {
    render(<Deliveries />);
    const dead = await screen.findByTestId("delivery-dead");
    expect(dead).toHaveTextContent("401 Unauthorized <b>x</b>");
    expect(dead.querySelector("b")).toBeNull();
  });
});

describe("Deliveries — reading the outbox honestly", () => {
  it("reads up to the server ceiling, then the END when there is more", async () => {
    ticketsOutbox
      .mockResolvedValueOnce({ outbox: [SENT], total: 5000 })
      .mockResolvedValueOnce({ outbox: [DEAD], total: 5000 });
    render(<Deliveries />);
    await waitFor(() => expect(ticketsOutbox).toHaveBeenCalledTimes(2));
    expect(ticketsOutbox).toHaveBeenNthCalledWith(1, OUTBOX_CEILING, 0);
    expect(ticketsOutbox).toHaveBeenNthCalledWith(2, OUTBOX_CEILING, 5000 - OUTBOX_CEILING);
    expect(await screen.findByText(/newest 1 of 5,000 deliveries/)).toBeTruthy();
  });

  it("a failed read is unknown, not empty", async () => {
    ticketsOutbox.mockRejectedValue(new Error("TypeError: fetch failed"));
    render(<Deliveries />);
    expect(await screen.findByText(/unknown, not empty/)).toBeTruthy();
    expect(screen.queryByText("Nothing has been sent yet.")).toBeNull();
  });
});

describe("Deliveries — Retry does what it says", () => {
  it("a failed ServiceNow 'open ticket' is asked again through the create route", async () => {
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("delivery-retry-dead"));
    await waitFor(() => expect(correlationTicketCreate).toHaveBeenCalledWith(A));
    expect(correlationTicketSync).not.toHaveBeenCalled();
    expect(await screen.findByText(/Asked again to open the ticket/)).toBeTruthy();
  });

  it("a failed ServiceNow update is re-synced", async () => {
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("delivery-retry-upd"));
    await waitFor(() => expect(correlationTicketSync).toHaveBeenCalledWith(B));
  });

  it("other destinations offer no Retry — the server's manual path is ServiceNow only — and Details says so", async () => {
    render(<Deliveries />);
    await screen.findByTestId("delivery-pd");
    expect(screen.queryByTestId("delivery-retry-pd")).toBeNull();
    fireEvent.click(screen.getByTestId("delivery-details-pd"));
    expect(await screen.findByText(/Not available for PagerDuty yet/)).toBeTruthy();
  });

  it("a refused retry says why", async () => {
    correlationTicketCreate.mockRejectedValue(new Error('409 Conflict: {"error":"no ticketing connection configured for this tenant"}'));
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("delivery-retry-dead"));
    expect(await screen.findByText(/no ticketing connection configured/i)).toHaveAttribute("role", "alert");
  });

  it("retryFor: delivered or queued rows never offer a retry", () => {
    expect(retryFor(SENT as never)).toBeNull();
    expect(retryFor(QUEUED as never)).toBeNull();
    expect(retryFor(DEAD as never)).toBe("create");
    expect(retryFor(UPD as never)).toBe("sync");
    expect(retryFor(PD as never)).toBeNull();
  });
});

describe("Deliveries — details, tickets filed, history", () => {
  it("Details shows attempts, the delivery key and what was sent", async () => {
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("delivery-details-dead"));
    expect(await screen.findByText("What was sent")).toBeTruthy();
    expect(screen.getByText(/BGP down/)).toBeTruthy();
    expect(screen.getByText("5 of 5")).toBeTruthy();
  });

  it("Tickets filed links the ticket only to an http(s) address", async () => {
    ticketLinks.mockResolvedValue({ links: [
      { corr_object_id: A, system: "servicenow", state: "open", ticket_number: "INC1", url: "https://sn.example/x" },
      { corr_object_id: B, system: "jira", state: "resolved", ticket_number: "NET-2", url: "javascript:alert(1)" },
    ], complete: true });
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("deliveries-tab-tickets"));
    const table = await screen.findByRole("table", { name: "Tickets filed" });
    expect(within(table).getByRole("link", { name: "INC1" })).toHaveAttribute("href", "https://sn.example/x");
    expect(within(table).queryByRole("link", { name: "NET-2" })).toBeNull();
    expect(within(table).getByText("Resolved")).toBeTruthy();
  });

  it("History refuses a malformed root-cause id before asking the server", async () => {
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("deliveries-tab-history"));
    await waitFor(() => expect(ticketsAudit).toHaveBeenCalledTimes(1));
    fireEvent.change(screen.getByLabelText("Filter by root-cause id"), { target: { value: "not-an-id" } });
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    expect(await screen.findByText(/Paste the whole root-cause id/)).toBeTruthy();
    expect(ticketsAudit).toHaveBeenCalledTimes(1);
    fireEvent.change(screen.getByLabelText("Filter by root-cause id"), { target: { value: A } });
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    await waitFor(() => expect(ticketsAudit).toHaveBeenLastCalledWith(expect.objectContaining({ corrObjectId: A })));
  });

  it("audit results read in plain words", () => {
    expect(auditResult({ result: "noop_duplicate", error: "" } as never).label).toBe("Already sent, skipped");
    expect(auditResult({ result: "ok", error: "" } as never)).toMatchObject({ kind: "ok", label: "Done" });
    // Policy 1: a refused silence-resolve reads as a hold, never as a failure or a success.
    expect(auditResult({ result: "refused_recovery_not_verified", error: "" } as never)).toMatchObject({ kind: "neutral", label: "Not resolved: recovery not verified" });
    expect(auditResult({ result: "", error: "boom" } as never)).toMatchObject({ kind: "bad", label: "Refused" });
  });
});

// Owner O11: when a root cause closes, ServiceNow / Jira / Slack / Teams get one
// close note and a PagerDuty page is resolved. Both show in plain words.
describe("Deliveries — the close actions", () => {
  const NOTE = row({ id: "note", action: "close_note", status: "sent" });
  const PDRES = row({ id: "pdres", external_system: "pagerduty", action: "resolve", status: "sent" });
  const NOTE_DEAD = row({ id: "notedead", external_system: "jira", action: "close_note", status: "dead_letter", last_error: "403" });

  it("names a close note and a page resolve", async () => {
    ticketsOutbox.mockResolvedValue({ outbox: [NOTE, PDRES], total: 2, limit: OUTBOX_CEILING, offset: 0, has_more: false });
    render(<Deliveries />);
    expect(within(await screen.findByTestId("delivery-note")).getByText("Add close note")).toBeTruthy();
    expect(within(screen.getByTestId("delivery-pdres")).getByText("Resolve page")).toBeTruthy();
  });

  it("a failed close note offers no retry and says the close is sent once", async () => {
    ticketsOutbox.mockResolvedValue({ outbox: [NOTE_DEAD], total: 1, limit: OUTBOX_CEILING, offset: 0, has_more: false });
    render(<Deliveries />);
    await screen.findByTestId("delivery-notedead");
    expect(screen.queryByTestId("delivery-retry-notedead")).toBeNull();
    expect(retryFor(NOTE_DEAD as never)).toBeNull();
    fireEvent.click(screen.getByTestId("delivery-details-notedead"));
    expect(await screen.findByText(/Correlix sends a close once. Finish the ticket in Jira/)).toBeTruthy();
  });

  it("History names the close actions and the skipped stale update", async () => {
    ticketsAudit.mockResolvedValue({ audit: [
      { id: "h1", corr_object_id: A, external_system: "servicenow", action: "close_note", actor: "system", result: "ok", error: "", at: "2026-12-01T10:15:00Z" },
      { id: "h2", corr_object_id: A, external_system: "pagerduty", action: "resolve", actor: "system", result: "ok", error: "", at: "2026-12-01T10:15:00Z" },
      { id: "h3", corr_object_id: A, external_system: "servicenow", action: "update", actor: "system", result: "noop_stale_after_close", error: "", at: "2026-12-01T10:16:00Z" },
    ], total: 3 });
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("deliveries-tab-history"));
    const table = await screen.findByRole("table", { name: "Ticket history" });
    expect(within(table).getByText("Add close note")).toBeTruthy();
    expect(within(table).getByText("Resolve page")).toBeTruthy();
    expect(within(table).getByText("Root cause already closed, skipped")).toBeTruthy();
  });

  it("a ticket whose case closed reads \"no longer observed\", and is still a filed ticket", async () => {
    ticketLinks.mockResolvedValue({ links: [{ corr_object_id: A, system: "servicenow", state: "cleared", ticket_number: "INC7", url: "https://sn.example/7" }], complete: true });
    render(<Deliveries />);
    fireEvent.click(await screen.findByTestId("deliveries-tab-tickets"));
    const table = await screen.findByRole("table", { name: "Tickets filed" });
    expect(within(table).getByText("No longer observed")).toBeTruthy();
  });
});
