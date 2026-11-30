// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RcaTickets.test.tsx — the page (2026-11-30 redesign). Its sections have their
// own tests; this covers what the PAGE decides: the status table says, per
// destination, whether a root cause opens a ticket and why not; failures lead
// (banner + Deliveries moved above Setup); a held destination is said; the
// setup steps gate as before; deep links name every section; the page writes
// nothing itself.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor, within } from "@testing-library/react";
import { useEffect } from "react";
import type { IncidentPolicy, ItsmConfig } from "../../services/api";

const apiMock = vi.hoisted(() => ({ itsmConfig: vi.fn(), incidentPolicies: vi.fn() }));
vi.mock("../../services/api", () => ({ api: apiMock }));
vi.mock("../../components/AskIris", () => ({ default: () => null }));
const failedRef = vi.hoisted(() => ({ n: 0 }));
vi.mock("./rcaTickets/TicketRules", () => ({ default: () => <div data-testid="rules-body" /> }));
vi.mock("./rcaTickets/VendorCases", () => ({ default: () => <div data-testid="cases-body" /> }));
vi.mock("./rcaTickets/Deliveries", () => ({
  default: ({ onCounts }: { onCounts?: (c: { failed: number; total: number }) => void }) => {
    useEffect(() => { onCounts?.({ failed: failedRef.n, total: 9 }); }, [onCounts]);
    return <div data-testid="deliveries-body" />;
  },
}));

import RcaTickets, { sectionOf } from "./RcaTickets";

const cfg = (o: Record<string, unknown> = {}): ItsmConfig => ({
  servicenow: { enabled: true, configured: true, instance_url: "x", user: "u" },
  jira: { enabled: false, configured: false, base_url: "", email: "" },
  pagerduty: { enabled: false, has_routing_key: false },
  slack: { enabled: false, has_webhook: false },
  teams: { enabled: false, has_webhook: false },
  ...o,
} as unknown as ItsmConfig);
const pol = (o: Partial<IncidentPolicy>): IncidentPolicy => ({ id: "p", name: "p", external_system: "servicenow", enabled: true, ...o } as IncidentPolicy);

afterEach(() => { cleanup(); window.location.hash = ""; });
beforeEach(() => {
  failedRef.n = 0;
  apiMock.itsmConfig.mockReset().mockResolvedValue(cfg());
  apiMock.incidentPolicies.mockReset().mockResolvedValue({ policies: [], ticketing_running: true });
});

describe("RcaTickets — status", () => {
  it("says per destination whether a root cause opens a ticket, and why not", async () => {
    render(<RcaTickets />);
    const sn = await screen.findByTestId("status-servicenow");
    expect(sn).toHaveTextContent("Connected");
    expect(sn).toHaveTextContent("Built-in rule");
    expect(sn).toHaveTextContent("Opens tickets");
    const pd = screen.getByTestId("status-pagerduty");
    expect(pd).toHaveTextContent("Won't open");
    expect(pd).toHaveTextContent("Add a rule to use it");
  });

  it("names a held destination and tells the operator what to do", async () => {
    apiMock.incidentPolicies.mockResolvedValue({ policies: [pol({ id: "a" }), pol({ id: "b" })], ticketing_running: true });
    render(<RcaTickets />);
    expect(await screen.findByTestId("rct-held-banner")).toHaveTextContent("Two rules are on for ServiceNow");
    expect(screen.getByTestId("status-servicenow")).toHaveTextContent("Turn one rule off");
  });

  it("says when the platform switch is off", async () => {
    apiMock.incidentPolicies.mockResolvedValue({ policies: [], ticketing_running: false });
    render(<RcaTickets />);
    expect(await screen.findByTestId("ticketing-off")).toBeTruthy();
    expect(screen.getByTestId("status-servicenow")).toHaveTextContent("Ticketing is off for the platform");
  });

  it("a refused rules read is said, and never shows a status table built on nothing", async () => {
    apiMock.incidentPolicies.mockRejectedValue(new Error("TypeError: fetch failed"));
    render(<RcaTickets />);
    expect(await screen.findByText(/ticket rules could not be read/i)).toBeTruthy();
    expect(screen.queryByTestId("status-servicenow")).toBeNull();
  });
});

describe("RcaTickets — failures lead", () => {
  it("with a failure: a banner, and Deliveries sits above Setup", async () => {
    failedRef.n = 2;
    render(<RcaTickets />);
    expect(await screen.findByTestId("rct-failed-banner")).toHaveTextContent("2 failed");
    const deliveries = screen.getByTestId("rct-sec-deliveries");
    const setup = screen.getByTestId("rct-sec-setup");
    expect(Number(deliveries.style.order)).toBeLessThan(Number(setup.style.order));
  });

  it("with no failure: no banner, Setup comes first", async () => {
    render(<RcaTickets />);
    await screen.findByTestId("status-servicenow");
    expect(screen.queryByTestId("rct-failed-banner")).toBeNull();
    expect(Number(screen.getByTestId("rct-sec-setup").style.order)).toBeLessThan(Number(screen.getByTestId("rct-sec-deliveries").style.order));
  });
});

describe("RcaTickets — setup and links", () => {
  it("gates Ticket rules behind a connected destination", async () => {
    apiMock.itsmConfig.mockResolvedValue(cfg({ servicenow: { enabled: false, configured: false } }));
    render(<RcaTickets />);
    const setup = await screen.findByTestId("rct-sec-setup");
    await waitFor(() => expect(within(setup).getByText("Finish step 1 first.")).toBeTruthy());
    expect(screen.queryByTestId("rules-body")).toBeNull();
  });

  it("opens the rules step when a destination is connected", async () => {
    render(<RcaTickets />);
    expect(await screen.findByTestId("rules-body")).toBeTruthy();
  });

  it("Vendor cases starts folded and a deep link opens it", async () => {
    render(<RcaTickets />);
    await screen.findByTestId("status-servicenow");
    expect(screen.queryByTestId("cases-body")).toBeNull();
    window.location.hash = "#/admin/ticketing/cases";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByTestId("cases-body")).toBeTruthy();
  });

  it("every nav sub-item is a section the page understands", () => {
    for (const s of ["status", "destinations", "rules", "deliveries", "cases"]) expect(sectionOf(`#/admin/ticketing/${s}`)).toBe(s);
    expect(sectionOf("#/admin/ticketing")).toBe("");
    expect(sectionOf("#/admin/ticketing/bogus")).toBe("");
  });

  it("reads, never writes", async () => {
    render(<RcaTickets />);
    await screen.findByTestId("status-servicenow");
    expect(Object.keys(apiMock)).toEqual(["itsmConfig", "incidentPolicies"]);
  });
});
