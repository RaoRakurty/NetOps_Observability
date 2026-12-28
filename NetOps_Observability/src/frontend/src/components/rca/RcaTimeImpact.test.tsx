// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RcaTimeImpact.test.tsx — the Time Impact card: measurement-gap vs bottleneck,
// "Not measured" (not "Workflow required") downstream, the two zones, a data-driven
// outcome line that never claims recovery timing when it's not measured, and the
// inferred-onset basis. Plus the contradiction guard (no provider-repair w/o evidence).

import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import type { TimeIntel } from "../../services/api";

const t0 = "2026-06-24T12:00:00Z";
const t = (s: number) => new Date(Date.parse(t0) + s * 1000).toISOString();

// RCA complete (isolated, owner, evidence ready) but NO workflow connected.
const gapFixture: TimeIntel = {
  correlation_id: "abc", verdict_tier: "suspected",
  owner: "netops", owner_domain: "LAN", owner_label: "Network", root_domain: "spine1", seam_type: "DIA",
  confidence_label: "Candidate", evidence_missing: false, workflow_connected: false,
  current_bottleneck: "workflow_not_connected",
  bottleneck_message: "Evidence bundle ready; ticket, recovery and closure require ServiceNow…",
  calculation_version: "ti-1",
  lifecycle: [
    { event_type: "first_signal", at: t(0), timestamp_source: "observed", confidence: 1 },
    { event_type: "detected", at: t(5), timestamp_source: "observed", confidence: 1 },
    { event_type: "correlation_completed", at: t(900), timestamp_source: "observed", confidence: 1 },
    { event_type: "root_domain_identified", at: t(990), timestamp_source: "observed", confidence: 0.8 },
    { event_type: "owner_identified", at: t(990), timestamp_source: "inferred", confidence: 0.8 },
    { event_type: "evidence_ready", at: t(990), timestamp_source: "observed", confidence: 0.8 },
  ],
  metrics: [],
};

function mockApi(fixture: TimeIntel) {
  vi.doMock("../../services/api", () => ({ api: { correlationTimeMetrics: vi.fn(() => Promise.resolve(fixture)) } }));
}

afterEach(() => { cleanup(); vi.resetModules(); });

describe("RcaTimeImpact — measurement-gap model", () => {
  it("an inferred recovery never says 'Service recovery completed'", async () => {
    mockApi({ ...gapFixture, lifecycle: [...gapFixture.lifecycle,
      { event_type: "recovered", at: t(1500), timestamp_source: "inferred", confidence: 0.7 }] });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/No longer observed after .*; service recovery not measured\./)).toBeTruthy();
    expect(screen.queryByText(/Service recovery completed/)).toBeNull();
    expect(screen.queryByText("Service recovered")).toBeNull();
    // both the workflow row and the timeline stage name it
    expect(screen.getAllByText("No longer observed").length).toBe(2);
  });

  it("a measured recovery still says 'Service recovery completed'", async () => {
    mockApi({ ...gapFixture, lifecycle: [...gapFixture.lifecycle,
      { event_type: "recovered", at: t(1500), timestamp_source: "user_entered", confidence: 1 }] });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/Service recovery completed in /)).toBeTruthy();
    expect(screen.getByText("Service recovered")).toBeTruthy();
  });

  it("calls workflow-not-connected a MEASUREMENT GAP, not a bottleneck", async () => {
    mockApi(gapFixture);
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText("Current measurement gap")).toBeTruthy();
    expect(screen.queryByText("Current bottleneck")).toBeNull();
    expect(screen.getByText(/ITSM \/ recovery workflow not connected/)).toBeTruthy();
  });

  it("shows downstream phases as 'Not measured' (never 'Workflow required')", async () => {
    mockApi(gapFixture);
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect((await screen.findAllByText("Not measured")).length).toBeGreaterThan(0);
    expect(screen.queryByText("Workflow required")).toBeNull();
  });

  it("splits into RCA evidence + Workflow & recovery zones", async () => {
    mockApi(gapFixture);
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText("RCA evidence timeline")).toBeTruthy();
    expect(screen.getByText(/Workflow & recovery timeline/)).toBeTruthy();
  });

  it("outcome line states RCA done + recovery NOT measured (no fabricated MTTR)", async () => {
    mockApi({ ...gapFixture, verdict_tier: "confirmed", fault: "confirmed" });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/RCA completed through root-domain isolation in 16m 30s/)).toBeTruthy();
    expect(screen.getByText(/not measured because workflow evidence is not connected/)).toBeTruthy();
  });

  // The report of a suspected case says "Location not verified" and names no owner. This card
  // said "RCA isolated the root domain" and "Owner: SD-WAN provider" for the same case.
  it("a suspected fault is never called isolated, and nobody is called its owner", async () => {
    const closed = { event_type: "last_observed", at: t(1500), timestamp_source: "inferred", confidence: 0.7 } as const;
    for (const lifecycle of [gapFixture.lifecycle, [...gapFixture.lifecycle, closed]]) {
      mockApi({ ...gapFixture, evidence_missing: true, lifecycle: lifecycle.filter((l) => l.event_type !== "evidence_ready") });
      const { default: Card } = await import("./RcaTimeImpact");
      const { container } = render(<Card correlationId="abc" />);
      expect(await screen.findByText(/Correlix named a suspected fault after 16m 30s\. Its place is not verified\./)).toBeTruthy();
      const said = `${container.textContent} ${[...container.querySelectorAll("[title]")].map((e) => e.getAttribute("title")).join(" ")}`;
      expect(said).not.toMatch(/isolated|isolation|Owner: |· evidence bundle ready/i);
      expect(screen.getByText("Awaiting owner assignment")).toBeTruthy();
      cleanup(); vi.resetModules();
    }
  });

  it("a case without an established fault names none, also after it closed", async () => {
    mockApi({ ...gapFixture, fault: "observed", lifecycle: [...gapFixture.lifecycle, { event_type: "last_observed", at: t(1500), timestamp_source: "inferred", confidence: 0.7 }] });
    const { default: Card } = await import("./RcaTimeImpact");
    const { container } = render(<Card correlationId="abc" />);
    expect(await screen.findByText(/No fault is established: the case holds events and checks only\. No longer observed after 25m/)).toBeTruthy();
    expect(screen.getByText("No fault established")).toBeTruthy();
    expect(container.textContent).not.toMatch(/suspected|isolated/i);
  });

  it("an owner a person assigned stays on a suspected case", async () => {
    mockApi({ ...gapFixture, lifecycle: gapFixture.lifecycle.map((l) => (l.event_type === "owner_identified" ? { ...l, timestamp_source: "user_entered" as const } : l)) });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText("Assigned · Source: workflow")).toBeTruthy();
  });

  it("root row shows owner + confidence; basis reads 'first impact signal' (inferred onset)", async () => {
    mockApi({ ...gapFixture, verdict_tier: "confirmed", fault: "confirmed" });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/Seam: ISP · Owner: Network · Confirmed fault · evidence bundle ready/)).toBeTruthy();
    expect(screen.getByText(/Elapsed from first impact signal/)).toBeTruthy();
    expect(screen.getByText("Inferred onset")).toBeTruthy();
  });

  it("shows the operational CTA when workflow is unmeasured", async () => {
    mockApi(gapFixture);
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/Connect ITSM or enable Correlix operator workflow/)).toBeTruthy();
  });
});

// Governance policy 5 (ti-2): the engine stamps outage boundaries only from the
// reconciled recovery — service_restored, component_recovered — and a closed
// case without one reads last_observed, never "recovered".
describe("RcaTimeImpact — telemetry recovery (ti-2)", () => {
  it("a verified service restoration says 'Service recovery completed'", async () => {
    mockApi({ ...gapFixture, calculation_version: "ti-2", lifecycle: [...gapFixture.lifecycle,
      { event_type: "first_observed", at: t(0), timestamp_source: "observed", confidence: 1, provenance_class: "telemetry_verified" },
      { event_type: "service_restored", at: t(1200), timestamp_source: "observed", confidence: 1, provenance_class: "telemetry_verified" }] });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/Service recovery completed in 20m\./)).toBeTruthy();
    expect(screen.queryByText(/No longer observed/)).toBeNull();
  });

  it("a closed case without a restoration reads 'No longer observed', and says the components came back", async () => {
    mockApi({ ...gapFixture, calculation_version: "ti-2", lifecycle: [...gapFixture.lifecycle,
      { event_type: "component_recovered", at: t(1100), timestamp_source: "observed", confidence: 1, provenance_class: "telemetry_verified" },
      { event_type: "last_observed", at: t(1500), timestamp_source: "inferred", confidence: 0.7, provenance_class: "inferred" }] });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/No longer observed after 25m; service recovery not measured\./)).toBeTruthy();
    expect(screen.getByText(/Failed components recovered after 18m 20s; the service was not verified end to end\./)).toBeTruthy();
    expect(screen.queryByText(/Service recovery completed/)).toBeNull();
    expect(screen.queryByText("Service recovered")).toBeNull();
  });

  it("an operator recovery wins over the telemetry stamps", async () => {
    mockApi({ ...gapFixture, calculation_version: "ti-2", lifecycle: [...gapFixture.lifecycle,
      { event_type: "last_observed", at: t(1500), timestamp_source: "inferred", confidence: 0.7 },
      { event_type: "recovered", at: t(1800), timestamp_source: "user_entered", confidence: 1, provenance_class: "operator_confirmed" }] });
    const { default: Card } = await import("./RcaTimeImpact");
    render(<Card correlationId="abc" />);
    expect(await screen.findByText(/Service recovery completed in 30m\./)).toBeTruthy();
    expect(screen.queryByText(/No longer observed/)).toBeNull();
  });
});
