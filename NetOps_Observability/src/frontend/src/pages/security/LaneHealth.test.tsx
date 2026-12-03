// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// LaneHealth.test.tsx — the producer lane's health strip on Security Overview.
//
// The assertions that matter are the ones that keep the panel from lying about
// the lane: a lane that is switched off must not read as an idle lane, a queued
// scan must not read as a finished one, a scan that assessed nothing must not
// read as a clean estate, and every control must hit the route it claims to.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";

const securityLaneStatus = vi.fn();
const securityScan = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityLaneStatus: (...a: unknown[]) => securityLaneStatus(...a),
    securityScan: (...a: unknown[]) => securityScan(...a),
  },
}));

import LaneHealth, { readLaneStatus } from "./LaneHealth";

const ROW = {
  tenant_id: "acme",
  tenant_seg: "t_acme",
  last_scan_id: "scan-t_acme-20260901T101500.000Z",
  last_scan_at: "2026-09-01T10:15:00Z",
  outcome: "ok",
  trigger: "ticker",
  duration_ms: 433,
  findings_emitted: 66,
  findings_truncated: 0,
  devices_assessed: 2,
};

const STATUS = {
  enabled: true,
  interval_seconds: 900,
  max_findings_per_tenant: 5000,
  topic: "netops.security",
  metrics: {
    scan_runs_total: 3,
    emitted_posture: 54,
    emitted_exposure: 10,
    ungroundable_total: 0,
    findings_truncated_total: 0,
    emit_failures_total: 0,
    dead_lettered_total: 0,
    lost_total: 0,
  },
  tenants: [ROW],
};

afterEach(cleanup);
beforeEach(() => {
  securityLaneStatus.mockReset();
  securityScan.mockReset();
  securityLaneStatus.mockResolvedValue(STATUS);
});

describe("LaneHealth — reading the lane", () => {
  it("reads /api/security/lane/status and renders the tenant's last run", async () => {
    render(<LaneHealth />);
    const table = await screen.findByRole("table", { name: /last run per tenant/i });
    expect(securityLaneStatus).toHaveBeenCalledTimes(1);
    expect(within(table).getByText("t_acme")).toBeTruthy();
    expect(within(table).getByText("ok")).toBeTruthy();
    expect(within(table).getByText("66")).toBeTruthy();
    expect(within(table).getByText("433 ms")).toBeTruthy();
  });

  it("renders the lane counters, marking the ones that mean lost evidence", async () => {
    securityLaneStatus.mockResolvedValue({
      ...STATUS,
      metrics: { ...STATUS.metrics, ungroundable_total: 4, lost_total: 1 },
    });
    render(<LaneHealth />);
    const counters = await screen.findByRole("table", { name: /lane counters/i });
    const refused = within(counters).getByText("Refused: unidentifiable").closest("tr")!;
    expect(within(refused).getByText("4")).toBeTruthy();
    const lost = within(counters).getByText("No durable copy").closest("tr")!;
    expect(within(lost).getByText("1")).toBeTruthy();
  });

  it("a 404 says the lane is NOT ENABLED — never an idle or empty lane", async () => {
    securityLaneStatus.mockRejectedValue(new Error("404 Not Found: "));
    render(<LaneHealth />);
    // The 2026-09-06 word sweep moved WHY a disabled lane is not an empty
    // result into ai/skills/explain/lane.not-enabled.md. The claim is still on
    // screen; the reasoning is one click away, and BOTH are pinned here.
    expect(await screen.findByText(/not enabled here/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about the security lane/i })).toBeTruthy();
    // The switch is named as the Features page names it — never the env var.
    expect(screen.getByText(/turn on “Security findings” in Platform › Features/)).toBeTruthy();
    expect(screen.queryByText(/FEATURE_SECURITY_LANE/)).toBeNull();
    expect(screen.queryByRole("button", { name: /scan now/i })).toBeNull();
  });

  it("a 403 names the permission instead of rendering an empty lane", async () => {
    securityLaneStatus.mockRejectedValue(new Error("403 Forbidden: "));
    render(<LaneHealth />);
    expect(await screen.findByText(/needs administration access/i)).toBeTruthy();
  });

  it("a failed read says the lane's state is UNKNOWN, not idle", async () => {
    securityLaneStatus.mockRejectedValue(new Error("500 Internal Server Error: "));
    render(<LaneHealth />);
    expect(await screen.findByText(/unknown, not idle/i)).toBeTruthy();
  });

  it("an enabled lane with no recorded run says nothing was assessed", async () => {
    securityLaneStatus.mockResolvedValue({ ...STATUS, tenants: [] });
    render(<LaneHealth />);
    expect(await screen.findByText(/recorded no run yet/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about a lane that has never run/i })).toBeTruthy();
  });

  it("a degraded run lists what reported UNASSESSED rather than clear", async () => {
    securityLaneStatus.mockResolvedValue({
      ...STATUS,
      tenants: [{ ...ROW, outcome: "partial", errors: ["advisory-feed: feed unavailable"] }],
    });
    render(<LaneHealth />);
    expect(await screen.findByText(/reported unassessed, not clear/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about checks that reported unassessed/i })).toBeTruthy();
    expect(screen.getByText("advisory-feed: feed unavailable")).toBeTruthy();
  });

  it("shows each run's new, changed or cleared findings and the unchanged ones (owner D2) — never 'sent to correlation' (security is self-contained, 2026-12-03)", async () => {
    securityLaneStatus.mockResolvedValue({
      ...STATUS,
      tenants: [{ ...ROW, transitions_emitted: 3, unchanged_suppressed: 63 }],
    });
    render(<LaneHealth />);
    const table = await screen.findByRole("table", { name: /last run per tenant/i });
    expect(within(table).getByRole("columnheader", { name: /new, changed or cleared/i })).toBeTruthy();
    expect(within(table).queryByText(/correlation/i)).toBeNull();
    expect(within(table).getByText("3 · 63 unchanged")).toBeTruthy();
  });

  it("a lane that does not send the D2 counts reads 'not stated', never zero", async () => {
    render(<LaneHealth />);
    const table = await screen.findByRole("table", { name: /last run per tenant/i });
    expect(within(table).getByText("not stated")).toBeTruthy();
    expect(within(table).queryByText(/unchanged/)).toBeNull();
  });

  it("a skipped run says the row still carries the last real result", async () => {
    securityLaneStatus.mockResolvedValue({ ...STATUS, tenants: [{ ...ROW, outcome: "skipped" }] });
    render(<LaneHealth />);
    expect(await screen.findByText("skipped")).toBeTruthy();
    expect(await screen.findByRole("button", { name: /Ask Iris about a skipped run/i })).toBeTruthy();
  });
});

describe("LaneHealth — Scan now", () => {
  it("POSTs /api/security/scan and reports the run's result count", async () => {
    const done = {
      ...STATUS,
      tenants: [{ ...ROW, trigger: "manual", findings_emitted: 12, devices_assessed: 5, last_scan_at: new Date().toISOString() }],
    };
    securityLaneStatus.mockResolvedValueOnce(STATUS).mockResolvedValue(done);
    securityScan.mockResolvedValue({ queued: true, tenant_seg: "t_acme" });

    render(<LaneHealth />);
    fireEvent.click(await screen.findByRole("button", { name: /scan now/i }));

    await waitFor(() => expect(securityScan).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/12 findings published from 5 devices assessed/i)).toBeTruthy();
  });

  it("a finished scan says how many findings were new, changed or cleared and how many were unchanged", async () => {
    const done = {
      ...STATUS,
      tenants: [{ ...ROW, trigger: "manual", findings_emitted: 12, devices_assessed: 5,
        transitions_emitted: 2, unchanged_suppressed: 10, last_scan_at: new Date().toISOString() }],
    };
    securityLaneStatus.mockResolvedValueOnce(STATUS).mockResolvedValue(done);
    securityScan.mockResolvedValue({ queued: true, tenant_seg: "t_acme" });

    render(<LaneHealth />);
    fireEvent.click(await screen.findByRole("button", { name: /scan now/i }));
    expect(await screen.findByText(/2 new, changed or cleared; 10 unchanged\./i)).toBeTruthy();
  });

  it("a run that assessed no device is NOT reported as a clear estate", async () => {
    const done = {
      ...STATUS,
      tenants: [{ ...ROW, findings_emitted: 0, devices_assessed: 0, last_scan_at: new Date().toISOString() }],
    };
    securityLaneStatus.mockResolvedValueOnce(STATUS).mockResolvedValue(done);
    securityScan.mockResolvedValue({ queued: true, tenant_seg: "t_acme" });

    render(<LaneHealth />);
    fireEvent.click(await screen.findByRole("button", { name: /scan now/i }));
    expect(await screen.findByRole("button", { name: /Ask Iris about a scan that assessed nothing/i })).toBeTruthy();
  });

  it("a scan whose result has not landed reads as QUEUED, never as finished", async () => {
    // Status keeps answering with the OLD run, so nothing may claim completion.
    securityLaneStatus.mockResolvedValue(STATUS);
    securityScan.mockResolvedValue({ queued: true, tenant_seg: "t_acme" });

    render(<LaneHealth />);
    fireEvent.click(await screen.findByRole("button", { name: /scan now/i }));
    expect(await screen.findByText(/Scan queued for t_acme/i)).toBeTruthy();
    expect(screen.queryByText(/findings published from/i)).toBeNull();
  });

  it("a 429 says a scan is already running rather than swallowing the refusal", async () => {
    securityScan.mockRejectedValue(new Error("429 Too Many Requests: "));
    render(<LaneHealth />);
    fireEvent.click(await screen.findByRole("button", { name: /scan now/i }));
    expect(await screen.findByText(/already queued or running for this tenant/i)).toBeTruthy();
  });

  it("a cross-tenant 400 tells the operator to scope into a tenant first", async () => {
    securityScan.mockRejectedValue(new Error('400 Bad Request: {"error":"a scan needs one tenant"}'));
    render(<LaneHealth />);
    fireEvent.click(await screen.findByRole("button", { name: /scan now/i }));
    expect(await screen.findByText(/a scan needs one tenant/i)).toBeTruthy();
  });
});

// 2026-11-25: a malformed answer took the whole page down (found rendering with
// empty mock data). Each of these threw while rendering before the read
// boundary existed; now the panel says the status could not be read, or shows
// the missing numbers as "not stated" — never a crash, never a zero.
describe("LaneHealth — a malformed answer degrades, it never crashes", () => {
  for (const [name, body] of [
    ["an empty object", {}],
    ["null", null],
    ["an array", []],
    ["tenants that is not a list", { tenants: "nope" }],
  ] as const) {
    it(`${name} reads as "could not be read"`, async () => {
      securityLaneStatus.mockResolvedValue(body);
      render(<LaneHealth />);
      expect(await screen.findByText(/status could not be read/i)).toBeTruthy();
    });
  }

  it("a partial answer renders, with missing numbers as 'not stated' (never 0, never NaN)", async () => {
    securityLaneStatus.mockResolvedValue({ tenants: [{ tenant_seg: "acme" }] });
    render(<LaneHealth />);
    expect(await screen.findByText("acme")).toBeTruthy();
    expect(screen.getAllByText(/not stated/).length).toBeGreaterThan(0);
    expect(screen.queryByText(/NaN/)).toBeNull();
  });

  it("readLaneStatus keeps real values and drops junk rows and non-numeric counters", () => {
    const st = readLaneStatus({ tenants: [null, 7, { tenant_seg: "a", devices_assessed: 3 }], metrics: { scan_runs_total: 2, bogus: "x" } });
    expect(st?.tenants).toHaveLength(1);
    expect(st?.tenants[0].devices_assessed).toBe(3);
    expect(st?.metrics).toEqual({ scan_runs_total: 2 });
  });
});
