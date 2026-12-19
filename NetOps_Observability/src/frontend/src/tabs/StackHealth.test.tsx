// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// StackHealth.test.tsx — Platform → Tools → Stack Health, and the Collection
// section that the retired collection-pipeline board's facts moved into.
//
// Owner, 2026-09-07: Troubleshooting had a second section, and a bookmarked
// `?section=pipeline` reopened it on every refresh ("It looks like stale
// page"). The board is deleted; what no other screen carried — the fleet
// counts, one row per collector, and the flow sources — is here.
//
// What is pinned:
//  · the section renders the four counts, the collector rows and the flow
//    sources from the real api calls;
//  · absent is not zero: a metric family with no series renders "—";
//  · the 403 refusal still hides the whole page, Collection included — the
//    section must not become a way around the platform gate.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor, within } from "@testing-library/react";

const mocks = vi.hoisted(() => ({
  stackHealth: vi.fn(), metricsQuery: vi.fn(), flowsByType: vi.fn(), searchLogs: vi.fn(),
  storageMeasured: vi.fn(),
}));
vi.mock("../services/api", () => ({ api: { ...mocks } }));

import StackHealth, { readStackHealth } from "./StackHealth";

const instant = (result: unknown[]) => ({ status: "success", data: { resultType: "vector", result } });
const scalar = (v: number) => instant([{ metric: {}, value: [1, String(v)] }]);
const byCollector = (pairs: [string, number][]) =>
  instant(pairs.map(([collector, v]) => ({ metric: { collector }, value: [1, String(v)] })));

beforeEach(() => {
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.stackHealth.mockResolvedValue({
    overall: "healthy", up: 2, degraded: 0, down: 0,
    components: [
      { name: "opensearch", category: "search", status: "up", latency_ms: 4, detail: "" },
      { name: "kafka", category: "bus", status: "up", latency_ms: 2, detail: "" },
    ],
  });
  mocks.metricsQuery.mockImplementation((q: string) => {
    if (q.includes('collector="snmpmetrics"')) return Promise.resolve(scalar(12));
    if (q.startsWith("sum(collector_targets_reachable")) return Promise.resolve(scalar(11));
    if (q.startsWith("sum by (collector) (collector_targets_reachable")) {
      return Promise.resolve(byCollector([["snmpmetrics", 11]]));
    }
    if (q.startsWith("sum by (collector) (collector_targets)")) {
      return Promise.resolve(byCollector([["snmpmetrics", 12], ["gnmi", 0]]));
    }
    if (q.startsWith("max by (collector) (collector_poll_duration_ms")) {
      return Promise.resolve(byCollector([["snmpmetrics", 42]]));
    }
    return Promise.resolve(instant([]));
  });
  mocks.flowsByType.mockResolvedValue({ data: [{ flow_type: "netflow", flows: 90, exporters: 3 }] });
  mocks.searchLogs.mockResolvedValue({ hits: { total: { value: 7 } } });
  mocks.storageMeasured.mockResolvedValue({
    scope: "__platform__", cross_tenant: true, generated_at: new Date().toISOString(),
    readings: [
      { store: "victoriametrics", scope: "__platform__", bytes_on_disk: 1073741824, detail: "", source: "GET /api/v1/status/tsdb", sampled_at: new Date().toISOString() },
      { store: "kafka", scope: "__platform__", bytes_on_disk: null, detail: "not measured — the bus exposes no size", source: "", sampled_at: new Date().toISOString() },
    ],
    total_measured_bytes: 1073741824, unmeasured_stores: ["kafka"],
    measurement_note: "PARTIAL. One store was not weighed.",
  });
});
afterEach(() => cleanup());

const collection = () => document.querySelector('[data-section="collection"]') as HTMLElement;

describe("Stack Health", () => {
  it("still shows the platform's own backends", async () => {
    render(<StackHealth />);
    expect(await screen.findByText("opensearch")).toBeInTheDocument();
    expect(screen.getByText("kafka")).toBeInTheDocument();
  });

  it("refuses the whole page — Collection included — when the api says 403", async () => {
    mocks.stackHealth.mockRejectedValue(new Error("403 forbidden"));
    render(<StackHealth />);
    expect(await screen.findByText(/platform administrators only/)).toBeInTheDocument();
    expect(collection()).toBeNull();
  });
});

describe("the Collection section", () => {
  it("carries the retired board's four counts", async () => {
    render(<StackHealth />);
    const sec = within(await waitFor(() => { const s = collection(); expect(s).not.toBeNull(); return s; }));
    expect(await sec.findByText("Monitored devices")).toBeInTheDocument();
    expect(sec.getByText("Reachable (SNMP)")).toBeInTheDocument();
    expect(sec.getByText("Flows (1h)")).toBeInTheDocument();
    expect(sec.getByText("Traps (1h)")).toBeInTheDocument();
    const stat = (label: string) =>
      sec.getByText(label).parentElement?.querySelector(".ds-stat-num")?.textContent;
    expect(stat("Monitored devices")).toBe("12");
    expect(stat("Reachable (SNMP)")).toBe("11");
    expect(stat("Flows (1h)")).toBe("90");
    expect(stat("Traps (1h)")).toBe("7");
  });

  it("lists one row per collector — what the four charts said, read now", async () => {
    render(<StackHealth />);
    const sec = within(await waitFor(() => collection() as HTMLElement));
    expect(await sec.findByText("snmpmetrics")).toBeInTheDocument();
    expect(sec.getByText("11 / 12 reachable")).toBeInTheDocument();
    expect(sec.getByText("42 ms")).toBeInTheDocument();
    // gnmi is configured with nothing and reached nothing: it has no poll time,
    // and "—" is the honest reading, not "0 ms".
    expect(sec.getByText("gnmi")).toBeInTheDocument();
    expect(sec.getByText("— / 0 reachable")).toBeInTheDocument();
    expect(sec.getAllByText("—").length).toBeGreaterThan(0);
  });

  it("lists the flow sources with their exporter counts", async () => {
    render(<StackHealth />);
    const sec = within(await waitFor(() => collection() as HTMLElement));
    expect(await sec.findByText("NETFLOW")).toBeInTheDocument();
    expect(sec.getByText("3 exporters")).toBeInTheDocument();
  });

  it("says nothing arrived rather than showing an empty list", async () => {
    mocks.flowsByType.mockResolvedValue({ data: [] });
    mocks.metricsQuery.mockResolvedValue(instant([]));
    render(<StackHealth />);
    const sec = within(await waitFor(() => collection() as HTMLElement));
    expect(await sec.findByText("No collector reported.")).toBeInTheDocument();
    expect(sec.getByText("No flows in the last hour.")).toBeInTheDocument();
  });

  it("names what failed instead of rendering a blank section", async () => {
    mocks.flowsByType.mockRejectedValue(new Error("clickhouse unreachable"));
    render(<StackHealth />);
    const sec = within(await waitFor(() => collection() as HTMLElement));
    expect(await sec.findByText(/[Cc]lickhouse unreachable/)).toBeInTheDocument();
  });

  // The words the board spent teaching "reachable 0 with monitored above 0
  // points at the devices" are an authored explain file now.
  it("keeps the explanation behind the (i), not on the screen", async () => {
    render(<StackHealth />);
    const sec = within(await waitFor(() => collection() as HTMLElement));
    expect(sec.getByRole("button", { name: "Ask Iris about Reachable versus monitored" })).toBeInTheDocument();
    expect(await sec.findByRole("button", { name: "Ask Iris about Exported versus indexed flows" }))
      .toBeInTheDocument();
    expect(sec.queryByText(/points at the devices/)).toBeNull();
  });
});

// 2026-11-25: a malformed answer sent the whole page to its error screen or
// crashed it (found rendering with empty mock data). Each of these threw before
// the read boundary existed.
describe("Stack Health — a malformed answer degrades, it never crashes", () => {
  for (const [name, body] of [
    ["an empty object", {}],
    ["null", null],
    ["components that is not a list", { overall: "healthy", components: { a: 1 } }],
  ] as const) {
    it(`${name} says the health could not be read`, async () => {
      mocks.stackHealth.mockResolvedValue(body);
      render(<StackHealth />);
      expect(await screen.findByText(/health could not be read/i)).toBeInTheDocument();
    });
  }

  it("a partial answer renders: missing counts and latencies read '—', an unknown status is not 'down'", async () => {
    mocks.stackHealth.mockResolvedValue({ overall: "degraded", components: [{ name: "kafka", category: "bus", status: "weird" }] });
    render(<StackHealth />);
    expect(await screen.findByText("kafka")).toBeInTheDocument();
    expect(screen.getAllByText("—").length).toBeGreaterThan(0);
    expect(screen.queryByText(/NaN|undefined/)).toBeNull();
    expect(readStackHealth({ overall: "x", components: [{ status: "weird" }] })?.components[0].status).toBe("unknown");
  });

  it("the collection section survives a Prometheus result that is not a list", async () => {
    mocks.metricsQuery.mockResolvedValue({ data: { result: { not: "a list" } } });
    render(<StackHealth />);
    const sec = within(await screen.findByText("Collection").then((el) => el.closest("[data-section='collection']") as HTMLElement));
    expect(await sec.findByText("No collector reported.")).toBeInTheDocument();
  });
});

// Storage moved here from Data Protection (2026-12-09, owner decision D2): a
// footprint is a capacity question. The honesty rule travels with it — an
// unweighed store is named, and the total calls itself a lower bound.
describe("the Storage section", () => {
  it("shows the measured footprint, and names what was not weighed", async () => {
    render(<StackHealth />);
    const sec = await waitFor(() => {
      const el = document.querySelector('[data-section="storage"]') as HTMLElement | null;
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect((await within(sec).findAllByText("1.0 GiB")).length).toBeGreaterThan(0);
    expect(within(sec).getByText("measured total (lower bound)")).toBeInTheDocument();
    expect(within(sec).getAllByText("Events queued on the bus").length).toBeGreaterThan(0);
  });

  it("a refused read is a sentence, not a crash", async () => {
    mocks.storageMeasured.mockRejectedValue(new Error("403 forbidden"));
    render(<StackHealth />);
    const sec = await waitFor(() => {
      const el = document.querySelector('[data-section="storage"]') as HTMLElement | null;
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect(await within(sec).findByText(/Read it again/)).toBeInTheDocument();
  });
});

// The card that replaced the Transport Security page (owner decision 2026-12-14).
describe("Encryption and certificates", () => {
  const checked = new Date(Date.now() - 3 * 60_000).toISOString();
  const withEncryption = (encryption: unknown) =>
    mocks.stackHealth.mockResolvedValue({ overall: "healthy", up: 0, degraded: 0, down: 0, components: [], encryption });
  const card = async () => {
    render(<StackHealth />);
    return within(await screen.findByRole("region", { name: "Encryption and certificates" }));
  };

  it("lists problems first and never says the same word for two different problems", async () => {
    withEncryption({
      enabled: true, findings: [],
      endpoints: [
        { name: "a", label: "Search", state: "valid", not_after: "2027-01-03T00:00:00Z", checked_at: checked },
        { name: "b", label: "Database", state: "unreachable", checked_at: checked },
        { name: "c", label: "Event bus", state: "no_certificate", checked_at: checked },
        { name: "d", label: "Dashboard (HTTPS)", state: "expired", not_after: "2026-12-01T00:00:00Z", checked_at: checked },
      ],
    });
    const c = await card();
    expect(c.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Dashboard (HTTPS)ExpiredExpired Dec 1, 2026",
      "Event busNo certificateExpiry unknown",
      "DatabaseNo answerExpiry unknown",
      "SearchValidExpires Jan 3, 2027",
    ]);
    expect(c.getByText("Checked 3 minutes ago.")).toBeInTheDocument();
    expect(c.queryByText("Needs attention")).toBeNull();
  });

  it("says plainly when encryption is off, with one fix instead of a dozen rows", async () => {
    withEncryption({
      enabled: false, endpoints: [],
      findings: [
        { rule: "TLS-001", control: "API serves TLS", severity: "fatal" },
        { rule: "STORE-001", control: "search store reached over TLS", severity: "fatal" },
        { rule: "SEC-004", control: "session signing key is configured", severity: "fatal" },
      ],
    });
    const c = await card();
    expect(c.getByText(/not encrypted/)).toHaveTextContent("Off Traffic between Correlix services is not encrypted.");
    expect(c.getByRole("link", { name: "Turn on encryption" })).toHaveAttribute("href", "/docs/deploy/enable-tls");
    expect(c.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Sign-in sessions use a development key.Run the installer again. It creates the missing setting. SEC-004",
    ]);
    expect(c.queryByText("Valid")).toBeNull();
  });

  it("keeps the server's words for a check it does not know", async () => {
    withEncryption({ enabled: true, endpoints: [], findings: [{ rule: "NEW-9", control: "a new control", severity: "warn" }] });
    const c = await card();
    expect(c.getByText("Check failed: a new control.")).toBeInTheDocument();
    expect(c.getByText("The first check has not finished.")).toBeInTheDocument();
  });

  it.each([["missing", undefined], ["a list", []], ["no endpoints", { enabled: true }]])(
    "an unreadable answer (%s) is never shown as fine", async (_n, encryption) => {
      withEncryption(encryption);
      const c = await card();
      expect(c.getByText(/could not be read/)).toBeInTheDocument();
      expect(c.queryByText("Valid")).toBeNull();
    },
  );

  it("an unknown state is not checked, and missing checks are said to be missing", async () => {
    withEncryption({ enabled: true, endpoints: [{ name: "x", label: "X", state: "brand-new" }] });
    const c = await card();
    expect(c.getByText("Not checked yet")).toBeInTheDocument();
    expect(c.getByText("The security checks could not be read.")).toBeInTheDocument();
  });
});
