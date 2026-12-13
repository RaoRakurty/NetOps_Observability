// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const devices = vi.fn();
const correlations = vi.fn();
const igpAdjacencies = vi.fn();
const igpSummary = vi.fn();
const metricLine = vi.fn();
const bgpSessions = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    devices: (...a: unknown[]) => devices(...a),
    correlations: (...a: unknown[]) => correlations(...a),
    igpAdjacencies: (...a: unknown[]) => igpAdjacencies(...a),
    igpSummary: (...a: unknown[]) => igpSummary(...a),
    igpHealth: () => Promise.resolve(null),
    bgpSessions: (...a: unknown[]) => bgpSessions(...a),
  },
}));
vi.mock("../../components/board/panels", () => ({
  Panel: ({ title, children }: { title: string; children: React.ReactNode }) => <section aria-label={title}>{children}</section>,
  MetricLine: ({ title, fmtY, integerY }: { title: string; fmtY: (n: number) => string; integerY?: boolean }) => {
    metricLine(title, fmtY, integerY);
    return <div data-testid="metric-line">{title}</div>;
  },
}));
vi.mock("../BgpOps", () => ({
  default: ({ embedded }: { embedded?: boolean }) => <div data-testid="bgp-ops" data-embedded={embedded ? "yes" : "no"} />,
}));

import ProtocolsPage from "./ProtocolsPage";

const cov = { events: true, live_series: true, lsdb: false, areas: false, spf_runs: false, timers: false };
const depth = {
  lsdb: { lsp_count: null, note: "n" }, areas: { areas: null, note: "n" },
  spf_runs: { runs: null, note: "n" }, timers: { rows: null, note: "n" },
};
const adjRow = (o: Record<string, unknown>) => ({
  device: "r1", peer: "10.0.0.2", ifname: "Gi1", current_state: "full", state_source: "live_series", up: true,
  flaps: 0, changes: 0, up_events: 0, down_events: 0, hold_seconds: null, timeline: [], ...o,
});

beforeEach(() => {
  window.location.hash = "#/analytics/protocols";
  devices.mockResolvedValue([{ id: "r1", name: "core-1", address: "10.1.1.1", source: "snmp", last_seen: "", labels: { site: "DC East" } }]);
  correlations.mockResolvedValue({ data: [
    // The engine's polled-lane case names the ADJACENCY: <device>:<ospfNbrTable index>.
    {
      correlation_id: "corr-1", version: 1, state: "open", window_start: "", verdict_tier: "suspected", signal_count: 3,
      affected: JSON.stringify({ devices: ["r1:10.0.0.2.0"] }), top_hypothesis: "sig.ent.access.ospf-adjacency-stuck",
    },
    // A case on the same ROUTER about something else: it must not land on a neighbour row.
    {
      correlation_id: "corr-2", version: 1, state: "open", window_start: "2026-11-20T00:00:00Z", window_end: "2026-11-20T01:00:00Z",
      verdict_tier: "suspected", signal_count: 3, affected: JSON.stringify({ interfaces: ["10.1.1.1:if3"] }), top_hypothesis: "sig.ent.access.if-down",
    },
  ] });
  igpAdjacencies.mockResolvedValue({
    protocol: "ospf", device: "", window_seconds: 86400, since: "s", now: "2026-12-09T12:00:00Z", source: "both", limit: 2000, truncated: false,
    coverage: cov, notes: [], event_count: 1, ...depth,
    adjacencies: [
      adjRow({ up: false, health: "down", current_state: "exchangeStart", flaps: 2, below_since: "2026-12-06T12:00:00Z", device_uptime_seconds: 864000 }),
      adjRow({ peer: "10.0.0.3", health: "up" }),
      // A DROther pair at 2-Way: healthy, never on the attention list.
      adjRow({ peer: "10.0.0.4", up: true, health: "two_way", current_state: "twoWay", full_required: false }),
      // A router that flapped, with a device-level case that is about something else.
      adjRow({ peer: "10.0.0.5", flaps: 1, timeline: [{ ts: "2026-12-09T10:00:00Z", signal_id: "s9", device: "r1", state: "down", severity: "warn", source: "syslog" }] }),
    ],
  });
  igpSummary.mockResolvedValue({ protocol: "ospf", window_seconds: 86400, since: "s", now: "n", coverage: cov, devices: [], notes: [], truncated: false });
  bgpSessions.mockResolvedValue({
    protocol: "bgp", device: "", window_seconds: 3600, since: "s", now: "2026-12-09T12:00:00Z", limit: 5000, truncated: false, notes: [],
    counts: { total: 1, established: 0, down: 1, starting: 0, admin_down: 0, changing: 0 },
    coverage: { live_series: true, admin_status: true, remote_as: true, transitions: true, prefixes: false, events: true },
    sessions: [{
      device: "r1", device_id: "r1", peer: "10.100.100.100", peer_as: 65010, state: "idle", state_value: 1, admin: "start",
      health: "down", changes: 0, established_transitions: null, prefixes_received: null, device_uptime_seconds: null, events: [],
    }],
  });
});
afterEach(() => { cleanup(); vi.clearAllMocks(); });

describe("Protocol Monitoring", () => {
  it("opens on BGP: the outage view embedded, with no second page title", async () => {
    render(<ProtocolsPage />);
    expect(screen.getByRole("heading", { name: "Protocol Monitoring" })).toBeTruthy();
    expect(screen.getByTestId("bgp-ops").dataset.embedded).toBe("yes");
    expect(screen.getByRole("tab", { name: "BGP" }).getAttribute("aria-selected")).toBe("true");
  });

  it("leads BGP with the routers' own sessions, full width ABOVE the internet view", async () => {
    render(<ProtocolsPage />);
    const table = await screen.findByTestId("bgp-sessions");
    const ops = screen.getByTestId("bgp-ops");
    expect(table.compareDocumentPosition(ops) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const row = await within(table).findByTestId("bgp-session-row");
    // The router by name (the page's own inventory), the state by name, never "Down".
    await waitFor(() => expect(within(row).getByText("core-1")).toBeTruthy());
    expect(within(row).getByText("Idle")).toBeTruthy();
    expect(within(row).queryByText("Down")).toBeNull();
  });

  it("labels the BGP state chart by state name on whole values", async () => {
    render(<ProtocolsPage />);
    const details = screen.getByText("Session trends").closest("details") as HTMLDetailsElement;
    details.open = true;
    fireEvent(details, new Event("toggle"));
    await waitFor(() => expect(screen.getAllByTestId("metric-line").length).toBe(3));
    const call = metricLine.mock.calls.find((c) => c[0] === "Peer state over time")!;
    expect([1, 3, 6, 5.5].map(call[1] as (n: number) => string)).toEqual(["Idle", "Active", "Established", ""]);
    expect(call[2]).toBe(true);
  });

  it("deep-links each tab and writes the tab to the address bar", async () => {
    window.location.hash = "#/analytics/protocols/isis";
    render(<ProtocolsPage />);
    expect(screen.getByRole("tab", { name: "IS-IS" }).getAttribute("aria-selected")).toBe("true");
    fireEvent.click(screen.getByRole("tab", { name: "OSPF" }));
    expect(window.location.hash).toBe("#/analytics/protocols/ospf");
  });

  it("leads OSPF with what needs attention: device name, site, why, and the open problem", async () => {
    window.location.hash = "#/analytics/protocols/ospf";
    render(<ProtocolsPage />);
    const panel = await screen.findByLabelText("Needs attention");
    await waitFor(() => expect(within(panel).getAllByText("core-1").length).toBeGreaterThan(0));
    expect(within(panel).getAllByText("DC East").length).toBeGreaterThan(0);
    expect(within(panel).getByText("Stuck in ExStart")).toBeTruthy();
    expect(within(panel).getByText(/MTU mismatch/)).toBeTruthy();
    // How long it has been stuck, and the router's uptime, on the row.
    expect(within(panel).getByText("for 3d")).toBeTruthy();
    expect(within(panel).getByText("up 10d")).toBeTruthy();
    // The case links to THIS neighbour, and only to it.
    const chips = await within(panel).findAllByRole("link");
    expect(chips).toHaveLength(1);
    expect(chips[0].getAttribute("href")).toBe("#/investigate/rca?id=corr-1");
    const flapRow = within(panel).getByText("10.0.0.5").closest("tr") as HTMLElement;
    expect(within(flapRow).queryByRole("link")).toBeNull();
    // The steady adjacency and the healthy DROther 2-Way are not listed first.
    expect(within(panel).queryByText(/10\.0\.0\.3/)).toBeNull();
    expect(within(panel).queryByText(/10\.0\.0\.4/)).toBeNull();
  });

  it("keeps trend charts closed and unmounted until opened (a closed group does not poll)", async () => {
    window.location.hash = "#/analytics/protocols/ospf";
    render(<ProtocolsPage />);
    await screen.findByLabelText("Needs attention");
    expect(metricLine).not.toHaveBeenCalled();
    const details = screen.getByText("State trends").closest("details") as HTMLDetailsElement;
    details.open = true;
    fireEvent(details, new Event("toggle"));
    await waitFor(() => expect(screen.getAllByTestId("metric-line").length).toBe(2));
  });

  it("drops no page when inventory and problems cannot be read", async () => {
    devices.mockRejectedValue(new Error("down"));
    correlations.mockRejectedValue(new Error("down"));
    window.location.hash = "#/analytics/protocols/ospf";
    render(<ProtocolsPage />);
    const panel = await screen.findByLabelText("Needs attention");
    await waitFor(() => expect(within(panel).getAllByText("r1").length).toBeGreaterThan(0));
    expect(within(panel).queryByRole("link")).toBeNull();
  });
});
