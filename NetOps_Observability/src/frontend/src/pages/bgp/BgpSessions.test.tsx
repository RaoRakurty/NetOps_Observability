// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const bgpSessions = vi.fn();
const devices = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    bgpSessions: (...a: unknown[]) => bgpSessions(...a),
    devices: (...a: unknown[]) => devices(...a),
  },
}));
vi.mock("../../components/board/panels", () => ({
  Panel: ({ title, action, children }: { title: string; action?: React.ReactNode; children: React.ReactNode }) => (
    <section aria-label={title}>{action}{children}</section>
  ),
}));

import BgpSessions from "./BgpSessions";
import { adjacencyCases, deviceIndex } from "../protocols/protocolsModel";
import type { BgpSession, CorrObject, Device } from "../../services/api";

const DEVICES = [
  { id: "cedge-80", name: "cEdge-80", address: "10.70.245.80", source: "snmp", last_seen: "", labels: { site: "Branch 80" } },
  { id: "cedge-81", name: "cEdge-81", address: "10.70.245.81", source: "snmp", last_seen: "", labels: {} },
] as Device[];

const s = (o: Partial<BgpSession>): BgpSession => ({
  device: "cedge-80", device_id: "cedge-80", peer: "10.0.0.1", peer_as: null, state: "established", state_value: 6,
  admin: "start", health: "established", changes: 0, established_transitions: null, prefixes_received: null,
  device_uptime_seconds: 864000, events: [], ...o,
});

// The two live lab cases (2026-12-09), an operator-stopped peer and a steady iBGP
// session on a loopback — in the server's worst-first order.
const LAB = {
  protocol: "bgp", device: "", window_seconds: 3600, since: "s", now: "2026-12-09T12:00:00Z", limit: 5000, truncated: false,
  counts: { total: 4, established: 2, down: 1, starting: 0, admin_down: 1, changing: 1 },
  coverage: { live_series: true, admin_status: true, remote_as: true, transitions: true, prefixes: false, events: true },
  notes: [],
  sessions: [
    s({ peer: "10.100.100.100", vrf: "1", peer_as: 65010, state: "idle", state_value: 1, health: "down",
      state_since: "2026-12-06T12:00:00Z", last_reason: "hold time expired", last_reason_code: "4/0",
      last_reason_at: "2026-12-06T12:00:00Z", last_reason_source: "syslog" }),
    s({ device: "cedge-81", device_id: "cedge-81", peer: "192.168.200.34", vrf: "1", changes: 25, established_transitions: 12,
      state_since: "2026-12-09T11:58:30Z", last_change: "2026-12-09T11:58:30Z",
      events: [{ ts: "2026-12-09T11:58:00Z", signal_id: "sig-7", state: "down" }] }),
    s({ device: "cedge-81", device_id: "cedge-81", peer: "10.0.0.9", state: "idle", state_value: 1, admin: "stop", health: "admin_down" }),
    s({ peer: "10.255.0.81", peer_device: "cedge-81", peer_name: "cEdge-81", state_since: "2026-12-01T12:00:00Z" }),
  ],
};

const corr = (o: Partial<CorrObject>): CorrObject => ({
  correlation_id: "c", version: 1, state: "open", window_start: "", verdict_tier: "suspected", signal_count: 3,
  top_hypothesis: "sig.ent.wan-edge.bgp-session-stuck", ...o,
} as CorrObject);
const CASES = adjacencyCases([
  corr({ correlation_id: "corr-idle", affected: JSON.stringify({ devices: ["cedge-80:10.100.100.100"] }) }),
  corr({ correlation_id: "corr-flap", trigger_signal: "sig-7", affected: JSON.stringify({ devices: ["cedge-81"] }) }),
], deviceIndex(DEVICES));

beforeEach(() => {
  bgpSessions.mockResolvedValue(LAB);
  devices.mockResolvedValue(DEVICES);
});
afterEach(() => { cleanup(); vi.clearAllMocks(); });

const rowOf = (peer: string) => screen.getByText(peer).closest("tr") as HTMLElement;

describe("BgpSessions — the routers' own sessions", () => {
  it("makes both lab cases obvious: the stuck Idle peer first, the flapping one next", async () => {
    render(<BgpSessions devices={DEVICES} cases={CASES} />);
    const rows = await screen.findAllByTestId("bgp-session-row");
    expect(rows).toHaveLength(4);

    const idle = rows[0];
    expect(within(idle).getByText("cEdge-80")).toBeTruthy();
    expect(within(idle).getByText("VRF 1")).toBeTruthy();
    expect(within(idle).getByText("Branch 80")).toBeTruthy();
    expect(within(idle).getByText("AS65010")).toBeTruthy();
    expect(within(idle).getByText("Idle")).toBeTruthy();
    expect(within(idle).getByText("Not established")).toBeTruthy();
    expect(within(idle).queryByText("Down")).toBeNull();
    // The reason is ON the row, not a tooltip, with how long and the case.
    expect(within(idle).getByText("Hold time expired (4/0)")).toBeTruthy();
    expect(within(idle).getByText("down for 3d")).toBeTruthy();
    expect(within(idle).getByText("Enabled")).toBeTruthy();
    expect(within(idle).getByRole("link").getAttribute("href")).toBe("#/investigate/rca?id=corr-idle");
    expect(idle.dataset.tone).toBe("bad");

    const flap = rows[1];
    expect(within(flap).getByText("Established")).toBeTruthy();
    expect(within(flap).getByText("Flapping")).toBeTruthy();
    expect(within(flap).getByText("25")).toBeTruthy();
    expect(within(flap).getByText("came up 12×")).toBeTruthy();
    expect(within(flap).getByRole("link").getAttribute("href")).toBe("#/investigate/rca?id=corr-flap");
    expect(flap.dataset.tone).toBe("warn");
  });

  it("an operator-stopped peer is not a fault, and gets no case", async () => {
    render(<BgpSessions devices={DEVICES} cases={CASES} />);
    await screen.findAllByTestId("bgp-session-row");
    const stopped = rowOf("10.0.0.9");
    expect(within(stopped).getByText("Shut down — not a fault")).toBeTruthy();
    expect(within(stopped).getByText("Shut down")).toBeTruthy();
    expect(stopped.dataset.tone).toBe("");
    expect(within(stopped).queryByRole("link")).toBeNull();
  });

  it("names an iBGP peer by its router, with the loopback underneath", async () => {
    render(<BgpSessions devices={DEVICES} cases={CASES} />);
    await screen.findAllByTestId("bgp-session-row");
    const ibgp = rowOf("10.255.0.81");
    expect(within(ibgp).getByText("cEdge-81")).toBeTruthy();
    expect(within(ibgp).getByText("up for 8d")).toBeTruthy();
  });

  it("counts honestly and states an uncollected source once", async () => {
    render(<BgpSessions devices={DEVICES} />);
    await screen.findAllByTestId("bgp-session-row");
    expect(screen.getAllByText("Not established")).toHaveLength(2); // the count, and the stuck row
    expect(screen.getByText("Shut down by an operator")).toBeTruthy();
    expect(screen.getAllByText("not collected").length).toBe(4); // the prefixes column
    expect(screen.getByText(/Accepted prefixes are not collected/)).toBeTruthy();
  });

  it("re-reads on a new window", async () => {
    render(<BgpSessions devices={DEVICES} />);
    await screen.findAllByTestId("bgp-session-row");
    fireEvent.click(screen.getByRole("button", { name: "24h" }));
    await waitFor(() => expect(bgpSessions).toHaveBeenLastCalledWith({ since: "24h" }));
  });

  it("re-reads every minute without blanking the table", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      render(<BgpSessions devices={DEVICES} />);
      await screen.findAllByTestId("bgp-session-row");
      expect(bgpSessions).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(60_000);
      await waitFor(() => expect(bgpSessions).toHaveBeenCalledTimes(2));
      expect(screen.getAllByTestId("bgp-session-row")).toHaveLength(4);
      expect(screen.queryByText(/Reading your routers/)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("says when nothing collects BGP state, instead of an empty table", async () => {
    bgpSessions.mockResolvedValue({ ...LAB, sessions: [], counts: { ...LAB.counts, total: 0 },
      coverage: { ...LAB.coverage, live_series: false }, notes: ["no BGP session state is collected for these devices"] });
    render(<BgpSessions devices={DEVICES} />);
    expect(await screen.findByText(/no BGP session state is collected/)).toBeTruthy();
    expect(screen.getByText("Not collected")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("a failed read leaks no internal address", async () => {
    bgpSessions.mockRejectedValue(new Error('502 Bad Gateway: {"error":"dial tcp 172.18.0.9:8428: connect: connection refused"}'));
    const { container } = render(<BgpSessions devices={DEVICES} />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("The service did not answer.");
    expect(container.textContent ?? "").not.toMatch(/172\.18|dial tcp|8428/);
  });

  it("caps the steady rows behind 'show all', never the ones needing attention", async () => {
    const steady = Array.from({ length: 14 }, (_, i) => s({ peer: `10.9.0.${i + 1}` }));
    bgpSessions.mockResolvedValue({ ...LAB, sessions: [...LAB.sessions, ...steady] });
    render(<BgpSessions devices={DEVICES} />);
    const rows = await screen.findAllByTestId("bgp-session-row");
    expect(rows).toHaveLength(2 + 10);
    fireEvent.click(screen.getByRole("button", { name: /Show all 18 sessions/ }));
    expect(screen.getAllByTestId("bgp-session-row")).toHaveLength(18);
  });
});
