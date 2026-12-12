// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, expect, it } from "vitest";
import type { BgpSession, CorrObject, Device } from "../../services/api";
import { adjacencyCases, deviceIndex } from "../protocols/protocolsModel";
import {
  BGP_STATE_TICK, adminLabel, bgpStateHint, bgpStateLabel, bgpTone, bgpVerdict, changesView, coverageGaps,
  howLong, needsAttention, peerView, prefixesCell, reasonView, sessionCase,
} from "./bgpSessionsModel";

const NOW = Date.parse("2026-12-09T12:00:00Z");

const session = (o: Partial<BgpSession> = {}): BgpSession => ({
  device: "cedge-80", device_id: "cedge-80", peer: "10.100.100.100", peer_as: null,
  state: "established", state_value: 6, admin: "start", health: "established",
  changes: 0, established_transitions: null, prefixes_received: null, device_uptime_seconds: null, events: [],
  ...o,
});

const DEVICES: Device[] = [
  { id: "cedge-80", name: "cEdge-80", address: "10.70.245.80", source: "snmp", last_seen: "", labels: { site: "Branch 80" } },
  { id: "cedge-81", name: "cEdge-81", address: "10.70.245.81", source: "snmp", last_seen: "", labels: {} },
] as Device[];
const idx = deviceIndex(DEVICES);

describe("the state is the FSM state, by name — never 'Down'", () => {
  it("names every RFC 4271 state", () => {
    const names = (["idle", "connect", "active", "opensent", "openconfirm", "established"] as const)
      .map((state) => bgpStateLabel({ state }));
    expect(names).toEqual(["Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"]);
    expect(names).not.toContain("Down");
    expect(bgpStateLabel({ state: "unknown" })).toBe("Unknown state");
  });

  it("words the engine's verdict without hiding the state", () => {
    expect(bgpVerdict(session({ health: "down", state: "idle" }))).toBe("Not established");
    expect(bgpVerdict(session({ health: "starting", state: "connect" }))).toBe("Coming up — not a fault yet");
    expect(bgpVerdict(session({ health: "admin_down", state: "idle" }))).toBe("Shut down — not a fault");
    expect(bgpVerdict(session({ changes: 25 }))).toBe("Flapping");
    expect(bgpVerdict(session({ changes: 2 }))).toBe("Up");
  });

  it("is red only where the engine calls a fault; an admin-stopped peer is grey", () => {
    expect(bgpTone(session({ health: "down" }))).toBe("bad");
    expect(bgpTone(session({ health: "starting" }))).toBe("warn");
    expect(bgpTone(session({ health: "admin_down" }))).toBe("");
    expect(bgpTone(session({ changes: 25 }))).toBe("warn");
    expect(bgpTone(session())).toBe("good");
  });

  it("hints the usual cause for a stuck state, and only for one", () => {
    expect(bgpStateHint(session({ health: "down", state: "active" }))).toMatch(/refuses or ignores the TCP connection/);
    expect(bgpStateHint(session({ health: "down", state: "connect" }))).toMatch(/port 179/);
    expect(bgpStateHint(session({ health: "starting", state: "opensent" }))).toMatch(/AS numbers, hold time and authentication/);
    expect(bgpStateHint(session({ health: "down", state: "idle" }))).toMatch(/unreachable/);
    expect(bgpStateHint(session({ health: "admin_down", state: "idle" }))).toBe("");
    expect(bgpStateHint(session())).toBe("");
  });
});

describe("how long, and why", () => {
  it("says down for N / up for N, and since when", () => {
    const down = howLong(session({ health: "down", state: "idle", state_since: "2026-12-06T12:00:00Z" }), NOW);
    expect(down).toEqual({ text: "down for 3d", at: "2026-12-06T12:00:00Z", lead: "since " });
    expect(howLong(session({ state_since: "2026-12-09T09:55:00Z" }), NOW).text).toBe("up for 2h 5m");
    expect(howLong(session({ health: "down", state_since: "2026-12-02T12:00:00Z", state_since_at_least: true }), NOW).text)
      .toBe("down more than 7 days");
    expect(howLong(session(), NOW).text).toBe("");
  });

  it("puts the device's own words on the row, with its code and source", () => {
    expect(reasonView(session({ last_reason: "hold time expired", last_reason_code: "4/0", last_reason_at: "2026-12-06T12:00:00Z", last_reason_source: "syslog" })))
      .toEqual({ text: "Hold time expired (4/0)", at: "2026-12-06T12:00:00Z", source: "device log" });
    expect(reasonView(session({ last_reason_code: "6/2", last_reason_source: "trap" }))?.text).toBe("Error code 6/2");
    expect(reasonView(session({ last_reason_code: "6/2", last_reason_source: "trap" }))?.source).toBe("SNMP trap");
    expect(reasonView(session())).toBeNull();
  });

  it("counts changes with a rate, and the established counter beside them", () => {
    expect(changesView(session({ changes: 25, established_transitions: 12 }), 3600)).toEqual({ text: "25", detail: "came up 12×" });
    expect(changesView(session({ changes: 30 }), 6 * 3600)).toEqual({ text: "30 (5.0/h)", detail: "" });
    expect(changesView(session({ changes: 0, established_transitions: 1 }), 3600)).toEqual({ text: "None", detail: "came up once" });
  });

  it("an uncollected count is 'not collected', never 0", () => {
    expect(prefixesCell(null)).toBe("not collected");
    expect(prefixesCell(0)).toBe("0");
    expect(prefixesCell(812345)).toBe((812345).toLocaleString());
    expect(adminLabel(session({ admin: "" }))).toBe("not collected");
    expect(adminLabel(session({ admin: "stop" }))).toBe("Shut down");
    expect(adminLabel(session({ admin: "start" }))).toBe("Enabled");
  });

  it("lists stuck, starting and changing sessions above the steady ones", () => {
    expect(needsAttention(session({ health: "down" }))).toBe(true);
    expect(needsAttention(session({ health: "starting" }))).toBe(true);
    expect(needsAttention(session({ changes: 1 }))).toBe(true);
    expect(needsAttention(session({ health: "admin_down" }))).toBe(false);
    expect(needsAttention(session())).toBe(false);
  });
});

describe("the peer, by name", () => {
  it("uses the server's interface-address match first", () => {
    expect(peerView(session({ peer: "10.255.0.81", peer_device: "cedge-81", peer_name: "cEdge-81" }), idx))
      .toEqual({ name: "cEdge-81", raw: "10.255.0.81", named: true });
  });

  it("falls back to the inventory's polled address (an iBGP loopback)", () => {
    expect(peerView(session({ peer: "10.70.245.81" }), idx)).toEqual({ name: "cEdge-81", raw: "10.70.245.81", named: true });
  });

  it("never names the session's own router, and keeps an unknown peer as its address", () => {
    expect(peerView(session({ peer: "10.70.245.80" }), idx)).toEqual({ name: "10.70.245.80", raw: "", named: false });
    expect(peerView(session({ peer: "192.168.200.34" }), idx)).toEqual({ name: "192.168.200.34", raw: "", named: false });
  });
});

describe("the session's own case", () => {
  const corr = (o: Partial<CorrObject>): CorrObject => ({
    correlation_id: "c", version: 1, state: "open", window_start: "", verdict_tier: "suspected", signal_count: 3,
    top_hypothesis: "sig.ent.wan-edge.bgp-session-stuck", ...o,
  } as CorrObject);

  it("links the engine's <device>:<peer> case to exactly that session", () => {
    const cases = adjacencyCases([corr({ correlation_id: "corr-1", affected: JSON.stringify({ devices: ["cedge-80:10.100.100.100"] }) })], idx);
    expect(sessionCase(session(), idx, cases)?.id).toBe("corr-1");
    expect(sessionCase(session({ peer: "10.0.0.9" }), idx, cases)).toBeUndefined();
    expect(sessionCase(session({ device: "cEdge-80", device_id: "cedge-80" }), idx, cases)?.id).toBe("corr-1");
  });

  it("links an IPv6 peer's case (the peer holds colons)", () => {
    const cases = adjacencyCases([corr({ correlation_id: "corr-6", affected: JSON.stringify({ devices: ["cedge-80:2001:db8::1"] }) })], idx);
    expect(sessionCase(session({ peer: "2001:db8::1" }), idx, cases)?.id).toBe("corr-6");
  });

  it("pins a device-level case only to the session whose change event triggered it", () => {
    const cases = adjacencyCases([corr({
      correlation_id: "corr-2", trigger_signal: "sig-7", affected: JSON.stringify({ devices: ["cedge-81"] }),
    })], idx);
    const flapping = session({ device: "cedge-81", device_id: "cedge-81", peer: "192.168.200.34",
      events: [{ ts: "2026-12-09T11:58:00Z", signal_id: "sig-7", state: "down" }] });
    expect(sessionCase(flapping, idx, cases)?.id).toBe("corr-2");
    expect(sessionCase(session({ device: "cedge-81", device_id: "cedge-81", peer: "10.0.0.9" }), idx, cases)).toBeUndefined();
  });
});

describe("coverage and charts", () => {
  it("states a missing source once, in words", () => {
    const cov = { live_series: true, admin_status: false, remote_as: true, transitions: true, prefixes: false, events: true };
    const gaps = coverageGaps({ coverage: cov });
    expect(gaps).toHaveLength(2);
    expect(gaps[0]).toMatch(/Accepted prefixes are not collected/);
    expect(gaps[1]).toMatch(/treated as enabled/);
    expect(coverageGaps({ coverage: { ...cov, live_series: false } })).toEqual([]);
  });

  it("labels the state axis by name on whole values only", () => {
    expect([1, 2, 3, 4, 5, 6].map(BGP_STATE_TICK)).toEqual(["Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"]);
    expect(BGP_STATE_TICK(5.5)).toBe("");
    expect(BGP_STATE_TICK(0)).toBe("");
  });
});
