// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// igpVerdict.test.ts — the Protocol Monitoring IGP fixes (owner 2026-12-09):
// the engine's "Full required" verdict, how long a neighbour has been stuck,
// uptime, router names, the two ends of a link in one row, cases per
// NEIGHBOUR, and chart axes that never repeat a label.

import { describe, expect, it } from "vitest";
import type { IgpAdjacency } from "../../services/api";
import {
  ISIS_STATE_TICK,
  OSPF_STATE_TICK,
  adjCounts,
  adjTone,
  caseFor,
  emptyCases,
  fmtSpan,
  isDownNow,
  isForming,
  linkRows,
  neighbourKey,
  neighbourName,
  neighbourRawId,
  normNeighbour,
  sinceView,
  stateHint,
  uptimeView,
  verdictLabel,
  worstFirst,
} from "./igpModel";

const adj = (over: Partial<IgpAdjacency> = {}): IgpAdjacency => ({
  device: "r1",
  peer: "10.0.0.2",
  current_state: "full",
  state_source: "live_series",
  up: true,
  health: "up",
  flaps: 0,
  changes: 0,
  up_events: 0,
  down_events: 0,
  hold_seconds: null,
  timeline: [],
  ...over,
});

const NOW = Date.parse("2026-12-09T12:00:00Z");

describe("the engine's verdict decides the colour and the counts", () => {
  it("a 2-Way between two DROthers is healthy, never red", () => {
    const a = adj({ current_state: "twoWay", up: true, health: "two_way", full_required: false });
    expect(adjTone(a)).toBe("good");
    expect(isDownNow(a)).toBe(false);
    expect(verdictLabel(a, "ospf")).toBe("2-Way — Full not required (DROther)");
  });
  it("a 2-Way where Full is required is red and says why", () => {
    const a = adj({ current_state: "twoWay", up: false, health: "down", full_required: true });
    expect(adjTone(a)).toBe("bad");
    expect(isDownNow(a)).toBe(true);
    expect(verdictLabel(a, "ospf")).toBe("Stuck in 2-Way — Full required");
    expect(stateHint(a, "ospf")).toMatch(/Full is required here/);
  });
  it("forming is amber, not red, and not counted as down", () => {
    const a = adj({ current_state: "exchangeStart", up: false, health: "forming" });
    expect(adjTone(a)).toBe("warn");
    expect(isDownNow(a)).toBe(false);
    expect(isForming(a)).toBe(true);
    expect(verdictLabel(a, "ospf")).toBe("Forming (ExStart)");
  });
  it("a neighbour gone from the table is down", () => {
    const a = adj({ current_state: "gone", up: false, health: "gone", last_seen: "2026-12-09T10:00:00Z" });
    expect(isDownNow(a)).toBe(true);
    expect(adjTone(a)).toBe("bad");
    expect(verdictLabel(a, "ospf")).toBe("Gone from the neighbour table");
    expect(stateHint(a, "ospf")).toMatch(/dead \/ hold timer/);
  });
  it("counts: up = Full + healthy 2-Way; down = down + gone; forming apart", () => {
    const rows = [
      adj({ peer: "a" }),
      adj({ peer: "b", current_state: "twoWay", health: "two_way" }),
      adj({ peer: "c", up: false, health: "down" }),
      adj({ peer: "d", up: false, health: "gone" }),
      adj({ peer: "e", up: false, health: "forming" }),
    ];
    expect(adjCounts(rows, true)).toEqual({ reported: 5, live: 5, up: 2, down: 2, forming: 1, flaps: 0 });
  });
  it("an older server without a verdict still reads the bare live state", () => {
    expect(isDownNow(adj({ up: false, health: undefined }))).toBe(true);
    expect(adjTone(adj({ up: false, health: undefined }))).toBe("bad");
  });
  it("worst first: down, then forming, then the rest", () => {
    const rows = worstFirst([adj({ peer: "ok" }), adj({ peer: "f", up: false, health: "forming" }), adj({ peer: "d", up: false, health: "down" })]);
    expect(rows.map((r) => r.peer)).toEqual(["d", "f", "ok"]);
  });
});

describe("IS-IS hints", () => {
  it("Init explains one-way hellos and their usual causes", () => {
    const h = stateHint(adj({ current_state: "init", up: false, health: "down" }), "isis");
    expect(h).toMatch(/One-way hellos/);
    expect(h).toMatch(/authentication/);
    expect(h).toMatch(/MTU/);
    expect(h).toMatch(/level/);
  });
  it("a healthy row carries no hint", () => {
    expect(stateHint(adj({}), "isis")).toBe("");
  });
});

describe("how long, since when", () => {
  it("formats spans in the two largest units", () => {
    expect(fmtSpan(40)).toBe("40s");
    expect(fmtSpan(420)).toBe("7m");
    expect(fmtSpan(5 * 3600 + 12 * 60)).toBe("5h 12m");
    expect(fmtSpan(3 * 86400 + 4 * 3600)).toBe("3d 4h");
  });
  it("a stuck adjacency reads how long it has been below Full — never blank", () => {
    const v = sinceView(adj({ up: false, health: "down", below_since: "2026-12-06T08:00:00Z" }), NOW);
    expect(v.text).toBe("for 3d 4h");
    expect(v.at).toBe("2026-12-06T08:00:00Z");
  });
  it("stuck for longer than the server's lookback reads 'more than 7 days'", () => {
    const v = sinceView(adj({ up: false, health: "down", below_since: "2026-12-02T12:00:00Z", below_since_at_least: true }), NOW);
    expect(v.text).toBe("more than 7 days");
  });
  it("a gone neighbour reads when it was last seen", () => {
    expect(sinceView(adj({ up: false, health: "gone", last_seen: "2026-12-09T10:00:00Z" }), NOW).text).toBe("gone 2h ago");
  });
  it("otherwise the newest change", () => {
    expect(sinceView(adj({ last_change: "2026-12-09T11:30:00Z" }), NOW).text).toBe("30m ago");
    expect(sinceView(adj({}), NOW).text).toBe("");
  });
  it("uptime names the reboot, and flags one in the last day", () => {
    const u = uptimeView(10 * 86400, NOW);
    expect(u.text).toBe("up 10d");
    expect(u.rebootedAt).toBe(NOW - 10 * 86400 * 1000);
    expect(u.recent).toBe(false);
    expect(uptimeView(3600, NOW).recent).toBe(true);
    expect(uptimeView(null, NOW)).toEqual({ text: "not collected", rebootedAt: null, recent: false });
  });
});

describe("names and links", () => {
  it("shows the router name and keeps the raw id beside it", () => {
    const a = adj({ peer_name: "core-2" });
    expect(neighbourName(a)).toBe("core-2");
    expect(neighbourRawId(a)).toBe("10.0.0.2");
    expect(neighbourName(adj({}))).toBe("10.0.0.2");
    expect(neighbourRawId(adj({}))).toBe("");
  });
  it("pairs the two ends of one link into one row, worst end first", () => {
    const rows = [
      adj({ device: "r1", peer: "10.0.0.2", link_id: "L1" }),
      adj({ device: "r2", peer: "10.0.0.1", link_id: "L1", up: false, health: "down", current_state: "exchangeStart" }),
      adj({ device: "r3", peer: "10.0.0.9" }),
    ];
    const links = linkRows(rows);
    expect(links).toHaveLength(2);
    expect(links[0].a.device).toBe("r2");
    expect(links[0].b?.device).toBe("r1");
    expect(links[1].b).toBeUndefined();
  });
  it("a link id seen once stays a single row", () => {
    expect(linkRows([adj({ link_id: "L9" })])).toHaveLength(1);
  });
});

describe("cases per NEIGHBOUR", () => {
  it("folds the MIB row index onto the bare address", () => {
    expect(normNeighbour("10.0.0.2.0")).toBe("10.0.0.2");
    expect(normNeighbour("10.0.0.2")).toBe("10.0.0.2");
    expect(normNeighbour("0100.0000.0002")).toBe("0100.0000.0002");
    expect(normNeighbour("ABCD.0000.0002")).toBe("abcd.0000.0002");
  });
  const ref = { id: "c1", handle: "P-1", title: "t" };
  it("an adjacency case links to exactly that neighbour", () => {
    const cases = emptyCases();
    cases.byNeighbour.set(neighbourKey("r1", "10.0.0.2.0"), ref);
    expect(caseFor(adj({ peer: "10.0.0.2" }), "r1", cases)).toBe(ref);
    expect(caseFor(adj({ peer: "10.0.0.3" }), "r1", cases)).toBeUndefined();
    expect(caseFor(adj({ peer: "10.0.0.2" }), "r2", cases)).toBeUndefined();
  });
  it("a device case links only to the neighbour whose own evidence is in it", () => {
    const cases = emptyCases();
    cases.byDevice.set("r1", [{ ref, trigger: "sig-7", startMs: Date.parse("2026-12-09T09:00:00Z"), endMs: Date.parse("2026-12-09T09:30:00Z") }]);
    const ev = (id: string, ts: string) => ({ ts, signal_id: id, device: "r1", state: "down" as const, severity: "warn", source: "syslog" });
    expect(caseFor(adj({ timeline: [ev("sig-7", "2026-12-08T00:00:00Z")] }), "r1", cases)).toBe(ref); // its trigger
    expect(caseFor(adj({ timeline: [ev("x", "2026-12-09T09:10:00Z")] }), "r1", cases)).toBe(ref); // inside the window
    expect(caseFor(adj({ timeline: [ev("x", "2026-12-09T11:00:00Z")] }), "r1", cases)).toBeUndefined(); // outside
    expect(caseFor(adj({}), "r1", cases)).toBeUndefined(); // no evidence: about something else
  });
});

describe("chart axes", () => {
  it("label whole states by name and nothing between them", () => {
    expect(OSPF_STATE_TICK(8)).toBe("Full");
    expect(OSPF_STATE_TICK(4)).toBe("2-Way");
    expect(OSPF_STATE_TICK(2.5)).toBe("");
    expect(ISIS_STATE_TICK(3)).toBe("Up");
    expect(ISIS_STATE_TICK(2)).toBe("Init");
    const labels = [1, 1.5, 2, 2.5, 3].map(ISIS_STATE_TICK).filter(Boolean);
    expect(new Set(labels).size).toBe(labels.length);
  });
});
