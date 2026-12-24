// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { buildRcaCase, caseExtrasFromReport, readCaseClaims } from "./rcaCase";
import type { RcaReportJson } from "../../services/api";
import { signal, timeline, corrObject } from "../../test/factories";

// rcaCase.claims.test.ts — C3 (governance policy 2): the RCA page reads the
// server's claims. The headline, "confirmed" and the owner wording come from
// the report's claim model, never from the page's own stream count; the page's
// rule is only the fallback for a report without claims.

// A confirmed-tier object with three measurement streams: before C3 the page's
// own rule read it as "Confirmed cause".
const tl = timeline({
  verdict_tier: "confirmed",
  top_hypothesis: "bgp-flap",
  signals: [
    signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', ts: "2026-06-16 19:25:06" }),
    signal({ kind: "device_resource_anomaly", modality_class: "device_telemetry", entity_id: "wan-r2", ts: "2026-06-16 19:25:10", is_trigger: false }),
    signal({ kind: "flow_volume_anomaly", modality_class: "passive_flow", entity_id: "wan-r2", ts: "2026-06-16 19:25:20", is_trigger: false }),
  ],
});
const obj = corrObject({ verdict_tier: "confirmed", top_hypothesis: "bgp-flap", state: "open", signal_count: 3 });

const claim = (state: string) => ({ state, basis: "test" });
function report(fault: string, cause: string, headline: { key: string; phrase: string; secondary?: string }): RcaReportJson {
  return {
    claims: {
      version: "claims/1", fault: claim(fault), localization: claim("not_localized"), mechanism: claim("not_determined"),
      root_cause: claim(cause), observation: claim("still_observed"), recovery: claim("not_observed"),
      service: claim("not_applicable"), case: claim("open"), headline,
    },
  };
}
const build = (r?: RcaReportJson) => buildRcaCase(tl, obj, {}, "NetOps", [], undefined, caseExtrasFromReport(r));

const CONFIRMED_FAULT = report("confirmed", "possible", {
  key: "confirmed_fault", phrase: "Confirmed fault — cause not determined.",
  secondary: "Possibly because of a WAN routing session flapping (unconfirmed)",
});

describe("C3 — the page reads the server's claims", () => {
  it("without the report nothing is confirmed, however many streams agree", () => {
    const c = build(undefined);
    expect(c.confidence.level).toBe("suspected");
    expect(c.measuredBreak).toBe(false);
    expect(c.decision.tone).not.toBe("confirmed");
    expect(c.summary).toContain("nothing here is confirmed");
    // The page writes no diagnosis of its own.
    expect(c.pills.map((p) => p.text).join(" ")).not.toMatch(/confirmed fault|confirmed cause/i);
  });

  it("hiding the report never raises certainty", () => {
    const rank: Record<string, number> = { undetermined: 0, suspected: 1, confirmed_fault: 2, likely: 3, confirmed: 4 };
    for (const [fault, cause, key] of [["observed", "not_determined", "not_determined"], ["suspected", "possible", "possible_cause"],
      ["confirmed", "possible", "confirmed_fault"], ["confirmed", "confirmed", "confirmed_cause"]]) {
      const withReport = build(report(fault, cause, { key, phrase: "x" }));
      const hidden = build(undefined);
      if (fault !== "observed") expect(rank[hidden.confidence.level]).toBeLessThanOrEqual(rank[withReport.confidence.level]);
      expect(rank[hidden.confidence.level]).toBeLessThan(rank.confirmed_fault);
    }
  });

  it("a confirmed fault is never worded as a confirmed cause", () => {
    const c = build(CONFIRMED_FAULT);
    expect(c.confidence.level).toBe("confirmed_fault");
    expect(c.confidence.phrase).toBe("Confirmed fault — cause not determined.");
    expect(c.confidence.secondary).toBe("Possibly because of a WAN routing session flapping (unconfirmed)");
    const pill = c.pills[0];
    expect(pill).toEqual({ tone: "blue", text: "Confirmed fault — cause not determined." });
    expect(c.pills.map((p) => p.text)).not.toContain("Confirmed cause");
    expect(c.ownerSection.why).toMatch(/confirmed fault/i);
    expect(c.ownerSection.why).not.toMatch(/confirmed cause/i);
  });

  it("a suspected fault on the server is not confirmed on the page, whatever the stream count", () => {
    const c = build(report("suspected", "possible", { key: "possible_cause", phrase: "Possibly because of a WAN routing session flapping" }));
    expect(c.confidence.level).toBe("suspected");
    expect(c.confidence.phrase).toBe("Possibly because of a WAN routing session flapping");
    expect(c.measuredBreak).toBe(false);
    expect(c.decision.tone).toBe("");
    expect(c.why.some((w) => w.label === "Why confirmed")).toBe(false);
  });

  it("a confirmed cause keeps the confirmed wording and owner line", () => {
    const c = build(report("confirmed", "confirmed", { key: "confirmed_cause", phrase: "Confirmed cause" }));
    expect(c.confidence.level).toBe("confirmed");
    expect(c.pills[0]).toEqual({ tone: "green", text: "Confirmed cause" });
    expect(c.ownerSection.why).toBe("The confirmed cause sits in this party's domain.");
  });

  it("cause not determined reads as the server says", () => {
    const c = build(report("observed", "not_determined", { key: "not_determined", phrase: "Cause not determined" }));
    expect(c.confidence.level).toBe("undetermined");
    expect(c.pills[0].tone).toBe("gray");
    expect(c.measuredBreak).toBe(false);
  });
});

describe("readCaseClaims validates the server's claims", () => {
  it("accepts a well-formed claim set", () => {
    expect(readCaseClaims(CONFIRMED_FAULT)?.headline.level).toBe("confirmed_fault");
  });
  it.each([
    ["no claims", {}],
    ["wrong version", { claims: { ...CONFIRMED_FAULT.claims!, version: "v9" } }],
    ["unknown headline key", { claims: { ...CONFIRMED_FAULT.claims!, headline: { key: "certain", phrase: "Certain" } } }],
    ["empty phrase", { claims: { ...CONFIRMED_FAULT.claims!, headline: { key: "confirmed_fault", phrase: "  " } } }],
    ["unknown fault state", { claims: { ...CONFIRMED_FAULT.claims!, fault: claim("proven") } }],
    ["unknown cause state", { claims: { ...CONFIRMED_FAULT.claims!, root_cause: claim("certain") } }],
  ])("rejects %s (nothing is confirmed)", (_name, r) => {
    expect(readCaseClaims(r as RcaReportJson)).toBeUndefined();
    expect(build(r as RcaReportJson).confidence.level).toBe("suspected"); // an unreadable claim confirms nothing
  });
  it("bounds the server's text", () => {
    const long = "x".repeat(1000);
    const c = readCaseClaims(report("confirmed", "possible", { key: "confirmed_fault", phrase: long, secondary: long }));
    expect(c?.headline.phrase.length).toBe(240);
    expect(c?.headline.secondary?.length).toBe(240);
  });
});
