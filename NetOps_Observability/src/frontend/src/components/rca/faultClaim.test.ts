// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RCA claims C4-5: dashboards word a case from its Fault claim. faultOf is the
// client tail of rca.FaultFromProjection — fail-closed, never above the tier.

import { describe, expect, it } from "vitest";
import { FAULT_NOC, faultOf } from "./rcaPhrases";
import { faultFromHash } from "../../tabs/Correlations";
import { faultTone } from "../../features/topology/components/RcaVerdictBanner";

describe("faultOf — the server's claim, capped by the tier, fail-closed", () => {
  const rows: Array<[string, { fault?: string; verdict_tier?: string }, string]> = [
    ["positive: confirmed tier + confirmed fault", { verdict_tier: "confirmed", fault: "confirmed" }, "confirmed"],
    ["the verdict floor: confirmed tier, no pair", { verdict_tier: "confirmed", fault: "suspected" }, "suspected"],
    ["contradictory: a confirmed claim never lifts a lower tier", { verdict_tier: "suspected", fault: "confirmed" }, "suspected"],
    ["contradictory: undetermined tier + confirmed claim", { verdict_tier: "undetermined", fault: "confirmed" }, "suspected"],
    ["missing: no claim on a confirmed tier", { verdict_tier: "confirmed" }, "suspected"],
    ["missing: no claim on a suspected tier", { verdict_tier: "suspected" }, "suspected"],
    ["negative: nothing suspected", { verdict_tier: "undetermined", fault: "observed" }, "observed"],
    ["missing: no tier, no claim", {}, "observed"],
    ["unknown claim value", { verdict_tier: "confirmed", fault: "certain" }, "suspected"],
    ["case and spaces", { verdict_tier: " CONFIRMED ", fault: "Confirmed " }, "confirmed"],
  ];
  it.each(rows)("%s", (_n, row, want) => {
    expect(faultOf(row)).toBe(want);
  });

  it("words a confirmed fault, never a confirmed cause", () => {
    expect(FAULT_NOC.confirmed).toBe("Confirmed fault");
    expect(Object.values(FAULT_NOC).join(" ")).not.toMatch(/cause/i);
  });
});

describe("the Correlations deep link filters by the Fault claim", () => {
  it.each([
    ["#/investigate/rca?fault=confirmed", "confirmed"],
    ["#/investigate/rca?fault=observed", "observed"],
    ["#/investigate/rca?tier=confirmed", "confirmed"], // a pre-C4-5 bookmark
    ["#/investigate/rca?tier=undetermined", "observed"],
    ["#/investigate/rca?fault=bogus", ""],
    ["#/investigate/rca?fault=bogus&tier=suspected", "suspected"],
    ["#/investigate/rca", ""],
  ])("%s → %s", (hash, want) => {
    expect(faultFromHash(hash)).toBe(want);
  });
});

describe("the path banner", () => {
  it("names a confirmed fault and fails closed below it", () => {
    expect(faultTone("confirmed").label).toBe("Confirmed fault");
    expect(faultTone("suspected").label).toBe("Suspected");
    expect(faultTone("observed").label).toBe("Not confirmed");
  });
});
