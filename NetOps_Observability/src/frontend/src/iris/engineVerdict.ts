// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// engineVerdict — the one heading for the correlation engine's verdict in the
// Iris traces (RCA claims C4-4c-2). It words the case's Fault claim with the
// dashboards' words, never the tier: a confirmed tier is at most a confirmed
// FAULT, and without a recorded fault it reads "Suspected" (faultOf). The Go
// mirror is internal/irishypo Engine.faultLabel.

import { FAULT_NOC, faultOf } from "../components/rca/rcaPhrases";

export type EngineVerdict = { tier?: string; fault?: string };

const VERDICT_TIERS = new Set(["confirmed", "suspected", "candidate"]);

/** The heading — always names the ENGINE as the source. */
export function engineHeading(engine: EngineVerdict | undefined): string {
  const tier = (engine?.tier ?? "").trim().toLowerCase();
  if (VERDICT_TIERS.has(tier)) {
    const fault = (engine?.fault ?? "").trim();
    const word = tier === "candidate" && fault === "" ? "Candidate" : FAULT_NOC[faultOf({ fault, verdict_tier: tier })];
    return `Correlation engine verdict: ${word}`;
  }
  if (tier === "undetermined") return "Correlation engine: no cause identified";
  return "Correlation engine: no verdict in scope";
}
