// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// problemIdentity.ts — the Problem panel's reference rows, in NOC words. The
// short Problem ID (P-1AAEEC) is the handle search and Iris resolve; the full
// UUID and the build versions are support detail, kept apart.

import { friendlyProblemId, signatureNocTitle } from "../components/rca/labels";
import { fact } from "../components/event/RecordDetail";

export type ProblemIdentity = { version?: number | string; top_hypothesis?: string; engine_version?: string; catalog_version?: string; topology_version?: string };

/** The reference rows a NOC engineer reads and quotes. */
export function problemReferenceRows(id: string, c: ProblemIdentity) {
  const matched = c.top_hypothesis && c.top_hypothesis !== "undetermined" ? signatureNocTitle(c.top_hypothesis) : "";
  return [
    fact("event_id", "Problem ID", friendlyProblemId(id), {
      mono: true, copy: true,
      tip: "Quote this ID in tickets, chats and Iris. Search finds the problem by it.",
    }),
    fact("pattern", "Matched fault pattern", matched || "None. No known fault pattern matches the evidence yet.", {
      tip: "The known fault pattern the engine's leading explanation follows.",
    }),
    fact("version", "Analysis revision", c.version, {
      tip: "The engine re-checks the problem as new evidence arrives and saves each result as a new revision. This panel shows the latest one.",
    }),
  ];
}

/** Build and data versions, worded for a support engineer. */
export function problemSupportRows(id: string, c: ProblemIdentity) {
  const engine = (c.engine_version ?? "").split("+")[0];
  return [
    fact("full_id", "Full problem reference", id, { mono: true, copy: true }),
    fact("engine", "Correlation engine version", engine, c.engine_version && c.engine_version !== engine ? { secondary: `Build ${c.engine_version}` } : {}),
    fact("catalog", "Fault-pattern catalogue", c.catalog_version, { mono: true }),
    fact("topology", "Topology snapshot", c.topology_version || "None recorded"),
  ];
}

