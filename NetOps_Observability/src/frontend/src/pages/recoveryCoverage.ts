// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// recoveryCoverage.ts — plain-language coverage for the service restoration
// figure (governance policy 5, P5-3). A median means little without how many
// incidents it was measured on and why the rest were not; every incident has
// exactly one reason, so measured + Σ excluded == eligible.

import type { RecoveryCoverage } from "../services/api";

export const RECOVERY_REASON_LABEL: Record<string, string> = {
  open: "still open",
  merged: "merged into another incident",
  not_final: "too recent to reconcile",
  not_reconciled: "awaiting reconcile",
  evidence_expired: "evidence expired",
  no_onset: "no measurable onset",
  invalid_order: "recovery before onset",
  failed_validation: "recovery failed validation",
  not_verified: "service not checked end to end",
  component_only: "only components seen recovering",
  partial: "partly recovered",
  no_recovery_evidence: "only went quiet",
};

/** The reasons, largest first (ties by label), as "N label". */
export function exclusionPhrases(cov: RecoveryCoverage | undefined, max = 2): string[] {
  if (!cov?.excluded) return [];
  return Object.entries(cov.excluded)
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1] || (RECOVERY_REASON_LABEL[a[0]] ?? a[0]).localeCompare(RECOVERY_REASON_LABEL[b[0]] ?? b[0]))
    .slice(0, max)
    .map(([r, n]) => `${n.toLocaleString()} ${RECOVERY_REASON_LABEL[r] ?? r.replace(/_/g, " ")}`);
}

/** "4 of 37 incidents measured · 20 still open · 9 awaiting reconcile". */
export function coverageLine(cov: RecoveryCoverage | undefined): string {
  if (!cov || cov.eligible <= 0) return "No incidents in this window";
  const head = `${cov.measured.toLocaleString()} of ${cov.eligible.toLocaleString()} ${cov.eligible === 1 ? "incident" : "incidents"} measured`;
  return [head, ...exclusionPhrases(cov)].join(" · ");
}
