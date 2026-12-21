// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { coverageLine, exclusionPhrases, RECOVERY_REASON_LABEL } from "./recoveryCoverage";

describe("recovery coverage line", () => {
  it("states measured of eligible and the two largest reasons", () => {
    expect(coverageLine({ eligible: 37, measured: 4, component_measured: 6, excluded: { open: 20, not_reconciled: 9, evidence_expired: 4 } }))
      .toBe("4 of 37 incidents measured · 20 still open · 9 awaiting reconcile");
  });
  it("a window with none measured still says why", () => {
    expect(coverageLine({ eligible: 3, measured: 0, component_measured: 0, excluded: { no_recovery_evidence: 2, not_verified: 1 } }))
      .toBe("0 of 3 incidents measured · 2 only went quiet · 1 service not checked end to end");
  });
  it("singular, empty and missing coverage", () => {
    expect(coverageLine({ eligible: 1, measured: 1, component_measured: 0, excluded: {} })).toBe("1 of 1 incident measured");
    expect(coverageLine({ eligible: 0, measured: 0, component_measured: 0, excluded: {} })).toBe("No incidents in this window");
    expect(coverageLine(undefined)).toBe("No incidents in this window");
  });
  it("an unknown reason is shown in words, never dropped; zero counts are skipped", () => {
    expect(exclusionPhrases({ eligible: 5, measured: 0, component_measured: 0, excluded: { new_reason: 3, open: 0, merged: 2 } }))
      .toEqual(["3 new reason", "2 merged into another incident"]);
  });
  it("every backend reason has a label", () => {
    for (const r of ["open", "merged", "not_final", "not_reconciled", "evidence_expired", "no_onset", "invalid_order",
      "failed_validation", "not_verified", "component_only", "partial", "no_recovery_evidence"]) {
      expect(RECOVERY_REASON_LABEL[r]).toBeTruthy();
    }
  });
});
