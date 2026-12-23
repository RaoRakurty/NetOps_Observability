// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// rcaCase.example.test.ts — governance policy 6 W5 (owner 2026-12-20): devices ≠
// clients ≠ sessions ≠ users. Even the labelled synthetic EXAMPLE_CASE never
// states a user or session count it has no identity mapping for.

import { describe, expect, it } from "vitest";
import { EXAMPLE_CASE } from "./rcaCase";

describe("EXAMPLE_CASE states no user count without an identity mapping", () => {
  const text = JSON.stringify(EXAMPLE_CASE);

  it("never names active sessions or a user count", () => {
    expect(text).not.toMatch(/active sessions/i);
    expect(text).not.toMatch(/users_affected/);
    expect(text).not.toMatch(/~\s*\d+\s*(users|sessions)/i);
  });

  it("says users affected is not measured", () => {
    const row = EXAMPLE_CASE.impact.find((r) => r.k === "Users affected");
    expect(row?.v).toMatch(/^Not measured/);
  });
});
