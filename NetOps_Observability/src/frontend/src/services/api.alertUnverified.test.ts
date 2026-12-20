// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { alertUnverifiedText } from "./api";

describe("alertUnverifiedText", () => {
  const fmt = (iso: string) => `<${iso}>`;
  it("names when a held alert stopped being observed", () => {
    expect(alertUnverifiedText({ state: "unverified", unobserved_since: "2026-12-20T10:00:00Z" }, fmt)).toBe(
      "No longer observed since <2026-12-20T10:00:00Z> — recovery not verified",
    );
  });
  it("still says it without a time", () => {
    expect(alertUnverifiedText({ state: "unverified" }, fmt)).toBe("No longer observed — recovery not verified");
  });
  it("is silent for a firing alert", () => {
    expect(alertUnverifiedText({ state: "firing" }, fmt)).toBeNull();
    expect(alertUnverifiedText({}, fmt)).toBeNull();
  });
});
