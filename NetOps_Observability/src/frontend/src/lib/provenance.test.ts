// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PROVENANCE_CLASSES, provenanceOf, isMeasured } from "./provenance";

const fixture = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), "../../../backend/timeintel/testdata/provenance-classes.json"),
    "utf-8",
  ),
) as { classes: { class: string; family: string }[] };

describe("provenance classes (governance policy 5)", () => {
  it("mirror the backend, class for class and in order", () => {
    expect(PROVENANCE_CLASSES.map((p) => ({ class: p.cls, family: p.family }))).toEqual(fixture.classes);
  });

  it("only the three measured classes feed an MTTR, each its own", () => {
    const fams = PROVENANCE_CLASSES.filter((p) => p.family !== "").map((p) => p.family);
    expect(fams).toEqual(["telemetry", "external", "operator"]);
    expect(isMeasured("telemetry_verified")).toBe(true);
    expect(isMeasured("administrative")).toBe(false);
    expect(isMeasured("inferred")).toBe(false);
  });

  it("reads anything unrecognised as unknown, never as measured", () => {
    expect(provenanceOf("gold").cls).toBe("unknown");
    expect(provenanceOf(undefined).cls).toBe("unknown");
    expect(isMeasured(null)).toBe(false);
  });

  it("every class has words an operator can read", () => {
    for (const p of PROVENANCE_CLASSES) expect(p.label.length).toBeGreaterThan(5);
  });
});
