// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// rcaPhrases.test.ts — the four fixed confidence phrases (owner D4, 2026-11-11)
// and the context-story test (D1). Mirrors backend/internal/noclabel/
// confidence_test.go so the RCA view, the PDF and Iris say the same thing.

import { describe, it, expect } from "vitest";
import {
  confidencePhrase, levelFor, phraseFor, isContextStory,
  RCA_SECTION_NAMES, HOW_TO_READ, HEADLINE_LEVEL, PHRASE_CONFIRMED_FAULT,
} from "./rcaPhrases";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

describe("confidence phrases (owner D4)", () => {
  it.each([
    ["confirmed", "confirmed", "a WAN routing session flapping", "Confirmed cause"],
    ["suspected", "likely", "x", "Likely cause"],
    ["suspected", "suspected", "BGP peer down", "Possibly because of BGP peer down"],
    ["suspected", "suspected", "Routing adjacency change.", "Possibly because of routing adjacency change"],
    ["suspected", "suspected", "", "Cause not determined"],
    ["undetermined", "", "anything", "Cause not determined"],
    ["", "", "", "Cause not determined"],
    ["CONFIRMED", "", "", "Confirmed cause"],
    ["bogus", "bogus", "x", "Cause not determined"],
  ])("tier=%s label=%s cause=%s → %s", (tier, label, cause, want) => {
    expect(confidencePhrase(tier, label, cause)).toBe(want);
  });

  it("orders the levels strongest first and never prints a number", () => {
    expect(levelFor("confirmed", "")).toBe("confirmed");
    expect(levelFor("suspected", "likely")).toBe("likely");
    expect(levelFor("suspected", "")).toBe("suspected");
    expect(levelFor("undetermined", "")).toBe("undetermined");
    for (const l of ["confirmed", "likely", "suspected", "undetermined"] as const) {
      expect(phraseFor(l, "a fault")).not.toMatch(/%|engine confidence/i);
    }
  });
});

describe("context stories (owner D1)", () => {
  it("honours the engine flag and the pre-flag fallback ids", () => {
    expect(isContextStory("sig.ent.security.exposure-story")).toBe(true);
    expect(isContextStory("sig.ent.security.hardening-drift-story")).toBe(true);
    expect(isContextStory("sig.future.story", true)).toBe(true);
  });
  it("a dated detection story and causal templates are never background", () => {
    expect(isContextStory("sig.ent.security.threat-signal-story")).toBe(false);
    expect(isContextStory("sig.ent.wan-edge.bgp-peer-flap")).toBe(false);
    expect(isContextStory(undefined)).toBe(false);
  });
});

describe("the document contract", () => {
  it("has the ten sections in reading order", () => {
    expect(RCA_SECTION_NAMES).toEqual([
      "What broke", "Who is affected", "When", "Cause and how sure we are", "How we know",
      "Where the break is", "Background on this device (not a cause)", "Other explanations considered",
      "Who owns the fix", "What to do now · Watch for recurrence",
    ]);
  });
  it("the reading guide is six points and names the phrases and sections", () => {
    expect(HOW_TO_READ).toHaveLength(6);
    expect(HOW_TO_READ.join(" ")).toMatch(/Confirmed fault — cause not determined\./);
    expect(HOW_TO_READ.join(" ")).toMatch(/Possibly because of X/);
    expect(HOW_TO_READ.join(" ")).toMatch(/red marks a measured break\. A dotted line was not measured/);
  });
});

// C3: the page's claim vocabulary is the server's. Read from the Go source so a
// rename on either side fails here, not on a customer's screen.
const goSrcHow = (): string => readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../../../backend/internal/rca/rca_noc_document.go"), "utf8");

describe("claim headline parity with rca_claims.go", () => {
  const goSrc = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../../../backend/internal/rca/rca_claims.go"), "utf8");
  it("the confirmed-fault phrase is byte-identical", () => {
    expect(goSrc).toContain(`PhraseConfirmedFault = ${JSON.stringify(PHRASE_CONFIRMED_FAULT)}`);
    expect(phraseFor("confirmed_fault", "anything")).toBe(PHRASE_CONFIRMED_FAULT);
  });
  it("the reading guide is the PDF's, line for line", () => {
    const block = goSrcHow();
    for (const line of HOW_TO_READ) expect(block).toContain(JSON.stringify(line));
  });
  it("every Go headline key has a page level, and no other key does", () => {
    const goKeys = [...goSrc.matchAll(/Headline[A-Z]\w+\s*=\s*"([a-z_]+)"/g)].map((m) => m[1]).sort();
    expect(goKeys.length).toBe(5);
    expect(Object.keys(HEADLINE_LEVEL).sort()).toEqual(goKeys);
  });
});

