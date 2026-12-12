// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// questionCatalogue.test.ts — the shape of what the empty Iris panel offers
// (owner 2026-12-12): exactly two starters, and a catalogue of question types
// that never lists a question this caller's Iris cannot answer.

import { describe, expect, it } from "vitest";
import { QUESTION_CATALOGUE, catalogueFor, isTemplate, placeholderRange, startersFor } from "./questionCatalogue";
import { hasIcon } from "../components/Icon";

describe("starters", () => {
  it("are exactly two: what is wrong now, and BGP health when the data arm answers it", () => {
    const withData = startersFor({ nlquery: true });
    expect(withData).toHaveLength(2);
    expect(withData[0]).toMatchObject({ label: "What's going on right now?", action: "now" });
    expect(withData[1]).toMatchObject({ label: "Which BGP sessions are down right now?", action: "send" });
  });

  it("fall back to the top incident when the caller has no data questions", () => {
    const without = startersFor({ nlquery: false });
    expect(without).toHaveLength(2);
    expect(without[1]).toMatchObject({ label: "Explain the top incident", action: "topIncident" });
    expect(without.map((s) => s.label)).not.toContain("Which BGP sessions are down right now?");
  });

  it("use icons that exist", () => {
    for (const s of [...startersFor({ nlquery: true }), ...startersFor({ nlquery: false })]) expect(hasIcon(s.icon)).toBe(true);
  });
});

describe("the catalogue", () => {
  it("groups the question types the owner named", () => {
    expect(QUESTION_CATALOGUE.map((g) => g.title)).toEqual([
      "Problems & cases",
      "Devices & interfaces",
      "Routing (BGP, OSPF)",
      "Traffic & flows",
      "Changes & config",
      "Correlix setup & integrations",
    ]);
  });

  it("has 2–5 examples per group, unique, each a real icon", () => {
    const seen = new Set<string>();
    for (const g of QUESTION_CATALOGUE) {
      expect(g.questions.length, g.id).toBeGreaterThanOrEqual(2);
      expect(g.questions.length, g.id).toBeLessThanOrEqual(5);
      expect(hasIcon(g.icon), g.icon).toBe(true);
      for (const q of g.questions) {
        expect(seen.has(q.text), q.text).toBe(false);
        seen.add(q.text);
      }
    }
  });

  it("hides every data-arm question from a caller without ai.nlquery", () => {
    const without = catalogueFor({ nlquery: false });
    const texts = without.flatMap((g) => g.questions.map((q) => q.text));
    expect(texts).not.toContain("Which BGP sessions are down right now?");
    expect(texts).not.toContain("What changed in the last hour?");
    expect(without.every((g) => g.questions.every((q) => !q.needsData))).toBe(true);
    // Groups that still have something to offer are kept.
    expect(without.map((g) => g.id)).toEqual(expect.arrayContaining(["problems", "routing", "changes", "platform"]));
  });

  it("lists everything for a caller with ai.nlquery", () => {
    const n = QUESTION_CATALOGUE.reduce((a, g) => a + g.questions.length, 0);
    expect(catalogueFor({ nlquery: true }).reduce((a, g) => a + g.questions.length, 0)).toBe(n);
  });

  it("contains the two starters, so the catalogue is the superset", () => {
    const all = QUESTION_CATALOGUE.flatMap((g) => g.questions.map((q) => q.text));
    for (const s of startersFor({ nlquery: true })) expect(all).toContain(s.label);
  });
});

describe("placeholders", () => {
  it("are recognised and located", () => {
    expect(isTemplate("Why is BGP down on <device>?")).toBe(true);
    expect(isTemplate("Show BGP flaps in the last 24 hours.")).toBe(false);
    expect(placeholderRange("Why is BGP down on <device>?")).toEqual([19, 27]);
    expect(placeholderRange("no slot")).toBeNull();
  });
});
