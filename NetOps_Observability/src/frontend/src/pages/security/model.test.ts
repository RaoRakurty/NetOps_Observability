// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// model.test.ts — the Security section's data adapters. These are the numbers
// an operator makes a remediation decision on, so every honesty rule the design
// of record demands is pinned here rather than trusted to a component.

import { describe, it, expect } from "vitest";
import {
  appendPage, benchmarkChipsByControl, controlVerdict, coverageOf, EMPTY_PAGE,
  evidenceClassLabel, facetTotal, frameworkCard, frameworkCards, frameworkRows,
  frameworksPutPayload,
  groupByNative, historyQuery, mapFacetRows, rulesPutPayload,
  seamCards, severityFacetRows, severityRank, statusFacetRows,
  subjectLine, topExposures, trendPoints, unassessedReason, unassessedReasonText,
  unassessedReasons, verdictOf, verdictTone, NO_REASON_RECORDED,
  findingTitle, isNoRulesForPlatform, NOT_CHECKED_NO_RULES,
} from "./model";
import { secFindingParams } from "../../services/api";
import {
  COMPLIANCE, FACETS, FINDINGS, FRAMEWORK_CATALOG, PAGE_1, PAGE_2, POSTURE,
  POSTURE_UNASSESSED, RULES, RULES_WIRE, SEAMS, TREND,
  UNASSESSED_FINDINGS, finding,
} from "./fixtures";

describe("verdict mapping (OCSF status_id)", () => {
  it("maps 1/2/3 to pass/warn/fail", () => {
    expect(verdictOf({ status_id: 1 })).toBe("pass");
    expect(verdictOf({ status_id: 2 })).toBe("warn");
    expect(verdictOf({ status_id: 3 })).toBe("fail");
  });

  it("NotApplicable (4) and Error (5) are UNASSESSED, never a pass", () => {
    expect(verdictOf({ status_id: 4 })).toBe("unassessed");
    expect(verdictOf({ status_id: 5 })).toBe("unassessed");
    // and they must not be able to paint a screen green
    expect(verdictTone(verdictOf({ status_id: 4 }))).toBe("");
    expect(verdictTone(verdictOf({ status_id: 5 }))).toBe("");
    expect(verdictTone("pass")).toBe("good");
  });

  it("an unknown status id degrades to unassessed rather than guessing", () => {
    expect(verdictOf({ status_id: 99 })).toBe("unassessed");
  });
});

describe("coverage honesty", () => {
  it("states assessed / total / unassessed and never calls the gap clear", () => {
    const c = coverageOf(POSTURE);
    expect(c).toMatchObject({ assessed: 1900, total: 2547, unassessed: 647, pct: 75, hasGap: true, nothingAssessed: false });
    expect(c.label).toContain("647 unassessed");
    expect(c.label).toContain("unknown, not clear");
  });

  it("a wholly unassessed estate says so explicitly", () => {
    const c = coverageOf(POSTURE_UNASSESSED);
    expect(c.nothingAssessed).toBe(true);
    expect(c.pct).toBe(0);
    expect(c.label).toContain("posture is unknown, not clear");
  });

  it("derives the gap when the payload omits `unassessed`", () => {
    const c = coverageOf({ ...POSTURE, coverage: { assessed_assets: 10, total_assets: 40, unassessed: undefined as unknown as number } });
    expect(c.unassessed).toBe(30);
    expect(c.hasGap).toBe(true);
  });

  it("an empty estate has no percentage at all (no divide-by-zero 0%)", () => {
    const c = coverageOf({ ...POSTURE, coverage: { assessed_assets: 0, total_assets: 0, unassessed: 0 } });
    expect(c.pct).toBeNull();
    expect(c.label).toContain("No assets in scope");
  });
});

describe("facet rendering counts", () => {
  it("expands the severity facet's short keys in ramp order", () => {
    const rows = severityFacetRows(FACETS, "high");
    expect(rows.map((r) => r.key)).toEqual(["critical", "high", "medium", "low", "info"]);
    expect(rows.map((r) => r.count)).toEqual([2, 2, 1, 0, 0]);
    expect(rows.find((r) => r.key === "high")?.selected).toBe(true);
  });

  it("orders the verdict facet worst-first", () => {
    expect(statusFacetRows(FACETS).map((r) => [r.key, r.count])).toEqual([["fail", 4], ["warn", 1], ["pass", 1]]);
  });

  it("sorts free-keyed facets by count then key, and labels them when asked", () => {
    expect(mapFacetRows(FACETS.framework).map((r) => r.key)).toEqual(["CIS", "NIST-CSF", "PCI-DSS"]);
    expect(mapFacetRows(FACETS.evidence_class, undefined, evidenceClassLabel).map((r) => r.label))
      .toEqual(["Hardening & posture", "Seam exposure"]);
  });

  it("totals a facet map for the 'n of m' copy, and treats a missing map as 0", () => {
    expect(facetTotal(FACETS.severity)).toBe(5);
    expect(facetTotal(undefined)).toBe(0);
  });

  it("a null facet payload yields all-zero rows rather than a crash", () => {
    expect(severityFacetRows(null).every((r) => r.count === 0)).toBe(true);
    expect(mapFacetRows(null)).toEqual([]);
  });
});

describe("current-vs-history toggle", () => {
  it("sends current=true / current=false EXPLICITLY in both directions", () => {
    expect(historyQuery("current")).toEqual({ current: true });
    expect(historyQuery("history")).toEqual({ current: false });
    expect(secFindingParams(historyQuery("current", { severity: "high" }))).toBe("severity=high&current=true");
    expect(secFindingParams(historyQuery("history"))).toBe("current=false");
  });

  it("drops unset filters instead of sending them blank", () => {
    expect(secFindingParams({ q: "", severity: undefined, limit: 50 })).toBe("limit=50");
  });

  it("URL-encodes every filter value (no injection surface)", () => {
    expect(secFindingParams({ q: "a b&c=d" })).toBe("q=a+b%26c%3Dd");
  });

  it("history groups every verdict of one native_id newest-first", () => {
    const groups = groupByNative(FINDINGS);
    const nat1 = groups.find((g) => g.native_id === "nat-1");
    expect(nat1?.versions.map((v) => v.id)).toEqual(["doc-1", "doc-6"]);
    expect(groups.length).toBe(5); // 6 findings, two of them share nat-1
  });
});

describe("cursor pagination", () => {
  it("first page replaces, later pages append, and the cursor is carried", () => {
    const p1 = appendPage(EMPTY_PAGE, PAGE_1, false);
    expect(p1.items.map((f) => f.id)).toEqual(["doc-1", "doc-2", "doc-3"]);
    expect(p1).toMatchObject({ cursor: "cur-2", hasMore: true, total: 6 });

    const p2 = appendPage(p1, PAGE_2, true);
    expect(p2.items.map((f) => f.id)).toEqual(["doc-1", "doc-2", "doc-3", "doc-4", "doc-5", "doc-6"]);
    expect(p2).toMatchObject({ cursor: null, hasMore: false });
  });

  it("a filter change REPLACES — a narrowed filter never leaves wider rows on screen", () => {
    const p1 = appendPage(EMPTY_PAGE, PAGE_1, false);
    const narrowed = appendPage(p1, { items: [FINDINGS[0]], next_cursor: null, total: 1 }, false);
    expect(narrowed.items.map((f) => f.id)).toEqual(["doc-1"]);
    expect(narrowed.total).toBe(1);
  });

  it("an overlapping resumed cursor never double-counts a doc id", () => {
    const p1 = appendPage(EMPTY_PAGE, PAGE_1, false);
    const overlap = appendPage(p1, PAGE_1, true);
    expect(overlap.items).toHaveLength(3);
  });

  it("a null page yields an empty, honest state (no stale rows, no fake total)", () => {
    expect(appendPage(EMPTY_PAGE, null, false)).toEqual(EMPTY_PAGE);
  });
});

describe("seam map", () => {
  const cards = seamCards(FACETS, SEAMS);

  it("scores the seams the facets cover and orders them worst-first", () => {
    expect(cards.map((c) => c.seam)).toEqual(["ISP", "internet", "SaaS"]);
    expect(cards[0]).toMatchObject({ count: 2, assessed: true, owner: "isp" });
  });

  it("a seam the findings store never scored is UNASSESSED (null), never 0", () => {
    const saas = cards.find((c) => c.seam === "SaaS")!;
    expect(saas.assessed).toBe(false);
    expect(saas.count).toBeNull();
  });

  it("a scored seam with no findings is a real 0 (assessed AND clean)", () => {
    const c = seamCards({ ...FACETS, seam: { ...FACETS.seam, SaaS: 0 } }, SEAMS);
    expect(c.find((x) => x.seam === "SaaS")).toMatchObject({ assessed: true, count: 0 });
  });

  it("a seam in the facets but absent from the inventory still renders", () => {
    const c = seamCards({ ...FACETS, seam: { mgmt: 4 } }, []);
    expect(c).toEqual([{ seam: "mgmt", label: "mgmt", count: 4, owner: "", assessed: true }]);
  });
});

describe("rules PUT payload", () => {
  it("sends {rule_id, enabled} for CHANGED rules only, id-ordered", () => {
    const payload = rulesPutPayload(RULES, { "netrule.snmp_v3": true, "netrule.telnet_vty": true });
    expect(payload).toEqual([{ rule_id: "netrule.snmp_v3", enabled: true }]);
  });

  it("carries no server-owned field (family / fidelity / mitre / seam_aware)", () => {
    const payload = rulesPutPayload(RULES, { "netrule.telnet_vty": false });
    expect(Object.keys(payload[0]).sort()).toEqual(["enabled", "rule_id"]);
  });

  it("ignores an unknown rule id — a client cannot create a rule by toggling one", () => {
    expect(rulesPutPayload(RULES, { "netrule.does-not-exist": true })).toEqual([]);
  });

  it("no change ⇒ empty payload, so the caller can skip the request entirely", () => {
    expect(rulesPutPayload(RULES, { "netrule.telnet_vty": true })).toEqual([]);
  });

  it("orders multiple changes deterministically", () => {
    const p = rulesPutPayload(RULES, { "netrule.logging_host": false, "netrule.snmp_v3": true });
    expect(p.map((x) => x.rule_id)).toEqual(["netrule.logging_host", "netrule.snmp_v3"]);
  });
});

describe("trend + top exposures", () => {
  it("orders buckets oldest-first and totals each one", () => {
    const pts = trendPoints(TREND);
    expect(pts.map((p) => p.t)).toEqual(["2026-08-30", "2026-08-31", "2026-09-01"]);
    expect(pts[0].total).toBe(37);
  });

  it("drops malformed buckets instead of charting them as zero", () => {
    expect(trendPoints({ buckets: [{ t: "", fail: 1, warn: 0, pass: 0 }] })).toEqual([]);
    expect(trendPoints(null)).toEqual([]);
  });

  it("ranks the worst open findings first and excludes passes and unassessed", () => {
    const top = topExposures(FINDINGS, 10);
    expect(top.map((f) => f.id)).toEqual(["doc-1", "doc-5", "doc-2", "doc-3"]);
    expect(top.some((f) => f.status_id === 1 || f.status_id === 4)).toBe(false);
  });

  it("ranks severity before recency", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("high"));
    expect(severityRank(undefined)).toBe(0);
  });
});

describe("tracker 310 — a platform with no rules is NOT CHECKED", () => {
  const noRules = finding({
    id: "nr-1", native_id: "nr-1", status: "Unknown", status_id: 0, severity: "info",
    evidence_class: "posture", category_name: "coverage", control: "no-rules-for-platform",
    raw_rule_id: "no-rules-for-platform", control_title: "Not checked: no rules for this platform",
    status_detail: undefined, remediation: "", seam: undefined, evidence_ref: undefined,
  });

  it("is recognised by its rule id, and is never a pass", () => {
    expect(isNoRulesForPlatform(noRules)).toBe(true);
    expect(isNoRulesForPlatform(finding())).toBe(false);
    expect(verdictOf(noRules)).toBe("unassessed");
    expect(verdictTone(verdictOf(noRules))).toBe("");
  });

  it("reads as 'Not checked: no rules for this platform' whatever title it carries", () => {
    expect(findingTitle(noRules)).toBe(NOT_CHECKED_NO_RULES);
    expect(findingTitle({ ...noRules, control_title: "anything else" })).toBe(NOT_CHECKED_NO_RULES);
    expect(findingTitle(finding())).toBe("Telnet on VTY — ISP seam");
  });

  it("gives its own reason when the producer stated none — never 'no reason recorded'", () => {
    expect(unassessedReason(noRules)).toBe(NOT_CHECKED_NO_RULES);
    expect(unassessedReasons([noRules])).toEqual([{ reason: NOT_CHECKED_NO_RULES, count: 1, recorded: true }]);
  });
});

describe("labels", () => {
  it("names each evidence lane in operator words", () => {
    expect(evidenceClassLabel("posture")).toBe("Hardening & posture");
    expect(evidenceClassLabel("exposure")).toBe("Seam exposure");
    expect(evidenceClassLabel("threat")).toBe("Retired lane (no longer produced)");
    expect(evidenceClassLabel("")).toBe("Unclassified");
  });

  it("still names a finding the removed threat lane stored, under either spelling", () => {
    expect(evidenceClassLabel("signal")).toBe(evidenceClassLabel("threat"));
  });

  it("names a finding's subject, falling back through hostname and uid", () => {
    expect(subjectLine(FINDINGS[0])).toBe("core-01 · Cisco IOS-XE 17.9");
    expect(subjectLine(finding({ resource: { hostname: "h1" } }))).toBe("h1");
    expect(subjectLine(finding({ resource: {} }))).toBe("unknown asset");
  });
});

describe("/api/security/rules contract pin", () => {
  // RULES_WIRE is typed SecRule[] at compile time; this asserts the same at
  // RUNTIME, so a served body that drifts from the TS type is caught by a test
  // rather than by an operator looking at a blank page.
  it("the wire fixture matches the SecRule shape exactly", () => {
    expect(RULES_WIRE.length).toBeGreaterThan(0);
    for (const r of RULES_WIRE) {
      expect(typeof r.rule_id).toBe("string");
      expect(typeof r.family).toBe("string");
      expect(typeof r.enabled).toBe("boolean");
      expect(typeof r.fidelity).toBe("string");
      expect(typeof r.seam_aware).toBe("boolean");
      const keys = Object.keys(r).sort();
      const allowed = ["enabled", "family", "fidelity", "rule_id", "seam_aware"];
      expect(keys.every((k) => allowed.includes(k))).toBe(true);
    }
    // The threat family was removed (owner 2026-12-02, security PR0).
    expect(RULES_WIRE.some((r) => r.family === "threat")).toBe(false);
  });
});

// ── the WHY behind an unassessed verdict ────────────────────────────────────
//
// On the lab stack (2026-09-03) every hardening verdict came back Unknown with
// no reason on the document at all, so the UI could only render a grey chip.
// These pin the adapter side of the fix: the reason is surfaced when present,
// named as MISSING when absent, and never invented.

describe("unassessedReason", () => {
  it("returns the provider's reason for an unassessed verdict", () => {
    expect(unassessedReason({ status_id: 0, status_detail: "running-config unavailable" }))
      .toBe("running-config unavailable");
    expect(unassessedReason({ status_id: 4, status_detail: "no telnet server in its model" }))
      .toBe("no telnet server in its model");
    expect(unassessedReason({ status_id: 5, status_detail: "provider errored" })).toBe("provider errored");
  });

  it("is null for an ASSESSED verdict — status_detail there is narrative, not a reason", () => {
    for (const id of [1, 2, 3]) {
      expect(unassessedReason({ status_id: id, status_detail: "telnet enabled, no ACL, device at the ISP seam" })).toBeNull();
    }
  });

  it("is null — never an empty string — when the provider stated nothing", () => {
    expect(unassessedReason({ status_id: 0 })).toBeNull();
    expect(unassessedReason({ status_id: 0, status_detail: "   " })).toBeNull();
  });

  it("names a missing reason as missing rather than rendering blank", () => {
    expect(unassessedReasonText({ status_id: 0 })).toBe(NO_REASON_RECORDED);
    expect(unassessedReasonText({ status_id: 0, status_detail: "platform unresolved" }))
      .toBe("platform unresolved");
  });
});

describe("unassessedReasons", () => {
  it("groups the unassessed findings by reason, commonest first", () => {
    const rows = unassessedReasons(UNASSESSED_FINDINGS);
    expect(rows[0]).toMatchObject({
      reason: "running-config unavailable — control not assessed (fail-closed)",
      count: 2, recorded: true,
    });
    const byReason = Object.fromEntries(rows.map((r) => [r.reason, r.count]));
    expect(byReason["SR Linux has no telnet server in its model — SSHv2 only"]).toBe(1);
    expect(Object.keys(byReason).some((r) => r.startsWith("unassessed: platform unresolved"))).toBe(true);
    // The reasonless finding is its OWN row, explicitly labelled.
    const none = rows.find((r) => !r.recorded);
    expect(none).toMatchObject({ reason: NO_REASON_RECORDED, count: 1 });
  });

  it("counts NO assessed finding, whatever its status_detail says", () => {
    // FINDINGS carries Pass/Warning/Fail rows with narrative status_detail.
    const assessed = FINDINGS.filter((f) => [1, 2, 3].includes(f.status_id));
    expect(unassessedReasons(assessed)).toEqual([]);
  });

  it("is stable: equal counts sort alphabetically, and an empty input is empty", () => {
    const rows = unassessedReasons([
      finding({ status_id: 0, status_detail: "zeta reason" }),
      finding({ status_id: 0, status_detail: "alpha reason" }),
    ]);
    expect(rows.map((r) => r.reason)).toEqual(["alpha reason", "zeta reason"]);
    expect(unassessedReasons([])).toEqual([]);
  });
});

// ── per-tenant framework selection ──────────────────────────────────────────
//
// Owner direction, 2026-09-03: compliance is analyzed per customer requirement.
// These adapters are where "which frameworks does this tenant run" and "what may
// this page legitimately claim about each" are decided.

describe("framework catalog", () => {
  it("names the origin in the operator's words, never the wire value", () => {
    const rows = frameworkRows(FRAMEWORK_CATALOG);
    expect(rows.find((r) => r.id === "nist-800-53-r5")!.origin).toBe("Base catalog");
    expect(rows.find((r) => r.id === "hipaa-security-rule")!.origin).toBe("Projected from NIST 800-53");
    for (const r of rows) expect(r.version).not.toBe("");
  });

  it("survives a malformed payload rather than crashing the page", () => {
    expect(frameworkRows(null)).toEqual([]);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const junk = { frameworks: [null, { id: "" }, { id: "ok" }] } as any;
    expect(frameworkRows(junk).map((r) => r.id)).toEqual(["ok"]);
  });

  it("sends only the frameworks that CHANGED, enablement only, id-ordered", () => {
    const rows = frameworkRows(FRAMEWORK_CATALOG);
    expect(frameworksPutPayload(rows, {})).toEqual([]);
    // Re-asserting a value that is already set is not a change.
    expect(frameworksPutPayload(rows, { "cis-controls-v8": true })).toEqual([]);
    expect(frameworksPutPayload(rows, {
      "pci-dss-v4": true, "hipaa-security-rule": true, "cis-controls-v8": false,
      "not-a-framework": true,
    })).toEqual([
      { framework_id: "cis-controls-v8", enabled: false },
      { framework_id: "hipaa-security-rule", enabled: true },
      { framework_id: "pci-dss-v4", enabled: true },
    ]);
  });
});

describe("framework cards — counts, never a score (2026-12-03)", () => {
  it("states the base framework as passing / failing / not-checked COUNTS", () => {
    const [base] = frameworkCards(COMPLIANCE);
    expect(base).toMatchObject({ passed: 1, failed: 1, scored: 2 });
    expect(base.unassessed).toBeGreaterThanOrEqual(0);
    expect(base.tone).toBe("bad");       // something is failing
    expect(base.coveragePct).toBe(50);   // 2 of 4 controls evidenceable
    expect(base).not.toHaveProperty("pct");
  });

  it("is never toned as a clean bill, however many controls pass", () => {
    const card = frameworkCard({
      framework: "X", version: "1", controls_in_scope: 2, controls_with_check: 2,
      coverage_percent: 100, assessed: 2, passed: 2, warned: 0, failed: 0, unassessed: 0,
      verdict_id: 1, verdict: "Pass", score_percent: 100, controls: [], caption: "c",
    });
    expect(card.tone).toBe("");
  });

  it("a framework with nothing assessed reports scored 0 and a sentence", () => {
    const cis = frameworkCards(COMPLIANCE)[1];
    expect(cis.scored).toBe(0);
    // The SERVER's own note wins when it sends one (this fixture mirrors it).
    expect(cis.emptyNote).toMatch(/absence of assessment/i);
  });

  it("never reads the server's score_percent — the counts are the whole story", () => {
    // Nothing assessed but a stray 100 on the wire: the adapter trusts the
    // COUNTS, not the number, so a transport quirk cannot paint the page green.
    const card = frameworkCard({
      framework: "X", version: "1", controls_in_scope: 2, controls_with_check: 0,
      coverage_percent: 0, assessed: 0, passed: 0, warned: 0, failed: 0, unassessed: 2,
      verdict_id: 0, verdict: "Unknown", score_percent: 100, controls: [], caption: "c",
    });
    expect(card.scored).toBe(0);
    expect(card.tone).toBe("");
    // With no server note the FALLBACK is used, and the 2026-09-06 word sweep
    // cut it to the fact: the reasoning is now
    // ai/skills/explain/compliance.unassessed-control.md, behind the `(i)`.
    expect(card.emptyNote).toMatch(/nothing assessed/i);
  });

  it("states no coverage percentage when the framework has no control in scope", () => {
    const card = frameworkCard({
      framework: "X", version: "1", controls_in_scope: 0, controls_with_check: 0,
      coverage_percent: 0, assessed: 0, passed: 0, warned: 0, failed: 0, unassessed: 0,
      verdict_id: 0, verdict: "Unknown", score_percent: null, controls: [], caption: "c",
    });
    expect(card.coveragePct).toBeNull();
  });

  it("a NotApplicable or Error control row is UNASSESSED, never a pass", () => {
    expect(controlVerdict(4)).toBe("unassessed");
    expect(controlVerdict(5)).toBe("unassessed");
    expect(controlVerdict(0)).toBe("unassessed");
    expect(controlVerdict(1)).toBe("pass");
  });
});

describe("benchmark citations", () => {
  it("groups a citation under every control the citing rule evidences", () => {
    const chips = benchmarkChipsByControl(FRAMEWORK_CATALOG.benchmark_citations);
    expect(chips["AC-17"]).toEqual([
      "CIS Cisco IOS XE 17.x Benchmark v2.2.1 §1.2 Access Rules",
    ]);
    expect(chips["SC-8"]).toHaveLength(1);
    expect(chips["CM-7"]).toBeUndefined();
  });

  it("drops a citation with no label or no control rather than inventing one", () => {
    expect(benchmarkChipsByControl([
      { rule_id: "r", benchmark_id: "b", section: "1.1", title: "t", label: "   ", controls: ["AC-2"] },
      { rule_id: "r2", benchmark_id: "b", section: "1.2", title: "t", label: "real" },
    ])).toEqual({});
    expect(benchmarkChipsByControl(null)).toEqual({});
  });

  it("does not repeat the same citation on one control", () => {
    const chip = { rule_id: "r", benchmark_id: "b", section: "1.1", title: "t", label: "same", controls: ["AC-2"] };
    expect(benchmarkChipsByControl([chip, { ...chip, rule_id: "r2" }])["AC-2"]).toEqual(["same"]);
  });
});
