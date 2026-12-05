// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import {
  ageOf, attentionCopy, attentionSub, coverageUnit, coverageWords, deliveredWords, fixHref, fixLine,
  missingWords, severityKind, sevLabel, sourceWords,
} from "./overviewModel";
import type { SecOverviewFix } from "../../services/api";

const fix = (over: Partial<SecOverviewFix>): SecOverviewFix => ({
  kind: "advisory", title: "t", severity: "critical", kev: false, exposed: true, devices: 1, fix_kind: "vendor", rank: 0, ...over,
});

describe("overview model", () => {
  it("names every unreadable source state, defaulting to 'could not be read'", () => {
    expect(sourceWords("off")).toBe("Not enabled");
    expect(sourceWords("denied")).toBe("No access");
    expect(sourceWords("unlicensed")).toBe("Not in your licence");
    expect(sourceWords("unavailable")).toBe("Could not be read");
    expect(sourceWords(undefined)).toBe("Could not be read");
  });

  it("an attention item's sub-line never invents a number", () => {
    expect(attentionSub({ key: "x", state: "coming", coming_with: "certificate monitoring" })).toBe("Coming with certificate monitoring");
    expect(attentionSub({ key: "x", state: "unavailable", source: "off" })).toBe("Not enabled");
    expect(attentionSub({ key: "x", state: "ok", count: 3, devices: 1 })).toBe("1 device");
    expect(attentionSub({ key: "x", state: "ok", count: 3 })).toBe("");
    expect(attentionCopy("unknown_key").label).toBe("unknown key");
  });

  it("maps severities and delivery codes to words", () => {
    expect(severityKind("CRITICAL")).toBe("critical");
    expect(severityKind("high")).toBe("critical");
    expect(severityKind("medium")).toBe("warning");
    expect(severityKind("info")).toBe("info");
    expect(severityKind("")).toBe("neutral");
    expect(sevLabel("HIGH")).toBe("High");
    expect(sevLabel("")).toBe("Unknown");
    expect(deliveredWords("digested")).toBe("Sent in the daily digest");
    expect(deliveredWords("bogus")).toBe("—");
  });

  it("writes the fix line by kind and links each kind to its page", () => {
    expect(fixLine(fix({ fix_kind: "upgrade", fix: "17.9.5" }))).toBe("Upgrade: 17.9.5");
    expect(fixLine(fix({ fix_kind: "workaround", fix: "acl" }))).toBe("Workaround: acl");
    expect(fixLine(fix({ fix_kind: "configure", fix: "no ip http server", kind: "hardening" }))).toBe("Configure: no ip http server");
    expect(fixLine(fix({ fix_kind: "review", kind: "drift" }))).toMatch(/Compare with golden/);
    expect(fixLine(fix({ fix_kind: "review", kind: "hardening" }))).toBe("Open the control for its fix");
    expect(fixLine(fix({ fix_kind: "vendor" }))).toBe("See the vendor advisory");
    expect(fixHref(fix({ kind: "drift" }))).toBe("#/infrastructure/config-drift");
    expect(fixHref(fix({ kind: "hardening" }))).toBe("#/security/compliance/exposures");
    expect(missingWords(["advisory", "drift"])).toBe("advisories, configuration drift");
  });

  it("an unknown coverage row has no count; a counted one has its unit", () => {
    expect(coverageWords({ key: "advisory_coverage_unknown", source: "denied" })).toEqual({ count: "—", reason: "Advisory coverage: no access" });
    expect(coverageWords({ key: "no_backup_login" }).count).toBe("—");
    expect(coverageUnit({ key: "advisory_sources_unreachable", sources: 2 })).toBe("sources");
    expect(coverageUnit({ key: "no_config_backup", devices: 1 })).toBe("device");
    expect(coverageUnit({ key: "backup_login_unknown" })).toBe("");
  });

  it("ages an instant without claiming freshness it does not have", () => {
    const now = Date.parse("2026-12-03T12:00:00Z");
    expect(ageOf(null, now)).toBe("never");
    expect(ageOf("garbage", now)).toBe("unknown");
    expect(ageOf("2026-12-03T11:59:30Z", now)).toBe("just now");
    expect(ageOf("2026-12-03T11:00:00Z", now)).toBe("60 min ago");
    expect(ageOf("2026-12-03T09:00:00Z", now)).toBe("3 h ago");
    expect(ageOf("2026-11-28T12:00:00Z", now)).toBe("5 days ago");
  });
});
