// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// licence.model.test.ts — the rules of the Licence page, tested as rules.
//
// The model is where every claim the page makes is decided, so the three things
// a licence screen can get dishonestly wrong are pinned here rather than in the
// rendered output:
//
//   1. A ceiling nobody counted must never become a 0, an empty bar, or a
//      reassuring "0 of 25".
//   2. An unlimited ceiling has no percentage — a bar drawn against "no limit"
//      is a number we invented.
//   3. A refusal is repeated WORD FOR WORD. The operator is holding a file we
//      will not accept; the exact reason is the whole value of the message.

import { describe, it, expect } from "vitest";
import type { LicenceCeiling, LicenceFeature, LicenceOverage, LicenceState, LicenceView } from "../services/api";
import {
  DEFAULT_USAGE_PERIOD,
  EXPIRY_SOON_DAYS,
  MAX_DOCUMENT_BYTES,
  NOT_MEASURED_FALLBACK,
  UNLIMITED,
  USAGE_PERIODS,
  bandTone,
  checkDocument,
  confirmMatches,
  expiryText,
  fmtLimit,
  fmtMeter,
  headline,
  includedRows,
  installedText,
  keyFileBody,
  keyFileName,
  keyRoleLabel,
  licenceStatus,
  limitPhrase,
  measured,
  meterMeasured,
  notMeasuredText,
  overageSummary,
  periodFor,
  previewDocument,
  raisedBy,
  refusalReason,
  snapshotAge,
  sortedCeilings,
  tierLabel,
  usageBand,
  usageBar,
  usageRows,
  verifyCommand,
} from "./licence.model";

// ── fixtures (the wire shapes from internal/licence/api.go) ─────────────────

function ceiling(over: Partial<LicenceCeiling> = {}): LicenceCeiling {
  return {
    name: "devices", label: "devices", limit: 25, current: 12,
    enforced: true, over: false, ...over,
  };
}

function state(over: Partial<LicenceState> = {}): LicenceState {
  return {
    source: "community",
    tier: "community",
    ceilings: {
      devices: 25, tenants: 1, orgs: 1, retention_days: 7,
      watched_prefixes: 5, skills: 0, provider_tokens_per_day: 0,
    },
    phase: "valid",
    in_grace: false,
    degraded: false,
    ...over,
  };
}

// ── measured-or-not ─────────────────────────────────────────────────────────

describe("measured — the only door a nullable count comes through", () => {
  it("treats a real zero as a measurement, because it is one", () => {
    const m = measured(0, "unused reason");
    expect(m).toEqual({ measured: true, value: 0 });
  });

  it("treats null and undefined as absent, and carries the reason", () => {
    expect(measured(null, "the platform does not count tenants here"))
      .toEqual({ measured: false, reason: "the platform does not count tenants here" });
    expect(measured(undefined, "")).toEqual({ measured: false, reason: NOT_MEASURED_FALLBACK });
  });

  it("renders absence as a sentence naming the reason", () => {
    expect(notMeasuredText("nobody counts skills yet")).toBe("Not measured: nobody counts skills yet");
  });
});

// ── ceilings ────────────────────────────────────────────────────────────────

describe("limits", () => {
  it("prints the sentinel as a word, never as -1", () => {
    expect(fmtLimit(UNLIMITED)).toBe("unlimited");
    expect(fmtLimit(0)).toBe("0");
    expect(fmtLimit(250)).toBe("250");
  });
});

describe("usageBar — a fill only where a percentage is a real number", () => {
  it("counted against a finite limit gives a percentage and both numbers", () => {
    expect(usageBar(ceiling({ current: 12, limit: 25 }))).toEqual({
      kind: "measured", percent: 48, current: 12, limit: 25, over: false, text: "12 of 25",
    });
  });

  it("an unlimited ceiling has NO percentage — the count is shown instead", () => {
    const bar = usageBar(ceiling({ current: 900, limit: UNLIMITED }));
    expect(bar.kind).toBe("unlimited");
    expect(bar).not.toHaveProperty("percent");
    expect(bar.kind === "unlimited" && bar.text).toBe("900 in use · no limit");
  });

  it("an uncounted ceiling has no bar, no number, and says why", () => {
    const bar = usageBar(ceiling({ current: null, current_reason: "the platform does not count organizations" }));
    expect(bar).toEqual({ kind: "unmeasured", reason: "the platform does not count organizations" });
    expect(JSON.stringify(bar)).not.toContain("percent");
  });

  it("an uncounted ceiling with no reason still refuses to show a zero", () => {
    const bar = usageBar(ceiling({ current: null, current_reason: undefined }));
    expect(bar).toEqual({ kind: "unmeasured", reason: NOT_MEASURED_FALLBACK });
  });

  it("over the ceiling keeps the TRUE numbers and clamps only the fill", () => {
    const bar = usageBar(ceiling({ current: 30, limit: 25, over: true }));
    expect(bar).toEqual({ kind: "measured", percent: 100, current: 30, limit: 25, over: true, text: "30 of 25" });
  });

  it("a limit of zero is not divided by: anything in use is wholly over", () => {
    expect(usageBar(ceiling({ name: "skills", current: 3, limit: 0, over: true })))
      .toMatchObject({ percent: 100, text: "3 of 0" });
    expect(usageBar(ceiling({ name: "skills", current: 0, limit: 0 })))
      .toMatchObject({ percent: 0, text: "0 of 0" });
  });
});



// ── tiers and features ──────────────────────────────────────────────────────

describe("tierLabel", () => {
  it("labels the closed vocabulary", () => {
    expect(tierLabel("community")).toBe("Community");
    expect(tierLabel("team")).toBe("Team");
    expect(tierLabel("enterprise")).toBe("Enterprise");
  });

  it("shows an unknown tier's own name rather than a blank", () => {
    expect(tierLabel("platinum")).toBe("platinum");
    expect(tierLabel(null)).toBe("");
  });
});


// ── the headline ────────────────────────────────────────────────────────────


// ── expiry ──────────────────────────────────────────────────────────────────


// ── overages ────────────────────────────────────────────────────────────────

describe("overageSummary — listed, never pruned", () => {
  const over = (o: Partial<LicenceOverage> = {}): LicenceOverage => ({
    ceiling: "devices", label: "devices", current: 30, limit: 25, over: 5,
    message: "5 of 30 devices are over the Community ceiling of 25", ...o,
  });

  it("says nothing when nothing is over", () => {
    expect(overageSummary([])).toBeNull();
  });

  it("leads with the fact that nothing was deleted", () => {
    const s = overageSummary([over()]) ?? "";
    expect(s).toContain("5 over the licensed devices");
    expect(s).toContain("nothing has been removed");
  });

  it("totals across ceilings and names each of them", () => {
    const s = overageSummary([over(), over({ ceiling: "watched_prefixes", label: "watched prefixes", over: 3 })]) ?? "";
    expect(s).toContain("8 over the licensed devices, watched prefixes");
  });
});

// ── keys ────────────────────────────────────────────────────────────────────

describe("public keys", () => {
  it("names the downloaded file after the key, with nothing a path could swallow", () => {
    expect(keyFileName("k1")).toBe("correlix-licence-k1.pub");
    expect(keyFileName("../etc/passwd")).toBe("correlix-licence---etc-passwd.pub");
    expect(keyFileName("")).toBe("correlix-licence-key.pub");
  });

  it("the file carries the key AND what it is, so it is still usable next year", () => {
    const body = keyFileBody({ id: "k1", role: "current", note: "lab key", base64: "AAAA" });
    expect(body).toContain("# id: k1");
    expect(body).toContain("# role: current");
    expect(body).toContain("# note: lab key");
    expect(body.trimEnd().endsWith("AAAA")).toBe(true);
  });

  it("says what each role is FOR, not just its name", () => {
    expect(keyRoleLabel("current")).toBe("Signs new licenses");
    expect(keyRoleLabel("previous")).toContain("still verifies");
    expect(keyRoleLabel("")).toBe("Role not stated");
  });
});

// ── installing ──────────────────────────────────────────────────────────────

describe("checkDocument — the only two things a browser may judge", () => {
  it("accepts a document and trims the transport's whitespace", () => {
    expect(checkDocument('  {"licence_id":"x"}  ')).toEqual({ ok: true, document: '{"licence_id":"x"}' });
  });

  it("refuses an empty document without pretending to verify it", () => {
    expect(checkDocument("   ")).toEqual({ ok: false, reason: "Choose a file or paste its text." });
  });

  it("refuses one over the route's bound", () => {
    expect(checkDocument("x".repeat(MAX_DOCUMENT_BYTES))).toMatchObject({ ok: true });
    expect(checkDocument("x".repeat(MAX_DOCUMENT_BYTES + 1))).toEqual({ ok: false, reason: "File is too large. The limit is 64 KB." });
  });

  it("does NOT judge the signature, the tier or the dates — that is the platform's", () => {
    expect(checkDocument("this is not even JSON")).toEqual({ ok: true, document: "this is not even JSON" });
  });
});

describe("refusalReason — the server's words, unchanged", () => {
  it("unwraps the transport envelope and keeps the sentence exactly", () => {
    const e = new Error('400 Bad Request: {"error":"license expired on 2026-01-01 and its 30-day grace period has passed"}');
    expect(refusalReason(e, "fallback"))
      .toBe("license expired on 2026-01-01 and its 30-day grace period has passed");
  });

  it("does not capitalize, punctuate or otherwise tidy the reason", () => {
    const e = new Error('400 Bad Request: {"error":"signature does not verify against key k1"}');
    const out = refusalReason(e, "fallback");
    expect(out).toBe("signature does not verify against key k1");
    expect(out.endsWith(".")).toBe(false);
    expect(out[0]).toBe("s");
  });

  it("accepts a plain-text body as sent", () => {
    expect(refusalReason(new Error("400 Bad Request: no license document in the request"), "fallback"))
      .toBe("no license document in the request");
  });

  it("falls back rather than showing a JSON body the server did not explain", () => {
    expect(refusalReason(new Error('400 Bad Request: {"detail":{"code":7}}'), "fallback")).toBe("fallback");
    expect(refusalReason(new Error("400 Bad Request: "), "fallback")).toBe("fallback");
    expect(refusalReason(null, "fallback")).toBe("fallback");
  });
});

describe("confirmMatches", () => {
  it("is exact and case-sensitive, and an empty expectation matches nothing", () => {
    expect(confirmMatches(" lic-2026-001 ", "lic-2026-001")).toBe(true);
    expect(confirmMatches("LIC-2026-001", "lic-2026-001")).toBe(false);
    expect(confirmMatches("", "")).toBe(false);
  });
});

// ── ordering ────────────────────────────────────────────────────────────────

describe("sortedCeilings", () => {
  it("puts what actually gates first and keeps the server's order inside each half", () => {
    const rows = [
      ceiling({ name: "tenants", enforced: false }),
      ceiling({ name: "devices", enforced: true }),
      ceiling({ name: "orgs", enforced: false }),
      ceiling({ name: "watched_prefixes", enforced: true }),
    ];
    expect(sortedCeilings(rows).map((r) => r.name))
      .toEqual(["devices", "watched_prefixes", "tenants", "orgs"]);
  });

  it("does not mutate the caller's array", () => {
    const rows = [ceiling({ name: "tenants", enforced: false }), ceiling({ name: "devices" })];
    sortedCeilings(rows);
    expect(rows.map((r) => r.name)).toEqual(["tenants", "devices"]);
  });
});

// ── the 80 / 90 / 100 % bands (owner decision, 2026-09-05) ──────────────────

describe("usageBand — five bands, because 100 % and past 100 % are different sentences", () => {
  it("bands a measured, enforced, finite ceiling", () => {
    const at = (current: number, limit = 250) => usageBand(ceiling({ limit, current, over: current > limit }));
    expect(at(100)).toBe("ok");
    expect(at(199)).toBe("ok"); // 79.6 % — exact, not the rounded fill
    expect(at(200)).toBe("approaching"); // exactly 80 %
    expect(at(224)).toBe("approaching"); // 89.6 %
    expect(at(225)).toBe("near"); // exactly 90 %
    expect(at(249)).toBe("near");
    expect(at(250)).toBe("full"); // at the allowance, nothing has happened yet
    expect(at(251)).toBe("over");
  });

  it("has NO band where a percentage would be invented", () => {
    // Nobody counted it.
    expect(usageBand(ceiling({ current: null, current_reason: "not counted" }))).toBe("unrated");
    // No limit to be a percentage of.
    expect(usageBand(ceiling({ limit: UNLIMITED, current: 4000 }))).toBe("unrated");
    // Nothing gates on it, so a warning band would imply a consequence.
    expect(usageBand(ceiling({ enforced: false, current: 24 }))).toBe("unrated");
  });

  it("maps the bands onto the platform's own severity tones", () => {
    expect(bandTone("ok")).toBe("good");
    expect(bandTone("approaching")).toBe("warn");
    expect(bandTone("near")).toBe("near");
    expect(bandTone("full")).toBe("bad");
    expect(bandTone("over")).toBe("bad");
    expect(bandTone("unrated")).toBe("muted");
  });
});


// ── the state chip ──────────────────────────────────────────────────────────


// ── overage wording ─────────────────────────────────────────────────────────

describe("overageSummary — a soft overage is a billing fact, not a fault", () => {
  const over = (o: Partial<LicenceOverage>): LicenceOverage => ({
    ceiling: "devices", label: "monitored devices", current: 262, limit: 250, over: 12,
    message: "…", ...o,
  });

  it("says the paid case is recorded, and never that anything was blocked", () => {
    const t = overageSummary([over({ soft: true })]) ?? "";
    expect(t).toContain("12 above the licensed monitored devices");
    expect(t).toContain("true-up");
    expect(t).toContain("nothing has been blocked, disabled or deleted");
  });

  it("keeps the hard wording where the ceiling really does bite", () => {
    const t = overageSummary([over({ soft: false })]) ?? "";
    expect(t).toContain("12 over the licensed monitored devices");
    expect(t).toContain("nothing has been removed");
    expect(t).not.toContain("true-up");
  });

  it("is null with no overage — an empty banner is a claim of its own", () => {
    expect(overageSummary([])).toBeNull();
  });
});


// ── usage metering (tracker 258) ────────────────────────────────────────────
//
// Rule 1 again, on the second contract, plus the two arithmetic decisions a
// customer will check by hand: which UTC days a period covers, and what a
// missing day in a series means.

describe("usage periods", () => {
  it("covers the named span INCLUSIVE of today, in UTC", () => {
    const now = new Date("2026-09-05T23:30:00Z");
    expect(periodFor("30d", now)).toEqual({ from: "2026-08-07", to: "2026-09-05" });
    expect(periodFor("7d", now)).toEqual({ from: "2026-08-30", to: "2026-09-05" });
    expect(periodFor("90d", now)).toEqual({ from: "2026-06-08", to: "2026-09-05" });
  });

  it("uses UTC days, not local ones", () => {
    // 23:30 UTC and 00:30 UTC the next day are DIFFERENT days, and a local-date
    // implementation would put one of them in the wrong one either side of
    // midnight — which moves a customer's numbers between billing days.
    expect(periodFor("7d", new Date("2026-09-05T23:59:59Z")).to).toBe("2026-09-05");
    expect(periodFor("7d", new Date("2026-09-06T00:00:01Z")).to).toBe("2026-09-06");
  });

  it("falls back to the 30-day span for an unknown id, rather than an empty period", () => {
    expect(periodFor("whenever", new Date("2026-09-05T00:00:00Z"))).toEqual({ from: "2026-08-07", to: "2026-09-05" });
  });

  it("opens on the same period the platform defaults to", () => {
    expect(DEFAULT_USAGE_PERIOD).toBe("30d");
    expect(USAGE_PERIODS.some((p) => p.id === DEFAULT_USAGE_PERIOD)).toBe(true);
  });
});

describe("a meter with no counter", () => {
  const unmeasured = {
    meter: "trace_accepted_spans", value: null, unit: "records",
    source: "not_measured" as const, samples: 0,
    reason: "no trace pipeline is configured",
  };

  it("is never a zero", () => {
    const m = meterMeasured(unmeasured);
    expect(m.measured).toBe(false);
    expect(m.measured === false && m.reason).toBe("no trace pipeline is configured");
  });

  it("still says something when the platform sent no reason", () => {
    const m = meterMeasured({ ...unmeasured, reason: undefined });
    expect(m.measured === false && m.reason).toBe(NOT_MEASURED_FALLBACK);
  });

  it("and an absent meter is not measured either", () => {
    expect(meterMeasured(undefined).measured).toBe(false);
  });

  it("keeps a real zero a real zero", () => {
    const m = meterMeasured({ ...unmeasured, value: 0, source: "counter" });
    expect(m).toEqual({ measured: true, value: 0 });
  });
});

describe("meter formatting", () => {
  it("rounds counts and keeps two decimals on a ratio", () => {
    expect(fmtMeter(1234.6, "records")).toBe((1235).toLocaleString());
    expect(fmtMeter(0.3125, "ratio")).toBe("0.31");
  });
});



describe("how current the numbers are", () => {
  const at = (iso: string | null) => ({
    scope: "platform" as const, from: "", to: "", meter_definitions: [], days: [],
    totals: { from: "", to: "", days: 0 },
    licence: { tier: "team", device_ceiling: 250 },
    last_snapshot: iso, snapshot_note: "", notes: [], report_hint: "",
  });
  const now = new Date("2026-09-05T12:00:00Z");

  it("says how long ago, in the unit that reads naturally", () => {
    expect(snapshotAge(at("2026-09-05T11:59:40Z"), now)).toBe("Recorded just now.");
    expect(snapshotAge(at("2026-09-05T11:10:00Z"), now)).toBe("Recorded 50 minutes ago.");
    expect(snapshotAge(at("2026-09-05T11:00:00Z"), now)).toBe("Recorded 1 hour ago.");
    expect(snapshotAge(at("2026-09-05T08:00:00Z"), now)).toBe("Recorded 4 hours ago.");
    expect(snapshotAge(at("2026-09-01T12:00:00Z"), now)).toBe("Recorded 4 days ago.");
  });

  it("returns nothing when nothing has been recorded — a different fact from 'long ago'", () => {
    expect(snapshotAge(at(null), now)).toBeNull();
    expect(snapshotAge(at("not a time"), now)).toBeNull();
    expect(snapshotAge(null, now)).toBeNull();
  });
});

describe("joining the totals to the meter definitions", () => {
  const view = {
    scope: "platform" as const, from: "2026-09-01", to: "2026-09-05",
    meter_definitions: [
      { name: "a", label: "Meter A", unit: "records", kind: "entitlement" as const, aggregation: "sum" as const, scope: "installation" as const, doc: "what A means" },
      { name: "b", label: "Meter B", unit: "records", kind: "diagnostic" as const, aggregation: "sum" as const, scope: "installation" as const, doc: "what B means" },
    ],
    days: [],
    totals: {
      from: "2026-09-01", to: "2026-09-05", days: 5,
      meters: [
        { meter: "a", value: 10, unit: "records", source: "counter" as const, samples: 5 },
        { meter: "b", value: null, unit: "records", source: "not_measured" as const, samples: 0, reason: "no counter" },
        // A meter the platform reported but never DEFINED: dropped, because a
        // row nobody can explain is worse than a row that is not there.
        { meter: "undeclared", value: 1, unit: "records", source: "counter" as const, samples: 5 },
      ],
    },
    licence: { tier: "team", device_ceiling: 250 },
    last_snapshot: null, snapshot_note: "", notes: [], report_hint: "",
  };

  it("carries the label, the unit and the explanation from the payload", () => {
    const rows = usageRows(view);
    expect(rows.map((r) => r.name)).toEqual(["a", "b"]);
    expect(rows[0].label).toBe("Meter A");
    expect(rows[0].doc).toBe("what A means");
    expect(rows[0].text).toBe((10).toLocaleString());
  });

  it("keeps an unmeasured meter, with no number and its reason", () => {
    const b = usageRows(view).find((r) => r.name === "b");
    expect(b?.text).toBe("");
    expect(b?.amount.measured).toBe(false);
  });

  it("splits entitlement meters from diagnostic ones", () => {
    expect(usageRows(view, "entitlement").map((r) => r.name)).toEqual(["a"]);
    expect(usageRows(view, "diagnostic").map((r) => r.name)).toEqual(["b"]);
    expect(usageRows(null)).toEqual([]);
  });
});

// ── the one verdict ─────────────────────────────────────────────────────────

const TEAM = {
  source: "file" as const, tier: "team" as const, licensed_tier: "team" as const, customer: "Acme Networks",
  expires_at: "2027-01-01T00:00:00Z", grace_days: 30, grace_ends_at: "2027-01-31T00:00:00Z",
};

describe("licenceStatus: one verdict per state, worst first", () => {
  const status = (st: Partial<LicenceState>, days: number | null = null, scope: LicenceView["scope"] = "platform") =>
    licenceStatus({ scope, state: state(st), days_to_expiry: days });

  it("no license is the free edition, not a fault", () => {
    expect(status({})).toEqual({
      edition: "Community", chip: { kind: "neutral", label: "Free edition" },
      sentence: "No license installed. Community limits apply.",
    });
  });

  it("a license in force says nothing beyond its name", () => {
    expect(status(TEAM, 119)).toEqual({ edition: "Team", chip: { kind: "ok", label: "Active" }, sentence: null });
    expect(status({ ...TEAM, trial: true }, 20).edition).toBe("Team trial");
  });

  it("warns at 30 days, a trial at 7, and names who to contact", () => {
    expect(status(TEAM, EXPIRY_SOON_DAYS + 1).chip.label).toBe("Active");
    expect(status(TEAM, EXPIRY_SOON_DAYS)).toMatchObject({ chip: { kind: "warn", label: "Expiring soon" }, sentence: "Renew before Jan 01, 2027. Contact Correlix." });
    expect(status({ ...TEAM, support: { contact: "help@example.com" } }, 3).sentence).toContain("Contact help@example.com.");
    expect(status({ ...TEAM, trial: true }, 8).chip.label).toBe("Active");
    expect(status({ ...TEAM, trial: true }, 7).chip.label).toBe("Expiring soon");
    // A tenant's contact is their platform administrator, not Correlix.
    expect(status(TEAM, 3, "tenant").sentence).toBe("Renew before Jan 01, 2027.");
  });

  it("grace keeps everything working until a date; after it, Community limits apply", () => {
    expect(status({ ...TEAM, phase: "in_grace", in_grace: true }, -5)).toMatchObject({
      chip: { kind: "warn", label: "Grace period" },
      sentence: "Expired Jan 01, 2027. Everything keeps working until Jan 31, 2027.",
    });
    expect(status({ ...TEAM, tier: "community", phase: "post_grace", degraded: true }, -45)).toMatchObject({
      edition: "Team", chip: { kind: "bad", label: "Expired" },
      sentence: "Expired Jan 01, 2027. Community limits apply. Your data is kept.",
    });
  });

  it("a refused file outranks everything and keeps the server's words", () => {
    const st = status({ ...TEAM, load_error: "signature does not verify against key k1", phase: "post_grace" }, 10);
    expect(st).toEqual({
      edition: "Community", chip: { kind: "bad", label: "License refused" },
      sentence: "Community limits apply.", reason: "signature does not verify against key k1",
    });
  });

  it("counts days only where the server did", () => {
    const text = (days: number | null, st: Partial<LicenceState> = TEAM) => expiryText({ state: state(st), days_to_expiry: days });
    expect(text(119)).toBe("Jan 01, 2027 · 119 days left");
    expect(text(1)).toBe("Jan 01, 2027 · 1 day left");
    expect(text(0)).toBe("Jan 01, 2027 · today");
    expect(text(null)).toBe("Jan 01, 2027");
    expect(text(-5, { ...TEAM, phase: "in_grace" })).toBe("Jan 01, 2027");
    expect(text(null, {})).toBeNull();
  });
});

// ── limits ──────────────────────────────────────────────────────────────────

describe("limitPhrase: hard and soft limits never share a sentence", () => {
  const say = (row: Partial<LicenceCeiling>, over: LicenceOverage[] = [], scope: LicenceView["scope"] = "platform") =>
    limitPhrase(ceiling(row), { scope, overages: over });

  it("is silent below 80% and never rounds up to 100%", () => {
    expect(say({ limit: 250, current: 199 })).toBeNull();
    expect(say({ limit: 250, current: 200 })?.text).toBe("80% used");
    expect(say({ limit: 250, current: 249 })?.text).toBe("99% used");
  });

  it("a hard device limit stops monitoring new devices, and says how many", () => {
    expect(say({ limit: 25, current: 25 })?.text).toBe("Limit reached · new devices will not be monitored");
    expect(say({ limit: 25, current: 26, over: true })).toEqual({ text: "1 device not monitored", devicesLink: true });
    expect(say({ limit: 25, current: 37, over: true })).toEqual({ text: "12 devices not monitored", devicesLink: true });
  });

  it("a soft one keeps monitoring, and states the start without a deadline", () => {
    const since: LicenceOverage = { ceiling: "devices", label: "devices", current: 262, limit: 250, over: 12, message: "", since: "2026-09-01T00:00:00Z" };
    expect(say({ soft: true, limit: 250, current: 250 })?.text).toBe("Limit reached · new devices are still monitored");
    expect(say({ soft: true, limit: 250, current: 262, over: true }, [since])).toEqual({ text: "12 over since Sep 01, 2026 · all still monitored" });
    expect(say({ soft: true, limit: 250, current: 262, over: true })?.text).toBe("12 over · all still monitored");
  });

  it("prefixes past the limit are refused, not unmonitored", () => {
    const p = { name: "watched_prefixes", label: "watched prefixes", limit: 5 };
    expect(say({ ...p, current: 5 })?.text).toBe("Limit reached · no new prefixes");
    expect(say({ ...p, current: 7, over: true })?.text).toBe("2 over · no new prefixes");
  });

  it("a tenant is never told how many of its devices are past a shared limit", () => {
    expect(say({ limit: 25, current: 37, over: true }, [], "tenant")).toEqual({ text: "Limit reached", devicesLink: true });
  });

  it("says nothing about a limit nobody counted or nothing enforces", () => {
    expect(say({ current: null })).toBeNull();
    expect(say({ enforced: false, current: 99 })).toBeNull();
    expect(say({ limit: UNLIMITED, current: 99 })).toBeNull();
  });

  it("names the edition that raises it only at or over the limit", () => {
    expect(raisedBy(ceiling({ limit: 25, current: 24, lifted_by: "team" }))).toBeNull();
    expect(raisedBy(ceiling({ limit: 25, current: 25, lifted_by: "team" }))).toBe("Team raises this");
    expect(raisedBy(ceiling({ limit: 25, current: 25 }))).toBeNull();
  });
});

// ── included ────────────────────────────────────────────────────────────────

describe("includedRows", () => {
  const f = (name: string, over: Partial<LicenceFeature> = {}): LicenceFeature =>
    ({ name, label: name, entitled: false, included_in: "enterprise", ...over });

  it("lists what you have first and says how to get the rest", () => {
    const rows = includedRows({ state: state(), features: [f("saml"), f("iris", { add_on: true }), f("findings", { entitled: true })] });
    expect(rows.map((r) => [r.label, r.text])).toEqual([
      ["Findings", "Included"], ["Saml", "With Enterprise"], ["Iris", "Add-on, or with Enterprise"],
    ]);
  });

  it("never ticks a capability this release does not have, even when the license lists it", () => {
    const [row] = includedRows({ state: state(), features: [f("scim", { entitled: true, available: false })] });
    expect(row).toMatchObject({ kind: "neutral", text: "Not available yet" });
  });

  it("past grace, what was bought is view only", () => {
    const st = state({ phase: "post_grace", lapsed_features: ["findings"] });
    expect(includedRows({ state: st, features: [f("findings"), f("saml")] }).map((r) => r.text)).toEqual(["View only", "With Enterprise"]);
  });
});

// ── before and after an install ─────────────────────────────────────────────

describe("previewDocument: shows and warns, never judges", () => {
  const now = new Date("2026-12-14T00:00:00Z");
  const current = (st: Partial<LicenceState> = {}) => ({ scope: "platform", state: state(st) }) as LicenceView;
  const doc = (over: Record<string, unknown> = {}) =>
    JSON.stringify({ tier: "enterprise", customer: "Acme Networks", expires_at: "2028-01-01T00:00:00Z", ...over });

  it("says what the text says about itself, as not verified", () => {
    expect(previewDocument(doc(), current(), now)).toEqual({
      text: "Not verified yet: Enterprise · Acme Networks · expires Jan 01, 2028", warnings: [],
    });
  });

  it("warns about an expired, an earlier and another customer's license", () => {
    expect(previewDocument(doc({ expires_at: "2026-01-01T00:00:00Z" }), current(TEAM), now)?.warnings).toEqual(["This license has already expired."]);
    expect(previewDocument(doc({ expires_at: "2026-12-31T00:00:00Z" }), current(TEAM), now)?.warnings).toEqual(["Expires before your current license (Jan 01, 2027)."]);
    expect(previewDocument(doc({ customer: "Globex" }), current(TEAM), now)?.warnings).toEqual(["Issued to a different customer."]);
  });

  it("says nothing about text it cannot read", () => {
    for (const t of ["", "not json", "[]", "null", "{}", '{"tier":7,"customer":{}}']) expect(previewDocument(t, current(), now), t).toBeNull();
  });
});

describe("after an install", () => {
  it("does not call an expired license a success", () => {
    const v = (st: Partial<LicenceState>) => ({ state: state(st) }) as LicenceView;
    expect(installedText(v(TEAM))).toBe("License installed: Team, expires Jan 01, 2027.");
    expect(installedText(v({ ...TEAM, phase: "post_grace" }))).toBe("Installed, but this license has expired. Community limits apply.");
  });

  it("gives a verify command that runs: the flag before the file", () => {
    expect(verifyCommand({ base64: "AAAA" })).toBe("correlix-licence verify --pubkey AAAA license.json");
  });
});
