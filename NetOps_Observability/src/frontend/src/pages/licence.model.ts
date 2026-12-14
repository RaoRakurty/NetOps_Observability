// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// licence.model.ts — the pure half of the License page: total functions over the
// wire contract (src/backend/internal/licence/api.go). No fetch and no React.
//
// The rules it keeps:
//  1. A limit nobody measured is not a zero: `measured()` is the only door a
//     nullable count comes through.
//  2. An unlimited limit has no percentage, so it gets no bar.
//  3. A limit nothing enforces never looks like one that bites.
//  4. A refusal is shown word for word (`refusalReason`).
//  5. Past a HARD device limit devices are not monitored; past a SOFT one they
//     are. The two never share a sentence.

import type {
  LicenceCeiling,
  LicenceFeature,
  LicenceOverage,
  LicenceTier,
  LicenceUsageView,
  LicenceView,
  MeterDefinition,
  MeterValue,
} from "../services/api";
import type { StatusKind } from "../components/kit";
import { fmtDate } from "../lib/time";

// ── measured-or-not ─────────────────────────────────────────────────────────

/** A value the platform measured, or the reason it did not. */
export type Measured<T> =
  | { measured: true; value: T }
  | { measured: false; reason: string };

/** The sentence an absent count renders as when the server sent no reason. */
export const NOT_MEASURED_FALLBACK = "the platform does not count this yet";

/**
 * Wraps a nullable contract value with the reason it is absent.
 *
 * `null`/`undefined` is ALWAYS absent — and `0` is ALWAYS a measurement. Zero
 * devices in use is a fact; "we never counted" is silence, and the two must
 * never render the same way.
 */
export function measured<T>(value: T | null | undefined, reason?: string): Measured<T> {
  if (value === null || value === undefined) {
    return { measured: false, reason: (reason ?? "").trim() || NOT_MEASURED_FALLBACK };
  }
  return { measured: true, value };
}

/** The text for an absent value. */
export function notMeasuredText(reason: string): string {
  return `Not measured: ${reason}`;
}

/** A contract date. Always UTC: the license's dates are UTC days. */
export function day(value: string | undefined): string {
  return fmtDate(value, { mode: "utc" });
}

// ── ceilings ────────────────────────────────────────────────────────────────

/** The contract's "no limit" sentinel. Mirrors entitlement.Unlimited. */
export const UNLIMITED = -1;

/** A limit as a person reads it. -1 is a sentinel, never a number on screen. */
export function fmtLimit(limit: number): string {
  return limit === UNLIMITED ? "unlimited" : String(limit);
}

/**
 * What a usage row can honestly show.
 *
 *   measured   — a real count against a real limit, so a fill is meaningful;
 *   unlimited  — a real count against no limit, so there is nothing to fill;
 *   unmeasured — nobody counted, so there is no bar and no number at all.
 */
export type UsageBar =
  | { kind: "measured"; percent: number; current: number; limit: number; over: boolean; text: string }
  | { kind: "unlimited"; current: number; text: string }
  | { kind: "unmeasured"; reason: string };

/**
 * The bar for one ceiling row.
 *
 * The percentage is clamped to 0…100 for the FILL only — the text keeps the
 * true numbers, so an over-ceiling row reads "30 of 25" beside a full bar
 * rather than a quietly truncated "25 of 25".
 */
export function usageBar(row: LicenceCeiling): UsageBar {
  const m = measured(row.current, row.current_reason);
  if (!m.measured) return { kind: "unmeasured", reason: m.reason };
  const current = m.value;
  if (row.limit === UNLIMITED) {
    return { kind: "unlimited", current, text: `${current} in use · no limit` };
  }
  // A limit of zero cannot be divided into. Anything in use against it is
  // wholly over, and nothing in use is wholly empty.
  const raw = row.limit <= 0 ? (current > 0 ? 100 : 0) : (current / row.limit) * 100;
  const percent = Math.max(0, Math.min(100, Math.round(raw)));
  return {
    kind: "measured",
    percent,
    current,
    limit: row.limit,
    over: row.over,
    text: `${current} of ${fmtLimit(row.limit)}`,
  };
}

/**
 * The 80 / 90 / 100 % usage bands (owner decision, 2026-09-05). "At the limit"
 * and "past it" are different sentences, so they are different bands.
 *
 * A row nobody measured, one with no limit, and one nothing enforces have NO
 * band at all — inventing a percentage for any of them would be the page making
 * up a number.
 */
export type UsageBand = "unrated" | "ok" | "approaching" | "near" | "full" | "over";

export function usageBand(row: LicenceCeiling): UsageBand {
  if (!row.enforced) return "unrated";
  const bar = usageBar(row);
  if (bar.kind !== "measured") return "unrated";
  // The band is computed from the EXACT ratio, not from the bar's rounded fill.
  // 249 of 250 is 99.6 %, and rounding it to 100 would put a deployment that is
  // still inside its allowance in the band that says it has reached it — and
  // would also disagree with the alert rules, which divide exactly.
  if (row.over || bar.current > bar.limit) return "over";
  if (bar.current >= bar.limit) return "full";
  const pct = bar.limit > 0 ? (bar.current / bar.limit) * 100 : 100;
  if (pct >= 90) return "near";
  if (pct >= 80) return "approaching";
  return "ok";
}

/** The bar's colour step. Muted where nothing gates or nothing was counted. */
export function bandTone(band: UsageBand): "good" | "warn" | "near" | "bad" | "muted" {
  if (band === "ok") return "good";
  if (band === "approaching") return "warn";
  if (band === "near") return "near";
  return band === "unrated" ? "muted" : "bad";
}

/** What a limit row says beyond its number, or null when there is nothing to say. */
export type LimitPhrase = {
  text: string;
  /** Show the link to the devices past the limit. */
  devicesLink?: boolean;
};

export function limitPhrase(row: LicenceCeiling, view: Pick<LicenceView, "scope" | "overages">): LimitPhrase | null {
  const band = usageBand(row);
  if (band === "unrated" || band === "ok") return null;
  const current = row.current ?? 0;
  if (band === "approaching" || band === "near") {
    // Rounded DOWN, so a deployment inside its limit never reads 100%.
    return { text: `${Math.floor((current / row.limit) * 100)}% used` };
  }
  const devices = row.name === "devices";
  // A tenant sees its own count against a limit the whole installation shares, so
  // "how many of mine are past it" cannot be worked out from these numbers.
  if (view.scope === "tenant") {
    return { text: "Limit reached", devicesLink: devices && !row.soft };
  }
  const over = current - row.limit;
  if (band === "full") {
    if (!devices) return { text: row.soft ? "Limit reached" : "Limit reached · no new prefixes" };
    return { text: row.soft ? "Limit reached · new devices are still monitored" : "Limit reached · new devices will not be monitored" };
  }
  if (!devices) return { text: row.soft ? `${over} over` : `${over} over · no new prefixes` };
  if (!row.soft) return { text: `${over} ${over === 1 ? "device" : "devices"} not monitored`, devicesLink: true };
  const since = view.overages.find((o) => o.ceiling === row.name)?.since;
  return { text: `${over} over${since ? ` since ${day(since)}` : ""} · all still monitored` };
}

/** "Team raises this", only at or over a limit and only when a tier does. */
export function raisedBy(row: LicenceCeiling): string | null {
  const band = usageBand(row);
  if (band !== "full" && band !== "over") return null;
  const label = tierLabel(row.lifted_by);
  return label ? `${label} raises this` : null;
}

// ── tiers and features ──────────────────────────────────────────────────────

/** The tier's display name. An unknown tier shows its own name, never blank. */
export function tierLabel(tier: LicenceTier | string | undefined | null): string {
  switch (tier) {
    case "community":
      return "Community";
    case "team":
      return "Team";
    case "enterprise":
      return "Enterprise";
    default:
      return (tier ?? "").trim();
  }
}

/** One row of "What your license includes". */
export type Included = { name: string; label: string; kind: StatusKind; text: string };

/**
 * The capabilities, what you have first. "Not available yet" wins over a tick: a
 * license may already list a capability this release does not have, and a tick
 * would say it works.
 */
export function includedRows(view: Pick<LicenceView, "features" | "state">): Included[] {
  const lapsed = new Set(view.state.phase === "post_grace" ? view.state.lapsed_features ?? [] : []);
  const rank: Record<string, number> = { Included: 0, "View only": 1 };
  return view.features
    .map((f) => ({ name: f.name, label: capitalise(f.label), ...includedWord(f, lapsed.has(f.name)) }))
    .map((row, i) => ({ row, i }))
    .sort((a, b) => (rank[a.row.text] ?? 2) - (rank[b.row.text] ?? 2) || a.i - b.i)
    .map((x) => x.row);
}

function includedWord(f: LicenceFeature, lapsed: boolean): Pick<Included, "kind" | "text"> {
  if (f.available === false) return { kind: "neutral", text: "Not available yet" };
  if (f.entitled) return { kind: "ok", text: "Included" };
  if (lapsed) return { kind: "warn", text: "View only" };
  const tier = tierLabel(f.included_in);
  if (f.add_on) return { kind: "neutral", text: tier ? `Add-on, or with ${tier}` : "Add-on" };
  return { kind: "neutral", text: tier ? `With ${tier}` : "Not included" };
}

export function capitalise(s: string): string {
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

// ── the one verdict ─────────────────────────────────────────────────────────

/** How near an expiry is before the page says so. */
export const EXPIRY_SOON_DAYS = 30;
export const TRIAL_SOON_DAYS = 7;

export type LicenceStatus = {
  edition: string;
  chip: { kind: StatusKind; label: string };
  /** One sentence, only when something needs attention. */
  sentence: string | null;
  /** The server's own reason for refusing the installed file, unedited. */
  reason?: string;
};

/** The worst true statement wins. A refused license is first: the operator
 *  believes they have one, and they do not. */
export function licenceStatus(view: Pick<LicenceView, "scope" | "state" | "days_to_expiry">): LicenceStatus {
  const st = view.state;
  if (st.load_error) {
    return {
      edition: "Community",
      chip: { kind: "bad", label: "License refused" },
      sentence: "Community limits apply.",
      reason: st.load_error,
    };
  }
  const edition = `${tierLabel(st.licensed_tier || st.tier)}${st.trial ? " trial" : ""}`;
  if (st.degraded || st.phase === "post_grace") {
    return {
      edition,
      chip: { kind: "bad", label: "Expired" },
      sentence: `Expired ${day(st.expires_at)}. Community limits apply. Your data is kept.`,
    };
  }
  if (st.in_grace || st.phase === "in_grace") {
    return {
      edition,
      chip: { kind: "warn", label: "Grace period" },
      sentence: `Expired ${day(st.expires_at)}. Everything keeps working${st.grace_ends_at ? ` until ${day(st.grace_ends_at)}` : " for now"}.`,
    };
  }
  if (st.source === "community") {
    return {
      edition,
      chip: { kind: "neutral", label: "Free edition" },
      sentence: "No license installed. Community limits apply.",
    };
  }
  const days = view.days_to_expiry;
  if (days !== null && days !== undefined && days <= (st.trial ? TRIAL_SOON_DAYS : EXPIRY_SOON_DAYS)) {
    return {
      edition,
      chip: { kind: "warn", label: "Expiring soon" },
      // A tenant's contact is their platform administrator; the page says so below.
      sentence: `Renew before ${day(st.expires_at)}.${view.scope === "platform" ? ` Contact ${st.support?.contact || "Correlix"}.` : ""}`,
    };
  }
  return { edition, chip: { kind: "ok", label: "Active" }, sentence: null };
}

/** "Jan 01, 2027 · 119 days left", from the server's own day count. */
export function expiryText(view: Pick<LicenceView, "state" | "days_to_expiry">): string | null {
  if (!view.state.expires_at) return null;
  const date = day(view.state.expires_at);
  const days = view.days_to_expiry;
  if (days === null || days === undefined || days < 0 || view.state.phase !== "valid") return date;
  if (days === 0) return `${date} · today`;
  return `${date} · ${days} ${days === 1 ? "day" : "days"} left`;
}

// ── overages ────────────────────────────────────────────────────────────────

/** The Devices page's line about a SOFT overage, which never blocks anything. */
export function overageSummary(overages: readonly LicenceOverage[]): string | null {
  if (overages.length === 0) return null;
  const total = overages.reduce((n, o) => n + o.over, 0);
  const what = overages.map((o) => o.label).join(", ");
  // SOFT and HARD overages are different facts and get different sentences.
  // "Not covered" would be wrong for a paid customer whose ceiling never
  // blocks, and "recorded for true-up" would be wrong for a free one whose next
  // activation is refused.
  if (overages.every((o) => o.soft)) {
    return `${total} above the licensed ${what}. Everything is still being collected from — nothing has been blocked, disabled or deleted; the overage is recorded for true-up.`;
  }
  return `${total} over the licensed ${what}. Everything is still here and nothing has been removed — what is over a ceiling is listed below, not deleted.`;
}

// ── keys ────────────────────────────────────────────────────────────────────

/** The filename a downloaded public key lands under. */
export function keyFileName(id: string): string {
  // Anything a path could read as a traversal or a separator becomes a dash.
  // The id comes from the platform, not from a person, but a filename handed to
  // a browser is not the place to find out that assumption was wrong.
  const safe = (id || "key").replace(/[^A-Za-z0-9._-]/g, "-").replace(/\.{2,}/g, "-");
  return `correlix-licence-${safe}.pub`;
}

/**
 * The file body: the key, plus the two facts that make it usable a year from
 * now — which key it is, and what it is for.
 */
export function keyFileBody(key: { id: string; role: string; note?: string; base64: string }): string {
  const lines = [
    `# Correlix license signing key`,
    `# id: ${key.id}`,
    `# role: ${key.role}`,
  ];
  if (key.note) lines.push(`# note: ${key.note}`);
  lines.push(key.base64, "");
  return lines.join("\n");
}

/** The word for a key's role in the trusted set. */
export function keyRoleLabel(role: string): string {
  switch (role) {
    case "current":
      return "Signs new licenses";
    case "previous":
      return "Retired, still verifies older licenses";
    default:
      return role || "Role not stated";
  }
}

/**
 * The command that checks a license away from this server. The flag comes BEFORE
 * the file: the command stops reading flags at the first argument that is not one.
 */
export function verifyCommand(key: { base64: string }): string {
  return `correlix-licence verify --pubkey ${key.base64} license.json`;
}

// ── installing ──────────────────────────────────────────────────────────────

/** The largest document the route accepts. Mirrors licence.MaxDocumentBytes. */
export const MAX_DOCUMENT_BYTES = 64 * 1024;

export type DocumentCheck = { ok: true; document: string } | { ok: false; reason: string };

/**
 * The only checks worth doing in a browser: that there IS a document, and that
 * it is inside the bound the route will accept. Everything else — the
 * signature, the key, the tier, the dates — is the server's to judge, and
 * pre-judging it here would mean two implementations of the same policy and a
 * page that can refuse a file the platform would have taken.
 */
export function checkDocument(text: string): DocumentCheck {
  const document = text.trim();
  if (!document) return { ok: false, reason: "Choose a file or paste its text." };
  const bytes = new TextEncoder().encode(document).length;
  if (bytes > MAX_DOCUMENT_BYTES) {
    return {
      ok: false,
      reason: "File is too large. The limit is 64 KB.",
    };
  }
  return { ok: true, document };
}

/** What the pasted text says about itself. NOT verified: only the server can. */
export type DocumentPreview = { text: string; warnings: string[] };

/**
 * Reads the license text far enough to show what is about to be installed and to
 * warn. It never blocks and never claims the file is good; text that does not read
 * as a license gives null and the server judges it.
 */
export function previewDocument(text: string, current: LicenceView, now: Date = new Date()): DocumentPreview | null {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  const read = (k: string): string => {
    const v = (doc as Record<string, unknown>)[k];
    return typeof v === "string" ? v.trim().slice(0, 120) : "";
  };
  const tier = tierLabel(read("tier"));
  const customer = read("customer");
  const expires = new Date(read("expires_at"));
  const dated = !Number.isNaN(expires.getTime());
  const parts = [tier, customer, dated ? `expires ${day(expires.toISOString())}` : ""].filter(Boolean);
  if (parts.length === 0) return null;

  const warnings: string[] = [];
  const st = current.state;
  if (dated && expires.getTime() < now.getTime()) {
    warnings.push("This license has already expired.");
  } else if (dated && st.source === "file" && st.expires_at && expires.getTime() < new Date(st.expires_at).getTime()) {
    warnings.push(`Expires before your current license (${day(st.expires_at)}).`);
  }
  if (customer && st.customer && customer !== st.customer) warnings.push("Issued to a different customer.");
  return { text: `Not verified yet: ${parts.join(" · ")}`, warnings };
}

/** What the page says once the server has accepted a file. */
export function installedText(next: LicenceView): string {
  const st = next.state;
  if (st.phase === "post_grace") return "Installed, but this license has expired. Community limits apply.";
  return `License installed: ${tierLabel(st.licensed_tier || st.tier)}, expires ${day(st.expires_at)}.`;
}

/**
 * The server's refusal, VERBATIM.
 *
 * The transport wraps a rejection as "<status> <statusText>: <body>"; this
 * unwraps it and returns exactly the sentence the server wrote. It deliberately
 * does not capitalize, punctuate or soften: an operator holding a licence we
 * will not accept needs the precise reason, and "That request was not accepted"
 * would send them to us instead of to the fix.
 */
export function refusalReason(e: unknown, fallback: string): string {
  const raw = (e instanceof Error ? e.message : typeof e === "string" ? e : String(e ?? ""))
    .replace(/^Error:\s*/, "")
    .trim();
  if (!raw) return fallback;
  const envelope = raw.match(/^\d{3}\s+[^:]*:\s*([\s\S]*)$/);
  const body = (envelope ? envelope[1] : raw).trim();
  if (!body) return fallback;
  if (body.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(body);
      if (parsed && typeof parsed === "object") {
        const v = (parsed as Record<string, unknown>).error;
        if (typeof v === "string" && v.trim()) return v.trim();
      }
    } catch {
      /* not JSON after all — fall through and show the body as sent */
    }
    return fallback;
  }
  return body;
}

/** Type-to-confirm: an exact, case-sensitive match after trimming whitespace. */
export function confirmMatches(typed: string, expected: string): boolean {
  return typed.trim() === expected.trim() && expected.trim() !== "";
}

/** Usage rows: what actually gates first, then what is merely carried, each in the
 *  server's own order. */
export function sortedCeilings(rows: readonly LicenceCeiling[]): LicenceCeiling[] {
  return [...rows.filter((r) => r.enforced), ...rows.filter((r) => !r.enforced)];
}

// ── usage metering (tracker 258) ────────────────────────────────────────────
//
// The same three rules as above, applied to the second contract. In particular
// rule 1 again, because it is the one a metering screen is most tempted to
// break: a meter with `value: null` was NOT MEASURED and says why. There is no
// path below that turns it into a 0, a dash or an empty bar.

/** The period a reader asked for, as the picker offers it. */
export type UsagePeriod = { from: string; to: string };

/** The named periods on the picker. Days INCLUSIVE of today. */
export const USAGE_PERIODS: ReadonlyArray<{ id: string; label: string; days: number }> = [
  { id: "7d", label: "Last 7 days", days: 7 },
  { id: "30d", label: "Last 30 days", days: 30 },
  { id: "90d", label: "Last 90 days", days: 90 },
];

/** The period the page opens on. Thirty days is the window every billing
 *  conversation uses, and it is what the server defaults to, so an unchanged
 *  picker and an unparameterised read agree. */
export const DEFAULT_USAGE_PERIOD = "30d";

/** A UTC day key, YYYY-MM-DD. The whole contract is UTC — a local date here
 *  would put a customer's numbers in the wrong day either side of midnight. */
export function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** The inclusive period for a named span, ending today. */
export function periodFor(id: string, now: Date = new Date()): UsagePeriod {
  const span = USAGE_PERIODS.find((p) => p.id === id) ?? USAGE_PERIODS[1];
  const to = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const from = new Date(to);
  from.setUTCDate(from.getUTCDate() - (span.days - 1));
  return { from: utcDay(from), to: utcDay(to) };
}

/**
 * A meter's number as it reaches the screen: a value, or the reason there is
 * none. This is the ONLY door a nullable meter comes through.
 */
export function meterMeasured(m: MeterValue | undefined): Measured<number> {
  if (!m || m.value === null || m.value === undefined) {
    return { measured: false, reason: m?.reason ?? NOT_MEASURED_FALLBACK };
  }
  return { measured: true, value: m.value };
}

/**
 * A meter's number, formatted. Counts are whole; a ratio keeps two decimals,
 * because the difference between 0.31 and 0.34 is the whole point of a ratio.
 */
export function fmtMeter(value: number, unit: string): string {
  if (unit === "ratio") return value.toFixed(2);
  if (!Number.isFinite(value)) return "—";
  return Math.round(value).toLocaleString();
}

/** One meter, joined to its definition, ready to render. */
export type UsageMeterRow = {
  name: string;
  label: string;
  unit: string;
  kind: MeterDefinition["kind"];
  doc: string;
  source: MeterValue["source"];
  amount: Measured<number>;
  /** Formatted number, or "" when nothing was measured. */
  text: string;
  /** Hourly samples behind the number. */
  samples: number;
  /** A qualifier on a MEASURED number (today: the period-unique caveat). */
  note?: string;
};

/**
 * Joins the period totals to the meter definitions the payload carries.
 *
 * A meter the server DEFINED but did not report is dropped rather than shown as
 * an empty row: it was not part of this answer, and inventing a line for it
 * would suggest a measurement that was never attempted. A meter the server
 * REPORTED without a value is kept, because that is the honest "not measured"
 * case the whole contract exists for.
 */
export function usageRows(view: LicenceUsageView | null, kind?: MeterDefinition["kind"]): UsageMeterRow[] {
  if (!view) return [];
  const defs = new Map((view.meter_definitions ?? []).map((d) => [d.name, d]));
  return (view.totals?.meters ?? [])
    .map((m): UsageMeterRow | null => {
      const d = defs.get(m.meter);
      if (!d) return null;
      if (kind && d.kind !== kind) return null;
      const amount = meterMeasured(m);
      return {
        name: m.meter,
        label: d.label,
        unit: d.unit,
        kind: d.kind,
        doc: d.doc,
        source: m.source,
        amount,
        text: amount.measured ? fmtMeter(amount.value, d.unit) : "",
        samples: m.samples ?? 0,
        note: amount.measured ? m.reason : undefined,
      };
    })
    .filter((r): r is UsageMeterRow => r !== null);
}

/** The installation row's tenant key. Empty by contract, so it needs a name. */
export const INSTALLATION_TENANT = "";

/** How current the numbers are, in one sentence. Null when nothing has been
 *  recorded yet — which is a different fact from "recorded a long time ago". */
export function snapshotAge(view: LicenceUsageView | null, now: Date = new Date()): string | null {
  if (!view || !view.last_snapshot) return null;
  const at = new Date(view.last_snapshot);
  if (Number.isNaN(at.getTime())) return null;
  const mins = Math.max(0, Math.floor((now.getTime() - at.getTime()) / 60000));
  if (mins < 1) return "Recorded just now.";
  if (mins < 60) return `Recorded ${mins} minute${mins === 1 ? "" : "s"} ago.`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `Recorded ${hours} hour${hours === 1 ? "" : "s"} ago.`;
  return `Recorded ${Math.floor(hours / 24)} days ago.`;
}
