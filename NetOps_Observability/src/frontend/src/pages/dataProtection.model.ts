// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// dataProtection.model.ts — the pure half of the Data Protection page.
//
// Everything here is a total function over the wire contract in
// src/backend/internal/dataprotect/contract.go: no fetch, no React, no clock of
// its own (a `now` is always passed in). That is what makes the page's rules
// testable as rules rather than as rendered pixels.
//
// THE 2026-12-09 REBUILD (owner: "Page has lots of drill failed and red text.
// Not sure how to read. It looks so raw … make sure all the items make
// sense"). The server now DECIDES every state and sends a closed code
// (copy_state, verify_state, schedule_state, where, components, and the restore
// test's outcome); this file owns the WORDS and the COLOUR for each code, in
// one fixed table per column, so the same state always reads the same way:
//
//     Never run (grey) · Passed N days ago (green) · Failed (red)
//     Couldn't run / Not comparable (amber) · Stale (amber) · Off by choice (grey)
//
// The rules that survive from before, because they were right:
//   - an absent measurement stays absent ("not measured", never 0 or a tick);
//   - "never" is a measurement, and reads as one;
//   - the vocabulary is the operator's: a row is "Metrics", never the name of
//     the database underneath it, and no operator sentence names a file path
//     or an environment variable.

import type {
  BackupConfig,
  BackupCoverageView,
  BackupOperation,
  ComponentState,
  CopyState,
  CoverageRetention,
  EngineCoverage,
  ScheduleState,
  SnapshotRepositoryView,
  SnapshotView,
  VerifyOutcome,
  VerifyState,
  WhereKept,
} from "../services/api";

// ── measured-or-not ─────────────────────────────────────────────────────────

/** A value the platform measured, or the reason it did not. */
export type Measured<T> =
  | { measured: true; value: T }
  | { measured: false; reason: string };

/** The sentence a missing value renders as when the server sent no detail. */
export const NOT_MEASURED_FALLBACK = "the platform does not report this yet";

/**
 * Wraps a nullable contract value with its `*_detail`.
 *
 * `null`/`undefined` is ALWAYS absent — including `0` and `false` being real
 * measured values, which is why the check is against null, not falsiness.
 */
export function measured<T>(value: T | null | undefined, detail?: string): Measured<T> {
  if (value === null || value === undefined) {
    return { measured: false, reason: (detail ?? "").trim() || NOT_MEASURED_FALLBACK };
  }
  return { measured: true, value };
}

/** The rendered text for an absent value: "not measured — <reason>". */
export function notMeasuredText(reason: string): string {
  return `not measured — ${reason}`;
}

// ── formatting ──────────────────────────────────────────────────────────────

/** Binary size with one decimal. Only ever called on a MEASURED byte count. */
export function fmtBytes(n: number): string {
  const abs = Math.abs(n);
  if (abs >= 1 << 30) return (n / (1 << 30)).toFixed(1) + " GiB";
  if (abs >= 1 << 20) return (n / (1 << 20)).toFixed(1) + " MiB";
  if (abs >= 1 << 10) return (n / (1 << 10)).toFixed(1) + " KiB";
  return n + " B";
}

/** A duration an operator reads at a glance: 2m 14s, 3h 07m, 4d 06h. */
export function fmtDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${String(m % 60).padStart(2, "0")}m`;
  return `${Math.floor(h / 24)}d ${String(h % 24).padStart(2, "0")}h`;
}

/** The achieved recovery point, which the server reports in hours. */
export function fmtHours(h: number): string {
  return fmtDuration(Math.round(h * 3600));
}

/**
 * How long ago an RFC3339 stamp was, relative to `now`.
 * Returns null for an unreadable stamp — the caller then says so, rather than
 * rendering "NaN ago" or silently dropping the field.
 */
export function ageSeconds(iso: string | null | undefined, now: number): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.round((now - t) / 1000));
}

/** "3h 07m ago", or null when the stamp could not be read. */
export function fmtAgo(iso: string | null | undefined, now: number): string | null {
  const a = ageSeconds(iso, now);
  return a === null ? null : `${fmtDuration(a)} ago`;
}

/** An age in words an operator says out loud: "12 minutes", "5 hours", "3 days". */
export function fmtAgeWords(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const plural = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (s < 90) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return plural(m, "minute");
  const h = Math.round(s / 3600);
  if (h < 48) return plural(h, "hour");
  return plural(Math.round(s / 86400), "day");
}

/** "5 hours ago" / "just now", or null when the stamp could not be read. */
export function fmtAgoWords(iso: string | null | undefined, now: number): string | null {
  const a = ageSeconds(iso, now);
  if (a === null) return null;
  const w = fmtAgeWords(a);
  return w === "just now" ? w : `${w} ago`;
}

/** "in 5h 20m", or null when the stamp could not be read. */
export function fmtUntil(iso: string | null | undefined, now: number): string | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  const d = Math.round((t - now) / 1000);
  return d <= 0 ? "now" : `in ${fmtDuration(d)}`;
}

/** A calendar date for "turned off on …": 9 Dec 2026. */
export function fmtDate(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

// ── vocabulary ──────────────────────────────────────────────────────────────

/**
 * The operator's name for each protected store. Rows are named for the DATA
 * they hold, not for the product that stores it. An id we do not know falls
 * back to the platform's own name, so a new store appears with a real label.
 */
const ENGINE_LABELS: Record<string, string> = {
  opensearch: "Log & event search",
  system_bundle: "Appliance backup",
  clickhouse: "Flows & correlation history",
  postgres: "Application settings",
  victoriametrics: "Metrics history",
  secrets_tls: "Secrets & certificates",
  device_configs: "Device configurations",
};

export function engineLabel(engine: { id: string; name?: string }): string {
  return ENGINE_LABELS[engine.id] ?? (engine.name || engine.id);
}

/** The short chip word for each store inside the appliance backup. */
const COMPONENT_LABELS: Record<string, string> = {
  postgres: "Settings",
  clickhouse: "Flows",
  victoriametrics: "Metrics",
  secrets_tls: "Secrets",
};

export function componentLabel(id: string): string {
  return COMPONENT_LABELS[id] ?? id;
}

// ── bytes on disk (measured; rendered on Stack Health) ──────────────────────

/** The scope of a reading that belongs to the installation, not to a tenant. */
export const SCOPE_PLATFORM = "__platform__";
/** Real bytes ingest could not attribute to a tenant. Never folded into one. */
export const SCOPE_UNTAGGED = "untagged";

/** The two stores the coverage table has no row for, in the operator's words. */
const STORE_LABELS: Record<string, string> = {
  filestore: "Files kept on the platform host",
  kafka: "Events queued on the bus",
};

/** The operator's name for a weighed store, shared with the coverage table. */
export function storeLabel(store: string): string {
  return STORE_LABELS[store] ?? ENGINE_LABELS[store] ?? store;
}

/** Platform, the shared untagged bucket, or the tenant the bytes belong to. */
export function scopeLabel(scope: string): string {
  if (scope === SCOPE_PLATFORM) return "Platform";
  if (scope === SCOPE_UNTAGGED) return "Untagged (shared)";
  return scope.trim() || "Scope not reported";
}

/**
 * The sentence beside a byte count nobody took. The server already writes it
 * in this voice ("not measured — <why>"), so it is rendered verbatim; the
 * prefix is only supplied for a reading that arrives without one.
 */
export function unmeasuredBytesText(detail: string | null | undefined): string {
  const d = (detail ?? "").trim();
  if (!d) return notMeasuredText(NOT_MEASURED_FALLBACK);
  return /^not measured\b/i.test(d) ? d : notMeasuredText(d);
}

/**
 * Uncompressed ÷ on-disk for one component, or null when the store reports no
 * uncompressed size. NULL, never 1.0 — a ratio of one is a claim we did not make.
 */
export function compressionRatio(c: {
  bytes_on_disk: number;
  uncompressed_bytes: number | null | undefined;
}): number | null {
  const u = c.uncompressed_bytes;
  if (u === null || u === undefined) return null;
  if (!(c.bytes_on_disk > 0) || !(u > 0)) return null;
  return u / c.bytes_on_disk;
}

/** A measured ratio on screen: "4.9×". Only ever called on a real ratio. */
export function fmtRatio(r: number): string {
  return `${r.toFixed(1)}×`;
}

/** While any store contributes nothing, the sum is a floor and says so. */
export function measuredTotalLabel(unmeasuredStores: readonly string[]): string {
  return unmeasuredStores.length > 0 ? "measured total (lower bound)" : "measured total";
}

/** Free space where the copies land, or the reason nobody weighed it. */
export function headroom(
  repo: SnapshotRepositoryView | null | undefined,
): Measured<{ free: number; total: number; freePct: number }> {
  const free = repo?.disk_free_bytes;
  const total = repo?.disk_total_bytes;
  const why = repo?.disk_detail || "the platform did not report the volume the copies land on";
  if (free === null || free === undefined || total === null || total === undefined || total <= 0) {
    return { measured: false, reason: why };
  }
  return { measured: true, value: { free, total, freePct: (free / total) * 100 } };
}

// ── tones and the fixed status tables ───────────────────────────────────────

export type Tone = "good" | "warn" | "bad" | "muted";

/** One cell's state: the word on screen and its colour. */
export type Status = { word: string; tone: Tone };

/** The target a copy's age is judged against, in hours (the schedule's, else the objective, else a day). */
export function targetHours(e: EngineCoverage): number {
  const t = e.rpo_target_hours ?? e.rpo_objective_hours ?? null;
  return t !== null && t > 0 ? t : 24;
}

/** "Last good copy" — fixed words per copy_state. */
export function copyStatus(e: EngineCoverage, now: number): Status {
  const age = fmtAgoWords(e.last_success_at, now);
  switch (e.copy_state ?? legacyCopyState(e)) {
    case "ok":
      return { word: age ?? "Copied", tone: "good" };
    case "stale":
      return { word: age ? `Stale · ${age}` : "Stale", tone: "warn" };
    case "partial":
      return { word: age ? `Partial · ${age}` : "Partial", tone: "warn" };
    case "failed":
      return { word: "Failed", tone: "bad" };
    case "unknown":
      return { word: "Couldn't check", tone: "warn" };
    case "not_applicable":
      return { word: "Turned off", tone: "muted" };
    default:
      return { word: "Never run", tone: "muted" };
  }
}

/** A server older than 2026-12-09 sends no copy_state; derive the closest honest one. */
function legacyCopyState(e: EngineCoverage): CopyState {
  if (e.covered === "not_applicable") return "not_applicable";
  if (e.last_success_at) return "ok";
  if (e.covered === "unknown") return "unknown";
  return "never";
}

/** "Age vs 24 h target" — the copy's age against the target it is held to. */
export function ageVsTarget(e: EngineCoverage, now: number): Status {
  const target = targetHours(e);
  const t = `${Math.round(target)} h`;
  const a = ageSeconds(e.last_success_at, now);
  if (a === null) return { word: `No copy · target ${t}`, tone: "muted" };
  const hours = a / 3600;
  const age = fmtAgeWords(a);
  return hours <= target
    ? { word: `${age === "just now" ? "Just now" : age} · within ${t}`, tone: "good" }
    : { word: `${age} · over ${t}`, tone: "warn" };
}

/** "Last test restore" — fixed words per verify_state. Only "fail" is red. */
export function verifyStatus(state: VerifyState | undefined, at: string | null | undefined, now: number): Status {
  const age = fmtAgoWords(at, now);
  switch (state ?? "never") {
    case "pass":
      return { word: age ? `Passed ${age}` : "Passed", tone: "good" };
    case "fail":
      return { word: "Failed", tone: "bad" };
    case "could_not_run":
      return { word: "Couldn't run", tone: "warn" };
    case "not_comparable":
      return { word: "Not comparable", tone: "warn" };
    case "not_applicable":
      return { word: "No test for this", tone: "muted" };
    default:
      return { word: "Never run", tone: "muted" };
  }
}

/** The verify state of a row, derived for a server older than 2026-12-09. */
export function rowVerifyState(e: EngineCoverage): VerifyState {
  if (e.verify_state) return e.verify_state;
  if (!e.last_verified) return "never";
  return e.last_verified.result === "pass" || e.last_verified.result === "success" ? "pass" : "fail";
}

/** "Where kept" — this host, a second disk, or off-host (verified or not). */
export function whereStatus(where: WhereKept | undefined): Status {
  switch (where ?? "none") {
    case "this_host":
      return { word: "This host only", tone: "warn" };
    case "second_disk":
      return { word: "Second disk on this host", tone: "warn" };
    case "off_host_pending":
      return { word: "Off-host · nothing sent yet", tone: "warn" };
    case "off_host":
      return { word: "Off-host · not verified", tone: "warn" };
    case "off_host_verified":
      return { word: "Off-host · verified", tone: "good" };
    default:
      return { word: "Nowhere yet", tone: "muted" };
  }
}

/** One chip inside the appliance backup row. */
export function componentStatus(state: ComponentState): Status {
  switch (state) {
    case "ok":
      return { word: "Copied", tone: "good" };
    case "partial":
      return { word: "Partial", tone: "warn" };
    case "failed":
      return { word: "Failed", tone: "bad" };
    case "skipped":
      return { word: "Skipped", tone: "warn" };
    case "unknown":
      return { word: "Not reported", tone: "warn" };
    default:
      return { word: "Never run", tone: "muted" };
  }
}

// ── the repository's honest state ───────────────────────────────────────────

/**
 * The states an operator has to tell apart for the search-copy store, derived
 * from the facts the server carries separately. Each has a different first action.
 */
export type RepositoryState = "ok" | "unregistered" | "damaged" | "unverified" | "unreachable";

export function repositoryState(repo: SnapshotRepositoryView | null, readFailed: boolean): RepositoryState {
  if (readFailed || !repo) return "unreachable";
  if (!repo.registered) return "unregistered";
  if (repo.verified === false) return "damaged";
  if (repo.verified === null) return "unverified";
  return "ok";
}

/** The state, preferring the more ACTIONABLE fact when two reads disagree. */
export function repositoryStateFrom(
  listRepo: SnapshotRepositoryView | null | undefined,
  policyRepo: SnapshotRepositoryView | null | undefined,
  listFailed: boolean,
): RepositoryState {
  const known = listRepo ?? policyRepo ?? null;
  if (known && !known.registered) return "unregistered";
  if (listFailed || !listRepo) return "unreachable";
  return repositoryState(listRepo, false);
}

export type RepositoryAdvice = { headline: string; remedy: string; doc: string; tone: Tone };

/** Where the backup and restore procedure lives in the bundled documentation. */
export const BACKUP_DOC = "/docs/deploy/back-up-and-restore";

/** The remedy for a broken search-copy store, or null when nothing is wrong with it. */
export function repositoryAdvice(state: RepositoryState): RepositoryAdvice | null {
  switch (state) {
    case "unregistered":
      return {
        headline: "Search copies are not set up.",
        remedy: "Nothing from log & event search is being copied. Re-run the installer on the host to set up the copy store.",
        doc: BACKUP_DOC, tone: "bad",
      };
    case "unreachable":
      return {
        headline: "Search copies cannot be read.",
        remedy: "Existing copies can neither be listed nor restored right now. Check that log & event search is running, then read this page again.",
        doc: BACKUP_DOC, tone: "bad",
      };
    case "damaged":
      return {
        headline: "Search copies failed their check.",
        remedy: "Treat every search copy as unproven. Take a fresh copy and delete nothing until a test restore passes.",
        doc: BACKUP_DOC, tone: "bad",
      };
    default:
      return null;
  }
}

// ── restore points ──────────────────────────────────────────────────────────

/** State word → tone. An in-progress copy is not yet a restore point. */
export function snapshotTone(state: string): Tone {
  switch ((state || "").toUpperCase()) {
    case "SUCCESS":
      return "good";
    case "PARTIAL":
      return "warn";
    case "FAILED":
    case "INCOMPATIBLE":
      return "bad";
    default:
      return "muted";
  }
}

/** Sentence-cased state for the screen ("In progress", not "IN_PROGRESS"). */
export function snapshotStateLabel(state: string): string {
  const s = (state || "").toUpperCase();
  if (!s) return "State not reported";
  if (s === "SUCCESS") return "Complete";
  const words = s.toLowerCase().split("_");
  return words[0].charAt(0).toUpperCase() + words[0].slice(1) + (words.length > 1 ? " " + words.slice(1).join(" ") : "");
}

/** Only a completed copy can be restored from. */
export function isRestorable(p: SnapshotView): boolean {
  const s = (p.state || "").toUpperCase();
  return s === "SUCCESS" || s === "PARTIAL";
}

/** A restore point's test-restore state, from its outcome (or the legacy boolean). */
export function snapshotVerifyState(p: SnapshotView): VerifyState {
  switch (p.restorable_outcome) {
    case "pass":
      return "pass";
    case "mismatch":
      return "fail";
    case "could_not_run":
      return "could_not_run";
    case "not_comparable":
      return "not_comparable";
    case "never":
      return "never";
  }
  if (p.restorable_verified === true) return "pass";
  if (p.restorable_verified === false) return "fail";
  return "never";
}

/** The one-line shard summary, or null when there is nothing to report. */
export function shardSummary(p: SnapshotView): string | null {
  const sh = p.shards;
  if (!sh || sh.total === 0 || sh.failed === 0) return null;
  return `${sh.failed} of ${sh.total} parts were not copied`;
}

// ── restore wizard ──────────────────────────────────────────────────────────

/** The namespace a renamed restore lands in (mirrors DefaultRestorePrefix). */
export const DEFAULT_RESTORE_PREFIX = "restored-";

/** Index names may not start with these; the same set the engine refuses. */
const BAD_PREFIX_CHARS = /[\s\\/*?"<>|,#:]/;

/** The name a renamed restore produces, or null when the prefix is unusable. */
export function restorePreview(index: string, prefix: string): string | null {
  const p = prefix.trim();
  if (!p) return null;                       // an empty prefix is an overwrite
  if (BAD_PREFIX_CHARS.test(p)) return null; // the engine would refuse it
  if (p.startsWith("_") || p.startsWith("-") || p.startsWith("+")) return null;
  return p + index;
}

/** True when the prefix is valid for every index in the selection. */
export function prefixUsable(indices: readonly string[], prefix: string): boolean {
  return indices.length > 0 && indices.every((n) => restorePreview(n, prefix) !== null);
}

/** Type-to-confirm: an exact, case-sensitive match after trimming whitespace. */
export function confirmMatches(typed: string, expected: string): boolean {
  return typed.trim() === expected.trim() && expected.trim() !== "";
}

// ── activity ────────────────────────────────────────────────────────────────

/** The operator's phrase for each operation kind. */
export function operationLabel(kind: string): string {
  switch (kind) {
    case "snapshot_create":
      return "Search copy";
    case "snapshot_delete":
      return "Delete a search copy";
    case "snapshot_restore":
      return "Restore";
    case "snapshot_verify":
      return "Test restore";
    default:
      return kind;
  }
}

/** A restore test is a verification; the test history is that slice of the activity. */
export function isRestoreTest(kind: string): boolean {
  return kind === "snapshot_verify";
}

/**
 * A restore test's outcome. The server's `outcome` wins; a server older than
 * 2026-12-09 sends only `match`, and the counts tell the three non-pass cases
 * apart. An operation that failed with NO result never reached a comparison:
 * it could not run — it did NOT fail a restore test.
 */
export function restoreTestOutcome(op: BackupOperation): VerifyOutcome | "running" {
  if (op.state === "running") return "running";
  const v = op.verify;
  if (v?.outcome) return v.outcome;
  if (v) {
    if (v.match) return "pass";
    if (v.restored_docs < 0) return "could_not_run";
    if (v.source_docs < 0) return "not_comparable";
    return op.error && !op.error.includes("did NOT match") ? "could_not_run" : "mismatch";
  }
  return op.state === "failed" ? "could_not_run" : "pass";
}

/** A restore test's state in the fixed vocabulary. */
export function restoreTestStatus(op: BackupOperation, now: number): Status {
  const o = restoreTestOutcome(op);
  if (o === "running") return { word: "Running", tone: "muted" };
  const state: VerifyState = o === "mismatch" ? "fail" : o;
  return verifyStatus(state, op.ended_at ?? op.started_at, now);
}

/** Any operation's outcome in plain words. */
export function operationStatus(op: BackupOperation, now: number): Status {
  if (isRestoreTest(op.kind)) return restoreTestStatus(op, now);
  if (op.state === "running") return { word: "Running", tone: "muted" };
  return op.state === "succeeded" ? { word: "Done", tone: "good" } : { word: "Failed", tone: "bad" };
}

/** One activity entry: retries of the same thing collapse into one line. */
export type ActivityEntry = {
  op: BackupOperation;   // the NEWEST of the group
  count: number;         // how many consecutive identical attempts it stands for
  word: string;
  tone: Tone;
};

/**
 * Groups the activity ring (newest first) so that consecutive attempts of the
 * same kind, on the same copy, with the same outcome read as ONE entry —
 * "Couldn't run · 3 attempts" instead of three alarming rows. A retry that
 * changed the outcome starts a new entry: that change is the news.
 */
export function groupActivity(ops: readonly BackupOperation[], now: number): ActivityEntry[] {
  const out: ActivityEntry[] = [];
  for (const op of ops) {
    const st = operationStatus(op, now);
    const prev = out[out.length - 1];
    const same = prev
      && prev.op.kind === op.kind
      && (prev.op.target?.snapshot ?? "") === (op.target?.snapshot ?? "")
      && prev.op.actor === op.actor
      && prev.tone === st.tone
      && wordKey(prev.word) === wordKey(st.word);
    if (same) { prev.count += 1; continue; }
    out.push({ op, count: 1, word: st.word, tone: st.tone });
  }
  return out;
}

/** "Passed 3 hours ago" and "Passed 2 days ago" are the same outcome. */
function wordKey(w: string): string {
  return w.replace(/\s+(\d+\s+\w+\s+ago|just now)$/, "");
}

/** Who started an operation, in words: a person, or the platform's own schedule. */
export function actorLabel(actor: string): string {
  if (actor.startsWith("system:")) return "Scheduled";
  return actor || "Unknown";
}

/**
 * The restore test's evidence in one sentence — counts, not a claim. Null for
 * an operation with no result.
 */
export function verifyEvidence(op: BackupOperation): string | null {
  const v = op.verify;
  if (!v) return null;
  switch (restoreTestOutcome(op)) {
    case "pass":
      return `${v.restored_docs} of ${v.source_docs} records matched`;
    case "mismatch":
      return `${v.restored_docs} records restored against ${v.source_docs} — they do not match`;
    case "not_comparable":
      return "Restored, but nothing in that copy could be compared fairly with live data";
    default:
      return null;
  }
}

// ── the three rows ──────────────────────────────────────────────────────────

/** The one next step a row needs, if any. */
export type NextStepKind =
  | "set_destination"   // open the off-host destination form
  | "turn_on"           // open the daily backup form
  | "install_applier"   // nothing on the host runs the schedule
  | "check_applier"     // the host tried and could not apply the schedule
  | "run_test"          // a test restore the page can run itself
  | "take_copy"         // a search copy the page can take itself
  | "host_test"         // a test restore that runs on the host
  | "turn_on_search"    // the search copy schedule is off
  | "features"          // device configuration backup is off
  | "check_logins"      // device captures are failing
  | "fix_store"         // the search copy store is broken
  | "see_failure"       // the newest copy failed
  | "none";

export type NextStep = { kind: NextStepKind; label: string };

export type ProtectionRow = {
  id: "appliance" | "search" | "devices";
  label: string;
  copy: Status;
  age: Status;
  test: Status;
  where: Status;
  next: NextStep;
  /** appliance only — one chip per store inside the backup. */
  chips: { id: string; label: string; status: Status }[];
  /** set when the schedule was turned off deliberately. */
  offByChoice: { by: string; at: string | null; reason: string } | null;
  /** device configurations only — "5 of 7 devices failing". */
  note: string | null;
};

function findEngine(c: BackupCoverageView, id: string): EngineCoverage | null {
  return c.engines.find((e) => e.id === id) ?? null;
}

function offByChoiceOf(e: EngineCoverage): ProtectionRow["offByChoice"] {
  if (e.schedule_state !== "off_by_choice") return null;
  return { by: e.schedule_off_by || "an administrator", at: e.schedule_off_at ?? null, reason: e.schedule_off_reason || "" };
}

/** The appliance backup's next step: setup first, then the schedule, then proof. */
function applianceNext(e: EngineCoverage, cfg: BackupConfig | null | undefined): NextStep {
  const copy = e.copy_state ?? legacyCopyState(e);
  const test = rowVerifyState(e);
  const hasDest = !!(cfg?.remote_url ?? "").trim();
  switch (e.schedule_state) {
    case "off_by_choice":
      return { kind: "none", label: "Nothing to do" };
    case "not_applied":
      return { kind: "install_applier", label: "Let the host run the daily backup" };
    case "apply_failed":
      return { kind: "check_applier", label: "Check the host's backup settings" };
    case "off":
    case undefined:
      if (!e.schedule?.enabled) {
        return hasDest
          ? { kind: "turn_on", label: "Turn on the daily backup" }
          : { kind: "set_destination", label: "Set the off-host destination" };
      }
  }
  if (copy === "failed") return { kind: "see_failure", label: "See why the last backup failed" };
  if (test === "never" || test === "fail" || test === "could_not_run") {
    return { kind: "host_test", label: "Run a test restore" };
  }
  return { kind: "none", label: "Nothing to do" };
}

function searchNext(e: EngineCoverage, repo: RepositoryState): NextStep {
  if (repo === "unregistered" || repo === "unreachable" || repo === "damaged") {
    return { kind: "fix_store", label: "Fix search copies" };
  }
  if (e.schedule_state === "off") return { kind: "turn_on_search", label: "Turn the schedule on" };
  if (e.schedule_state === "off_by_choice") return { kind: "none", label: "Nothing to do" };
  const copy = e.copy_state ?? legacyCopyState(e);
  if (copy === "never") return { kind: "take_copy", label: "Take a copy now" };
  const test = rowVerifyState(e);
  if (test !== "pass") return { kind: "run_test", label: "Run a test restore" };
  return { kind: "none", label: "Nothing to do" };
}

function devicesNext(e: EngineCoverage): NextStep {
  const copy = e.copy_state ?? legacyCopyState(e);
  if (copy === "not_applicable") return { kind: "features", label: "Turn on in Features" };
  if (copy === "failed" || copy === "partial") return { kind: "check_logins", label: "Check device logins" };
  return { kind: "none", label: "Nothing to do" };
}

/**
 * The three rows of the page: the appliance backup (settings, flows, metrics
 * and secrets travel in it), log & event search copies, and device
 * configurations. A missing row is left out rather than invented.
 */
export function protectionRows(
  coverage: BackupCoverageView | null,
  cfg: BackupConfig | null | undefined,
  repo: RepositoryState,
  now: number,
): ProtectionRow[] {
  if (!coverage) return [];
  const rows: ProtectionRow[] = [];
  const bundle = findEngine(coverage, "system_bundle");
  if (bundle) {
    const comps = bundle.components ?? ["postgres", "clickhouse", "victoriametrics", "secrets_tls"].map((id) => ({
      id, state: (findEngine(coverage, id)?.last_success_at ? "ok" : "never") as ComponentState,
    }));
    rows.push({
      id: "appliance",
      label: engineLabel(bundle),
      copy: copyStatus(bundle, now),
      age: ageVsTarget(bundle, now),
      test: verifyStatus(rowVerifyState(bundle), bundle.verify_at ?? bundle.last_verified?.at, now),
      where: whereStatus(bundle.where),
      next: applianceNext(bundle, cfg),
      chips: comps.map((c) => ({ id: c.id, label: componentLabel(c.id), status: componentStatus(c.state) })),
      offByChoice: offByChoiceOf(bundle),
      note: null,
    });
  }
  const search = findEngine(coverage, "opensearch");
  if (search) {
    rows.push({
      id: "search",
      label: "Log & event search copies",
      copy: copyStatus(search, now),
      age: ageVsTarget(search, now),
      test: verifyStatus(rowVerifyState(search), search.verify_at ?? search.last_verified?.at, now),
      where: whereStatus(search.where ?? "this_host"),
      next: searchNext(search, repo),
      chips: [],
      offByChoice: offByChoiceOf(search),
      note: null,
    });
  }
  const devices = findEngine(coverage, "device_configs");
  if (devices) {
    const off = (devices.copy_state ?? legacyCopyState(devices)) === "not_applicable";
    rows.push({
      id: "devices",
      label: engineLabel(devices),
      copy: copyStatus(devices, now),
      age: off ? { word: "—", tone: "muted" } : ageVsTarget(devices, now),
      test: verifyStatus(devices.verify_state ?? "not_applicable", null, now),
      where: whereStatus(devices.where ?? (off ? "none" : "this_host")),
      next: devicesNext(devices),
      chips: [],
      offByChoice: null,
      note: devices.devices_failing && devices.devices
        ? `${devices.devices_failing} of ${devices.devices} devices failing`
        : null,
    });
  }
  return rows;
}

// ── the headline ────────────────────────────────────────────────────────────

export type HeadlineState = "protected" | "at_risk" | "not_protected" | "off_by_choice" | "unknown";

export type Headline = {
  state: HeadlineState;
  /** ONE sentence: the specific condition that decided it. */
  reason: string;
  /** The one primary action, or null when there is nothing to press. */
  action: NextStep | null;
};

export function headlineLabel(state: HeadlineState): string {
  switch (state) {
    case "protected":
      return "Protected";
    case "at_risk":
      return "At risk";
    case "not_protected":
      return "Not protected";
    case "off_by_choice":
      return "Off by choice";
    default:
      return "Unknown";
  }
}

export function headlineTone(state: HeadlineState): Tone {
  switch (state) {
    case "protected":
      return "good";
    case "at_risk":
      return "warn";
    case "not_protected":
      return "bad";
    default:
      return "muted";
  }
}

/** "turned off by Rao on 9 Dec 2026: development lab". */
export function offByChoiceSentence(o: NonNullable<ProtectionRow["offByChoice"]>): string {
  const when = fmtDate(o.at);
  return `turned off by ${o.by}${when ? ` on ${when}` : ""}${o.reason ? `: “${o.reason}”` : ""}`;
}

/**
 * The page's verdict, worst true statement first. Never green from nothing:
 * an unreadable coverage table is Unknown, and Protected needs a recent copy
 * of the appliance kept off this host AND a passed test restore.
 */
export function headline(rows: readonly ProtectionRow[], coverageRead: boolean, repo: RepositoryState): Headline {
  if (!coverageRead) {
    return { state: "unknown", reason: "The protection status could not be read.", action: null };
  }
  const app = rows.find((r) => r.id === "appliance");
  const search = rows.find((r) => r.id === "search");
  if (!app) return { state: "unknown", reason: "The platform did not report the appliance backup.", action: null };

  // 1. Broken: a failed copy, a failed restore test, or a broken copy store.
  if (search && (repo === "unregistered" || repo === "unreachable" || repo === "damaged")) {
    return { state: "not_protected", reason: "Search copies cannot be made or restored right now.", action: search.next };
  }
  for (const r of [app, search]) {
    if (!r) continue;
    if (r.copy.tone === "bad") {
      return { state: "not_protected", reason: `The last ${r.id === "appliance" ? "appliance backup" : "search copy"} failed.`, action: r.next };
    }
    if (r.test.tone === "bad") {
      return { state: "not_protected", reason: `The last test restore of the ${r.id === "appliance" ? "appliance backup" : "search copies"} failed.`, action: r.next };
    }
  }
  // 2. A deliberate decision is stated, neutrally, with who and why.
  if (app.offByChoice) {
    return {
      state: "off_by_choice",
      reason: `The daily appliance backup was ${offByChoiceSentence(app.offByChoice)}.`,
      action: search && search.next.kind !== "none" ? search.next : null,
    };
  }
  // 3. Never set up.
  if (app.next.kind === "set_destination" || app.next.kind === "turn_on") {
    return { state: "not_protected", reason: "The appliance has never been backed up. Three steps set it up.", action: app.next };
  }
  // 4. Set up, but something is not yet true.
  if (app.next.kind === "install_applier") {
    return { state: "at_risk", reason: "The daily backup is on, but nothing on the host is running it.", action: app.next };
  }
  if (app.next.kind === "check_applier") {
    return { state: "at_risk", reason: "The host could not apply the daily backup settings.", action: app.next };
  }
  for (const r of [app, search]) {
    if (!r) continue;
    if (r.copy.tone === "warn" || r.copy.tone === "muted") {
      return { state: "at_risk", reason: `${r.label}: ${r.copy.word.toLowerCase()}.`, action: r.next.kind === "none" ? null : r.next };
    }
  }
  if (app.where.tone !== "good") {
    return { state: "at_risk", reason: "The appliance backup is not kept off this host, verified.", action: { kind: "set_destination", label: "Set the off-host destination" } };
  }
  for (const r of [app, search]) {
    if (!r) continue;
    if (r.test.tone !== "good") {
      return { state: "at_risk", reason: `${r.label}: test restore ${r.test.word.toLowerCase()}.`, action: r.next.kind === "none" ? null : r.next };
    }
  }
  return {
    state: "protected",
    reason: "Recent copies exist, the appliance backup is kept off this host, and test restores pass.",
    action: search ? { kind: "run_test", label: "Run a test restore" } : null,
  };
}

// ── first-time setup ────────────────────────────────────────────────────────

export type SetupStep = { n: number; title: string; done: boolean; action: NextStep };

/**
 * The numbered steps shown while the appliance backup has never been set up
 * (schedule off, and not by anyone's choice). Null once it is.
 */
export function setupSteps(rows: readonly ProtectionRow[], cfg: BackupConfig | null | undefined): SetupStep[] | null {
  const app = rows.find((r) => r.id === "appliance");
  if (!app || app.offByChoice) return null;
  if (app.next.kind !== "set_destination" && app.next.kind !== "turn_on") return null;
  const hasDest = !!(cfg?.remote_url ?? "").trim();
  return [
    { n: 1, title: "Set the off-host destination", done: hasDest, action: { kind: "set_destination", label: "Set destination" } },
    { n: 2, title: "Turn on the daily backup", done: !!cfg?.schedule_enabled, action: { kind: "turn_on", label: "Turn on" } },
    { n: 3, title: "Run a test restore", done: app.test.tone === "good", action: { kind: "host_test", label: "How to test" } },
  ];
}

// ── what an outage right now would cost ─────────────────────────────────────

export type LossWindow = {
  hours: number;
  engine: string;
  /** True when at least one copied store did not report an age — the window is a floor. */
  partial: boolean;
  /** Stores with NO copy at all: losing the host loses everything in them. */
  uncopied: string[];
};

/** The stores the loss window is about (the bundle row is the container, not a store). */
const LOSS_STORES = ["postgres", "clickhouse", "victoriametrics", "secrets_tls", "opensearch", "device_configs"];

/**
 * "Would lose" comes from REALITY, not from the target. A store with NO copy
 * is named outright — skipping it (as the page used to) reported a loss window
 * of hours for an appliance that would in fact lose everything in it.
 */
export function lossWindow(coverage: BackupCoverageView | null): Measured<LossWindow> {
  if (!coverage) return { measured: false, reason: "the protection status could not be read" };
  const relevant = coverage.engines.filter(
    (e) => LOSS_STORES.includes(e.id) && (e.copy_state ?? legacyCopyState(e)) !== "not_applicable",
  );
  if (relevant.length === 0) {
    return { measured: false, reason: "the platform reported no store it is responsible for protecting" };
  }
  let worst: { hours: number; engine: string } | null = null;
  let partial = false;
  const uncopied: string[] = [];
  for (const e of relevant) {
    if (!e.last_success_at && (e.copy_state ?? legacyCopyState(e)) !== "unknown") {
      uncopied.push(engineLabel(e));
      continue;
    }
    const m = measured(e.rpo_hours, e.rpo_detail);
    if (!m.measured) { partial = true; continue; }
    if (!worst || m.value > worst.hours) worst = { hours: m.value, engine: engineLabel(e) };
  }
  if (!worst && uncopied.length === 0) {
    return { measured: false, reason: "no store reported the age of its last good copy" };
  }
  return { measured: true, value: { hours: worst?.hours ?? 0, engine: worst?.engine ?? "", partial, uncopied } };
}

/** "Everything in Metrics history (never copied)", "up to 3d 04h", or "at least …". */
export function lossWindowText(v: LossWindow): string {
  if (v.uncopied.length > 0) {
    const list = v.uncopied.length <= 2 ? v.uncopied.join(" and ") : `${v.uncopied.length} stores`;
    return `Everything in ${list} — never copied`;
  }
  return `${v.partial ? "at least " : "up to "}${fmtHours(v.hours)}`;
}

// ── settings lines ──────────────────────────────────────────────────────────

/** The host applier's fallback when no count is stored (dataprotect.BackupRetainApplierDefault). */
export const BUNDLE_RETAIN_DEFAULT = 7;

/**
 * What the stored appliance-backup retention does, in one sentence. Three
 * states, never two: a chosen count, a deliberate 0, and absent.
 */
export function retentionSentence(n: number | null | undefined): string {
  if (n === null || n === undefined) return `Not set. The host keeps ${BUNDLE_RETAIN_DEFAULT}.`;
  if (n === 0) return "Pruning off. Every copy kept.";
  if (n === 1) return "The host keeps the newest copy only.";
  return `The host keeps the ${n} newest copies.`;
}

/** Upper bound, mirroring dataprotect.backupRetainMax. */
export const BUNDLE_RETAIN_MAX = 365;

/** Parse the retention field. An empty box is "not set" (null), NOT 0. */
export function parseRetention(raw: string): { ok: true; value: number | null } | { ok: false } {
  const s = raw.trim();
  if (s === "") return { ok: true, value: null };
  if (!/^\d+$/.test(s)) return { ok: false };
  const n = Number(s);
  if (n > BUNDLE_RETAIN_MAX) return { ok: false };
  return { ok: true, value: n };
}

/** The sentence under the retention box, given what is TYPED and what is STORED. */
export function retentionHint(
  typed: number | null | undefined,
  stored: number | null | undefined,
): string {
  const cleared = typed === null || typed === undefined;
  if (cleared && stored !== null && stored !== undefined) {
    return `Clearing is not a change. Saving keeps ${stored}.`;
  }
  return retentionSentence(typed);
}

const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/**
 * A cron expression as a sentence, or null when it is not one of the three
 * shapes this platform actually schedules. NULL, never a guess.
 */
export function scheduleWords(cron: string | null | undefined, timezone?: string | null): string | null {
  const c = (cron ?? "").trim();
  if (!c) return null;
  const f = c.split(/\s+/);
  if (f.length !== 5) return null;
  const [mi, hh, dom, mon, dow] = f;
  if (!/^\d{1,2}$/.test(mi) || !/^\d{1,2}$/.test(hh)) return null;
  if (Number(mi) > 59 || Number(hh) > 23) return null;
  const at = `${hh.padStart(2, "0")}:${mi.padStart(2, "0")}`;
  const tz = (timezone ?? "").trim() || "UTC";
  if (mon !== "*") return null;
  if (dom === "*" && dow === "*") return `Daily at ${at} ${tz}`;
  if (dom === "*" && /^[0-6]$/.test(dow)) return `Weekly on ${WEEKDAYS[Number(dow)]} at ${at} ${tz}`;
  if (dow === "*" && /^\d{1,2}$/.test(dom) && Number(dom) >= 1 && Number(dom) <= 31) {
    return `Monthly on day ${Number(dom)} at ${at} ${tz}`;
  }
  return null;
}

/** How long copies are kept, in plain words, or the reason there is no rule. */
export function keptForText(r: CoverageRetention | null | undefined): Measured<string> {
  const m = measured(r, "the platform did not report how long copies are kept");
  if (!m.measured) return m;
  const v = m.value;
  const parts: string[] = [];
  if (v.max_count !== null && v.max_count !== undefined) {
    parts.push(v.max_count === 1 ? "1 copy" : `${v.max_count} copies`);
  }
  if (v.max_age_days) parts.push(v.max_age_days === 1 ? "1 day" : `${v.max_age_days} days`);
  if (parts.length === 0) {
    return { measured: false, reason: v.detail || "no rule bounds how long copies are kept" };
  }
  return { measured: true, value: parts.join(" · ") };
}

/** The search-copy policy's retention, in the same words as the table. */
export function policyRetentionWords(maxCount: number, maxAgeDays: number): string {
  const parts = [maxCount === 1 ? "1 copy" : `${maxCount} copies`];
  if (maxAgeDays > 0) parts.push(maxAgeDays === 1 ? "1 day" : `${maxAgeDays} days`);
  return `Keep ${parts.join(" · ")}`;
}

/** The daily appliance backup's schedule state in words. */
export function scheduleStateWord(s: ScheduleState | undefined, cronWords: string | null): Status {
  switch (s) {
    case "on":
      return { word: cronWords ?? "On", tone: "good" };
    case "off_by_choice":
      return { word: "Off by choice", tone: "muted" };
    case "not_applied":
      return { word: "On · not running on the host", tone: "warn" };
    case "apply_failed":
      return { word: "On · the host could not apply it", tone: "warn" };
    default:
      return { word: "Off", tone: "muted" };
  }
}
