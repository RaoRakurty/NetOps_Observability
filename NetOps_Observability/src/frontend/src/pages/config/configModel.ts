// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// configModel.ts — the PURE adapters behind the configuration-backup surfaces
// (the device Configuration panel and the fleet Config drift list).
//
// Every judgement an operator reads about a device configuration is computed
// here, never inline in a component, so the honesty rules live in ONE place:
//
//  · "unknown" is a real answer. A device that was never captured, or that has
//    no golden baseline to compare against, is UNKNOWN — never silently
//    "in sync". An absence of assessment is never rendered as a clean result.
//  · A failed capture is not a passing state: it colours as a failure and
//    carries the reason the backend gave.
//  · Nothing here trusts the payload. The transport is an external boundary
//    (§3 zero trust), so every field is coerced and any unrecognised drift or
//    state value collapses to "unknown" rather than being displayed verbatim.
//  · Config TEXT is device-authored and untrusted. These helpers only ever
//    return DATA — line records tagged with a kind. Rendering is escaped React
//    text; nothing here produces markup and no consumer may use an HTML sink.

import type { ConfigDrift, ConfigStatus, SyncState } from "../../services/api";
import type { StatusKind } from "../../components/kit";

export type Tone = "" | "good" | "warn" | "bad";

// ── drift vocabulary ────────────────────────────────────────────────────────

const DRIFT_VALUES: readonly string[] = ["in_sync", "changed", "drifted", "unknown"];

/** Coerce an untrusted wire value to one of the four drift verdicts. */
export function driftOf(v: unknown): ConfigDrift {
  const s = String(v ?? "");
  return DRIFT_VALUES.includes(s) ? (s as ConfigDrift) : "unknown";
}

export const DRIFT_LABEL: Record<ConfigDrift, string> = {
  in_sync: "In sync",
  changed: "Changed",
  drifted: "Drifted",
  unknown: "Unknown",
};

export function driftTone(d: ConfigDrift): Tone {
  switch (d) {
    case "in_sync": return "good";
    case "changed": return "warn";
    case "drifted": return "bad";
    default: return "";
  }
}

export const DRIFT_HELP: Record<ConfigDrift, string> = {
  in_sync: "This capture matches the golden baseline exactly.",
  changed: "This capture differs from the capture before it.",
  drifted: "This capture differs from the golden baseline.",
  unknown: "This capture failed.",
};

// ── the SYNC verdict (owner 2026-12-02) ─────────────────────────────────────
// Is the device's running configuration the golden one? A check compares it
// read-only (nothing stored); a backup feeds the same verdict. `changed` is the
// version TIMELINE's word and never a sync state — a device restored to its
// golden is in sync, however different it is from the backup before.

const SYNC_VALUES: readonly string[] = ["in_sync", "drifted", "no_baseline", "unknown"];

/** Coerce an untrusted wire value to one of the four sync verdicts. A legacy
 *  "changed" from an older server says nothing about golden → unknown. */
export function syncOf(v: unknown): SyncState {
  const s = String(v ?? "");
  return SYNC_VALUES.includes(s) ? (s as SyncState) : "unknown";
}

export const SYNC_LABEL: Record<SyncState, string> = {
  in_sync: "In sync",
  drifted: "Drifted",
  no_baseline: "No baseline",
  unknown: "Unknown",
};

export const SYNC_KIND: Record<SyncState, StatusKind> = {
  in_sync: "in-sync",
  drifted: "bad",
  no_baseline: "neutral",
  unknown: "unknown",
};

export const SYNC_HELP: Record<SyncState, string> = {
  in_sync: "The running configuration matches the golden baseline.",
  drifted: "The running configuration differs from the golden baseline.",
  no_baseline: "No golden baseline is set, so there is nothing to compare with.",
  unknown: "Not checked yet.",
};

/** Sync filter chips for the fleet list. "" = every state. */
export const SYNC_FILTERS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "All" },
  { value: "in_sync", label: "In sync" },
  { value: "drifted", label: "Drifted" },
  { value: "no_baseline", label: "No baseline" },
  { value: "unknown", label: "Unknown" },
];

/** Compact age: "45s", "3m", "2h", "4d". "" for an unreadable time. */
export function ageShort(iso: string | null | undefined, now: number = Date.now()): string {
  const t = iso ? new Date(iso).getTime() : NaN;
  if (!Number.isFinite(t)) return "";
  const s = Math.max(0, Math.floor((now - t) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

export type SyncBadge = { state: SyncState; label: string; kind: StatusKind; help: string };

/** The device's sync chip: the verdict, and for unknown the REASON. */
export function syncBadge(s: ConfigStatus | null | undefined): SyncBadge {
  const state = syncOf(s?.state);
  const reason = String(s?.last_error ?? "").trim();
  const help = state === "unknown" && reason ? reason : SYNC_HELP[state];
  return { state, label: SYNC_LABEL[state], kind: SYNC_KIND[state], help };
}

/** "Checked 3m ago · verified 1h ago" — when, and how, the verdict was made. */
export function checkedLine(s: ConfigStatus | null | undefined, now: number = Date.now()): string {
  const checked = ageShort(s?.last_checked_at, now);
  if (!checked) return "Not checked yet";
  const by = s?.check_method === "backup" ? " by a backup" : "";
  const verified = ageShort(s?.last_verified_at, now);
  return `Checked ${checked} ago${by}${verified ? ` · verified ${verified} ago` : ""}`;
}

// ── the automatic baseline (owner decision 2026-12-01) ──────────────────────
// A device with no golden gets its first successful backup as the baseline,
// marked as automatic. The operator's "Set golden" always replaces it.

export const AUTO_BASELINE_LABEL = "Auto baseline";
export const AUTO_BASELINE_HINT = "Set automatically from the first backup — choose another version any time";
export const NO_GOLDEN_YET = "No golden baseline yet — the next successful backup becomes it.";

/** True only for a version that IS golden and whose mark was set automatically.
 *  Untrusted payload: anything but a literal `true` on both fields is false. */
export function isAutoBaseline(v: { golden?: unknown; golden_auto?: unknown } | null | undefined): boolean {
  return v?.golden === true && v?.golden_auto === true;
}

// ── the backup login ────────────────────────────────────────────────────────

/** Where the device login is set: Administration → Discovery → Device Logins. */
export const BACKUP_LOGIN_HREF = "#/admin/discovery/logins";
/** The code "Back up now" answers with (409) when the device has no login. */
export const BACKUP_LOGIN_CODE = "backup_login_missing";
export const BACKUP_LOGIN_MISSING_MESSAGE =
  "Correlix needs a read-only SSH login for your devices to back them up, run diagnostics or capture packets. Set it under Administration → Discovery → Device Logins.";

/** Whether a caught "Back up now" error is the no-login refusal. */
export function isLoginMissing(e: unknown): boolean {
  const m = String((e as Error | undefined)?.message ?? e ?? "");
  return /^409\b/.test(m) && m.includes(BACKUP_LOGIN_CODE);
}

// ── formatting ──────────────────────────────────────────────────────────────

/** Short, copy-safe version id. The full sha stays available as a title/tooltip. */
export function shortSha(sha: string | null | undefined, n = 12): string {
  const s = String(sha ?? "");
  return s.length > n ? s.slice(0, n) : s;
}

export function fmtBytes(n: number | undefined): string {
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) return "—";
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(1)} MB`;
}

/** "+12 / −3", or an em dash when the backend reported no counts. */
export function fmtChurn(added?: number, removed?: number): string {
  const a = Number.isFinite(Number(added)) ? Number(added) : null;
  const r = Number.isFinite(Number(removed)) ? Number(removed) : null;
  if (a === null && r === null) return "—";
  return `+${a ?? 0} / −${r ?? 0}`;
}

// ── unified diff → renderable line records ──────────────────────────────────

export type DiffLineKind = "add" | "del" | "meta" | "hunk" | "ctx";
export type DiffLine = { kind: DiffLineKind; text: string };

/**
 * Split a unified diff into tagged lines so the renderer can colour +/- WITHOUT
 * parsing markup. The returned `text` is the raw line; the caller renders it as
 * an escaped text node. No HTML is produced here, by construction.
 */
export function diffLines(unified: string | null | undefined): DiffLine[] {
  const body = String(unified ?? "").replace(/\r\n?/g, "\n");
  if (body === "") return [];
  const raw = body.split("\n");
  if (raw.length > 0 && raw[raw.length - 1] === "") raw.pop();
  return raw.map((text): DiffLine => {
    if (text.startsWith("+++") || text.startsWith("---") || text.startsWith("diff ")) {
      return { kind: "meta", text };
    }
    if (text.startsWith("@@")) return { kind: "hunk", text };
    if (text.startsWith("+")) return { kind: "add", text };
    if (text.startsWith("-")) return { kind: "del", text };
    return { kind: "ctx", text };
  });
}

// ── failure classification ──────────────────────────────────────────────────

// The API client throws `Error("<status> <statusText>: <body>")`. These are the
// only four failures the configuration surfaces treat as PRODUCT states rather
// than as errors.
export type ApiFailure = "off" | "forbidden" | "busy" | "other";

export function classifyError(e: unknown): ApiFailure {
  const m = String((e as Error | undefined)?.message ?? e ?? "");
  // 404 (route absent) and 501 (not implemented) both mean the same thing to an
  // operator: the deployment does not run config backup.
  if (/^404\b/.test(m) || /^501\b/.test(m)) return "off";
  if (/^403\b/.test(m)) return "forbidden";
  if (/^429\b/.test(m)) return "busy";
  return "other";
}

export const FEATURE_LABEL = "Configuration backup"; // its switch on the Features page
export const FEATURE_OFF_MESSAGE = "Configuration backup is off";
export const FEATURE_OFF_HINT =
  "Turn it on to back up device configurations, compare them with a baseline and track drift.";
export const NO_PERMISSION_MESSAGE =
  "You do not have permission to do that — this action needs infrastructure write access.";
export const BACKUP_BUSY_MESSAGE = "A backup is already running for this device.";

/** The one place a caught error becomes operator-facing copy for an action. */
export function actionErrorMessage(e: unknown): string {
  switch (classifyError(e)) {
    case "off": return `${FEATURE_OFF_MESSAGE}.`;
    case "forbidden": return NO_PERMISSION_MESSAGE;
    case "busy": return BACKUP_BUSY_MESSAGE;
    default: return String((e as Error | undefined)?.message ?? e ?? "The request failed.");
  }
}
