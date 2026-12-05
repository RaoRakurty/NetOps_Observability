// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// overviewModel.ts — the words and links of the Security Overview, kept out of
// the components so every rule below is a unit test.
//
// The server (internal/secoverview) owns the numbers and their honesty: a
// section whose source could not be read arrives with state !== "ok" and no
// numbers, and an item whose producer does not exist yet arrives "coming".
// This file only names things — it never invents a count, and it has no path
// that turns an absent number into a zero.

import type {
  SecOverviewAttentionItem, SecOverviewCoverageRow, SecOverviewFix, SecOverviewSourceState,
} from "../../services/api";
import type { StatusKind } from "../../components/kit";

/** Deep links of the pages each number comes from. */
export const LINKS = {
  advisories: "#/security/advisories",
  findings: "#/security/compliance/exposures",
  compliance: "#/security/compliance",
  drift: "#/infrastructure/config-drift",
} as const;

/** The in-page anchor of the notifications section (the strip scrolls to it). */
export const NOTIFICATIONS_ANCHOR = "sec-ov-notifications";

/** Why a section has no numbers. */
export function sourceWords(s: SecOverviewSourceState | string | undefined): string {
  switch (s) {
    case "off": return "Not enabled";
    case "denied": return "No access";
    case "unlicensed": return "Not in your licence";
    default: return "Could not be read";
  }
}

type AttentionCopy = { label: string; href?: string; anchor?: string };

const ATTENTION: Record<string, AttentionCopy> = {
  critical_advisories: { label: "Critical advisories", href: LINKS.advisories },
  critical_notifications: { label: "Critical alerts not acknowledged", anchor: NOTIFICATIONS_ANCHOR },
  critical_controls: { label: "Critical controls failing", href: LINKS.findings },
  drifted_devices: { label: "Devices drifted from golden", href: LINKS.drift },
  config_regressions: { label: "Critical config regressions" },
  certificate_expiry: { label: "Certificates expiring" },
  telemetry_stopped: { label: "Telemetry stopped" },
};

export function attentionCopy(key: string): AttentionCopy {
  return ATTENTION[key] ?? { label: key.replace(/_/g, " ") };
}

/** The one-line sub-text under an attention item's count. */
export function attentionSub(it: SecOverviewAttentionItem): string {
  if (it.state === "coming") return `Coming with ${it.coming_with ?? "a later release"}`;
  if (it.state !== "ok") return sourceWords(it.source);
  if (typeof it.devices === "number") return `${it.devices.toLocaleString()} ${it.devices === 1 ? "device" : "devices"}`;
  return "";
}

/** Severity → chip kind (critical/high red, medium amber, low/info blue). */
export function severityKind(sev: string): StatusKind {
  const s = (sev || "").toLowerCase();
  if (s === "critical" || s === "high") return "critical";
  if (s === "medium" || s === "warning") return "warning";
  if (s === "low" || s === "info") return "info";
  return "neutral";
}

/** Sentence-case a severity word for display. */
export function sevLabel(sev: string): string {
  const s = (sev || "").trim();
  return s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : "Unknown";
}

/** How a notification was delivered, in words. */
export function deliveredWords(code: string): string {
  switch (code) {
    case "sent": return "Sent";
    case "digest": return "Waiting for the daily digest";
    case "digested": return "Sent in the daily digest";
    case "shown": return "Shown in Correlix only";
    case "held": return "Held for a maintenance window";
    case "pending": return "Sending";
    case "flapping": return "Folded into a flapping notice";
    case "dropped": return "Not sent, cleared first";
    default: return "—";
  }
}

/** The fix line of a ranked fix. */
export function fixLine(f: SecOverviewFix): string {
  switch (f.fix_kind) {
    case "upgrade": return `Upgrade: ${f.fix ?? ""}`.trim();
    case "workaround": return `Workaround: ${f.fix ?? ""}`.trim();
    case "configure": return `Configure: ${f.fix ?? ""}`.trim();
    case "review":
      return f.kind === "drift"
        ? "Compare with golden, then restore it or accept the change"
        : "Open the control for its fix";
    default: return "See the vendor advisory";
  }
}

export function fixHref(f: SecOverviewFix): string {
  if (f.kind === "advisory") return LINKS.advisories;
  if (f.kind === "drift") return LINKS.drift;
  return LINKS.findings;
}

/** The fix list's sources that could not be read, in words. */
export function missingWords(missing: string[]): string {
  const name: Record<string, string> = { advisory: "advisories", hardening: "hardening controls", drift: "configuration drift" };
  return missing.map((m) => name[m] ?? m).join(", ");
}

/** A coverage row in words: the count it is about and why. */
export function coverageWords(r: SecOverviewCoverageRow): { count: string; reason: string } {
  const n = (v?: number) => (typeof v === "number" ? v.toLocaleString() : "—");
  const d = r.detail ? `: ${r.detail}` : "";
  switch (r.key) {
    case "no_backup_login": return { count: n(r.devices), reason: "No backup login set, so configurations cannot be read" };
    case "config_backup_off": return { count: n(r.devices), reason: "Configuration backup is turned off" };
    case "no_config_backup": return { count: n(r.devices), reason: "No configuration backup yet" };
    case "os_version_unknown": return { count: n(r.devices), reason: "OS version unknown, so advisories are not assessed" };
    case "advisory_unassessed": return { count: n(r.devices), reason: `Advisories not assessed${d}` };
    case "no_hardening_rules": return { count: n(r.devices), reason: `Not checked: no rules for this platform${d}` };
    case "platform_unresolved": return { count: n(r.devices), reason: "Not checked: platform not recognised" };
    case "dialect_not_licensed": return { count: n(r.devices), reason: "Not checked: platform not in your licence" };
    case "advisory_sources_unreachable": return { count: n(r.sources), reason: `Advisory sources unreachable${d}` };
    case "backup_login_unknown": return { count: "—", reason: `Backup login: ${sourceWords(r.source).toLowerCase()}` };
    case "config_backup_unknown": return { count: "—", reason: `Configuration backups: ${sourceWords(r.source).toLowerCase()}` };
    case "advisory_coverage_unknown": return { count: "—", reason: `Advisory coverage: ${sourceWords(r.source).toLowerCase()}` };
    case "hardening_coverage_unknown": return { count: "—", reason: `Hardening coverage: ${sourceWords(r.source).toLowerCase()}` };
    default: return { count: n(r.devices ?? r.sources), reason: r.key.replace(/_/g, " ") };
  }
}

/** The unit a coverage row counts. */
export function coverageUnit(r: SecOverviewCoverageRow): string {
  if (typeof r.sources === "number") return r.sources === 1 ? "source" : "sources";
  if (typeof r.devices === "number") return r.devices === 1 ? "device" : "devices";
  return "";
}

/** "3 h ago"-style age of an instant, for a freshness line. */
export function ageOf(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "never";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "unknown";
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 90) return "just now";
  const m = Math.round(s / 60);
  if (m < 90) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}
