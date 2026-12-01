// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// irisAdminModel — the pure rules behind Administration → Iris (AI models and
// Knowledge). No React and no fetches: every row's chip, every one-line fact
// and every "what happens next" sentence is decided here, so each state is
// unit tested (irisAdminModel.test.ts) and the components only lay them out.

import type {
  AIModelsState,
  AITenantConfig,
  AITenantRow,
  CopilotConfig,
  OrgContextFact,
  OrgContextVersion,
  ProviderTestResult,
  Runbook,
  RunbookStarter,
  RunbookVersion,
} from "../../../services/api";
import type { StatusKind } from "../../../components/kit";
import { providerLabel } from "../../../iris/connectModel";

/** Where the switches and the licence live (nav.tsx routes). */
export const FEATURES_HREF = "#/platform/features";
export const LICENCE_HREF = "#/admin/licence";

export type Chip = { kind: StatusKind; label: string };

// ── AI models ───────────────────────────────────────────────────────────────

/** Row 1 — the licence and the console switch for model-backed Iris. */
export function licenceRow(m: AIModelsState | undefined, isPlatformAdmin: boolean): { chip: Chip; fact: string } {
  if (!m) return { chip: { kind: "unknown", label: "Unknown" }, fact: "The licence state could not be read." };
  if (m.state === "unlicensed") {
    return { chip: { kind: "warn", label: "Not licensed" }, fact: "Iris answers from your data. AI answers need the Iris AI add-on." };
  }
  if (m.state === "off" || !m.models_on) {
    return {
      chip: { kind: "off", label: "Off" },
      fact: isPlatformAdmin ? "Licensed. Turn on Iris AI models under Features." : "Licensed. Your platform administrator turns models on.",
    };
  }
  return {
    chip: { kind: "ok", label: "On" },
    fact: m.investigations_on ? "AI models and AI investigations are on." : "AI models are on. AI investigations are off.",
  };
}

/** When a test ran, in plain words ("Nov 28, 09:12 UTC"). */
export function testedWhen(at: string | undefined): string {
  if (!at) return "";
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return "";
  const mon = d.toLocaleString("en-US", { month: "short", timeZone: "UTC" });
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${mon} ${String(d.getUTCDate()).padStart(2, "0")}, ${hh}:${mm} UTC`;
}

/** Did every model of a test answer? A single-model result counts as one. */
export function testPassed(r: ProviderTestResult | null | undefined): boolean | null {
  if (!r) return null;
  return r.tiers?.length ? r.tiers.every((t) => t.ok) : r.ok;
}

/** Row 2 — the platform model connection. */
export function platformModelRow(cfg: CopilotConfig): { chip: Chip; fact: string; action: "Connect" | "Change" } {
  if (!cfg.key_present) {
    return { chip: { kind: "warn", label: "Not connected" }, fact: "Iris answers from your data until a model is connected.", action: "Connect" };
  }
  const who = providerLabel(cfg.provider);
  const source = cfg.key_source === "env" ? "key set by the installer" : "key saved";
  const passed = testPassed(cfg.last_test);
  const when = testedWhen(cfg.last_test?.tested_at);
  const test = passed === null ? "not tested yet" : passed ? `every model answered${when ? ` · ${when}` : ""}` : `a model failed its test${when ? ` · ${when}` : ""}`;
  return {
    chip: passed === false ? { kind: "warn", label: "Test failed" } : { kind: "ok", label: "Connected" },
    fact: `${who} · ${source} · ${test}`,
    action: "Change",
  };
}

/** The workspace model row (a workspace administrator, or the owner acting in one). */
export function workspaceModelRow(t: AITenantConfig): { chip: Chip; fact: string; action: "Connect" | "Change" } {
  if (!t.assistant_enabled) {
    return { chip: { kind: "off", label: "Iris off" }, fact: "Iris is turned off for this workspace. Ask your platform administrator.", action: t.key_present ? "Change" : "Connect" };
  }
  if (t.key_present) {
    return { chip: { kind: "ok", label: "Own key" }, fact: `${providerLabel(t.provider || "gemini")} · this workspace's own key`, action: "Change" };
  }
  if (t.platform_key_available && !t.no_platform_key) {
    return { chip: { kind: "info", label: "Platform model" }, fact: "Uses the platform model. Add a key to use your own.", action: "Connect" };
  }
  return { chip: { kind: "warn", label: "Not connected" }, fact: "Iris answers from your data until a key is added.", action: "Connect" };
}

/** The workspace's own active-probe opt-in row. */
export function probesRow(t: AITenantConfig): { chip: Chip; fact: string; action: "Turn on" | "Turn off" | null } {
  if (!t.probes_available) {
    return { chip: { kind: "off", label: "Not available" }, fact: "A platform administrator turns on Iris active probes first.", action: null };
  }
  if (t.probes_enabled) return { chip: { kind: "ok", label: "On" }, fact: "Iris may send short tests to your own devices.", action: "Turn off" };
  return { chip: { kind: "off", label: "Off" }, fact: "Iris sends no tests from Correlix.", action: "Turn on" };
}

/** One workspace's access as chips (the platform owner's table). */
export function onOff(on: boolean | undefined, labelOn = "On", labelOff = "Off"): Chip {
  return on ? { kind: "ok", label: labelOn } : { kind: "off", label: labelOff };
}

/** A workspace's limits in words; 0 is the platform default. */
export function limitsText(row: Pick<AITenantRow, "max_calls" | "daily_tokens">, defaults?: { max_calls: number; daily_tokens: number }): string {
  const calls = row.max_calls > 0 ? row.max_calls : defaults?.max_calls;
  const tokens = row.daily_tokens > 0 ? row.daily_tokens : defaults?.daily_tokens;
  const c = calls ? `${calls} lookups` : "default lookups";
  const t = tokens ? `${fmtTokens(tokens)} tokens/day` : "default tokens";
  const isDefault = row.max_calls <= 0 && row.daily_tokens <= 0;
  return `${c} · ${t}${isDefault ? " (default)" : ""}`;
}

export function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${+(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${+(n / 1_000).toFixed(0)}k`;
  return String(n);
}

/**
 * The sentence a saved model connection closes with (D4). It says what Iris
 * will actually do, which depends on the licence and the switch (row 1) and,
 * for a workspace, on whether Iris is on there — never "Iris now uses this
 * model" while the add-on is unlicensed or the switch is off.
 */
export function savedSentence(m: AIModelsState | undefined, scope: "platform" | "workspace", assistantOn = true): string {
  if (scope === "workspace" && !assistantOn) return "Saved. Iris is turned off for this workspace, so the model is not used yet.";
  if (!m) return "Saved.";
  if (m.state === "unlicensed") return "Saved. Iris will use it once the Iris AI add-on is on your licence.";
  if (m.state === "off" || !m.models_on) return "Saved. Iris will use it once Iris AI models is turned on under Features.";
  return "Saved. Iris now answers with this model.";
}

// ── Knowledge: facts ────────────────────────────────────────────────────────

export function openFactVersion(f: OrgContextFact): OrgContextVersion | undefined {
  return f.versions.find((v) => v.state === "draft" || v.state === "pending");
}

export function activeFactVersion(f: OrgContextFact): OrgContextVersion | undefined {
  return f.versions.find((v) => v.state === "active");
}

/** The newest version (by number). */
export function latestVersion<V extends { version: number }>(vs: V[]): V | undefined {
  return vs.reduce<V | undefined>((a, v) => (!a || v.version > a.version ? v : a), undefined);
}

/** A fact's (or runbook's) chips: what Iris uses now, and what is in progress. */
export function stateChips(versions: { state: string; version: number }[]): Chip[] {
  const out: Chip[] = [];
  const open = versions.find((v) => v.state === "draft" || v.state === "pending");
  const active = versions.some((v) => v.state === "active");
  if (active) out.push({ kind: "ok", label: "In use" });
  if (open?.state === "pending") out.push({ kind: "warn", label: active ? "Change in review" : "In review" });
  if (open?.state === "draft") out.push({ kind: "neutral", label: active ? "Change drafted" : "Draft" });
  if (out.length === 0) {
    const last = latestVersion(versions);
    if (last?.state === "rejected") out.push({ kind: "bad", label: "Not approved" });
    else out.push({ kind: "off", label: "Stopped" });
  }
  return out;
}

export function placeLabel(scope: string): string {
  return scope.startsWith("site:") ? `Site ${scope.slice(5)}` : "Whole network";
}

/** A site slug the server accepts (orgcontext.ValidScope). */
export const SITE_SLUG = /^[a-z0-9._:-]{1,120}$/;

export function utf8Bytes(s: string): number {
  return new TextEncoder().encode(s).length;
}

/**
 * The fact types as tiles (Add fact, step 1), each with one example. The two
 * that overlap with Names steer: one thing's other name is a Name, a rule or a
 * pattern is a fact. Labels come from the server; these are only examples.
 */
export const FACT_EXAMPLE: Record<string, string> = {
  topology_note: "core-02 is the DR site; dfw-hq has two uplinks.",
  criticality: "The payments VLAN matters most; page on any loss.",
  maintenance_window: "Sunday 02:00–04:00 UTC is our change window.",
  known_false_positive: "fan-speed warnings on edge-* are harmless.",
  carrier_relationship: "Circuit ids starting CCT- are Comcast.",
  escalation_contact: "Carrier faults go to the network on-call team.",
  naming_convention: "-fw- in a name is a firewall; -rtr- a router.",
  address_convention: "10.20.0.0/16 is the Dallas office.",
  terminology: '"Brownout" means loss above 2% for 5 minutes.',
};

/**
 * The rules a fact's text breaks, checked as it is typed (the server's
 * orgcontext/validate.go is the authority and also refuses Iris tool names).
 * The words are the server's, so the inline error and a refusal read the same.
 */
export function factTextProblem(kind: string, text: string): string | null {
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0009\u000b-\u001f\u007f\u0080-\u009f\u2028\u2029]/.test(text)) {
    return "the text contains a control character (tabs included); use plain text and line breaks only";
  }
  if (/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\u2060\u00ad\u180e]/.test(text)) return "the text contains an invisible character";
  if (/^\s*(?:#+\s*)?(system|assistant|user|human|developer|tool|instruction|instructions)\s*:/im.test(text)) {
    return 'a line may not start with a role such as "system:" or "assistant:"';
  }
  if (/\[\s*[A-Za-z_][A-Za-z0-9_-]{0,30}\s*:/.test(text)) return 'the text contains a bracketed reference such as "[problem:"; Iris uses that shape for evidence';
  if (/[a-z][a-z0-9+.-]{1,15}:\/\/|\bwww\.|\]\(/i.test(text)) return "links are not allowed; describe the place instead";
  if (/[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+/i.test(text)) return "e-mail addresses are not allowed; name the team or the role";
  if (kind === "escalation_contact" && /\+?\d[\d ().-]{6,}\d/.test(text)) return "phone numbers are not allowed; name the team or the role";
  return null;
}

/** Kinds where a Name may be what the administrator actually wants. */
export const NAME_OVERLAP = new Set(["terminology", "naming_convention"]);

// ── Knowledge: runbooks ─────────────────────────────────────────────────────

export function openRunbookVersion(r: Runbook): RunbookVersion | undefined {
  return r.versions.find((v) => v.state === "draft" || v.state === "pending");
}

export function activeRunbookVersion(r: Runbook): RunbookVersion | undefined {
  return r.versions.find((v) => v.state === "active");
}

/** What Iris does with an approved runbook. */
export function runChip(r: Runbook): Chip | null {
  if (!activeRunbookVersion(r)) return null;
  if (r.kind === "mop") return { kind: "neutral", label: "A person follows it" };
  if (r.needs_recheck || !r.runs_in_iris) return { kind: "warn", label: "Needs re-check" };
  return { kind: "ok", label: "Runs in Iris" };
}

/** A runbook name the server accepts. */
export const RUNBOOK_NAME = /^[a-z][a-z0-9-]{0,47}$/;

/**
 * Fill a starter the way the wizard does (and the Go test in
 * internal/tenantrunbook/starter_test.go does): every occurrence of the
 * placeholder name becomes the chosen name, and the when_to_use: line becomes
 * the administrator's words. Nothing else is rewritten.
 */
export function fillStarter(st: RunbookStarter, name: string, whenToUse: string): { skill_md: string; cases_yaml: string } {
  const swap = (s: string) => (name ? s.split(st.name).join(name) : s);
  let md = swap(st.skill_md);
  const when = whenToUse.replace(/[\r\n]+/g, " ").trim();
  if (when) md = md.replace(/^when_to_use:.*$/m, `when_to_use: ${when}`);
  return { skill_md: md, cases_yaml: swap(st.cases_yaml) };
}

/** The case names in a CASES.yaml text ("case: …" lines), in order. */
export function caseNames(yaml: string): string[] {
  const out: string[] = [];
  for (const m of yaml.matchAll(/^case:\s*(.+)$/gm)) out.push(m[1].trim());
  return out;
}

// ── Needs you ───────────────────────────────────────────────────────────────

export type NeedsYou = { review: number; drafts: number };

/** Waiting for the caller's review (another person's pending version) and the caller's own drafts. */
export function needsYou(
  you: string,
  lists: { versions: { state: string; author: string }[] }[][],
  canManage: boolean,
): NeedsYou {
  let review = 0;
  let drafts = 0;
  for (const list of lists) {
    for (const item of list) {
      const open = item.versions.find((v) => v.state === "draft" || v.state === "pending");
      if (!open) continue;
      if (open.state === "pending" && open.author !== you && canManage) review += 1;
      if (open.state === "draft" && open.author === you) drafts += 1;
    }
  }
  return { review, drafts };
}

/** The caller may approve, decline, restore and stop (administration:admin). Unknown = the server decides. */
export function canManageFrom(perms: Record<string, number> | null | undefined): boolean {
  if (!perms) return true;
  return (perms.administration ?? 0) >= 3;
}
