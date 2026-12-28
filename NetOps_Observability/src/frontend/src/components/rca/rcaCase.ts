// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { confirmAdvice, confirmProtocol } from "./confirmAdvice";
import { CorrTimeline, CorrObject, CorrSignal, Seam, VerificationRun, type RcaReportJson } from "../../services/api";
import { isRoutingKind, isRoutingOrLinkKind, observationClassLabel, DEVICE_ALARMS_LABEL, kindLabel, entityLabel, modalityLabel, MODALITY_ORDER, mentionsInternal, signatureNocTitle, ownerLabel, nocVerdictReason, evidenceSourceLabel, isSecurityModality, securityClassTitle, securityProvider, seamTypeLabel, SECURITY_MODALITY, SECURITY_SOURCE_LABEL } from "./labels";
import { weakestFidelity } from "../../lib/fidelity";
import { nameDevicesDeep, nameDevicesIn } from "../../lib/deviceNames";
import { parseTs } from "../../lib/time";
import type { TopoGraph } from "./topoGraph";
import type { TopologyContext } from "./topologyContext";
import { readCaseBrief, readPathFinding, type CaseBrief, type PathFinding } from "./caseBrief";
import { phraseFor, HEADLINE_LEVEL, isContextStory as isContextStoryId, type ConfidenceLevel } from "./rcaPhrases";
import {
  parseRanking, splitRanking, headlineTier, headlineOf, buildHowWeKnow, buildBackground, buildOthers,
  buildAffectedAxes, impactSentence, isStandingFindingKind, hasFirstSeen, observedConditionKind, noRequiredClauseSatisfied,
  type KnowRow, type BackgroundItem, type OtherExplanation, type AffectedAxis, type ImpactAxesFromReport,
} from "./rcaDocument";
import { flowsHref } from "../../lib/flowsLink";

// rcaCase.ts — the data contract for the RCA workspace + the adapter that maps a
// real correlation object/timeline into it. The workspace component is pure
// presentation; ALL logic to decide verdict/evidence/ladder/etc. lives here (and
// ultimately in the engine). A confirmed multi-evidence object renders rich; a
// suspected single-signal object renders honestly (sparse, "not observed").
//
// EXAMPLE_CASE is a labelled synthetic scenario used only as a fallback / golden
// reference — never presented as live data.

export type Tone = "green" | "orange" | "blue" | "red" | "gray" | "purple";

export interface RcaPill { tone: Tone; text: string; }
export interface KV { k: string; v: string; mono?: boolean; tone?: Tone; }
export interface WhyLine { tone: "orange" | "green" | "blue"; label: string; text: string; }
// `chips` are short attribution facts that qualify the row (the seam it sits on,
// whether the asset faces the internet, which provider witnessed it) — rendered
// as chips because they are FACTS about the row, not prose. `fidelity` is the
// weakest parser-rule tier behind the row (W1b/A3): a row is only as trustworthy
// as its least-proven rule. Both are absent-by-default; nothing renders when the
// engine said nothing.
export interface EvidenceCard { variant: "main" | "confirm" | "missing" | "conflict"; dot: Tone; title: string; pill: RcaPill; desc: string; finding: string; foot: string; chips?: string[]; fidelity?: string; }
export interface LadderStep { state: "done" | "active" | "next"; label: string; caption: string; }
export interface TimelineMarker { left: number; tone: Tone; label: string; detail: string; }
export interface TimelineLane {
  dot: Tone; label: string; markers: TimelineMarker[];
  /** Where to read this lane's raw evidence: the traffic lane opens Explore → Flows
   *  scoped to the exporter interface and the case window (lib/flowsLink). */
  href?: string;
}
export interface HypothesisRow { rank: string; hypo: string; sub: string; conf: RcaPill; reason: string; }
// One rung of the failure-propagation ladder (owner directive 2026-07-13): the
// matched signature's declared cascade — how one failure caused the next — with
// each rung either witnessed (evidence labels cited) or honestly unobserved.
export interface CascadeStage { stage: string; root: boolean; witnessed: boolean; kinds: string[]; note: string; }
export interface NextAction { badge: string; tone?: "red" | "green" | ""; text: string; }
export interface DebugRow { signal: string; used: RcaPill; weight: string; reason: string; }

// Cloud App Observability projection (#81 P3G 1c). Additive: present ONLY when the
// object carries cloud-plane evidence (source=cloud signals). `crossPlane` is true
// when an INDEPENDENT non-cloud observer also attached — the basis for confirming
// a cloud picture (a single cloud vantage is suspected-at-best by design).
export interface CloudResourceRow { name: string; kind: string; tone: Tone; finding: string; }
export interface CloudChangeRow { name: string; detail: string; }
export interface RcaCloud {
  app: string;            // the affected application (operator name), if the object names one
  account: string;
  region: string;
  signalCount: number;
  crossPlane: boolean;    // an independent (non-cloud) observer corroborates → can confirm
  resources: CloudResourceRow[];
  changes: CloudChangeRow[];
  note: string;           // honest single-plane vs corroborated explanation
}

// Application Impact (#81 P5) — which applications this incident affects, named from
// fused identity with explainable provenance. Built from attached source=app_identity
// signals (the engine's enrichment lane), exactly parallel to the cloud section.
export interface RcaImpactedApp {
  app: string;            // resolved application name (operator identifier, verbatim)
  band: string;           // confidence band: unresolved|low|medium|high|authoritative
  state: string;          // resolution state: observed|fused|inferred|conflicted|unknown
  sources: string[];      // identification techniques that backed it (ngfw_app_id, …)
  evidenceScore: number;  // 0..100 evidence score (NOT a probability)
  provider?: string;
}
export interface RcaAppImpact {
  apps: RcaImpactedApp[];
  note: string;           // honest "names, does not confirm" explanation
}

// Canonical verdict state (the full ladder the engine can reach). `confirmed`/
// `suspected`/`undetermined` are the engine tiers; `contradicted` = the leading cause
// was ruled OUT by discriminating evidence; `recovered` = the incident has cleared.
export type VerdictState = "confirmed" | "suspected" | "undetermined" | "contradicted" | "recovered";

// ── Evidence summary (owner directive 2026-07-18, rca-evidence-summary.md) ────
// The NOC evidence read: distinct SYMPTOMS · INDEPENDENT SOURCES · duration are
// the headline; each symptom carries a time-density series (repetition rendered
// as ink, never counted as evidence); the raw observation total is a muted
// trailing fact. The word "signals" never reaches the UI.
export interface EvidenceSymptom {
  label: string;        // NOC name of the manifestation
  source: string;       // which evidence class saw it (operator label)
  since: string;        // onset, HH:MM
  buckets: number[];    // observation density over the case window
  observations: number;
  fidelity?: string;    // weakest parser-rule tier behind this symptom ("" → no badge)
}
export interface EvidenceSummary {
  symptoms: number;
  sources: number;         // independent evidence streams (the confirm rule's count)
  durationLabel: string;   // "22m to the last observation" / "22m"
  verdictReason: string;   // names the reason — never a percentage
  rows: EvidenceSymptom[];
  observations: number;    // raw rows collected — muted, collapsed
}

// bucketTimes — pure render-side density bucketing (design §9: the only new
// computation; everything else the engine already derived).
export function bucketTimes(times: number[], start: number, end: number, n: number): number[] {
  const out = new Array<number>(n).fill(0);
  const span = Math.max(end - start, 1);
  for (const t of times) {
    const idx = Math.min(n - 1, Math.max(0, Math.floor(((t - start) / span) * n)));
    out[idx]++;
  }
  return out;
}

export const EVIDENCE_BUCKETS = 24;

// One safe read of a signal's `attrs` JSON blob. The field is a STRING on the
// wire and may be absent or malformed; a bad blob yields {} so a single corrupt
// row can never take the workspace down (§3 zero-trust: never trust upstream).
export function signalAttrs(s: { attrs?: string }): Record<string, unknown> {
  try {
    const a = JSON.parse(s.attrs || "{}");
    return a && typeof a === "object" && !Array.isArray(a) ? (a as Record<string, unknown>) : {};
  } catch { return {}; }
}

/** The parser-rule fidelity one observation declares (W1b/A3), "" when none. */
export function signalFidelity(s: { attrs?: string }): string {
  const v = signalAttrs(s).fidelity;
  return typeof v === "string" ? v.trim() : "";
}

// buildEvidenceSummary — pure: derives the summary from the timeline the
// workspace already holds. `sources` is the SAME independent-stream count the
// confirm rule uses (streamCount), so the headline can never out-claim the verdict.
export function buildEvidenceSummary(
  signals: CorrTimeline["signals"], windowStart: string, windowEnd: string,
  open: boolean, streams: string[], verdict: VerdictState, rawTotal: number,
): EvidenceSummary {
  const anomalous = signals.filter((s) => s.attached && !s.kind.endsWith("_clear"));
  const byKind = new Map<string, { source: string; times: number[]; fidelities: string[] }>();
  for (const s of anomalous) {
    // Security evidence names its SUBCLASS ("Exposure"), every other modality
    // keeps its plane label — one widening, no branch on the class anywhere else.
    const g = byKind.get(s.kind) ?? { source: evidenceSourceLabel(s), times: [], fidelities: [] };
    const t = parseTs(s.ts)?.getTime();
    if (t) g.times.push(t);
    g.fidelities.push(signalFidelity(s));
    byKind.set(s.kind, g);
  }
  const start = parseTs(windowStart)?.getTime() ?? 0;
  const end = parseTs(windowEnd)?.getTime() ?? start;
  const rows: EvidenceSymptom[] = [...byKind.entries()]
    .map(([kind, g]) => ({
      label: kindLabel(kind),
      source: g.source,
      since: g.times.length ? new Date(Math.min(...g.times)).toISOString().slice(11, 16) : "",
      buckets: bucketTimes(g.times, start, end, EVIDENCE_BUCKETS),
      observations: g.times.length,
      fidelity: weakestFidelity(g.fidelities),
      _first: g.times.length ? Math.min(...g.times) : Number.MAX_SAFE_INTEGER,
    }))
    .sort((a, b) => (a as any)._first - (b as any)._first)
    .map(({ _first, ...r }: any) => r);

  const durMin = Math.max(0, Math.round((end - start) / 60000));
  const durationLabel = `${durMin >= 60 ? `${Math.floor(durMin / 60)}h ${durMin % 60}m` : `${durMin}m`}${open ? " to the last observation" : ""}`;

  const pair = streams.length >= 2 ? ` (${streams.slice(0, 3).join(" + ")})` : "";
  let verdictReason: string;
  if (verdict === "confirmed") {
    verdictReason = `Confirmed — cross-checked by ${streams.length} independent sources${pair}.`;
  } else if (verdict === "contradicted") {
    verdictReason = "The leading cause was ruled out by the evidence — see the reasoning below.";
  } else if (streams.length === 1) {
    verdictReason = `Only ${streams[0].toLowerCase()} saw this — a second independent source is needed to confirm.`;
  } else if (verdict === "suspected" || verdict === "recovered") {
    verdictReason = "Sources agree, but no independent pair confirms the fault yet.";
  } else {
    verdictReason = "Not confirmed — no cause has enough supporting evidence yet.";
  }
  return {
    symptoms: byKind.size, sources: streams.length, durationLabel,
    verdictReason, rows, observations: rawTotal,
  };
}

// ── Event timeline (owner P1 2026-07-19: "RCA basics") ────────────────────────
// One chronological list of REAL, timestamped case events in NOC language: first
// sighting of each symptom, detection trigger, case milestones, verification
// runs, symptom clears and recorded recovery. Every entry carries a timestamp
// that exists in the payload — nothing is fabricated or interpolated.
export interface CaseEvent {
  ts: string;        // raw timestamp as received (formatted at render time)
  label: string;     // plain-language NOC event
  detail?: string;   // secondary context (evidence source, trigger, …)
  tone: Tone;
}

// Optional slices of the canonical RCA report JSON + the latest verification run
// — used ONLY to add honestly-recorded milestones to the event timeline.
export interface CaseEventExtras {
  // service_verified: the recovery included an end-to-end check that itself
  // recovered (RCA v3 R2) — only then is it "service" recovery.
  times?: { first_observed?: string; recovered_at?: string; component_recovered_at?: string; service_verified?: boolean; monitoring_until?: string };
  // The report's monitoring state and its basis (RCA v3 R2b).
  monitoring?: { state?: string; basis?: string };
  // The server report's impact axes (impact_real_user / impact_synthetic) —
  // when present, "Who is affected" reads them instead of re-deriving.
  impact?: ImpactAxesFromReport;
  // The Security Overview's exposure chronology IS about the findings, so it
  // keeps them as events; the RCA timeline does not (they are background).
  includeStandingFindings?: boolean;
  promotion?: { manual?: { promoted_by: string; promoted_at: string } };
  verification?: VerificationRun | null;
  // The report's validated topology context (readTopologyContext) — carried onto
  // the case so the print fallback draws from the same struct as the screen.
  topologyContext?: TopologyContext;
  // The report's own sentences and measured path (caseBrief.ts).
  brief?: CaseBrief;
  pathFinding?: PathFinding;
  // The server report's title (RCA document v2 §3.1 title rule lives there):
  // when present it IS the case title, so the page and the PDF never disagree.
  reportTitle?: string;
  // Inventory id → display name, from the caller's own tenant-scoped inventory
  // (lib/deviceNames). DISPLAY ONLY: the engine's identity is never rewritten,
  // and the raw id stays in the evidence/debug views.
  deviceNames?: ReadonlyMap<string, string>;
  // The server report's incident lifecycle (states.incident). The server says
  // "recovering" only when recovery evidence about the incident's OWN entities
  // passed its recovery gate (internal/rca RecoveryEvidenceForIncident, tracker
  // 443). The page never re-derives it from the clears in the window: the
  // window also carries other devices' clears (significance PR 2).
  incidentState?: string;
  // The server report's canonical claims (rca_claims.go, C3): the headline the
  // report, the PDF and the ticket print, and the two claims the page's own
  // certainty wording rests on. When present, the page never re-derives them.
  claims?: CaseClaims;
  // The team the report names as owner (document.owner), in its words.
  reportOwner?: string;
  // The server report's next actions (next_actions): the leading template's
  // first steps AFTER the evidence-family gate (internal/rca planActions), plus
  // the planner's own checks. The same list as the PDF's "What to do now". The
  // page never prints a template's raw first steps (significance PR 2).
  gatedActions?: GatedAction[];
  // The ticket policy's recommendation, as the server report states it (the
  // same decision the ticket sweeper takes). The page never invents one, nor a
  // ticket priority: the tenant's ticket policy sets that.
  ticketDecision?: { recommended: "open" | "hold"; reason: string };
  // The report's count of sources able to confirm the fault (evidence_summary),
  // the number the PDF prints. The page's own count is of evidence KINDS, which
  // is not the same thing: one check location is a kind, and confirms nothing.
  confirmingSources?: number;
}

/** The server claims the page reads (validated in caseExtrasFromReport). */
export interface CaseClaims {
  headline: { level: ConfidenceLevel; phrase: string; secondary?: string };
  fault: "observed" | "suspected" | "confirmed";
  rootCause: "not_determined" | "possible" | "likely" | "confirmed";
  /** One sentence: what does or does not confirm the fault. */
  basis?: string;
}

const FAULT_STATES = new Set(["observed", "suspected", "confirmed"]);
const CAUSE_STATES = new Set(["not_determined", "possible", "likely", "confirmed"]);
const MAX_PHRASE_CHARS = 240;

/** The report's claims, or undefined when it carries none or any part is not
 *  in the claim vocabulary (the page then keeps its own fallback rule). */
export function readCaseClaims(r: RcaReportJson | null | undefined): CaseClaims | undefined {
  const c = r?.claims;
  if (!c || typeof c !== "object" || typeof c.version !== "string" || !c.version.startsWith("claims/")) return undefined;
  const h = c.headline;
  const level = h && typeof h.key === "string" ? HEADLINE_LEVEL[h.key] : undefined;
  const phrase = h && typeof h.phrase === "string" ? h.phrase.trim() : "";
  const fault = c.fault?.state, cause = c.root_cause?.state;
  if (!level || !phrase || !FAULT_STATES.has(fault) || !CAUSE_STATES.has(cause)) return undefined;
  const secondary = typeof h.secondary === "string" && h.secondary.trim() ? h.secondary.trim().slice(0, MAX_PHRASE_CHARS) : undefined;
  return {
    headline: { level, phrase: phrase.slice(0, MAX_PHRASE_CHARS), ...(secondary ? { secondary } : {}) },
    fault: fault as CaseClaims["fault"], rootCause: cause as CaseClaims["rootCause"],
    ...(typeof c.fault?.basis === "string" && c.fault.basis.trim() ? { basis: c.fault.basis.trim().slice(0, MAX_PHRASE_CHARS) } : {}),
  };
}

/** One server-planned next action, as the page shows it. */
export interface GatedAction { action: string; purpose?: string }

/**
 * The incident lifecycle the page shows. An open object is active, or
 * recovering when the server says so (its own-entity recovery rule). A CLOSED
 * object takes the server's own word (tracker 533): "recovered" only when the
 * server saw recovery evidence, "no_longer_observed" when the observations
 * stopped without any — quiet is not recovered. Without the server's word a
 * closed object is only "closed": the page never claims a recovery it was not
 * told about.
 */
export type IncidentLifecycle = "active" | "recovering" | "recovered" | "no_longer_observed" | "merged" | "closed";

/** The lifecycle in NOC words — the server's rcaIncidentWords, short form. */
export const INCIDENT_WORDS: Readonly<Record<IncidentLifecycle, string>> = {
  active: "Active",
  recovering: "Recovering",
  recovered: "Recovered",
  no_longer_observed: "No longer observed",
  merged: "Merged into another case",
  closed: "Closed",
};

export function incidentLifecycle(objState: string | undefined, serverState: string | undefined): IncidentLifecycle {
  const obj = (objState ?? "").trim();
  if (obj === "open") return serverState === "recovering" ? "recovering" : "active";
  if (serverState === "recovered" || serverState === "no_longer_observed") return serverState;
  if (serverState === "merged" || serverState === "superseded" || obj === "merged" || obj === "superseded") return "merged";
  return "closed";
}

const INCIDENT_STATES = new Set(["active", "recovering", "recovered", "no_longer_observed", "closed", "merged", "superseded"]);
// What was last observed, in the report's words. An open case with nothing newer
// is "no recovery recorded", never "active": nobody measured that it still fails.
const STATE_WORDS: Record<string, string> = {
  open: "No recovery recorded", failed_again: "Failed again", partial: "Partly recovered", recovered: "Recovered", event: "Single event", unknown: "Current state unknown",
};
const MAX_GATED_ACTIONS = 8;
const MAX_ACTION_CHARS = 300;

/**
 * The slices of the server RCA report JSON the case page reads, validated (the
 * report is data from another service: only known states, only non-empty
 * strings, bounded). Both case pages (the RCA inspector and the investigation
 * page) read the report through this one function, so they say the same thing.
 */
export function caseExtrasFromReport(r: RcaReportJson | null | undefined): CaseEventExtras {
  if (!r || typeof r !== "object") return {};
  const str = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v : undefined);
  const out: CaseEventExtras = {
    times: {
      first_observed: str(r.times?.first_observed), recovered_at: str(r.times?.recovered_at), component_recovered_at: str(r.times?.component_recovered_at),
      service_verified: r.times?.service_verified === true,
      monitoring_until: str(r.times?.monitoring_until),
    },
    monitoring: { state: str(r.states?.monitoring), basis: str(r.states?.monitoring_basis) },
    impact: { real_user: str(r.states?.impact_real_user), synthetic: str(r.states?.impact_synthetic), checks: readCaseBrief(r)?.checks },
  };
  if (r.promotion?.manual) out.promotion = { manual: r.promotion.manual };
  const title = str(r.title);
  if (title) out.reportTitle = title.slice(0, 300);
  const incident = str(r.states?.incident);
  if (incident && INCIDENT_STATES.has(incident)) out.incidentState = incident;
  const claims = readCaseClaims(r);
  if (claims) out.claims = claims;
  const reportOwner = str(r.document?.owner?.owner);
  if (reportOwner) out.reportOwner = reportOwner.trim().slice(0, 80);
  const brief = readCaseBrief(r);
  if (brief) out.brief = brief;
  const confirming = brief?.confirmingSources;
  if (confirming !== undefined && Number.isInteger(confirming) && confirming >= 0) out.confirmingSources = confirming;
  const pathFinding = readPathFinding(r);
  if (pathFinding) out.pathFinding = pathFinding;
  const rec = str(r.decision?.ticket_recommended);
  if (rec === "open" || rec === "hold") {
    out.ticketDecision = { recommended: rec, reason: (str(r.decision?.ticket_recommend_reason) ?? "").trim().slice(0, 300) };
  }
  // Present (even empty) whenever the server planned: an empty plan is an
  // answer — "no step applies" — not a reason to fall back to raw steps.
  if (Array.isArray(r.next_actions)) {
    out.gatedActions = (r.next_actions as unknown[])
      .filter((a): a is Record<string, unknown> => !!a && typeof a === "object")
      .map((a) => ({ action: (str(a.action) ?? "").trim().slice(0, MAX_ACTION_CHARS), purpose: str(a.purpose) }))
      .filter((a) => a.action !== "")
      .slice(0, MAX_GATED_ACTIONS);
  }
  return out;
}

/** The "Suggested ticket" line: the policy's recommendation, or that it was not
 *  read. Never a priority — the tenant's ticket policy sets that. */
export function suggestedTicket(d: CaseEventExtras["ticketDecision"], over = false): string {
  if (!d) return "Not evaluated — the report was not read";
  if (over) return "None — the case is closed";
  if (d.recommended === "open") return "Open a ticket";
  return d.reason ? `Hold — ${d.reason}` : "Hold — policy threshold not met";
}

/** The Ticket panel, from the same recommendation. */
export function ticketPanel(d: CaseEventExtras["ticketDecision"], confirmed: boolean, impactLine: string, assignment: string, over = false): {
  callout: { tone: "" | "red"; strong: string; text: string }; rows: KV[];
} {
  if (!d) {
    return {
      callout: { tone: "", strong: "No ticket recommendation:", text: "the report was not read, so what the ticket policy recommends is not known." },
      rows: [{ k: "Ticket recommendation", v: "Not evaluated" }, { k: "Assignment", v: assignment }],
    };
  }
  // The ticket job never opens a ticket for a case that has ended.
  if (over) {
    return {
      callout: { tone: "", strong: "No ticket:", text: "the case is closed, so no ticket is opened for it." },
      rows: [{ k: "Ticket recommendation", v: "None — the case is closed" }],
    };
  }
  if (d.recommended === "hold") {
    return {
      callout: { tone: "", strong: "Hold —", text: `${d.reason || "the ticket policy's threshold is not met"}.` },
      rows: [{ k: "Ticket recommendation", v: "Hold" }, { k: "Reason", v: d.reason || "Policy threshold not met" }],
    };
  }
  return {
    callout: {
      tone: "red", strong: "Open a ticket:",
      text: `${confirmed ? "The fault is confirmed by independent evidence." : "The fault is suspected, and your ticket policy opens a ticket for it."} ${impactLine}`,
    },
    rows: [{ k: "Ticket recommendation", v: "Open" }, { k: "Priority", v: "Set by your ticket policy" }, { k: "Assignment", v: assignment }],
  };
}

// deviceLabel — the operator name of a device token. An id the inventory names
// (a controller-namespace id like "ctl-vmanage-bfa81d722501", or a scan id)
// renders as that name ("cEDGE-81", P-424934); anything else keeps the
// entityLabel rules.
export function deviceLabel(raw: string, names?: ReadonlyMap<string, string>): string {
  const t = raw.trim();
  const name = names?.get(t);
  if (name) return name;
  if (names && names.size > 0) {
    // A path "a->b" names each end; an interface "id:Gi2" keeps its colon
    // form with the device named ("cEDGE-81:Gi2", as the PDF reads).
    if (t.includes("->")) return t.split("->").map((p) => deviceLabel(p, names)).join(" → ");
    const ci = t.indexOf(":");
    const base = ci > 0 ? names.get(t.slice(0, ci)) : undefined;
    if (base) return `${base}:${t.slice(ci + 1)}`;
  }
  return entityLabel(raw);
}

// The identity a recovery must share with the case (mirror of the server's
// rcaRecoveryEntityKey): entity type + id. An empty id names nothing.
function entityKey(s: Pick<CorrSignal, "entity_type" | "entity_id">): string {
  const id = (s.entity_id ?? "").trim();
  return id ? `${s.entity_type ?? ""}\u0000${id}` : "";
}

/** The case's own entities: those its attached anomalous evidence names. */
export function ownEntityKeys(signals: ReadonlyArray<Pick<CorrSignal, "kind" | "attached" | "entity_type" | "entity_id">>): Set<string> {
  const own = new Set<string>();
  for (const s of signals) {
    if (!s.attached || s.kind.endsWith("_clear")) continue;
    const k = entityKey(s);
    if (k) own.add(k);
  }
  return own;
}

// buildCaseEvents — pure derivation of the chronological event list from data
// the workspace already holds. Only timestamps present in the payload are used.
export function buildCaseEvents(timeline: CorrTimeline, obj: CorrObject, extras?: CaseEventExtras): CaseEvent[] {
  const out: CaseEvent[] = [];
  const t = (v: string | undefined): number | null => {
    const d = v ? parseTs(v) : null;
    return d ? d.getTime() : null;
  };
  const push = (ts: string | undefined, label: string, tone: Tone, detail?: string) => {
    if (ts && t(ts) !== null) out.push({ ts, label, tone, detail });
  };

  // First sighting of each distinct symptom (attached anomalous evidence only;
  // internal/platform entities never appear) + first clear per symptom.
  // A clear counts only when it is about one of the case's OWN anomalous
  // entities — the server's recovery rule (RecoveryEvidenceForIncident, tracker
  // 443). The window slice carries every clear in the case's time bounds,
  // tenant-wide, so another device's link-up is in it and must never read as
  // this case's recovery (significance PR 2: a vEdge-100 clear in a cEDGE case).
  const own = ownEntityKeys(timeline.signals);
  const firstByKind = new Map<string, CorrSignal>();
  const clearByKind = new Map<string, CorrSignal>();
  for (const s of timeline.signals) {
    if (mentionsInternal(s.entity_id)) continue;
    if (s.kind.endsWith("_clear")) {
      const key = entityKey(s);
      if (!key || !own.has(key)) continue;
      const k = s.kind.replace(/_clear$/, "");
      const prev = clearByKind.get(k);
      if (!prev || (t(s.ts) ?? 0) < (t(prev.ts) ?? 0)) clearByKind.set(k, s);
      continue;
    }
    if (!s.attached) continue;
    // A standing security finding (posture / exposure) has no start time — it
    // is background (section 7), never a dated event, unless it carries one.
    if (!extras?.includeStandingFindings && isStandingFindingKind(s.kind) && !hasFirstSeen(s)) continue;
    const prev = firstByKind.get(s.kind);
    if (!prev || (t(s.ts) ?? 0) < (t(prev.ts) ?? 0)) firstByKind.set(s.kind, s);
  }
  const firsts = [...firstByKind.values()]
    .sort((a, b) => (t(a.ts) ?? 0) - (t(b.ts) ?? 0))
    .slice(0, 10);
  const seenSources = new Set<string>();
  firsts.forEach((s, i) => {
    const entity = deviceLabel(s.entity_id.split(":")[0], extras?.deviceNames);
    // Named by the kind, never the lane alone: a configuration trap on the
    // control-plane lane is a device alarm, not "Routing & link events".
    const source = observationClassLabel(s);
    const newSource = !seenSources.has(source);
    seenSources.add(source);
    const detail = [
      source,
      i > 0 && newSource ? "another kind of evidence" : "",
      s.is_trigger ? "detection trigger" : "",
    ].filter(Boolean).join(" · ");
    push(s.ts, `${i === 0 ? "First symptom — " : ""}${kindLabel(s.kind)} on ${entity}`, i === 0 ? "red" : "orange", detail);
  });

  // Case milestones recorded by the platform.
  push(obj.created_at, "Case opened — related evidence grouped into one case", "blue");
  const promo = extras?.promotion?.manual;
  if (promo?.promoted_at) push(promo.promoted_at, `Promoted to RCA case${promo.promoted_by ? ` by ${promo.promoted_by}` : ""}`, "blue");

  // Verification battery (read-only device interrogation), when one was run.
  const run = extras?.verification;
  if (run?.started_at) {
    const results = run.results ?? [];
    const fails = results.filter((r) => r.status === "fail").length;
    const corroborating = results.some((r) => (r.corroborates_kinds ?? []).length > 0 && r.status === "fail");
    const refuting = fails === 0 && results.some((r) => (r.refutes_kinds ?? []).length > 0 && r.status === "pass");
    const outcome = run.status === "running" ? "in progress"
      : results.length === 0 ? "completed"
        : fails > 0 ? `${fails} fault${fails === 1 ? "" : "s"} found${corroborating ? " — corroborating" : ""}`
          : `devices healthy${refuting ? " — refuting" : ""}`;
    push(run.started_at, `Verification battery run — ${outcome}`, fails > 0 ? "orange" : "blue", "read-only device checks");
  }

  // Recovery: per-symptom clears (only for symptoms actually seen), then the
  // recorded recovery times off the report.
  for (const [k, s] of clearByKind) {
    if (!firstByKind.has(k)) continue;
    push(s.ts, `${kindLabel(k)} cleared on ${deviceLabel(s.entity_id.split(":")[0], extras?.deviceNames)}`, "green");
  }
  const times = extras?.times ?? {};
  if (times.component_recovered_at && times.component_recovered_at !== times.recovered_at) {
    push(times.component_recovered_at, "Component recovery seen", "green");
  }
  // A component clear is not a service check: say "service" only when one recovered.
  if (times.recovered_at) {
    push(times.recovered_at, times.service_verified ? "Service recovery confirmed" : "Recovery confirmed — service not verified", "green",
      times.service_verified ? undefined : "no end-to-end check covered this incident");
  }

  return out.sort((a, b) => (t(a.ts) ?? 0) - (t(b.ts) ?? 0));
}

export interface RcaCase {
  synthetic: boolean;             // true → show the "synthetic / example" watermark
  title: string;
  subtitle: string;
  pills: RcaPill[];
  decision: { tone: "confirmed" | "" | "red"; text: string };
  // Canonical 5-state verdict (one contract shared by the workspace AND the topology
  // Investigate banner — no divergent verdict vocabularies).
  verdictState: VerdictState;
  // Discriminating/contradicting evidence the engine used to RULE OUT competing causes.
  ruledOut: string[];
  // Why the verdict is not stronger (engine gate reasons), operator language.
  whyNot: string[];
  // The verbatim engine verdict reasons — shown only behind the "How was this
  // verified?" disclosure (owner 2026-07-18: honesty stays, jargon moves).
  verifyDetail?: string[];
  observedAt: string;
  rcaId: string;
  aside: KV[];
  // Evidence summary (owner 2026-07-18): symptom density bars + verdict reason
  // for the workspace aside — quality-first, raw volume demoted.
  evidenceSummary?: EvidenceSummary;
  summary: string;
  why: WhyLine[];
  impact: KV[];
  // The measured path's positioned graph (buildTopoGraph over the backend
  // spine) — wired in by CorrelationDetail so the print fallback draws the same
  // measured path the page does.
  topoGraph?: TopoGraph;
  // The server's topology context (RCA document v2 §2) — the ONE source of the
  // known topology, the fault overlay and the causal overlay for the screen AND
  // the print fallback. Absent on a pre-v2 server: the print then says so. The
  // old client-side "affected devices" chain is gone (it drew nodes the server
  // PDF denied).
  topologyContext?: TopologyContext;
  brief?: CaseBrief;
  pathFinding?: PathFinding;
  evidence: EvidenceCard[];
  ladder: LadderStep[];
  // A7 (flag-gated in the engine): the parser rules whose evidence was NOT
  // strong enough to confirm, and the weakest tier the verdict rests on. Present
  // ONLY when the engine sends them — absent means nothing is rendered, never a
  // reassuring default.
  fidelityGap?: string[];
  fidelityMin?: string;
  // The honest one-line reason the ladder stops short, derived from fidelityGap.
  ladderNote?: string;
  // Chronological event timeline (real timestamps only) — the NOC "what
  // happened when" read; rendered as a collapsible list near the summary.
  events?: CaseEvent[];
  // Seam-ownership display ("Lumen (DIA #12345) · ISP / carrier") + the honest
  // "possibly because of X" phrase — surfaced by the merged network-path view.
  ownershipLabel?: string;
  /** The owner as the case page states it, for every other surface of the same case. */
  ownerRow?: { k: string; v: string };
  /** What is affected, as the case page states it. */
  affectedSummary?: string;
  possiblyCause?: string;
  timelineTicks: string[];
  timeline: TimelineLane[];
  hypotheses: HypothesisRow[];
  // Failure-propagation ladder from the matched signature — omitted when the
  // signature declares no cascade (most do not; render nothing, never invent).
  cascade?: CascadeStage[];
  ticket: { callout: { tone: "confirmed" | "" | "red"; strong: string; text: string }; rows: KV[] };
  nextActions: NextAction[];
  assistant: { questions: string[]; sampleAnswer: string };
  // Cloud App Observability section — omitted entirely when the object carries no
  // cloud evidence (network RCA renders exactly as before).
  cloud?: RcaCloud;
  // Application Impact (#81 P5) — omitted when no fused identity is attached.
  appImpact?: RcaAppImpact;
  debug: { accounting: DebugRow[]; promotion: KV[]; reasoning: string; model: unknown };
  // ── The NOC RCA document (owner 2026-11-11, D1/D3/D4) ──────────────────────
  // 1 · What broke — object, symptom, site; never a raw template title.
  whatBroke: string;
  // 4 · Cause and how sure we are — exactly one of the four fixed phrases.
  confidence: { level: ConfidenceLevel; phrase: string; cause?: string; secondary?: string };
  wouldConfirm: string[];
  // 5 · How we know — each observation names its source in plain words.
  howWeKnow: KnowRow[];
  oneWitness?: string;
  // 7 · Background on this device (not a cause).
  background: BackgroundItem[];
  // 8 · Other explanations considered — each with why it is not the answer.
  others: OtherExplanation[];
  // 2 · Who is affected — each axis measured / indicated / not measured.
  affected: AffectedAxis[];
  // 9 · Who owns the fix.
  ownerSection: { owner: string; why: string };
  // 10 · Watch for recurrence.
  watch: string[];
  // 6 · Where the break is — "Break here" only for a break on a measured plane.
  measuredBreak: boolean;
}

// ── EXAMPLE_CASE — synthetic golden scenario (confirmed multi-evidence) ───────
export const EXAMPLE_CASE: RcaCase = {
  synthetic: true,
  title: "Confirmed customer-impacting routing incident",
  subtitle: "Example case · LAN + SD-WAN + BGP + Cloud application evidence",
  pills: [
    { tone: "green", text: "✓ CONFIRMED" }, { tone: "blue", text: "Confidence: High" },
    { tone: "orange", text: "RCA state: Recovering" }, { tone: "red", text: "Impact: Checkout API degraded" },
  ],
  decision: { tone: "confirmed", text: "Open incident and assign to NetOps. Two independent sources measured the same fault on the path through wan-r2. Why the BGP session changed has not been established." },
  verdictState: "confirmed",
  ruledOut: ["Isolated device-health change (no traffic-flow impact)"],
  whyNot: [],
  observedAt: "2026-06-16 19:25:55 UTC",
  rcaId: "RCA-20260616-0427",
  aside: [
    { k: "Root cause object", v: "wan-r2 ↔ 192.168.100.5" }, { k: "Likely owner", v: "NetOps / Carrier" },
    { k: "Affected", v: "1 site · 1 device · 1 peer · Checkout API" },
    { k: "MTTD", v: "28s" }, { k: "Suggested ticket", v: "Open P2" },
  ],
  summary: "A BGP state change was observed on wan-r2 with peer 192.168.100.5. Within the same evidence window, SD-WAN tunnel loss increased, active probes failed from the Dallas branch, traffic retransmits spiked, and Checkout API errors increased for the same branch users.",
  why: [
    { tone: "orange", label: "Why suspected", text: "Routing adjacency changed on the affected WAN device and peer." },
    { tone: "green", label: "Why confirmed", text: "Independent SD-WAN, flow, active-check, LAN, and app-log evidence all align to the same time window and affected scope." },
    { tone: "blue", label: "What changed", text: "BGP neighbor transitioned Established → Idle → Established; traffic shifted to the backup underlay after SLA failure." },
  ],
  impact: [
    { k: "Impact", v: "Confirmed customer impact", tone: "red" }, { k: "Affected site", v: "Dallas Branch" },
    { k: "Affected device", v: "wan-r2", mono: true }, { k: "Affected peer", v: "192.168.100.5", mono: true },
    { k: "SD-WAN path", v: "DIA-primary → AWS TGW" }, { k: "Application", v: "Checkout API" },
    // Governance policy 6 (owner 2026-12-20): devices ≠ clients ≠ sessions ≠ users — even the
    // synthetic example never states a user count without an identity mapping.
    { k: "Users affected", v: "Not measured — no identity mapping" }, { k: "Scope status", v: "Limited to Dallas egress path" },
  ],
  evidence: [
    { variant: "main", dot: "orange", title: "Routing / BGP", pill: { tone: "orange", text: "Main evidence" }, desc: "BGP state, route updates, peer adjacency", finding: "Neighbor 192.168.100.5 changed state on wan-r2.", foot: "1 event used · no conflicting peer record yet" },
    { variant: "confirm", dot: "green", title: "SD-WAN telemetry", pill: { tone: "green", text: "Confirms" }, desc: "Tunnel SLA, loss, jitter, failover", finding: "Primary DIA tunnel loss reached 18.4%; SLA fail triggered.", foot: "3 observations used · aligned within +7s" },
    { variant: "confirm", dot: "green", title: "Traffic flow", pill: { tone: "green", text: "Confirms" }, desc: "NetFlow/IPFIX, retransmits, traffic shift", finding: "Checkout flows dropped 42%; TCP retransmits increased 6.2×.", foot: "5-min baseline · Dallas scope only" },
    { variant: "confirm", dot: "green", title: "Active checks", pill: { tone: "green", text: "Confirms" }, desc: "ICMP, HTTP, STAMP from independent vantage", finding: "Dallas probe to Checkout API hit 920 ms p95 and 3 HTTP failures.", foot: "Independent vantage confirmed" },
    { variant: "confirm", dot: "green", title: "Application logs", pill: { tone: "green", text: "Confirms impact" }, desc: "5xx, timeout, regional user errors", finding: "Checkout API 5xx increased 12.8% for Dallas source NAT range.", foot: "Tied to affected branch users" },
    { variant: "confirm", dot: "green", title: "Device health", pill: { tone: "green", text: "Supports" }, desc: "Interface counters, CPU, memory, link state", finding: "WAN interface showed input errors and carrier transitions; CPU/memory normal.", foot: "Supports network path, not host overload" },
    { variant: "missing", dot: "gray", title: "Cloud metrics", pill: { tone: "gray", text: "No issue" }, desc: "ALB, TGW, app node, region health", finding: "AWS service-side health normal; no region-wide degradation.", foot: "Helps exclude cloud outage" },
    { variant: "missing", dot: "gray", title: "Similar incidents", pill: { tone: "gray", text: "1 match" }, desc: "History, change window, known signatures", finding: "Similar ISP loss signature seen 21 days ago on same underlay.", foot: "Not used as confirmation alone" },
  ],
  ladder: [
    { state: "done", label: "✓ Detected", caption: "BGP event detected" },
    { state: "done", label: "✓ Suspected", caption: "Observed on wan-r2" },
    { state: "done", label: "✓ Probable", caption: "Independent evidence aligned" },
    { state: "active", label: "✓ Confirmed", caption: "Application impact confirmed" },
  ],
  timelineTicks: ["+0s", "+10s", "+20s", "+30s", "+40s", "+50s"],
  timeline: [
    { dot: "orange", label: "Routing / BGP", markers: [
      { left: 6, tone: "orange", label: "BGP state change", detail: "BGP neighbor 192.168.100.5 changed Established → Idle on wan-r2. This is the first observed routing event and localizes the suspected adjacency." },
      { left: 72, tone: "green", label: "BGP recovered", detail: "BGP neighbor recovered to Established after traffic shifted away from the degraded underlay." }] },
    { dot: "green", label: "SD-WAN", markers: [
      { left: 16, tone: "red", label: "SLA fail", detail: "SD-WAN primary DIA tunnel showed 18.4% loss and 74 ms jitter. SLA fail was observed after the BGP adjacency change." },
      { left: 48, tone: "blue", label: "traffic shifted", detail: "Traffic shifted to backup underlay. Loss started falling after path failover." }] },
    { dot: "green", label: "Traffic flows", markers: [{ left: 22, tone: "red", label: "flow drop + retransmits", detail: "NetFlow/IPFIX showed 42% drop in checkout traffic from Dallas and a 6.2× TCP retransmit spike." }] },
    { dot: "blue", label: "Active checks", markers: [
      { left: 30, tone: "red", label: "probe failed", detail: "Independent Dallas branch vantage probe observed Checkout API p95 latency at 920 ms and three HTTP failures." },
      { left: 84, tone: "green", label: "probe recovered", detail: "Probe recovered after failover. This confirms the impact was path-related and transient." }] },
    { dot: "red", label: "Application logs", markers: [{ left: 37, tone: "red", label: "5xx spike", detail: "Checkout API logs showed 5xx and timeout spike for Dallas branch source NAT range. This confirms customer impact." }] },
    { dot: "gray", label: "Cloud health", markers: [{ left: 42, tone: "gray", label: "normal", detail: "AWS ALB, app nodes, and TGW health checks were normal. This evidence helps exclude a cloud-side outage." }] },
  ],
  hypotheses: [
    { rank: "#1", hypo: "Customer-impacting routing incident", sub: "wan-r2 → ISP peer", conf: { tone: "green", text: "High" }, reason: "BGP, SD-WAN, active checks, flows, and app logs align in same window and scope." },
    { rank: "#2", hypo: "ISP/underlay packet-loss event", sub: "primary DIA path", conf: { tone: "green", text: "High" }, reason: "Loss/jitter spike and similar prior signature support carrier escalation." },
    { rank: "#3", hypo: "Application-side outage", sub: "Checkout API", conf: { tone: "gray", text: "Low" }, reason: "Cloud and service health normal; errors limited to Dallas source path." },
    { rank: "#4", hypo: "LAN access issue", sub: "Dallas branch LAN", conf: { tone: "gray", text: "Low" }, reason: "LAN switch and firewall health normal; impact begins at WAN edge." },
  ],
  ticket: {
    callout: { tone: "red", strong: "Open P2 incident:", text: "Customer impact is confirmed. Recommended owner is NetOps with carrier escalation." },
    rows: [
      { k: "Ticket state", v: "Open" }, { k: "Priority", v: "P2 · branch application degradation" },
      { k: "Assignment", v: "NetOps → ISP/Carrier" },
      { k: "Customer note", v: "Path instability affected Checkout API for Dallas users; traffic has shifted and service is recovering." },
      { k: "Auto-close", v: "After 20 min clean probes + no new BGP flap" },
    ],
  },
  nextActions: [
    { badge: "ESCALATE", tone: "red", text: "Open carrier ticket with peer 192.168.100.5, loss/jitter evidence, and BGP flap timestamps." },
    { badge: "INVESTIGATE", text: "Verify BGP flap reason: hold timer expiry, interface bounce, policy push, or prefix withdrawal." },
    { badge: "CHECK", text: "Review wan-r2 WAN interface counters, optics, and underlay circuit alarms for ±10 min." },
    { badge: "MONITOR", tone: "green", text: "Keep Dallas branch on backup underlay until 20 minutes of clean probes are observed." },
    { badge: "UPDATE", text: "Add RCA summary and blast radius to ServiceNow incident INC-104882." },
  ],
  assistant: {
    questions: ["Why is this confirmed instead of suspected?", "What evidence excludes a cloud outage?", "Which team owns the next action?", "What should I tell the customer?", "Show only evidence tied to Dallas branch."],
    sampleAnswer: "App errors are limited to Dallas source NAT users and start after WAN/BGP/SD-WAN loss. Cloud health and app node metrics are normal, so the app is impacted but is not the root cause.",
  },
  cloud: {
    app: "Checkout API", account: "478221", region: "us-east-1",
    signalCount: 3, crossPlane: true,
    resources: [
      { name: "checkout-alb", kind: "Load-balancer error rate", tone: "red", finding: "alb_5xx_pct = 6.4" },
      { name: "checkout-ecs", kind: "Cloud resource health change", tone: "orange", finding: "task_restarts = 3" },
      { name: "billing-db", kind: "Database metric change", tone: "gray", finding: "connections_pct = 41 (normal)" },
    ],
    changes: [{ name: "Cloud configuration change", detail: "checkout-svc · task-definition v37 deployed +2m before onset" }],
    note: "Cloud evidence is corroborated by an independent network observer — confirmation does not rest on the cloud plane alone.",
  },
  debug: {
    accounting: [
      { signal: "BGP state change", used: { tone: "green", text: "Used" }, weight: "0.25", reason: "First/strongest routing event. Names wan-r2 and its peer." },
      { signal: "SD-WAN loss/jitter", used: { tone: "green", text: "Used" }, weight: "0.25", reason: "Independent path degradation within +7s." },
      { signal: "Traffic retransmits", used: { tone: "green", text: "Used" }, weight: "0.15", reason: "Confirms traffic impact and scope." },
      { signal: "Active probe failures", used: { tone: "green", text: "Used" }, weight: "0.15", reason: "Independent vantage from branch confirms user path impact." },
      { signal: "Application 5xx spike", used: { tone: "green", text: "Used" }, weight: "0.15", reason: "Confirms downstream customer impact." },
      { signal: "AWS regional health", used: { tone: "gray", text: "Excluding" }, weight: "0.05", reason: "Normal cloud health lowers app/cloud-root-cause hypothesis." },
    ],
    promotion: [
      { k: "Observed threshold", v: "1 trusted event" }, { k: "Suspected threshold", v: "one named routing object" },
      { k: "Probable threshold", v: "2 independent sources" }, { k: "Confirmed threshold", v: "customer-impact evidence tied to same scope" },
      { k: "Current score", v: "0.92 / 1.00" }, { k: "Conflict penalty", v: "0.00" },
    ],
    reasoning: "The RCA promoted to confirmed because two independent sources measured the same fault in the same window and scope.",
    model: {
      rca_id: "RCA-20260616-0427", verdict: { status: "confirmed", confidence: "high", state: "recovering", priority: "P2" },
      root_cause: { type: "routing_adjacency", device: "wan-r2", peer: "192.168.100.5", event: "BGP Established → Idle → Established" },
      blast_radius: { site: "Dallas Branch", application: "Checkout API" },
    },
  },
  whatBroke: "Routing adjacency change on wan-r2 · site Dallas Branch",
  confidence: { level: "confirmed", phrase: "Confirmed cause", cause: "Routing adjacency change" },
  wouldConfirm: [],
  howWeKnow: [
    { source: "The device's own alarm reported", text: "The device's own alarm reported BGP neighbor change (one observation)." },
    { source: "Active checks from dallas-probe measured", text: "Active checks from dallas-probe measured packet loss (3 observations)." },
  ],
  background: [],
  others: [{ title: "Application / service experience change", why: "Describes what was seen, not why — it is not a cause." }],
  affected: [
    { axis: "Real users", state: "measured", detail: "Checkout API errors for Dallas users show users were affected; the number of users is not measured." },
    { axis: "Synthetic checks", state: "measured", detail: "Configured checks failed (3 failed observations)." },
    { axis: "Real traffic (flow records)", state: "indicated", detail: "Traffic volume changed. This is an indicator — demand shifts and collection loss look the same." },
    { axis: "Sites", state: "indicated", detail: "Dallas Branch — named by the evidence; other sites are not counted." },
    { axis: "Applications", state: "indicated", detail: "Checkout API — named by the evidence." },
  ],
  ownerSection: { owner: "NetOps", why: "The confirmed cause is on the WAN edge this team operates; carrier escalation follows once the hand-off point is proven." },
  watch: ["Monitoring window: 30m after recovery.", "Reopens if the same condition recurs within 30m."],
  measuredBreak: true,
};

// ── adapter: real correlation object/timeline → RcaCase ──────────────────────
const PLANE_DESC: Record<string, string> = {
  device_telemetry: "interface errors, link counters, CPU, memory",
  control_plane: "BGP, link up/down, syslog, traps",
  passive_flow: "traffic loss, volume drop, traffic shift",
  active_probe: "ping, HTTP, STAMP, path checks",
};
const PLANE_TITLE: Record<string, string> = {
  device_telemetry: "Device health", control_plane: "Routing / link", passive_flow: "Traffic flow", active_probe: "Active checks",
};

// The flow engine grounds a traffic observation on the exporting interface,
// `<exporter>:if<ifIndex>` (correlation producers.flow_sample). The case's
// traffic lane links there: Explore → Flows with that link selected and the
// case window marked. Attached evidence is preferred; with no flow evidence the
// link still carries the window, so the operator lands on the right time.
const FLOW_ENTITY = /^(.+):if(\d{1,10})$/;
export function flowsLaneHref(signals: readonly CorrSignal[], windowStart: number, windowEnd: number): string {
  const flows = signals.filter((s) => planeKey(s) === "passive_flow" && !s.kind.endsWith("_clear"));
  const pick = [...flows.filter((s) => s.attached), ...flows].find((s) => FLOW_ENTITY.test(s.entity_id));
  const m = pick ? FLOW_ENTITY.exec(pick.entity_id) : null;
  const ok = (t: number) => Number.isFinite(t) && t > 0;
  return flowsHref({
    device: m?.[1], ifIndex: m?.[2],
    from: ok(windowStart) ? windowStart : undefined,
    to: ok(windowEnd) && ok(windowStart) ? windowEnd : undefined,
  });
}

// The evidence CLASS one observation is accounted under. Routing kinds read as
// routing/link however they were observed; the security modality is normalised
// (the wire says "security", the engine enum is SECURITY) so a case-shift can
// never silently split one class into two. Everything else is the raw modality.
export function planeKey(s: { kind: string; modality_class: string }): string {
  if (isRoutingKind(s.kind)) return "control_plane";
  if (isSecurityModality(s.modality_class)) return SECURITY_MODALITY;
  return s.modality_class;
}

// Short "what this class covers" line per security lane subclass. Kept beside
// PLANE_DESC so the security rows read in exactly the same register as the
// network ones.
const SECURITY_DESC: Record<string, string> = {
  security_posture: "hardening drift against a benchmark or baseline",
  security_exposure: "reachable service / advisory exposure on the asset",
  security_signal: "rule or feed detection about the asset",
};

/**
 * The security evidence rows, one per lane subclass actually present.
 *
 * Everything rendered comes from the observations themselves: the seam the
 * verdict was attributed to, whether the asset faces the internet, the provider
 * that witnessed it, and the WEAKEST parser-rule tier behind the row. Nothing is
 * defaulted — a fact the engine did not send simply does not appear.
 *
 * `main` marks the class as the case's dominant evidence; the row is otherwise a
 * corroborating one, exactly like any other non-dominant class.
 */
export function buildSecurityCards(signals: CorrSignal[], main: boolean): EvidenceCard[] {
  const byKind = new Map<string, CorrSignal[]>();
  for (const s of signals) {
    const g = byKind.get(s.kind) ?? [];
    g.push(s);
    byKind.set(s.kind, g);
  }
  return [...byKind.entries()].map(([kind, rows]) => {
    const seams = new Set<string>();
    const providers = new Set<string>();
    let internetFacing = false;
    for (const r of rows) {
      const a = signalAttrs(r);
      const seamType = seamTypeLabel(typeof a.seam_type === "string" ? a.seam_type : "");
      const seamId = typeof a.seam_id === "string" ? a.seam_id.trim() : "";
      if (seamType && seamId) seams.add(`${seamType} (${seamId})`);
      else if (seamType || seamId) seams.add(seamType || seamId);
      if (a.internet_facing === true) internetFacing = true;
      const prov = securityProvider(r.observer_id);
      if (prov) providers.add(prov);
    }
    const chips = [
      ...[...seams].map((x) => `Seam: ${x}`),
      ...(internetFacing ? ["Internet-facing"] : []),
      ...[...providers].map((p) => `Observed by ${p}`),
    ];
    const n = rows.length;
    return {
      variant: main ? "main" : "confirm",
      dot: main ? "orange" : "purple",
      title: securityClassTitle(kind),
      pill: main ? { tone: "orange", text: "Main evidence" } : { tone: "green", text: "Used" },
      desc: SECURITY_DESC[kind] ?? "security evidence about the asset",
      finding: `${n} ${n === 1 ? "observation" : "observations"} used.`,
      // Honest ceiling: a verdict is evaluated ABOUT the asset, not measured on
      // the wire, so it corroborates a measured class but never confirms alone.
      foot: main
        ? "Primary evidence for this issue — a rule verdict, not a wire measurement"
        : "Independent of the network classes — a rule verdict, not a wire measurement",
      ...(chips.length ? { chips } : {}),
      ...(weakestFidelity(rows.map(signalFidelity)) ? { fidelity: weakestFidelity(rows.map(signalFidelity)) } : {}),
    } as EvidenceCard;
  });
}

export function buildRcaCase(timeline: CorrTimeline, obj: CorrObject, _seams: Record<string, Seam>, owner: string, steps: string[], seamOwners?: Record<string, { name: string; contact?: string }>, recorded?: CaseEventExtras): RcaCase {
  // The server's words name a device by its inventory id; the PDF and the ticket print its
  // hostname, and so does the page.
  const extras = recorded && {
    ...recorded,
    ...nameDevicesDeep({ brief: recorded.brief, gatedActions: recorded.gatedActions, ticketDecision: recorded.ticketDecision, pathFinding: recorded.pathFinding }, recorded.deviceNames),
  };
  const reasonWords = (r: string): string => nameDevicesIn(nocVerdictReason(r), recorded?.deviceNames);
  // #113 slice 2: the tenant's seam-ownership registry turns an owner CLASS
  // into the actual responsible party — "Lumen (DIA #12345) · ISP / carrier"
  // instead of the bare class label. Absent registry → class label only.
  const ownerDisplay = (cls: string): string => {
    const entry = seamOwners?.[cls];
    return entry?.name ? `${entry.name} · ${ownerLabel(cls)}` : ownerLabel(cls);
  };
  // The report's owner, with the tenant's own contact when it is the engine's class.
  const reportOwnerRow = (team: string): { k: string; v: string } => {
    const who = owner && ownerLabel(owner) === team ? ownerDisplay(owner) : team;
    if (extras?.claims?.fault === "confirmed") return { k: "Owner", v: who };
    return { k: "Possible owner", v: team === "NOC" ? "Not yet narrowed — NOC triage" : `${who} — unconfirmed` };
  };
  // display-plane counts (routing kinds read as routing/link in operator view)
  const att: Record<string, number> = {};
  for (const s of timeline.signals) {
    if (s.kind.endsWith("_clear") || !s.attached) continue;
    const p = planeKey(s);
    att[p] = (att[p] ?? 0) + 1;
  }
  const dominant = Object.entries(att).sort((a, b) => b[1] - a[1])[0]?.[0] ?? "control_plane";
  // The dominant MEASUREMENT plane — security never names what broke.
  const dominantMeasured = Object.entries(att).filter(([p]) => p !== SECURITY_MODALITY).sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";

  // Owner D1 (2026-11-11): background stories (standing security posture or
  // exposure findings) leave the causal ranking before anything is worded.
  // When the persisted top was one, the headline tier is the causal leader's
  // own gate, capped at the object tier — or undetermined when none exists.
  const ranked = parseRanking(obj.hypotheses);
  const { causal: causalRanked, background: backgroundRanked } = splitRanking(ranked);
  const effTier = headlineTier(timeline.verdict_tier, ranked, causalRanked, timeline.top_hypothesis);
  const headline = headlineOf(timeline.top_hypothesis, causalRanked);
  const headlineId = headline?.id ?? (causalRanked.length || backgroundRanked.length || !timeline.top_hypothesis || isContextStoryId(timeline.top_hypothesis) ? "undetermined" : timeline.top_hypothesis);
  const hasDevice = (att.device_telemetry ?? 0) > 0;
  // The control-plane LANE carried evidence: one independent stream for the
  // confirm rule below, whatever rode it.
  const hasControlPlane = (att.control_plane ?? 0) > 0;
  // A routing or link EVENT is among it — the only case the page may say
  // "routing". A configuration trap, a controller-relayed admin login or a
  // generic alarm rides the same lane and is not one (significance PR 2;
  // mirror of the server's rcaLaneHasRoutingOrLinkKind).
  const hasRouting = timeline.signals.some((s) => s.attached && !s.kind.endsWith("_clear") && planeKey(s) === "control_plane" && (isRoutingKind(s.kind) || isRoutingOrLinkKind(s.kind)));
  // The lane in the words of what rode it (mirror of rcaLaneLabelIn).
  const planeLabel = (p: string): string => (p === "control_plane" && hasControlPlane && !hasRouting ? DEVICE_ALARMS_LABEL : modalityLabel(p));
  const planeTitle = (p: string): string => (p === "control_plane" && hasControlPlane && !hasRouting ? DEVICE_ALARMS_LABEL : PLANE_TITLE[p] ?? modalityLabel(p));
  const attachedCount = timeline.signals.filter((s) => s.attached && !s.kind.endsWith("_clear")).length;

  // INDEPENDENT evidence streams (NOC hard rule): a routing-or-device event,
  // a traffic/flow change, and an active probe are three independent ways to see
  // the same fault. "Confirmed root cause" is NEVER shown on fewer than two — a
  // single stream, however strong, reads as suspected, not confirmed. This guard
  // sits in the UI on top of the engine verdict so the page can never overclaim.
  // Security evidence (T2b) is the FOURTH evidence class: a rule/advisory
  // verdict is not a wire measurement. It is shown and counted as a SOURCE, but
  // (owner D3, 2026-11-11) "Confirmed cause" means two independent sources
  // MEASURED the same fault — so it never counts toward the two measurement
  // streams, and it is never an impact stream.
  const hasSecurity = (att.security ?? 0) > 0;
  const streamCount = [hasControlPlane || hasDevice, (att.passive_flow ?? 0) > 0, (att.active_probe ?? 0) > 0].filter(Boolean).length;
  // C3: "confirmed" is the server's Fault claim — the recorded independent
  // pair. Without the report the page has no such claim, so nothing is
  // confirmed: a missing report never raises certainty.
  const claims = extras?.claims;
  const confirmed = claims?.fault === "confirmed";
  const causeConfirmed = claims?.rootCause === "confirmed";
  const suspected = !confirmed && (effTier === "suspected" || effTier === "confirmed");

  // routing context (device + peer)
  // With the report read, only an event of the failure it speaks of: a session that was down
  // before, on another router, is not the affected device of this case.
  const failed = extras?.brief?.failed;
  let device = "", peer = "", routeKind = "";
  for (const s of timeline.signals) {
    if (!s.attached || s.kind.endsWith("_clear") || !isRoutingKind(s.kind)) continue;
    if (failed && !failed.evidenceIds.includes(s.signal_id)) continue;
    device = s.entity_id; routeKind = s.kind;
    try { const a = JSON.parse((s as { attrs?: string }).attrs || "{}"); peer = a.peer || a.neighbor || ""; } catch { /* */ }
    const ci = s.entity_id.indexOf(":");
    if (ci > 0) { device = s.entity_id.slice(0, ci); if (!peer) peer = s.entity_id.slice(ci + 1); }
    if (mentionsInternal(device)) { device = ""; peer = ""; }
    break;
  }
  device = device ? deviceLabel(device, extras?.deviceNames) : "";

  // Cloud-dominant objects must NOT be titled by the network plane they happen to
  // ride (cloud_health / database_metric map onto device_telemetry). Detect the
  // cloud app early so the title/summary/hypotheses read app-centric, not "device".
  const cloudAppEarly = (() => {
    for (const s of timeline.signals) {
      if (s.source !== "cloud" || !s.attached || s.kind.endsWith("_clear") || s.entity_type !== "app") continue;
      try { const a = JSON.parse((s as { attrs?: string }).attrs || "{}"); return a.app ? String(a.app) : s.entity_id; } catch { return s.entity_id; }
    }
    return "";
  })();
  const hasCloudEarly = cloudAppEarly !== "" || timeline.signals.some((s) => s.source === "cloud" && s.attached && !s.kind.endsWith("_clear"));

  // No signature leads: the title names the OBSERVED kind (the server's §3.1
  // rule), never the lane it rode — a configuration trap is control-plane
  // evidence and it must never read as a routing change (significance PR 2).
  // A leader none of whose REQUIRED evidence was seen (§3.3, "nearest
  // competitor — not observed") does not name the case either: the server
  // titles that case by the observed kind too (lab: an OSPF template ranked
  // first on a configuration read).
  const observedKind = observedConditionKind(timeline.signals, headline);
  const unobservedLeader = !!headline && !!observedKind && noRequiredClauseSatisfied(headline);
  let title = headlineId !== "undetermined" && !unobservedLeader ? signatureNocTitle(headlineId)
    : hasCloudEarly ? (cloudAppEarly ? `Cloud application issue — ${cloudAppEarly}` : "Cloud service issue")
      : (observedKind ? kindLabel(observedKind) : "Telemetry anomaly — cause undetermined");
  if (!confirmed && hasDevice && hasRouting && /routing|network/i.test(title) && !/wan|provider|boundary/i.test(title)) title = "Device & routing change";
  // The server report's title wins (RCA document v2 §3.1: the title names the
  // OBSERVED condition; an unconfirmed hypothesis is only a suffix). One title
  // rule, in one place — the page and the PDF read the same words.
  // The server builds it from entity ids: the devices are named here, from the
  // caller's own inventory (the PDF names them server-side, same rule).
  const serverTitle = nameDevicesIn((extras?.reportTitle ?? "").trim(), extras?.deviceNames);
  if (serverTitle) title = serverTitle;

  const confidence = confirmed ? "High" : attachedCount >= 2 ? "Medium" : "Low";
  // lifecycle (user state model): active → recovering → recovered | no longer
  // observed (object closed). Drives the incident pill + the decision.
  // "Recovering" is the SERVER's assessment (states.incident): recovery
  // evidence about the case's own entities passed its recovery gate. A clear
  // anywhere in the window is not enough — the window carries other devices'
  // clears too (significance PR 2). A closed case reads the server's word too:
  // a case that went quiet without recovery evidence is "No longer observed",
  // never "Recovered" (tracker 533). Without the server's assessment the page
  // claims no recovery.
  const lifecycle = incidentLifecycle(obj.state, extras?.incidentState);
  // (The old single "RCA state" badge conflated lifecycle with analysis maturity;
  // the pills below now carry Incident and Analysis as independent dimensions.)

  // Canonical 5-state verdict + discriminating ("ruled out") evidence + why-not, parsed
  // from the engine hypotheses. additive — never changes the existing confirmed/suspected
  // pills/decision the workspace + tests rely on.
  let ruledOut: string[] = [];
  let whyNot: string[] = [];
  let rawReasons: string[] = [];
  let contradicted = false;
  // A7 (engine-side, flag-gated): the rules whose evidence was too weak to
  // confirm, plus the weakest tier the verdict rests on. Empty when the flag is
  // off or the engine has nothing to say — the UI then renders NOTHING.
  let fidelityGap: string[] = [];
  let fidelityMin = "";
  let cascade: CascadeStage[] | undefined;
  try {
    const rankedRaw = (JSON.parse(obj.hypotheses || "{}")?.ranking?.hypotheses ?? [])
      .filter((h: any) => !isContextStoryId(h?.id, h?.context_story));
    const top = rankedRaw.find((h: any) => h.id === headlineId) ?? rankedRaw[0];
    if (top) {
      contradicted = !!top.contradicted;
      if (Array.isArray(top.contradictions)) ruledOut = top.contradictions.map((c: string) => kindLabel(c));
      const reasons: string[] = top?.verdict?.reasons ?? [];
      const gap = top?.verdict?.fidelity_gap;
      if (Array.isArray(gap)) fidelityGap = gap.map((g: unknown) => String(g ?? "").trim()).filter(Boolean);
      const fmin = top?.verdict?.fidelity_min;
      if (typeof fmin === "string") fidelityMin = fmin.trim();
      // Operator register (owner 2026-07-18): the consequence, not the taxonomy —
      // the verbatim engine reasons stay behind "How was this verified?".
      if (!confirmed && reasons.length) {
        whyNot = reasons.map(reasonWords);
        rawReasons = reasons;
      }
      // Propagation ladder: carried verbatim from the signature (engine already
      // marked witnessed/unobserved); only the raw kinds are humanized here —
      // Operator View never shows schema tokens.
      if (Array.isArray(top.causal_chain) && top.causal_chain.length) {
        cascade = top.causal_chain.map((s: any) => ({
          stage: String(s.stage ?? ""),
          root: !!s.root,
          witnessed: !!s.witnessed,
          kinds: (Array.isArray(s.kinds) ? s.kinds : []).map((k: string) => kindLabel(k)),
          // catalog notes speak engine ("No routing-protocol signals seen") —
          // operator text never says "signals" (2026-07-18 terminology rule)
          note: String(s.note ?? "").replace(/\bsignals?\b/g, "evidence").replace(/\bSignals?\b/g, "Evidence"),
        }));
      }
    }
  } catch { /* hypotheses absent/malformed → no ruled-out/why-not */ }
  const verdictState: VerdictState =
    lifecycle === "recovered" ? "recovered"
      : confirmed ? "confirmed"
        : contradicted ? "contradicted"
          : suspected ? "suspected"
            : "undetermined";
  // Evidence summary (owner 2026-07-18): the headline numbers reuse the SAME
  // independent-stream components the confirm rule counts, so the summary can
  // never out-claim the verdict; streams are named in operator labels.
  const streamLabels = [
    ...(hasControlPlane || hasDevice ? [hasRouting ? modalityLabel("control_plane") : hasDevice ? modalityLabel("device_telemetry") : DEVICE_ALARMS_LABEL] : []),
    ...((att.passive_flow ?? 0) > 0 ? [modalityLabel("passive_flow")] : []),
    ...((att.active_probe ?? 0) > 0 ? [modalityLabel("active_probe")] : []),
    ...(hasSecurity ? [SECURITY_SOURCE_LABEL] : []),
  ];
  const evidenceSummary = buildEvidenceSummary(
    timeline.signals, timeline.window_start, timeline.window_end,
    obj.state === "open", streamLabels, verdictState,
    obj.signal_count ?? attachedCount,
  );
  // The report counts sources by observer and relation; the rows above only by kind.
  if (claims?.basis && !contradicted) evidenceSummary.verdictReason = claims.basis;

  const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
  const sourceCount = extras?.confirmingSources !== undefined
    ? plural(extras.confirmingSources, "confirming source", "confirming sources")
    : plural(evidenceSummary.sources, "kind of evidence", "kinds of evidence");

  // #113 point 4 — cause honesty, owner register (2026-07-19): the possible
  // cause names the UPSTREAM explanation — the observed fault on the seam the
  // engine attributed ("packet loss on the ISP / middle-mile path") — never the
  // symptom restated back at itself. Built only from what was actually seen
  // (fault kinds in this window + the attributed owner class); nothing there →
  // the absence is stated, never guessed.
  const SEAM_PHRASE: Record<string, string> = {
    isp: "the ISP / middle-mile path", carrier: "the carrier segment",
    cloud_provider: "the cloud provider's edge", colo_provider: "the colo provider's network",
    sdwan_vendor: "the SD-WAN overlay", app_team: "the application/SaaS provider's side",
    netops: "the internal network",
  };
  const kindsSeen = new Set(timeline.signals.filter((s) => s.attached && !s.kind.endsWith("_clear")).map((s) => s.kind));
  const faultPhrases: string[] = [];
  // Lost packets, not every loss: a lost controller connection is no measurement of packets.
  if ([...kindsSeen].some((k) => /(^|_)(packet_)?loss($|_)/.test(k) && !/connection|session|signal|neighbor|adjacency/.test(k))) faultPhrases.push("packet loss");
  if ([...kindsSeen].some((k) => k.includes("latency") || k.includes("rtt") || k.includes("timeout"))) faultPhrases.push("latency");
  // Named by the kind: a routing-protocol event is routing instability, a link
  // event is link instability, and anything else on the lane is neither.
  if ([...kindsSeen].some((k) => isRoutingKind(k))) faultPhrases.push("routing instability");
  else if (hasRouting) faultPhrases.push("link instability");
  if ([...kindsSeen].some((k) => k.includes("dns"))) faultPhrases.push("DNS trouble");
  const seamWhere = SEAM_PHRASE[owner] ?? (owner ? `the ${ownerLabel(owner).toLowerCase()} side` : "");
  const seenOnSeam = !confirmed && !contradicted && headlineId !== "undetermined"
    ? (faultPhrases.length
      ? `${faultPhrases.slice(0, 2).join(" or ")} on ${seamWhere || "the network path"}`
      : seamWhere ? `an issue on ${seamWhere}` : "")
    : "";
  // Evidence state, one plain sentence (owner: no signature ids, no rule text —
  // the verbatim engine reasons stay behind "How was this verified?"): what saw
  // it, and what would confirm it. evidence_missing rows arrive prefixed with
  // the engine signature id — strip that and translate like the verdict reasons.
  const evidenceGaps: string[] = (() => {
    try {
      const a = JSON.parse(obj.evidence_missing || "[]");
      return Array.isArray(a) ? a.map(String) : [];
    } catch { return []; }
  })();
  const evidenceState = (() => {
    const translated = [...whyNot, ...evidenceGaps.map((g) => reasonWords(g.replace(/^sig[\w.-]*:\s*/i, "")))]
      .map((s) => s.trim()).filter(Boolean);
    const seen = new Set<string>(); const out: string[] = [];
    for (const t of translated) {
      const k = t.toLowerCase();
      if (!seen.has(k)) { seen.add(k); out.push(t); }
    }
    return out.slice(0, 2).join(" ");
  })();

  // ticket decision → exact global NOC phrase (consistent wording across the app).
  // confirmed → OPEN; cleared/recovered with no impact → MONITOR; >=2 aligned but
  // unconfirmed streams → INVESTIGATE; otherwise → HOLD.
  // A closed case that went quiet without recovery evidence is watched, but the
  // decision never says it cleared (tracker 533).
  const decisionKind: "open" | "monitor" | "quiet" | "closed" | "merged" | "investigate" | "hold" =
    confirmed ? "open"
      : lifecycle === "recovered" ? "monitor"
        : lifecycle === "no_longer_observed" ? "quiet"
          : lifecycle === "merged" ? "merged"
            : lifecycle === "closed" ? "closed"
              : streamCount >= 2 ? "investigate" : "hold";
  // Who is affected — read ONLY from impact evidence (or the server report's
  // impact axes), never from the verdict (owner review 2026-11-11, gap 1).
  const affectedSites: string[] = (() => {
    try { const a = JSON.parse(obj.affected || "{}") as { sites?: unknown }; return Array.isArray(a.sites) ? a.sites.map(String).filter(Boolean) : []; } catch { return []; }
  })();
  const affectedApps: string[] = (() => {
    try { const a = JSON.parse(obj.app_impact || "{}") as { apps?: Array<{ app?: unknown }> }; return Array.isArray(a.apps) ? a.apps.map((x) => String(x?.app ?? "")).filter(Boolean) : []; } catch { return []; }
  })();
  const affectedAxes = buildAffectedAxes(timeline.signals, affectedSites, affectedApps, extras?.impact);
  const impactLine = impactSentence(affectedAxes);
  const DECISION_TEXT: Record<typeof decisionKind, string> = {
    open: `OPEN INCIDENT — two independent sources measured the same fault. ${impactLine} Assign the responsible team and start the repair.`,
    investigate: "INVESTIGATE — the evidence points the same way, but no second independent source has confirmed it. Do the checks under \"What would confirm it\" before opening a customer incident.",
    monitor: "MONITOR — the fault has cleared, and no customer impact was measured by the telemetry available. The case closes after the monitoring period unless the fault returns or customer impact is measured.",
    quiet: "MONITOR — no longer reported, but no recovery was recorded, so recovery is not confirmed. A repeat reopens the case.",
    closed: "MONITOR — this case is closed. No recovery record has been read. A repeat reopens it.",
    merged: "MERGED — this case was merged into another. Follow the other case.",
    hold: `HOLD — not confirmed. ${impactLine} ${extras?.brief ? "No ticket is opened automatically until independent evidence confirms the fault." : "The ticket decision is not known until the report loads."}`,
  };

  // The page writes no summary of its own: it prints the report's.
  const summary = extras?.brief
    ? [extras.brief.headline + ".", extras.brief.finding, extras.brief.now, `Impact: ${extras.brief.impact}`].join(" ")
    : "The incident report is not loaded. What is below comes from the raw evidence, and nothing here is confirmed.";

  // What the routing evidence actually was. The engine refuses a routing
  // witness that only the controller (management plane) relayed — say so,
  // instead of "routing evidence observed" beside "no trusted routing evidence"
  // (ticket P-5B357F).
  const engineReasons = [...rawReasons, ...whyNot, ...evidenceGaps];
  const routingFromController = engineReasons.some((r) => /required modality missing[^:]*:\s*control_plane/i.test(r))
    && engineReasons.some((r) => /management_plane/i.test(r));
  // "OSPF neighbor change" keeps its acronym; "Link up/down" reads mid-sentence.
  const routeLabel = routeKind ? kindLabel(routeKind) : "";
  const routeWhat = routeLabel
    ? `${/^[A-Z][a-z]/.test(routeLabel) ? "a " + routeLabel.charAt(0).toLowerCase() + routeLabel.slice(1) : (/^[AEIOU]/.test(routeLabel) ? "an " : "a ") + routeLabel}`
    : "a routing/link change";
  // The names "What would confirm it" may take its protocol from (tracker 533).
  const leaderSpeaks = headlineId !== "undetermined" && !(headline && noRequiredClauseSatisfied(headline));
  const attachedKinds = [...new Set(timeline.signals
    .filter((s) => s.attached && !s.kind.endsWith("_clear") && !isSecurityModality(s.modality_class) && !isStandingFindingKind(s.kind))
    .map((s) => s.kind))].sort();
  const confirmNames = [leaderSpeaks ? headlineId : "", routeKind, observedKind, ...attachedKinds];
  const why: WhyLine[] = [{
    tone: "orange", label: "What the evidence shows",
    text: (hasDevice && hasRouting) ? (routingFromController
        ? `Device health changed, and the controller reported ${routeWhat} on the same device area; no router reported it directly.`
        : `Device health and ${routeWhat} were observed on the same device area.`)
      : hasRouting ? (routingFromController
        ? `The controller reported ${routeWhat}; no router reported it directly.`
        : `${routeWhat.charAt(0).toUpperCase()}${routeWhat.slice(1)} was observed on the affected routing adjacency.`)
        : dominant === "active_probe" ? "Active-check sources reported degradation to the same target during an overlapping time window."
          : `Anomalous ${planeLabel(dominant).toLowerCase()} evidence was observed in the same time window and scope.`,
  }];
  if (confirmed) why.push({ tone: "green", label: "Why confirmed", text: "Two independent sources measured the same fault in the same time window and affected scope." });
  else why.push({
    tone: "green", label: "Why not confirmed",
    text: attachedCount <= 1
      ? "This issue currently rests on a single observation. A second, independent source is needed before the cause can be confirmed."
      : hasSecurity && streamCount < 2
        ? "A security rule or a controller's statement supports this, but it is not a measurement of the fault. Two independent measurement sources are needed to confirm."
        : `The supporting observations come from the ${planeLabel(dominantMeasured || dominant).toLowerCase()} evidence class. No independent routing, device, traffic-flow, or application evidence confirmed the same failure.`,
  });
  why.push({
    tone: "blue", label: "What would confirm it",
    text: dominant === "active_probe" && !hasControlPlane && !hasDevice
      ? "The same check failing from a second location, or a device, routing, traffic or application record of the same failure."
      // Named for the protocol the case is about (confirmAdvice.ts, ticket
      // P-5B357F) — and only one this case carries (tracker 533): the leader
      // when some of its required evidence was seen (what it still misses is
      // explicitly missing for this case), then the evidence actually attached.
      // A leader none of whose required evidence was seen (§3.3) and the title
      // (which may carry that leader as a suffix) never name the protocol.
      : confirmAdvice(confirmProtocol(...confirmNames), hasDevice),
  });

  // ── blast radius, ONE source of truth (2026-09-02). The engine's `affected`
  // projection is the authoritative device list; the routing context only ever
  // knows the single device the trigger landed on, so printing "1 device" for a
  // three-device incident would be a WRONG number — worse than saying nothing.
  // Absent/malformed list → fall back to the routing device (previous
  // behaviour). Internal self-monitoring names are dropped here exactly as they
  // are for the routing context, so the customer view never leaks them.
  const devicesWithEvents: string[] = (() => {
    const set = new Set<string>();
    try {
      const aff = JSON.parse(obj.affected || "{}") as { devices?: unknown };
      if (Array.isArray(aff.devices)) {
        for (const d of aff.devices) {
          const raw = String(d ?? "").trim();
          if (!raw || mentionsInternal(raw)) continue;
          set.add(deviceLabel(raw, extras?.deviceNames));
        }
      }
    } catch { /* affected not JSON → routing-context fallback below */ }
    if (device) set.add(device);
    return [...set].filter((d) => !set.has(d.slice(0, Math.max(0, d.indexOf(":"))))); // "edge-1:192.0.2.1" is a session of edge-1
  })();
  // The devices of the failure the report speaks of. The others only had events in the same case.
  const affectedDevices: string[] = extras?.brief?.counter ? []
    : failed?.devices.length ? [...new Set(failed.devices.map((d) => deviceLabel(d, extras?.deviceNames)))] : devicesWithEvents;
  const otherDevices = devicesWithEvents.filter((d) => !affectedDevices.includes(d)).length;
  const affectedDeviceLabel: string = affectedDevices.length
    ? `${affectedDevices.length} device${affectedDevices.length === 1 ? "" : "s"}`
    : "";

  // impact
  const notTied: string[] = [];
  if (!hasDevice) notTied.push("device-health");
  if ((att.passive_flow ?? 0) === 0) notTied.push("flows-flow");
  if ((att.active_probe ?? 0) === 0) notTied.push("active-check");
  if (!hasRouting || attachedCount <= 1) notTied.push("peer-side");
  // telemetry-qualified impact: "no impact" may only be said relative to the
  // coverage that actually existed in the window (owner directive 2026-07-12).
  const impactLanesPresent = (att.active_probe ?? 0) > 0 || (att.passive_flow ?? 0) > 0;
  const axisState = (a: string) => affectedAxes.find((x) => x.axis === a)?.state ?? "not measured";
  const impactHead = impactLine === "Customer impact is measured." ? "Customer impact measured"
    : impactLine.startsWith("Failed checks") ? "Failed checks measured — real-user impact not measured"
      : impactLine.startsWith("Impact is indicated") ? "Impact indicated, not measured"
        : impactLanesPresent ? "No customer impact confirmed within available telemetry coverage"
          : "Impact not observable — no impact telemetry in this window";
  const impact: KV[] = [
    { k: "Impact", v: impactHead, tone: impactHead === "Customer impact measured" ? "red" : "orange" },
    { k: "Real users", v: axisState("Real users") },
    { k: "Synthetic checks", v: axisState("Synthetic checks") },
    { k: "Real traffic (flow records)", v: axisState("Real traffic (flow records)") },
    ...(device ? [{ k: "Affected device", v: device, mono: true }] : []),
    ...(affectedDeviceLabel ? [{ k: "Affected devices", v: affectedDeviceLabel }] : []),
    ...(peer ? [{ k: "Affected peer", v: peer, mono: true }] : []),
    ...(otherDevices ? [{ k: "Other devices with events", v: String(otherDevices) }] : []),
    { k: "Scope type", v: device && peer ? "Routing adjacency" : "Device area" },
  ];

  // evidence cards per plane
  // The attached observations backing each class, so a card can report the
  // WEAKEST parser-rule tier behind it (A3): a class fused from a live-validated
  // and a code-only rule is graded `code` — the honest floor, not the ceiling.
  const attachedByPlane = new Map<string, CorrSignal[]>();
  for (const s of timeline.signals) {
    if (!s.attached || s.kind.endsWith("_clear")) continue;
    const p = planeKey(s);
    const g = attachedByPlane.get(p) ?? [];
    g.push(s);
    attachedByPlane.set(p, g);
  }
  const planeFidelity = (p: string): string => weakestFidelity((attachedByPlane.get(p) ?? []).map(signalFidelity));

  const evidence: EvidenceCard[] = MODALITY_ORDER.map((p) => {
    const n = att[p] ?? 0;
    const main = p === dominant && n > 0;
    return {
      variant: main ? "main" : n > 0 ? "confirm" : "missing", dot: main ? "orange" : n > 0 ? "green" : "gray",
      title: planeTitle(p), pill: main ? { tone: "orange", text: "Main evidence" } : n > 0 ? { tone: "green", text: "Used" } : { tone: "gray", text: "Nothing collected" },
      desc: PLANE_DESC[p] ?? "", finding: n > 0 ? `${n} ${n === 1 ? "observation" : "observations"} used.` : "No telemetry from this evidence class reached the platform in this window — unavailable or not configured.",
      foot: n > 0 ? (main ? "Primary evidence for this issue" : "Supports the case") : "Coverage gap — absence is not evidence of health",
      ...(n > 0 && planeFidelity(p) ? { fidelity: planeFidelity(p) } : {}),
    };
  });
  // Security evidence rows (T2b). ADDITIVE and present only when the object
  // actually carries security evidence — an empty "Security: No data" card on
  // every network RCA would be noise, and would imply the platform was looking.
  // One row per lane subclass, each carrying the seam it was attributed to,
  // whether the asset faces the internet, and the provider that witnessed it.
  evidence.push(...buildSecurityCards(attachedByPlane.get(SECURITY_MODALITY) ?? [], dominant === SECURITY_MODALITY));

  // confidence ladder
  // The honest reason the ladder stops short when the engine held confirmation
  // back on parser-rule fidelity (A7). The verdict itself is NEVER recomputed
  // here — the engine already decided; this only says WHY, naming the rules so
  // the operator can go and validate them.
  const GAP_IDS_SHOWN = 8;
  const ladderNote = fidelityGap.length
    ? `Confirmation held back — evidence from unvalidated parser rules: ${
      fidelityGap.slice(0, GAP_IDS_SHOWN).join(", ")}${
      fidelityGap.length > GAP_IDS_SHOWN ? ` (+${fidelityGap.length - GAP_IDS_SHOWN} more)` : ""}`
    : "";
  const reached = confirmed ? 4 : suspected ? 2 : 1;
  const ladder: LadderStep[] = [
    { state: "done", label: "✓ Detected", caption: "Anomaly detected" },
    { state: reached >= 2 ? (confirmed ? "done" : "active") : "next", label: (reached >= 2 ? "✓ " : "") + "Suspected", caption: device ? `Observed on ${device}` : "Device not known" },
    { state: confirmed ? "done" : "next", label: (confirmed ? "✓ " : "🔒 ") + "Probable", caption: "Independent evidence aligned" },
    { state: confirmed ? "active" : "next", label: (confirmed ? "✓ " : "🔒 ") + "Confirmed", caption: confirmed ? "Independently measured" : "Independent evidence missing" },
  ];

  // timeline lanes per plane
  const ticks = ["+0s", "+15s", "+30s", "+45s", "+60s", "+75s"];
  const t0 = Date.parse((timeline.window_start || "").replace(" ", "T") + "Z");
  const span = Math.max(1, Date.parse((timeline.window_end || "").replace(" ", "T") + "Z") - t0);
  const lanes = new Map<string, TimelineLane>();
  for (const p of MODALITY_ORDER) lanes.set(p, { dot: p === "control_plane" ? "orange" : p === "device_telemetry" ? "blue" : p === "passive_flow" ? "green" : "purple", label: planeTitle(p), markers: [] });
  // The security lane appears only when the case carries security evidence —
  // the same additive rule the evidence matrix follows, so an empty lane never
  // implies the platform was watching a class it has no feed for.
  if (hasSecurity) lanes.set(SECURITY_MODALITY, { dot: "purple", label: SECURITY_SOURCE_LABEL, markers: [] });
  for (const s of timeline.signals) {
    if (s.kind.endsWith("_clear") || mentionsInternal(s.entity_id)) continue;
    const p = planeKey(s);
    const lane = lanes.get(p);
    if (!lane) continue;
    const left = Math.max(3, Math.min(97, ((Date.parse(s.ts.replace(" ", "T") + "Z") - t0) / span) * 94 + 3));
    lane.markers.push({ left, tone: s.attached ? (p === "control_plane" ? "orange" : "blue") : "gray", label: kindLabel(s.kind.replace(/_clear$/, "")), detail: `${kindLabel(s.kind)} on ${deviceLabel(s.entity_id.split(":")[0], extras?.deviceNames)}. ${s.attached ? "Counted as evidence for this issue." : "Seen in the window but not linked."}` });
  }
  // Show ALL standard evidence lanes (in MODALITY_ORDER), even empty ones — an
  // empty lane is informative: it shows the operator exactly which evidence plane
  // has nothing in this window (what's missing to confirm), not just what fired.
  const flowLane = lanes.get("passive_flow");
  if (flowLane) flowLane.href = flowsLaneHref(timeline.signals, t0, t0 + span);
  const timelineLanes = [...MODALITY_ORDER, SECURITY_MODALITY].map((p) => lanes.get(p)).filter((l): l is TimelineLane => !!l);

  // hypotheses
  const conf: RcaPill = { tone: confirmed ? "green" : "gray", text: confidence };
  const hypotheses: HypothesisRow[] = [{ rank: "#1", hypo: title, sub: device ? `${device}${peer ? ` → ${peer}` : ""}` : "primary", conf, reason: confirmed ? "Independent evidence aligns in the same window and scope." : "Primary evidence observed; independent confirmation still missing." }];
  if (!confirmed) {
    if (hasDevice) hypotheses.push({ rank: `#${hypotheses.length + 1}`, hypo: "Isolated device-health change", sub: device || "device", conf: { tone: "gray", text: "Low" }, reason: "Device metric changed, but no traffic-flow or path impact is confirmed." });
    if (hasRouting) hypotheses.push({ rank: `#${hypotheses.length + 1}`, hypo: "Customer-impacting routing issue", sub: device || "routing", conf: { tone: "gray", text: "Low" }, reason: "Possible, but peer-side or downstream evidence is missing." });
  }

  // Steps pass the SERVER's evidence gate, never straight from a template: a
  // template's first steps are stored even on a hypothesis below the floor
  // with no evidence behind it (lab: EXSTART/MTU advice on a config read). The
  // server plan (next_actions) keeps a step only when the evidence family it
  // interrogates took part in this case. `steps` is the caller's own, already
  // gated list; with neither, the page prints the generic check, never the raw
  // template steps (significance PR 2).
  const planned: GatedAction[] = extras?.gatedActions ?? steps.map((s) => ({ action: s }));
  const nextActions: NextAction[] = (planned.length ? planned.slice(0, 5).map((a, i) => ({
    badge: a.purpose === "monitoring" ? "MONITOR" : i === 0 ? "INVESTIGATE" : "CHECK", text: a.action,
  })) : [
    { badge: "INVESTIGATE", text: "Check the affected device/interface state and recent changes around the event window." },
  ]);
  // Whether a ticket is held is the policy's answer, never this page's guess.
  const caseOver = obj?.state === "closed" || obj?.state === "merged";
  if (!caseOver && extras?.ticketDecision?.recommended === "hold") {
    const why = extras.ticketDecision.reason.replace(/\.$/, "");
    nextActions.push({ badge: "HOLD", tone: "green", text: `The ticket policy holds the ticket${why ? `: ${why}` : ""}.` });
  }

  // (The client-side "affected devices" topology chain that lived here is gone —
  // RCA document v2 §1: it was a third derivation that drew nodes the server PDF
  // denied. The known topology is the server's topology context, attached by
  // CorrelationDetail as `topologyContext`.)

  const subtitle = confirmed ? "Independent evidence across multiple planes"
    : (hasDevice && hasRouting) ? "Device-health and routing/link evidence"
      : hasRouting ? "Routing/link evidence"
        : (hasDevice && hasControlPlane) ? "Device-health evidence and device alarms"
          : hasControlPlane ? "Device alarms"
            : new Set(timeline.signals.filter((s) => s.attached && s.observer_id).map((s) => s.observer_id)).size > 1 ? "Evidence from more than one source" : "Evidence from one source";

  // ── cloud projection (#81 P3G 1c) — additive. Surface the app / resources /
  // config-changes the object carries on the cloud plane, and whether an
  // INDEPENDENT non-cloud observer corroborates them. A cloud-only object is
  // suspected-at-best by the engine's single-plane rule; we state that honestly.
  // App/resource names are real identifiers (kept verbatim, not genericized).
  let cloud: RcaCloud | undefined;
  {
    const cloudSigs = timeline.signals.filter((s) => s.source === "cloud" && s.attached && !s.kind.endsWith("_clear"));
    if (cloudSigs.length) {
      const CHANGE_KINDS = new Set(["cloud_change", "cloud_audit", "security_policy_change"]);
      const sevTone = (sev: string): Tone => {
        const v = (sev || "").toLowerCase();
        return v === "crit" || v === "critical" || v === "high" || v === "error" ? "red"
          : v === "warn" || v === "warning" ? "orange"
            : v === "info" ? "blue" : "gray";
      };
      let app = "", account = "", region = "";
      const resources: CloudResourceRow[] = [];
      const changes: CloudChangeRow[] = [];
      const seenRes = new Set<string>();
      for (const s of cloudSigs) {
        let a: Record<string, unknown> = {};
        try { a = JSON.parse((s as { attrs?: string }).attrs || "{}"); } catch { /* attrs absent/malformed */ }
        if (!account && a.account) account = String(a.account);
        if (!region && a.region) region = String(a.region);
        if (s.entity_type === "app" && !app) app = a.app ? String(a.app) : s.entity_id;
        if (CHANGE_KINDS.has(s.kind)) {
          changes.push({ name: kindLabel(s.kind), detail: s.entity_id });
        } else if (s.entity_type === "cloud_resource" && !seenRes.has(s.entity_id)) {
          seenRes.add(s.entity_id);
          const m = s.metric_name;
          resources.push({
            name: s.entity_id, kind: kindLabel(s.kind), tone: sevTone(s.severity),
            finding: m ? `${m}${typeof s.value === "number" && s.value ? ` = ${s.value}` : ""}` : kindLabel(s.kind),
          });
        }
      }
      // cross-plane = an attached NON-cloud signal exists → an independent observer
      // can corroborate. cloud-only = one vantage → suspected at best, however strong.
      const crossPlane = timeline.signals.some((s) => s.attached && !s.kind.endsWith("_clear") && s.source !== "cloud");
      const note = crossPlane
        ? "Cloud evidence is corroborated by an independent network observer — confirmation does not rest on the cloud plane alone."
        : "Cloud-only evidence from a single cloud vantage. By the single-plane rule this is suspected at best; an independent observer (an active probe, the underlay path, or the firewall) is needed to confirm.";
      cloud = { app, account, region, signalCount: cloudSigs.length, crossPlane, resources, changes, note };
    }
  }

  // ── application impact (#81 P5) — additive. Read the engine's AUTHORITATIVE
  // app_impact projection off the object (corr_objects.app_impact): the apps this
  // incident affects, named from fused identity with provenance. Reading the
  // engine's own projection (not re-deriving from signals) keeps the UI in lockstep
  // with the persisted RCA + the rca-path-view API. Identity is enrichment: it names
  // WHICH apps are hit, it does not by itself confirm the fault (note states this).
  let appImpact: RcaAppImpact | undefined;
  {
    let parsed: { apps?: Array<Record<string, unknown>> } = {};
    try { parsed = JSON.parse(obj.app_impact || "{}"); } catch { /* absent/malformed → no section */ }
    const rawApps = Array.isArray(parsed.apps) ? parsed.apps : [];
    const apps: RcaImpactedApp[] = rawApps
      .map((a) => ({
        app: String(a.app || ""),
        band: a.band ? String(a.band) : "",
        state: a.state ? String(a.state) : "",
        sources: Array.isArray(a.sources) ? (a.sources as unknown[]).map(String) : [],
        evidenceScore: Number(a.evidence_score || 0),
        provider: a.provider ? String(a.provider) : undefined,
      }))
      .filter((a) => a.app);
    if (apps.length) {
      appImpact = {
        apps,
        note: "Application identity is supplied by an upstream classifier (firewall App-ID, NBAR2, IP/CIDR catalog, or operator catalog) and fused into explainable evidence. It names which applications this incident affects; it does not, by itself, confirm the fault.",
      };
    }
  }

  // ── "What is affected" — the sixth NOC header question, answered above the
  // fold. Derived ONLY from what the "Impact & blast radius" panel below
  // already shows: the same `affectedDeviceLabel` count, the adjacency peer row
  // and the engine's authoritative app_impact projection. A real correlation object carries no
  // site or user-session count (only the synthetic EXAMPLE_CASE does), so those
  // units are never invented here. Nothing known → "Not yet determined":
  // unknown is not zero, exactly as the impact panel refuses to say "no impact"
  // when no impact telemetry existed.
  const affectedSummary: string = (() => {
    if (extras?.brief?.counter) return "No incident";
    const parts: string[] = [];
    if (affectedDeviceLabel) parts.push(affectedDeviceLabel);
    if (peer) parts.push("1 peer");
    const impactedApps = appImpact?.apps ?? [];
    if (impactedApps.length) {
      const extra = impactedApps.length - 1;
      parts.push(extra > 0 ? `${impactedApps[0].app} (+${extra} app${extra === 1 ? "" : "s"})` : impactedApps[0].app);
    }
    if (!parts.length) { // the object the case names, when it is no device, peer or classified application
      try {
        const a = JSON.parse(obj.affected || "{}") as Record<string, unknown>;
        const named = ["apps", "interfaces", "paths"].flatMap((k) => (Array.isArray(a[k]) ? (a[k] as unknown[]) : []))
          .filter((x): x is string => typeof x === "string" && x !== "" && !mentionsInternal(x)).map((x) => x.replace("->", " to "));
        if (named.length) parts.push(named.length > 1 ? `${named[0]} (+${named.length - 1} more)` : named[0]);
      } catch { /* affected not JSON → unknown */ }
    }
    return parts.length ? parts.join(" · ") : "Not yet determined";
  })();

  // ── The NOC RCA document (owner 2026-11-11) ─────────────────────────────────
  // 4 · the one phrase. Confirmed only when the UI confirms (two measurement
  // streams); likely from the causal leader's label; suspected names the cause
  // in NOC words; nothing to name → Cause not determined.
  const causeWords = headlineId !== "undetermined" ? signatureNocTitle(headlineId) : "";
  // Without claims (an older server, or the report read failed) the page may
  // say at most "confirmed fault": a confirmed CAUSE needs the RootCause claim,
  // which only the server holds (governance policy 2).
  const level: ConfidenceLevel = claims ? claims.headline.level
    : confirmed ? "confirmed_fault"
      : (headline && !contradicted && headline.confidenceLabel.toLowerCase() === "likely" && suspected) ? "likely"
        : (suspected && !contradicted && (seenOnSeam || causeWords)) ? "suspected"
          : "undetermined";
  const confidencePhraseText = claims ? claims.headline.phrase
    : phraseFor(level, level === "suspected" ? (seenOnSeam || causeWords) : causeWords);
  // One case, one possible cause, one owner: with the report read, the path panel and the
  // troubleshooting page repeat its words and never build their own beside them.
  const possiblyCause = !claims ? seenOnSeam
    : level === "suspected" ? confidencePhraseText.replace(/^possibly because of\s+/i, "") : "";
  const ownerRow = extras?.reportOwner ? reportOwnerRow(extras.reportOwner) : owner
    ? { k: confirmed ? "Owner" : "Possible owner", v: confirmed ? ownerDisplay(owner) : `${ownerDisplay(owner)} — unconfirmed` }
    // The device's own record names its team before the engine names a cause.
    : { k: "Possible owner", v: extras?.pathFinding?.state === "block_verified" && extras.brief?.next.owner
      ? extras.brief.next.owner : "Not yet narrowed — NOC triage" };
  const reportNamesNoOwner = extras?.reportOwner === "NOC" && claims?.fault !== "confirmed";
  const phraseSecondary = claims?.headline.secondary;
  const phraseTone: Tone = level === "confirmed" ? "green" : level === "confirmed_fault" ? "blue" : level === "undetermined" ? "gray" : "orange";
  const wouldConfirm: string[] = level === "confirmed" ? [] : (() => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const t of [why[why.length - 1].text, ...evidenceGaps.map((g) => reasonWords(g.replace(/^sig[\w.-]*:\s*/i, "")))]) {
      const k = t.trim().toLowerCase();
      if (k && !seen.has(k)) { seen.add(k); out.push(t.trim()); }
    }
    return out.slice(0, 6);
  })();
  const know = buildHowWeKnow(timeline.signals, headline);
  // A blob without a ranking still names its top: a background-story top is
  // recorded in the band even when the ranking itself was not persisted.
  const backgroundStories = backgroundRanked.length || !isContextStoryId(timeline.top_hypothesis) ? backgroundRanked
    : [{ ...parseRanking(JSON.stringify({ ranking: { hypotheses: [{ id: timeline.top_hypothesis, confidence: 1 }] } }))[0] }];
  const background = buildBackground(backgroundStories, timeline.signals);
  const others = buildOthers(causalRanked, headline);
  // A server title that already names its object ("… on cedge-60-07ae8615 …")
  // is never suffixed a second time.
  const objectName = device || affectedDevices[0] || "";
  const onObject = !objectName || title.includes(objectName) ? "" : ` on ${objectName}`;
  const whatBroke = `${extras?.brief?.headline ?? `${title}${onObject}`}${affectedSites[0] ? ` · site ${affectedSites[0]}${affectedSites.length > 1 ? ` (+${affectedSites.length - 1} more)` : ""}` : ""}`;
  const ownerSection = owner
    ? { owner: ownerDisplay(owner), why: causeConfirmed ? "The confirmed cause sits in this party's domain."
      : confirmed ? "The confirmed fault sits in this party's domain; its cause is not determined, so treat it as the likely owner, not the accountable one."
        : "Named by the leading explanation — unconfirmed, so treat it as the likely owner, not the accountable one." }
    : { owner: "NOC triage", why: "No explanation has narrowed the fault to a party yet." };

  return {
    synthetic: false,
    whatBroke,
    confidence: { level, phrase: confidencePhraseText, ...(causeWords ? { cause: causeWords } : {}), ...(phraseSecondary ? { secondary: phraseSecondary } : {}) },
    wouldConfirm,
    howWeKnow: know.rows,
    ...(know.oneWitness ? { oneWitness: know.oneWitness } : {}),
    background,
    others,
    affected: affectedAxes,
    ownerSection,
    watch: [
      ...monitoringWatch(extras),
    ],
    measuredBreak: confirmed,
    title, subtitle,
    // Four independent dimensions (owner directive 2026-07-12): the verdict pill
    // carries the ANALYSIS, the incident pill carries the LIFECYCLE — "Recovered"
    // is an incident state and never an analysis state.
    // Owner D4 (2026-11-11): one certainty vocabulary — the phrase pill — and
    // the lifecycle pill. "Recovered" is an incident state, never an analysis.
    pills: [
      { tone: phraseTone, text: confidencePhraseText },
      // Quiet, closed-unknown and merged are neutral: absence of data never
      // renders as health or as an active fault (the server's gray/blue).
      // The words are the report's own whenever it was read: page and document never differ.
      { tone: lifecycle === "no_longer_observed" || lifecycle === "closed" || lifecycle === "merged" ? "gray" : "orange", text: (lifecycle !== "merged" && STATE_WORDS[extras?.brief?.state ?? ""]) || `Incident: ${INCIDENT_WORDS[lifecycle]}` },
    ],
    decision: { tone: confirmed ? "confirmed" : "", text: DECISION_TEXT[decisionKind] },
    verdictState, ruledOut, whyNot,
    verifyDetail: rawReasons.length ? rawReasons : undefined,
    observedAt: extras?.times?.first_observed || (timeline.window_start || "").replace("T", " ").slice(0, 19) + " UTC",
    rcaId: obj.correlation_id.slice(0, 13),
    aside: [
      // "Root cause" only names an object when CONFIRMED; a suspected case pairs
      // the honest non-claim with the best hypothesis so the reader gets
      // "possibly because of X" + the evidence state, never a bare dead-end
      // "Not identified" (#113 point 4 — cause honesty).
      {
        k: "Cause",
        v: level === "undetermined" ? confidencePhraseText
          : level === "suspected" ? confidencePhraseText
          // The fault is confirmed and its cause is not: never print a cause behind "not determined".
          : level === "confirmed_fault" ? phraseSecondary ?? "Cause not determined"
            : `${confidencePhraseText}: ${causeWords}${confirmed && device ? ` on ${device}${peer ? ` ↔ ${peer}` : ""}` : ""}`,
      },
      // With the report loaded, its own sentence stands below the evidence rows, and its
      // location line says what is and is not located.
      ...(!confirmed && evidenceState && !claims?.basis ? [{ k: "Evidence state", v: evidenceState }] : []),
      ...(!confirmed && device && !extras?.brief ? [{ k: "Observed at", v: `${device}${peer ? ` ↔ ${peer}` : ""}`, mono: true }] : []),
      // Ownership names the SEAM's responsible party from the matched signature
      // (isp / carrier / cloud provider / app team) — never a generic "NOC"
      // catch-all when the engine has an attribution. NOC appears only when the
      // seam has not been narrowed at all (#113).
      ownerRow,
      // What is affected (blast radius, above the fold) — scale only; the
      // Root cause / Observed-at rows above already name the object.
      { k: "Affected", v: affectedSummary },
      // Evidence quality, not volume (owner 2026-07-18): symptoms · independent
      // sources · duration ARE the evidence; the raw count trails, de-emphasized.
      {
        k: "Evidence",
        v: `${evidenceSummary.symptoms} symptom${evidenceSummary.symptoms === 1 ? "" : "s"} · ${sourceCount} · ${evidenceSummary.durationLabel}`,
      },
      { k: "Suggested ticket", v: suggestedTicket(extras?.ticketDecision, caseOver) },
      { k: "Observations", v: `${extras?.brief?.observations ?? evidenceSummary.observations} collected` },
    ],
    evidenceSummary,
    summary, why, impact,
    ...(extras?.brief ? { brief: extras.brief } : {}),
    ...(extras?.pathFinding ? { pathFinding: extras.pathFinding } : {}),
    ...(extras?.topologyContext ? { topologyContext: extras.topologyContext } : {}),
    evidence, ladder,
    ...(fidelityGap.length ? { fidelityGap } : {}),
    ...(fidelityMin ? { fidelityMin } : {}),
    ...(ladderNote ? { ladderNote } : {}),
    events: buildCaseEvents(timeline, obj, extras),
    ownershipLabel: owner && !reportNamesNoOwner ? ownerDisplay(owner) : "",
    ownerRow,
    affectedSummary,
    possiblyCause,
    timelineTicks: ticks, timeline: timelineLanes, hypotheses, cascade,
    ticket: {
      ...ticketPanel(extras?.ticketDecision, confirmed, impactLine, extras?.brief?.next.owner || ownerDisplay(owner) || "NetOps", caseOver),
    },
    nextActions,
    assistant: {
      questions: ["Why is this not confirmed?", "What would confirm it?", `What should ${ownerLabel(owner) || "the team"} check first?`, "Why were active checks ignored?", "Should a ticket be opened?"],
      sampleAnswer: confirmed ? `Two independent sources measured the same fault in the same window and scope, so the fault is confirmed${causeConfirmed ? " and its cause is established" : "; its cause is not determined"}. ${impactLine}` : "This is not confirmed yet; a second independent source (peer-side routing, traffic-flow loss, downstream impact, or an active check) is needed before the cause can be confirmed.",
    },
    cloud,
    appImpact,
    debug: {
      accounting: timeline.signals.filter((s) => s.attached && !s.kind.endsWith("_clear")).slice(0, 8).map((s) => ({ signal: kindLabel(s.kind), used: { tone: "green", text: "Used" }, weight: "—", reason: `Attached ${isRoutingKind(s.kind) ? "routing/link" : observationClassLabel(s).toLowerCase()} evidence.` })),
      promotion: [
        { k: "Observed threshold", v: "1 trusted event" }, { k: "Suspected threshold", v: "one named object" },
        { k: "Probable threshold", v: "2 independent sources" }, { k: "Confirmed threshold", v: "2 independent measurement sources" },
        { k: "Verdict tier", v: timeline.verdict_tier }, { k: "Attached observers", v: String(timeline.signals.filter((s) => s.attached).length) },
      ],
      reasoning: confirmed ? "Promoted to confirmed: two independent sources measured the same fault." : "Held below confirmed: the fault has not been measured by two independent sources.",
      model: { correlation_id: obj.correlation_id, verdict_tier: timeline.verdict_tier, top_hypothesis: timeline.top_hypothesis, signal_count: obj.signal_count },
    },
  };
}

// monitoringWatch says what the post-recovery window is and, once it ended, what
// the monitoring check found (RCA v3 R2b) — never a fixed length the policy may
// not use.
export function monitoringWatch(extras?: CaseEventExtras): string[] {
  const until = extras?.times?.monitoring_until;
  const m = extras?.monitoring;
  const ended = m?.state === "completed_no_recurrence" || m?.state === "recurred" || m?.state === "not_verified";
  if (ended && m?.basis) return [m.basis];
  if (until) return [`Monitoring window: until ${until}.`, "Reopens if the same condition recurs inside that window."];
  return [
    "Monitoring window: from recovery, for the incident policy's flap-suppression time (30 minutes by default).",
    "Reopens if the same condition recurs inside that window.",
  ];
}
