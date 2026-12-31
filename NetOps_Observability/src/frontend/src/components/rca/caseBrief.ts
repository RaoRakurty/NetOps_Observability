// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// caseBrief.ts — the server's case brief and path finding, as the page prints
// them. The page writes no case text of its own: what happened, the impact, the
// next check and the ticket line are the report's sentences, so the page, the
// PDF and the ticket say the same thing. The payload is untrusted input: every
// field is checked and bounded, and a malformed one reads as absent.

export interface CaseOutcome { if: string; then: string }
export interface CaseNext { owner: string; check: string; outcomes: CaseOutcome[] }
/** How far the evidence locates the failure, and the report's own sentence about it. */
export interface CaseLocation { state: "verified" | "suspected" | "unknown"; text: string }
export interface CaseBrief {
  marker?: string;
  headline: string;
  finding: string;
  /** One line: how far fault, location and cause are proven. */
  proven: string;
  now: string;
  /** Absent when the server sends none: no surface then claims a verified place. */
  location?: CaseLocation;
  impact: string;
  next: CaseNext;
  ticket: string;
  /** Why the case was closed, apart from why it has no ticket. Absent while it is open. */
  caseStatus?: string;
  evidence: string[];
  boundary: string[];
  missing: string[];
  test?: string;
  executive: string[];
  /** The one count of the evidence and what it establishes, as printed rows. */
  established: { label: string; value: string }[];
  state?: string;
  confirmingSources?: number;
  observations?: number;
  /** What the case's monitoring checks measured: failed, loss, slow, passing or not_measured. */
  checks?: string;
  /** The failure the case is about: its devices and the events that show it. */
  failed?: { devices: string[]; evidenceIds: string[] };
  /** The case is a running count of small events, not an incident. */
  counter?: boolean;
}

export type PathState = "block_verified" | "location_unknown" | "reached" | "conflict" | "related_trace" | "other_time" | "topology_only" | "none" | "unread";
export interface PathHop {
  ttl: number; address?: string; name?: string; replied: boolean;
  rtt?: number; loss?: number; role?: "last_reply" | "denied";
}
export interface PathFinding {
  state: PathState;
  badge: string;
  headline: string;
  statement: string;
  whyTitle: string;
  why: { label: string; text: string }[];
  next: CaseNext;
  path?: {
    vantage: string; source?: string; destination: string; target?: string; observedAt: string;
    relation: "during" | "before" | "after"; reached: boolean; hops: PathHop[];
    /** What the trace sent, in the server's words: "TCP port 443". */
    flow?: string;
    /** Another way the same check took at another time. */
    other?: { observedAt: string; reached: boolean; hops: PathHop[] };
  };
  deniedBy?: string;
  membership: { name: string; relation: string; peer?: string }[];
}

const MAX = 600;
const rec = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const text = (v: unknown): string => (typeof v === "string" ? v.trim().slice(0, MAX) : "");
const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const list = (v: unknown, cap: number): Record<string, unknown>[] =>
  Array.isArray(v) ? v.map(rec).filter((x): x is Record<string, unknown> => x !== null).slice(0, cap) : [];
const texts = (v: unknown, cap: number): string[] => (Array.isArray(v) ? v.slice(0, cap).map(text).filter(Boolean) : []);
const lines = (v: unknown): string[] => list(v, 40).map((l) => text(l.text)).filter(Boolean);

function readNext(v: unknown): CaseNext {
  const n = rec(v) ?? {};
  return {
    owner: text(n.owner) || "NOC",
    check: text(n.check),
    outcomes: list(n.outcomes, 6).map((o) => ({ if: text(o.if), then: text(o.then) })).filter((o) => o.if && o.then),
  };
}

function readLocation(b: Record<string, unknown>): CaseLocation | undefined {
  const said = text(rec(b.location)?.text);
  if (!said) return undefined;
  const state = text(rec(b.incident)?.location);
  return { state: state === "verified" || state === "suspected" ? state : "unknown", text: said };
}

export function readCaseBrief(report: unknown): CaseBrief | null {
  const b = rec(rec(report)?.brief);
  const headline = text(rec(b?.headline)?.text);
  if (!b || !headline) return null;
  return {
    marker: text(b.marker) || undefined,
    headline,
    finding: text(rec(b.finding)?.text),
    proven: text(rec(b.incident)?.established),
    now: text(rec(b.now)?.text),
    location: readLocation(b),
    impact: text(rec(b.impact)?.text),
    next: readNext(b.next),
    ticket: text(rec(b.ticket)?.text),
    caseStatus: text(rec(b.case)?.text) || undefined,
    evidence: lines(b.evidence),
    boundary: lines(b.boundary),
    missing: lines(b.missing),
    test: text(rec(b.test)?.text) || undefined,
    executive: lines(b.executive),
    established: list(rec(b.incident)?.rows, 20).map((r) => ({ label: text(r.label), value: text(r.value) })).filter((r) => r.label && r.value),
    state: text(rec(b.incident)?.state) || undefined,
    failed: rec(b.primary) ? { devices: texts(rec(b.primary)?.devices, 200), evidenceIds: texts(rec(b.primary)?.evidence_ids, 2000) } : undefined,
    counter: text(rec(b.headline)?.form) === "counter" || undefined,
    confirmingSources: num(rec(b.incident)?.confirming_sources),
    observations: num(rec(b.incident)?.observations),
    checks: text(rec(b.incident)?.synthetic_impact) || undefined,
  };
}

const STATES = new Set<string>(["block_verified", "location_unknown", "reached", "conflict", "related_trace", "other_time", "topology_only", "none", "unread"]);

export function readPathFinding(report: unknown): PathFinding | null {
  const f = rec(rec(report)?.path_finding);
  const state = text(f?.state);
  if (!f || !STATES.has(state)) return null;
  const out: PathFinding = {
    state: state as PathState,
    badge: text(f.badge), headline: text(f.headline), statement: text(f.statement), whyTitle: text(f.why_title),
    why: list(f.why, 8).map((w) => ({ label: text(w.label), text: text(w.text) })).filter((w) => w.text),
    next: readNext(f.next),
    membership: list(f.membership, 24).map((m) => ({ name: text(m.name), relation: text(m.relation), peer: text(m.peer) || undefined })).filter((m) => m.name),
  };
  const denied = state === "block_verified" ? text(rec(f.denial)?.device) : "";
  if (denied) out.deniedBy = denied;
  // "Block verified" without the record that verifies it is not a location.
  if (state === "block_verified" && !denied) return null;
  const p = rec(f.path);
  const hopsOf = (v: unknown): PathHop[] => list(v, 64).map((h) => {
    const replied = h.replied === true;
    const role = text(h.role);
    return {
      ttl: num(h.ttl) ?? 0, replied,
      address: text(h.address) || undefined, name: text(h.name) || undefined,
      // A silent hop has no reading, whatever the payload holds.
      rtt: replied ? num(h.min_rtt_ms) : undefined,
      loss: replied ? num(h.loss_pct) : undefined,
      role: role === "last_reply" ? "last_reply" as const : role === "denied" && denied ? "denied" as const : undefined,
    };
  });
  if (p) {
    const relation = text(p.relation);
    const other = rec(p.other);
    out.path = {
      vantage: text(p.vantage_id), source: text(p.source_address) || undefined, destination: text(p.destination),
      target: text(p.target) || undefined, observedAt: text(p.observed_at),
      relation: relation === "during" || relation === "before" ? relation : "after",
      reached: p.reached === true,
      hops: hopsOf(p.hops), flow: text(p.flow) || undefined,
      other: other ? { observedAt: text(other.observed_at), reached: other.reached === true, hops: hopsOf(other.hops) } : undefined,
    };
  }
  return out;
}

/** One mark of the drawn path. Silent hops in a row are one gap. */
export interface ChainMark {
  key: string;
  tone: "source" | "ok" | "unknown" | "denied" | "off" | "target";
  mark: string; name: string; sub?: string;
  wire: "none" | "ok" | "unknown";
  ttls: number[];
}

export function pathChain(f: PathFinding): ChainMark[] {
  const p = f.path;
  if (!p) return [];
  const out: ChainMark[] = [{ key: "s", tone: "source", mark: "S", name: p.vantage, sub: p.source, wire: "none", ttls: [] }];
  let wire: ChainMark["wire"] = "ok";
  let denied = false;
  for (let i = 0; i < p.hops.length; i++) {
    const h = p.hops[i];
    if (!h.replied) {
      const ttls = [h.ttl];
      while (i + 1 < p.hops.length && !p.hops[i + 1].replied) ttls.push(p.hops[++i].ttl);
      out.push({
        key: `g${h.ttl}`, tone: "unknown", wire: "unknown", ttls, name: "No replies",
        mark: ttls.length > 1 ? `TTL ${ttls[0]}–${ttls[ttls.length - 1]}` : `TTL ${ttls[0]}`,
        sub: `${ttls.length} probe position${ttls.length > 1 ? "s" : ""}`,
      });
      wire = "unknown";
      continue;
    }
    if (p.reached && i === p.hops.length - 1 && h.address === p.destination) break;
    const isDenied = h.role === "denied";
    denied = denied || isDenied;
    out.push({
      key: `h${h.ttl}`, tone: isDenied ? "denied" : "ok", mark: isDenied ? "✕" : String(h.ttl),
      name: h.name ?? h.address ?? "", sub: h.name ? h.address : undefined, wire, ttls: [h.ttl],
    });
    wire = "ok";
  }
  if (f.deniedBy && !denied) {
    out.push({ key: "d", tone: "denied", mark: "✕", name: f.deniedBy, sub: "From its own log", wire: "unknown", ttls: [] });
  }
  out.push({
    key: "t", tone: p.reached ? "target" : "off", mark: "T", name: p.destination,
    sub: p.reached ? "Reached" : "Not reached", wire: p.reached ? wire : "unknown", ttls: [],
  });
  return out;
}

export function hopObservation(h: PathHop): string {
  if (h.role === "denied") return "Denied the connection (its own log)";
  if (!h.replied) return "No reply";
  if (h.role === "last_reply") return "Last hop that replied";
  return "Replied";
}
