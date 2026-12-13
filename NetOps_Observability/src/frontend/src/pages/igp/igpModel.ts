// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// igpModel.ts — the PURE model behind the OSPF / IS-IS adjacency view.
//
// Everything a reader's verdict depends on is decided here and unit-tested,
// because the panel's whole job is to be honest about a thing that is only
// partly collected:
//
//   • a count that was never measured renders as "not collected", NEVER as 0;
//   • "the source is wired and quiet" (empty) and "the source was never wired"
//     (not_connected) are different facts and are never collapsed into one;
//   • a failed fetch is an error, never a reassuring blank.
//
// The five render states are the InvestigationLanes vocabulary, deliberately
// reused so the two Troubleshooting surfaces read the same way.

import type {
  IgpAdjacenciesResponse,
  IgpAdjacency,
  IgpAreasBlock,
  IgpCoverage,
  IgpHealthResponse,
  IgpLsdbBlock,
  IgpProto,
  IgpScopeCount,
  IgpSpfBlock,
  IgpSummaryResponse,
  IgpTimerRow,
  IgpTimersBlock,
} from "../../services/api";

export type IgpState = "loading" | "error" | "not_connected" | "empty" | "ready";

/** One panel's outcome: the state, the sentence that state prints, and the
 *  payload (only ever set when state === "ready"). */
export interface IgpResult<T> {
  state: IgpState;
  note: string;
  data?: T;
}

export const igpLoading = <T,>(): IgpResult<T> => ({ state: "loading", note: "" });

/** igpError renders a fetch failure as a failure. It never becomes an empty
 *  list: an unreachable API is not evidence that the network is fine. */
export function igpError<T>(err: unknown): IgpResult<T> {
  const msg = err instanceof Error ? err.message : String(err ?? "request failed");
  return { state: "error", note: `Could not read this protocol's adjacency data: ${msg}` };
}

export const PROTO_LABEL: Record<IgpProto, string> = { ospf: "OSPF", isis: "IS-IS" };

/** The MIB vocabularies the backend decodes to, shown so a reader can check the
 *  state name against the device. */
export const PROTO_STATES: Record<IgpProto, string> = {
  ospf: "1 down · 2 attempt · 3 init · 4 twoWay · 5 exchangeStart · 6 exchange · 7 loading · 8 full",
  isis: "1 down · 2 init · 3 up · 4 failed",
};

/** The neighbour identity each protocol speaks. */
export const PEER_LABEL: Record<IgpProto, string> = {
  ospf: "Neighbor (router/interface address)",
  isis: "Neighbor (IS-IS system-id)",
};

// ── coverage ────────────────────────────────────────────────────────────────

/** One row of the coverage strip. `collected:false` MUST render as
 *  "not collected", never as a zero and never as a green tick. */
export interface CoverageChip {
  id: "events" | "live_series" | "lsdb" | "areas" | "spf_runs" | "timers";
  label: string;
  collected: boolean;
  detail: string;
}

const COVERAGE_LABEL: Record<CoverageChip["id"], string> = {
  events: "Change events",
  live_series: "Live adjacency state",
  lsdb: "LSDB / LSP count",
  areas: "Areas",
  spf_runs: "SPF runs",
  timers: "Timers",
};

/** EMPTY_COVERAGE is the default when a response carries no coverage block at
 *  all. Every flag is false: an unparseable answer is not evidence of coverage. */
const EMPTY_COVERAGE: IgpCoverage = {
  events: false,
  live_series: false,
  lsdb: false,
  areas: false,
  spf_runs: false,
  timers: false,
};

/** coverageChips turns the response's coverage block plus its notes into the
 *  strip. The DETAIL for an absent source is the server's own note when it sent
 *  one — the server knows why the source is absent on THIS deployment, and
 *  inventing a client-side reason is how a UI starts lying. */
export function coverageChips(cov: IgpCoverage | undefined, notes: string[] | undefined): CoverageChip[] {
  const c: IgpCoverage = cov ?? EMPTY_COVERAGE;
  const ns = notes ?? [];
  const noteFor = (needle: string) => ns.find((n) => n.toLowerCase().includes(needle)) ?? "";
  return [
    {
      id: "events",
      label: COVERAGE_LABEL.events,
      collected: c.events,
      detail: c.events
        ? "syslog + SNMP-trap adjacency changes, from the correlation spine"
        : noteFor("correlation store") || "The adjacency-change signal store did not answer.",
    },
    {
      id: "live_series",
      label: COVERAGE_LABEL.live_series,
      collected: c.live_series,
      detail: c.live_series
        ? "a live adjacency-state series is collected for these devices"
        : noteFor("live series") || "No live adjacency-state series is collected here.",
    },
    {
      id: "lsdb",
      label: COVERAGE_LABEL.lsdb,
      collected: c.lsdb,
      detail: c.lsdb
        ? "an LSDB / LSP-count series is collected for these devices"
        : noteFor("lsdb") || "No LSDB / LSP-count series is collected for these devices.",
    },
    {
      id: "areas",
      label: COVERAGE_LABEL.areas,
      collected: c.areas,
      detail: c.areas
        ? "an area-membership series is collected for these devices"
        : noteFor("area membership") || noteFor("area addresses") ||
          "No area-membership series is collected for these devices.",
    },
    {
      id: "spf_runs",
      label: COVERAGE_LABEL.spf_runs,
      collected: c.spf_runs,
      detail: c.spf_runs
        ? "an SPF-run counter is collected for these devices"
        : noteFor("spf-run") || "No SPF-run counter is collected for these devices.",
    },
    {
      id: "timers",
      label: COVERAGE_LABEL.timers,
      collected: c.timers,
      detail: c.timers
        ? "an IGP timer series is collected for these devices"
        : noteFor("timer series") || "No IGP timer series is collected for these devices.",
    },
  ];
}

/** Formats a nullable count. `null` is the module's "nobody is watching" and is
 *  rendered as a phrase, never as a digit — this single function is what keeps
 *  an uncollected source from ever appearing as 0. */
export function countOrNotCollected(n: number | null | undefined): string {
  return typeof n === "number" ? String(n) : "not collected";
}

/** True when the value is a real measurement (so a tone/colour may be applied).
 *  An absent value gets no tone: nothing green, nothing red. */
export const isMeasured = (n: number | null | undefined): n is number => typeof n === "number";

// ── per-panel classification ────────────────────────────────────────────────

/** classifyAdjacencies decides the adjacency panel's state.
 *
 *  not_connected is reserved for the honest case where NEITHER evidence class
 *  answered — the protocol is simply not observed here. If a source answered
 *  and there is nothing in the window, that is `empty`, which is a different
 *  (and much better) fact. */
export function classifyAdjacencies(r: IgpAdjacenciesResponse | undefined): IgpResult<IgpAdjacenciesResponse> {
  if (!r) return { state: "error", note: "No adjacency data came back." };
  const cov = r.coverage ?? EMPTY_COVERAGE;
  if (!cov.events && !cov.live_series) {
    return { state: "not_connected", note: notConnectedNote(r.protocol, r.notes) };
  }
  const rows = r.adjacencies ?? [];
  if (rows.length === 0) {
    return {
      state: "empty",
      note: `No ${PROTO_LABEL[r.protocol]} adjacency was reported in this window. The sources answered — there is nothing to show, which is not the same as nothing being collected.`,
      data: r,
    };
  }
  return { state: "ready", note: "", data: r };
}

export function classifySummary(r: IgpSummaryResponse | undefined): IgpResult<IgpSummaryResponse> {
  if (!r) return { state: "error", note: "No summary data came back." };
  const cov = r.coverage ?? EMPTY_COVERAGE;
  if (!cov.events && !cov.live_series) {
    return { state: "not_connected", note: notConnectedNote(r.protocol, r.notes) };
  }
  if ((r.devices ?? []).length === 0) {
    return {
      state: "empty",
      note: `No device reported ${PROTO_LABEL[r.protocol]} activity in this window.`,
      data: r,
    };
  }
  return { state: "ready", note: "", data: r };
}

/** health is per-device and stays `ready` whenever the server answered: its
 *  value is the honest null-vs-number distinction in each field, so blanking
 *  the whole panel would hide exactly what it exists to say. */
export function classifyHealth(r: IgpHealthResponse | undefined): IgpResult<IgpHealthResponse> {
  if (!r) return { state: "error", note: "No health data came back." };
  const cov = r.coverage ?? EMPTY_COVERAGE;
  if (!cov.events && !cov.live_series) {
    return { state: "not_connected", note: notConnectedNote(r.protocol, r.notes) };
  }
  return { state: "ready", note: "", data: r };
}

function notConnectedNote(proto: IgpProto, notes: string[] | undefined): string {
  const server = (notes ?? []).filter(Boolean);
  const why = server.length ? ` ${server.join(" ")}` : "";
  return `${PROTO_LABEL[proto]} is not observed on this deployment: neither adjacency-change events nor a live adjacency-state series answered.${why}`;
}

// ── per-adjacency presentation ──────────────────────────────────────────────

export type AdjTone = "good" | "bad" | "warn" | "";

/** adjTone colours a row ONLY from the live verdict. An event-only adjacency
 *  gets no colour: the last thing we were told is not the state now.
 *
 *  The verdict is the correlation engine's (server `health`): an OSPF 2-Way
 *  where Full is not required is GOOD (two DROthers on a broadcast segment stop
 *  at 2-Way forever, RFC 2328 §10.4); a state the engine is still waiting on is
 *  WARN, never red; only `down` / `gone` are red. */
export function adjTone(a: Pick<IgpAdjacency, "up" | "state_source" | "health">): AdjTone {
  if (a.state_source !== "live_series" || typeof a.up !== "boolean") return "";
  switch (a.health) {
    case "up":
    case "two_way":
      return "good";
    case "forming":
      return "warn";
    case "down":
    case "gone":
      return "bad";
    default:
      return a.up ? "good" : "bad";
  }
}

/** Down NOW under the engine's rule: down or gone. A server without a verdict
 *  falls back to the bare live state. */
export function isDownNow(a: Pick<IgpAdjacency, "up" | "state_source" | "health">): boolean {
  if (a.state_source !== "live_series" || typeof a.up !== "boolean") return false;
  if (a.health) return a.health === "down" || a.health === "gone";
  return a.up === false;
}

/** Below Full/Up, but the engine is still inside its dwell or the device's
 *  restart grace: not a fault yet. */
export const isForming = (a: Pick<IgpAdjacency, "state_source" | "health">): boolean =>
  a.state_source === "live_series" && a.health === "forming";

/** stateSourceLabel names WHERE the shown state came from, so a reader never
 *  has to guess whether they are looking at "now" or at "last reported". */
export function stateSourceLabel(a: Pick<IgpAdjacency, "state_source" | "last_change">): string {
  switch (a.state_source) {
    case "live_series":
      return "live";
    case "events":
      return a.last_change ? "last reported" : "reported";
    default:
      return "not reported";
  }
}

/** The MIB state names in the words on a router's own CLI. */
const STATE_WORD: Record<string, string> = {
  full: "Full",
  twoway: "2-Way",
  exchangestart: "ExStart",
  exchange: "Exchange",
  loading: "Loading",
  init: "Init",
  attempt: "Attempt",
  down: "Down",
  up: "Up",
  failed: "Failed",
  gone: "Gone",
  unknown: "Unknown",
};

/** currentStateLabel — the state text, with the honest fallback. */
export function currentStateLabel(a: Pick<IgpAdjacency, "current_state">): string {
  const s = (a.current_state ?? "").trim();
  if (s === "") return "not reported";
  return STATE_WORD[s.toLowerCase()] ?? s;
}

/** verdictLabel — what is wrong (or right) with the adjacency, in a NOC
 *  operator's words. Falls back to the state for an event-only row. */
export function verdictLabel(a: IgpAdjacency, proto: IgpProto): string {
  const st = currentStateLabel(a);
  switch (a.health) {
    case "up":
      return st;
    case "two_way":
      return "2-Way — Full not required (DROther)";
    case "forming":
      return `Forming (${st})`;
    case "gone":
      return "Gone from the neighbour table";
    case "down":
      if (proto === "ospf" && (a.current_state ?? "").toLowerCase() === "twoway") return "Stuck in 2-Way — Full required";
      return `Stuck in ${st}`;
    default:
      return st;
  }
}

/** stateHint — the usual causes, for the states that have them. Plain
 *  language; it names where to look, it does not diagnose. */
export function stateHint(a: IgpAdjacency, proto: IgpProto): string {
  if (!(a.health === "down" || a.health === "forming" || a.health === "gone")) return "";
  const st = (a.current_state ?? "").toLowerCase();
  if (a.health === "gone") {
    return "The router dropped this neighbour when its dead / hold timer ran out — the link, the far router or its routing process stopped answering.";
  }
  if (proto === "isis") {
    if (st === "init") {
      return "One-way hellos: this router hears the neighbour, but the neighbour does not list it back. Usual causes: authentication mismatch, MTU (hello padding), or a level (L1 / L2) mismatch.";
    }
    return "Check the link, the IS-IS level (L1 / L2), the area and authentication on both ends.";
  }
  switch (st) {
    case "init":
      return "One-way: hellos arrive, but this router is not in the neighbour's hellos. Check ACLs or filters, authentication, and hello / dead timers on both ends.";
    case "exchangestart":
    case "exchange":
      return "Usually an MTU mismatch on the link (database exchange stalls), or a duplicate router ID.";
    case "loading":
      return "The database exchange is not completing: check MTU and packet loss on the link.";
    case "twoway":
      return "Full is required here (point-to-point, or a DR / BDR is involved). Check MTU, authentication and area settings on both ends.";
    default:
      return "Check the link, the area, authentication and hello / dead timers on both ends.";
  }
}

/** adjKey is a stable React key for an adjacency row. */
export const adjKey = (a: Pick<IgpAdjacency, "device" | "peer">) => `${a.device} ${a.peer ?? ""}`;

/** timelineDots renders the newest-first timeline as oldest→newest ticks, which
 *  is how an operator reads a flap history. It is capped so a 200-event
 *  timeline cannot blow out the row. */
export interface TimelineTick {
  key: string;
  state: "up" | "down" | "unknown";
  ts: string;
  source: string;
}
export function timelineTicks(a: Pick<IgpAdjacency, "timeline">, cap = 40): TimelineTick[] {
  const tl = a.timeline ?? [];
  return tl
    .slice(0, cap)
    .map((e) => ({ key: e.signal_id, state: e.state, ts: e.ts, source: e.source }))
    .reverse();
}

/** worstFirst is the display order for adjacency rows: down-now first, then
 *  forming, then the most flaps, then device/peer. The server sorts by
 *  (device, peer) for a stable page; the operator wants the broken ones on top. */
export function worstFirst(rows: IgpAdjacency[]): IgpAdjacency[] {
  const rank = (a: IgpAdjacency) => (isDownNow(a) ? 0 : isForming(a) ? 1 : 2);
  return [...(rows ?? [])].sort((a, b) => {
    if (rank(a) !== rank(b)) return rank(a) - rank(b);
    if (a.flaps !== b.flaps) return b.flaps - a.flaps;
    if (a.device !== b.device) return a.device < b.device ? -1 : 1;
    return (a.peer ?? "") < (b.peer ?? "") ? -1 : 1;
  });
}

/** liveCounts folds the rows into the header tallies. Every field is nullable:
 *  with no live series there is no honest count of what is up or down, only a
 *  count of adjacencies we have HEARD ABOUT. */
export interface AdjCounts {
  reported: number;
  live: number | null;
  up: number | null;
  down: number | null;
  /** Below Full/Up but still inside the engine's dwell / restart grace. */
  forming: number | null;
  flaps: number;
}
export function adjCounts(rows: IgpAdjacency[] | undefined, liveCollected: boolean): AdjCounts {
  const list = rows ?? [];
  const flaps = list.reduce((n, a) => n + (a.flaps || 0), 0);
  if (!liveCollected) {
    return { reported: list.length, live: null, up: null, down: null, forming: null, flaps };
  }
  let live = 0;
  let up = 0;
  let down = 0;
  let forming = 0;
  for (const a of list) {
    if (a.state_source !== "live_series" || typeof a.up !== "boolean") continue;
    live++;
    if (isDownNow(a)) down++;
    else if (isForming(a)) forming++;
    else up++;
  }
  return { reported: list.length, live, up, down, forming, flaps };
}

/** windowLabel renders the honored window the server reported back — never the
 *  one the client asked for, because the two can differ. */
export function windowLabel(seconds: number | undefined): string {
  const s = Number(seconds) || 0;
  if (s <= 0) return "—";
  if (s % 86400 === 0) return `${s / 86400}d`;
  if (s % 3600 === 0) return `${s / 3600}h`;
  if (s % 60 === 0) return `${s / 60}m`;
  return `${s}s`;
}

/** The windows the picker offers. Each is inside the server's 1m..7d bound, so
 *  the UI can never send a value it knows will be refused. */
export const IGP_WINDOWS: { value: string; label: string }[] = [
  { value: "1h", label: "1h" },
  { value: "6h", label: "6h" },
  { value: "24h", label: "24h" },
  { value: "7d", label: "7d" },
];

// ── the advanced depth blocks (LSDB · areas · SPF runs · timers) ────────────
//
// Four blocks, four independent sources, four separate verdicts. Each one is
// reduced to the same shape here so the view renders them identically and
// cannot accidentally treat one absent block as a reason to blank another —
// or, worse, print a 0 for a source that was never wired.

export interface DepthView {
  /** True only when the server reported a real measurement for this block. */
  collected: boolean;
  /** The headline, already rendered: a number, or "not collected". */
  value: string;
  /** What the per-scope rows are scoped BY ("isis_level" / "area"), rendered
   *  for a reader rather than as the raw label name. */
  scopeLabel: string;
  /** The per-level / per-area breakdown. Empty when the server sent none. */
  scopes: IgpScopeCount[];
  /** The server's own sentence for an absent block. The server knows why the
   *  source is absent on THIS deployment; inventing a client-side reason is how
   *  a UI starts lying. */
  note: string;
  /** A second line under the value (e.g. the count behind a rate). */
  detail?: string;
}

/** SCOPE_LABEL renders the raw series label name as the word an operator uses. */
const SCOPE_LABEL: Record<string, string> = { isis_level: "level", area: "area" };

export const scopeLabelText = (raw: string | undefined): string =>
  (raw && SCOPE_LABEL[raw]) || raw || "scope";

function depthView(
  collected: boolean,
  measured: number | null | undefined,
  scopeLabel: string | undefined,
  scopes: IgpScopeCount[] | undefined,
  note: string | undefined,
  fallback: string,
): DepthView {
  const ok = collected && isMeasured(measured);
  return {
    collected: ok,
    value: ok ? String(measured) : "not collected",
    scopeLabel: scopeLabelText(scopeLabel),
    scopes: ok ? (scopes ?? []) : [],
    note: ok ? "" : (note ?? "").trim() || fallback,
  };
}

/** lsdbView — the link-state database size.
 *
 *  `collected` is taken from the COVERAGE flag and the value independently: a
 *  block may carry a note and a null even when the flag is stale, and the two
 *  disagreeing must resolve to "not collected", never to a rendered null. */
export function lsdbView(block: IgpLsdbBlock | undefined, collected: boolean): DepthView {
  return depthView(
    collected, block?.lsp_count, block?.scope_label, block?.by_scope, block?.note,
    "No LSDB / LSP-count series is collected for these devices.",
  );
}

/** spfView — SPF runs as a RATE: runs per hour over the window, from the
 *  server's reset-aware increase (a reboot inside the window does not show up
 *  as a negative or a lifetime-sized number). The lifetime counter is only the
 *  fallback when the server could not read the increase, and then it says so. */
export function spfView(block: IgpSpfBlock | undefined, collected: boolean, windowSeconds?: number): DepthView {
  const base = depthView(
    collected, block?.runs, block?.scope_label, block?.by_scope, block?.note,
    "No SPF-run counter is collected for these devices.",
  );
  if (!base.collected) return base;
  if (isMeasured(block?.per_hour) && isMeasured(block?.runs_in_window)) {
    const win = windowSeconds ? ` in ${windowLabel(windowSeconds)}` : " in the window";
    return {
      ...base,
      value: `${fmtRate(block!.per_hour!)} / hour`,
      detail: `${block!.runs_in_window} runs${win}`,
      scopes: block?.by_scope_in_window ?? [],
    };
  }
  return { ...base, value: `${base.value} since the router started`, detail: "the rate over the window could not be read" };
}

/** fmtRate renders a per-hour rate: one decimal under 10, whole above. */
export function fmtRate(n: number): string {
  return n >= 10 ? String(Math.round(n)) : n.toFixed(1).replace(/\.0$/, "");
}

export interface AreasView {
  collected: boolean;
  /** The areas, or [] when nothing collects them (never a fabricated "0.0.0.0"). */
  areas: string[];
  /** The rendered headline: the joined list, or "not collected". */
  value: string;
  note: string;
}

/** areasView — area (OSPF) / area-address (IS-IS) membership.
 *
 *  An EMPTY list from a collected source is still reported as not collected:
 *  a router that answered the area query with no areas is not a router in zero
 *  areas, it is a router whose answer says nothing, and "member of no area" is
 *  not a state an operational IGP router can be in. */
export function areasView(block: IgpAreasBlock | undefined, collected: boolean): AreasView {
  const list = block?.areas ?? null;
  const ok = collected && Array.isArray(list) && list.length > 0;
  return {
    collected: ok,
    areas: ok ? list : [],
    value: ok ? list.join(", ") : "not collected",
    note: ok ? "" : (block?.note ?? "").trim() ||
      "No area-membership series is collected for these devices.",
  };
}

export interface TimersView {
  collected: boolean;
  /** What each row identifies, in operator words. */
  scopeHeading: string;
  /** The heading for the timer column(s) this protocol actually has. */
  kind: "adjacency" | "interface";
  rows: IgpTimerRow[];
  note: string;
  /** The sentence that keeps the IS-IS number honest: it is a countdown, so a
   *  mid-range value is normal and only a trend to zero means anything. Empty
   *  for OSPF, whose values ARE configured intervals. */
  caveat: string;
}

const ISIS_HOLD_CAVEAT =
  "Hold is the REMAINING countdown to expiry, reset by every received hello — not a configured interval. " +
  "It is sampled, so a mid-range value is normal; only a value trending to zero, or a row that stops updating, is a signal.";

/** timersView — the adjacency (IS-IS) or interface (OSPF) timers.
 *
 *  The protocol decides the shape and the view says which shape it got, because
 *  the two are not interchangeable: OSPF-MIB has no per-neighbour timer column,
 *  so an OSPF timer can never be attributed to an adjacency. */
export function timersView(
  block: IgpTimersBlock | undefined,
  collected: boolean,
  proto: IgpProto,
): TimersView {
  const kind: TimersView["kind"] = block?.scope_kind ?? (proto === "isis" ? "adjacency" : "interface");
  const rows = block?.rows ?? null;
  const ok = collected && Array.isArray(rows) && rows.length > 0;
  return {
    collected: ok,
    kind,
    scopeHeading: kind === "adjacency" ? "Neighbour" : "Interface",
    rows: ok ? rows : [],
    note: ok ? "" : (block?.note ?? "").trim() ||
      "No IGP timer series is collected for these devices.",
    caveat: ok && kind === "adjacency" ? ISIS_HOLD_CAVEAT : "",
  };
}

/** timerCell renders one timer value. An absent timer is a dash with a title,
 *  never a 0: a hold of 0 reads as "expiring right now" and a dead interval of
 *  0 reads as a misconfiguration. */
export function timerCell(seconds: number | null | undefined): string {
  return isMeasured(seconds) ? `${seconds}s` : "—";
}

/** holdLabel renders an adjacency row's own hold countdown. */
export function holdLabel(a: Pick<IgpAdjacency, "hold_seconds">): string {
  return isMeasured(a.hold_seconds) ? `${a.hold_seconds}s` : "not collected";
}

/** depthOrNotCollected renders a per-device summary depth cell. Identical in
 *  spirit to countOrNotCollected — it exists so the summary table and the
 *  health panel print the same phrase for the same fact. */
export function areasCell(areas: string[] | null | undefined): string {
  return Array.isArray(areas) && areas.length > 0 ? areas.join(", ") : "not collected";
}

// ── how long, since when ────────────────────────────────────────────────────

/** fmtSpan renders a duration in the two largest units an operator reads:
 *  "3d 4h", "5h 12m", "7m", "40s". */
export function fmtSpan(seconds: number): string {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return h > 0 ? `${d}d ${h}h` : `${d}d`;
  if (h > 0) return m > 0 ? `${h}h ${m}m` : `${h}h`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}

const tsMs = (v: string | undefined): number | null => {
  if (!v) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
};

/** sinceView — how long the row has been in its trouble, and since when.
 *
 *  A not-up live row answers from `below_since` (when it left Full / Up — the
 *  server reads up to 7 days back, so an adjacency stuck for days is never a
 *  blank); a gone row from its last sample; everything else from its newest
 *  change event. `at` is the instant to render with the page's time format. */
export interface SinceView {
  /** "for 3d 4h", "more than 7 days", "gone 2h ago", or "" when nothing is known. */
  text: string;
  at: string | null;
}
export function sinceView(a: IgpAdjacency, nowMs: number): SinceView {
  if (a.state_source === "live_series" && a.health === "gone") {
    const t = tsMs(a.last_seen);
    return t === null ? { text: "", at: null } : { text: `gone ${fmtSpan((nowMs - t) / 1000)} ago`, at: a.last_seen! };
  }
  if (a.state_source === "live_series" && a.up === false) {
    if (a.below_since_at_least) return { text: "more than 7 days", at: a.below_since ?? null };
    const t = tsMs(a.below_since);
    if (t !== null) return { text: `for ${fmtSpan((nowMs - t) / 1000)}`, at: a.below_since! };
  }
  const t = tsMs(a.last_change);
  return t === null ? { text: "", at: null } : { text: `${fmtSpan((nowMs - t) / 1000)} ago`, at: a.last_change! };
}

/** uptimeView — the device's uptime and the reboot it implies. A reboot in the
 *  last day is flagged: it is the first thing to rule in or out when a whole
 *  router's adjacencies drop. */
export interface UptimeView {
  text: string;
  rebootedAt: number | null;
  recent: boolean;
}
export function uptimeView(seconds: number | null | undefined, nowMs: number): UptimeView {
  if (!isMeasured(seconds) || seconds < 0) return { text: "not collected", rebootedAt: null, recent: false };
  return { text: `up ${fmtSpan(seconds)}`, rebootedAt: nowMs - seconds * 1000, recent: seconds < 86400 };
}

// ── the neighbour, by name ──────────────────────────────────────────────────

/** neighbourName — the far router's name when the server resolved it from the
 *  caller's own inventory; the raw id (address / system-id) otherwise. */
export function neighbourName(a: Pick<IgpAdjacency, "peer" | "peer_name">): string {
  return (a.peer_name || "").trim() || (a.peer || "").trim() || "—";
}

/** neighbourRawId — the raw id, shown secondarily when a name is shown. */
export function neighbourRawId(a: Pick<IgpAdjacency, "peer" | "peer_name">): string {
  return (a.peer_name || "").trim() && (a.peer || "").trim() ? a.peer!.trim() : "";
}

// ── links: the two ends of one adjacency in one row ─────────────────────────

/** One link: `a` is always the WORSE end (the problem reads first), `b` the
 *  far end's own row when the server paired them. */
export interface LinkRow {
  key: string;
  a: IgpAdjacency;
  b?: IgpAdjacency;
}

const rowRank = (a: IgpAdjacency) => (isDownNow(a) ? 0 : isForming(a) ? 1 : a.flaps > 0 ? 2 : 3);

/** linkRows pairs the rows sharing a `link_id` into one, worst end first, and
 *  keeps the worst-first order of the input for the links. */
export function linkRows(rows: IgpAdjacency[]): LinkRow[] {
  const ordered = worstFirst(rows ?? []);
  const byLink = new Map<string, IgpAdjacency[]>();
  for (const r of ordered) {
    if (!r.link_id) continue;
    byLink.set(r.link_id, [...(byLink.get(r.link_id) ?? []), r]);
  }
  const out: LinkRow[] = [];
  const done = new Set<string>();
  for (const r of ordered) {
    if (r.link_id) {
      if (done.has(r.link_id)) continue;
      done.add(r.link_id);
      const ends = byLink.get(r.link_id) ?? [r];
      if (ends.length === 2) {
        const [x, y] = rowRank(ends[0]) <= rowRank(ends[1]) ? [ends[0], ends[1]] : [ends[1], ends[0]];
        out.push({ key: `link ${r.link_id}`, a: x, b: y });
        continue;
      }
    }
    out.push({ key: adjKey(r), a: r });
  }
  return out;
}

// ── open cases, per NEIGHBOUR ───────────────────────────────────────────────

/** The case a problem chip links to. */
export interface CaseRef {
  id: string;
  handle: string;
  title: string;
}

/** One open case the engine raised on a device, with what pins it to a
 *  neighbour when its entity does not name one. */
export interface DeviceCase {
  ref: CaseRef;
  trigger: string;
  startMs: number | null;
  endMs: number | null;
}

/** AdjacencyCases is the open-case index the IGP tabs read. */
export interface AdjacencyCases {
  /** `${deviceId}|${neighbour}` → the case raised on that adjacency. */
  byNeighbour: Map<string, CaseRef>;
  /** device id → the cases raised on the device without naming a neighbour. */
  byDevice: Map<string, DeviceCase[]>;
}

export const emptyCases = (): AdjacencyCases => ({ byNeighbour: new Map(), byDevice: new Map() });

/** normNeighbour folds the two spellings of one neighbour onto one key: the
 *  OSPF-MIB row index "10.0.0.2.0" (the engine's entity) and the bare address
 *  "10.0.0.2" (the live series and syslog). IS-IS system-ids are lower-cased. */
export function normNeighbour(raw: string | undefined): string {
  const t = (raw ?? "").trim().toLowerCase();
  const m = t.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\.\d+$/);
  return m ? m[1] : t;
}

export const neighbourKey = (deviceId: string, peer: string | undefined) => `${deviceId}|${normNeighbour(peer)}`;

/** caseFor — the open case on THIS neighbour, never merely on its router:
 *
 *  1. the engine's polled-lane case names the adjacency itself (entity
 *     `<device>:<neighbour>`), so it links exactly;
 *  2. a case raised on the device alone links only to the neighbour whose own
 *     evidence is in it — the case was triggered by one of this neighbour's
 *     change events, or one of them falls inside the case's window.
 *
 *  A device-level case with no such evidence on this neighbour is not shown on
 *  its row: it is about something else on that router. The BGP session table
 *  uses the same rule, its session's change events standing in for the
 *  timeline. */
export function caseFor(
  a: Pick<IgpAdjacency, "peer"> & { timeline?: readonly { signal_id: string; ts: string }[] },
  deviceId: string | undefined,
  cases: AdjacencyCases | undefined,
): CaseRef | undefined {
  if (!deviceId || !cases) return undefined;
  const exact = cases.byNeighbour.get(neighbourKey(deviceId, a.peer));
  if (exact) return exact;
  const onDevice = cases.byDevice.get(deviceId) ?? [];
  const ids = new Set((a.timeline ?? []).map((e) => e.signal_id));
  const times = (a.timeline ?? []).map((e) => tsMs(e.ts)).filter((t): t is number => t !== null);
  for (const c of onDevice) {
    if (c.trigger && ids.has(c.trigger)) return c.ref;
    if (c.startMs !== null && times.some((t) => t >= c.startMs! && (c.endMs === null || t <= c.endMs))) return c.ref;
  }
  return undefined;
}

// ── trend-chart axis labels ─────────────────────────────────────────────────

const enumTick = (names: Record<number, string>) => (n: number): string =>
  Number.isInteger(n) ? (names[n] ?? String(n)) : "";

/** Y-axis labels for the state charts: the state's NAME on whole values, and
 *  nothing between them, so no label ever repeats (owner report 2026-12-09:
 *  "3, 3, 2, 2, 1, 1"). */
export const OSPF_STATE_TICK = enumTick({ 1: "Down", 2: "Attempt", 3: "Init", 4: "2-Way", 5: "ExStart", 6: "Exchange", 7: "Loading", 8: "Full" });
export const OSPF_IF_STATE_TICK = enumTick({ 1: "Down", 2: "Loopback", 3: "Waiting", 4: "P2P", 5: "DR", 6: "BDR", 7: "DROther" });
export const ISIS_STATE_TICK = enumTick({ 1: "Down", 2: "Init", 3: "Up", 4: "Failed" });
