// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { fmtDateTime, parseTs } from "../lib/time";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, CorrObject, CorrReplay, CorrSummary, CorrTimeline, RcaFeedback, RcaNotPromotedError, RcaPathAttribution, Seam, SeamOwnerEntry, TicketLinkRow, UndeterminedCluster } from "../services/api";
import DataTable, { Column } from "../components/DataTable";
import { useWorkspace } from "../context/workspace";
import RcaWorkspace from "../components/rca/RcaWorkspace";
import RcaVerifyPanel from "../components/rca/RcaVerifyPanel";
import RcaTimeImpact from "../components/rca/RcaTimeImpact";
import RcaSimilarIncidents from "../components/rca/RcaSimilarIncidents";
import RcaResolutionForm from "../components/rca/RcaResolutionForm";
import RcaAskAi from "../components/rca/RcaAskAi";
import { useAIEntitlements } from "../lib/aiEntitlements";
import RcaTicketCard from "../components/rca/RcaTicketCard";
import RcaVerdictFeedback from "../components/rca/RcaVerdictFeedback";
import RcaPathCausality from "../components/rca/RcaPathCausality";
import { buildRcaCase, caseExtrasFromReport, type CaseEventExtras } from "../components/rca/rcaCase";
import { FAULT_NOC, faultOf, isContextStory, type FaultClaim } from "../components/rca/rcaPhrases";
import { useDeviceNames } from "../lib/deviceNames";
import { buildTopoGraph } from "../components/rca/topoGraph";
import { readTopologyContext, type TopologyContext } from "../components/rca/topologyContext";
import { exportRcaPdf } from "../components/rca/rcaExport";
import { signatureName, ownerLabel, isInternalStackAffected, friendlyProblemId, ticketStateLabel } from "../components/rca/labels";
import { NocKpis, NocKpi, Chip, LiveChip } from "../components/noc";
import { PageHeader, PillSelect, StatusChip, type StatusKind } from "../components/kit";
import AskIris from "../components/AskIris";
import { operatorError } from "../lib/errors";
// RCA is for CUSTOMER networks; internal self-monitoring objects (every affected
// entity is our own infra) are hidden by default and revealed via a toggle for
// platform debugging. A mixed object (any real device) is NOT hidden. Decision #76.
const isInternalStackObject = (o: CorrObject): boolean => isInternalStackAffected(o.affected);

// Correlations — read-only inspector for Correlation Engine v2 objects (#67).
// Every row is a versioned, replayable correlation object: a causal graph of
// anomaly episodes admitted by the grounding gate, ranked against the failure-
// signature catalog with an honest verdict tier. The detail view shows the
// grounded edges, the per-hypothesis evidence accounting (what's missing, not
// just what matched), and a one-click deterministic replay with drift report.

const mono: React.CSSProperties = { fontFamily: "var(--font-mono)", fontSize: 13 };

// A case's Fault claim → its StatusChip tone (RCA claims C4-5). A confirmed
// fault (two independent observers; the cause is still open) is red, the
// strongest claim; suspected is amber; not confirmed is neutral. The list words
// a case from its Fault claim, never from the tier: a confirmed tier is not
// always a confirmed fault.
const FAULT_KIND: Record<FaultClaim, StatusKind> = {
  confirmed: "bad",
  suspected: "suspected",
  observed: "neutral",
};

function parseJSON<T>(raw: string | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

// Triage helpers for the left table — rank suspected rows by how openable they are.
// This MUST stay a conservative lower bound on the Inspector's own quality grade
// (the RCA workspace), so the list never claims a higher grade than the detail view:
//   - "strong"    ⊆ Inspector strong  — confirmed implies grounded + ≥2 modality ×
//                   ≥2 observer (the engine's confirm gate), so it always lands
//                   strong in the Inspector too.
//   - "candidate" ⊆ Inspector {candidate, strong} — ≥2 planes ⇒ ≥2 modalities and
//                   not probe-only, matching the Inspector's cross-plane bar. Without
//                   plane_count≥2 a single-plane suspected row read "candidate" here
//                   while the Inspector narrated "weak/noisy" — the contradiction
//                   this guard removes.
// Under-claiming (list "weak", Inspector "candidate") is fine; over-claiming is not.
type Qual = "strong" | "candidate" | "weak";
function qualityOf(o: CorrObject): Qual {
  const grounded = (o.grounding ?? "none") !== "none";
  const planes = Number(o.plane_count ?? 0);
  const fault = faultOf(o);
  if (fault === "confirmed") return "strong";
  if (fault === "suspected" && grounded && !o.low_authority && planes >= 2) return "candidate";
  return "weak";
}
// mid-tone hues, readable on the light canvas AND dark theme
const QUAL_TONE: Record<Qual, string> = { strong: "#E11D48", candidate: "#D97706", weak: "#8A93A6" };
function pill(text: string, tone: string, filled = false): React.ReactNode {
  return <span style={{
    fontSize: 12.5, fontWeight: 600, letterSpacing: 0.3, padding: "1px 6px", borderRadius: 4,
    whiteSpace: "nowrap",
    color: filled ? "#ffffff" : tone, background: filled ? tone : tone + "1c",
    border: `1px solid ${tone}55`,
  }}>{text}</span>;
}
const QUAL_RANK: Record<Qual, number> = { strong: 2, candidate: 1, weak: 0 };
const GROUND_TONE: Record<string, string> = { seam: "#D97706", "seam+topo": "#D97706", topo: "#2563EB", none: "#8A93A6" };
// "Handoff", never "boundary" — boundary is the path-spine zone word (labels.ts).
const GROUND_NOC: Record<string, string> = { seam: "Handoff", "seam+topo": "Handoff + path", topo: "Same path", none: "—" };

// "Notified via" chips (#103 UX-1) — compact per-destination badges. Short,
// NOC-recognized handles in the cell (full product name + ticket + state on the
// tooltip). Tone follows the ticket lifecycle: live = filled blue, resolved =
// green, failed = red, queued = amber.
const NOTIFY_SHORT: Record<string, string> = { servicenow: "SN", pagerduty: "PD", slack: "Slack", jira: "Jira" };
const NOTIFY_FULL: Record<string, string> = { servicenow: "ServiceNow", pagerduty: "PagerDuty", slack: "Slack", jira: "Jira" };
function notifyTone(state?: string): { tone: string; filled: boolean } {
  switch (state) {
    case "open": case "updated": return { tone: "#2563EB", filled: true };
    case "resolved": return { tone: "#16A34A", filled: false };
    case "failed": return { tone: "#DC2626", filled: true };
    default: return { tone: "#D97706", filled: false }; // pending / queued
  }
}
// live links sort above resolved above failed/pending; more destinations first
const NOTIFY_RANK: Record<string, number> = { open: 3, updated: 3, resolved: 2, failed: 1 };

// Initial Fault-claim filter from a deep link (#/investigate/rca?fault=suspected)
// — the Front Page KPI strip drills through with this so "Suspected" lands
// pre-filtered, not the full list. A legacy ?tier= link (before C4-5) maps to
// the claim it used to stand for, so an old bookmark still filters.
const LEGACY_TIER_FAULT: Readonly<Record<string, FaultClaim>> = {
  confirmed: "confirmed", suspected: "suspected", undetermined: "observed",
};
export function faultFromHash(hash: string = typeof location !== "undefined" ? location.hash : ""): FaultClaim | "" {
  const q = new URLSearchParams(hash.split("?")[1] || "");
  const f = q.get("fault") || "";
  if (f === "confirmed" || f === "suspected" || f === "observed") return f;
  return LEGACY_TIER_FAULT[q.get("tier") || ""] ?? "";
}

// Deep-link target id (#/investigate/rca?id=<correlation_id>). Command
// Center / other surfaces link here to open ONE specific RCA.
function idFromHash(): string {
  const q = (typeof location !== "undefined" ? location.hash : "").split("?")[1] || "";
  return new URLSearchParams(q).get("id") || "";
}

// List window + page size. The page is honest about both: the stat chips show
// the TRUE window totals (server COUNTs) and "Load more" pages through the rest.
const LIST_WINDOW_S = 86400;
const PAGE_SIZE = 200;

// mergeCorrPages — base (auto-refreshing) page + user-loaded extra pages,
// deduplicated by correlation_id (a refreshed base page can re-include a row
// that was previously loaded via "Load more"). Pure; unit-tested.
export function mergeCorrPages(base: CorrObject[], extra: CorrObject[]): CorrObject[] {
  const seen = new Set(base.map((o) => o.correlation_id));
  return base.concat(extra.filter((o) => !seen.has(o.correlation_id)));
}

// TierChip — one clickable stat chip of the "don't hide" row. Click filters the
// table to that verdict tier; the active chip is highlighted.
function TierChip({ label, n, tone, active, onClick, title }: {
  label: string; n: number | null; tone: string; active: boolean; onClick: () => void; title?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      title={title}
      style={{
        display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer",
        padding: "4px 11px", borderRadius: 8, fontSize: 13,
        border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
        background: active ? "color-mix(in srgb, var(--accent) 12%, var(--surface))" : "var(--surface)",
        color: active ? "var(--accent)" : "var(--fg)",
        fontWeight: active ? 600 : 500,
      }}
    >
      {/* Visual language: the tier's meaning is a small semantic dot (beside
          its word); selection is the one accent. A neutral tier has no dot. */}
      {tone && <span aria-hidden style={{ width: 8, height: 8, borderRadius: 999, background: tone, flex: "none" }} />}
      <span style={{ fontVariantNumeric: "tabular-nums", fontWeight: 600 }}>{n ?? "…"}</span>
      <span>{label}</span>
    </button>
  );
}

// #113: which rows are PROMOTED (in the RCA library) — one endpoint fetch, a
// client-side membership cross-reference, never a per-row evaluation. Pure and
// unit-tested: `only` narrows to library members, otherwise rows pass through.
export function filterPromoted<T extends { correlation_id: string }>(
  rows: T[], promoted: Set<string>, only: boolean,
): T[] {
  return only ? rows.filter((r) => promoted.has(r.correlation_id)) : rows;
}

export default function Correlations() {
  const [items, setItems] = useState<CorrObject[]>([]);
  // The list's own failure state — the global health indicator polls /healthz and
  // stays green through a route-scoped 500, so this surface must report itself.
  const [listErr, setListErr] = useState<string | null>(null);
  // True window totals (server COUNTs) + keyset paging: baseCursor continues
  // after the auto-refreshed first page, moreCursor after user-loaded pages.
  const [summary, setSummary] = useState<CorrSummary | null>(null);
  const [more, setMore] = useState<CorrObject[]>([]);
  const [baseCursor, setBaseCursor] = useState("");
  const [moreCursor, setMoreCursor] = useState("");
  const [loadingMore, setLoadingMore] = useState(false);
  const [state, setState] = useState("");
  const [fault, setFault] = useState<FaultClaim | "">(() => faultFromHash());
  // When arriving via a deep link (?id=…), the target RCA can be older than the
  // default 24h list window (Command Center spans 30 days). Widen the fetch so
  // the target is always present and the auto-select below can find it.
  const deepId = useMemo(idFromHash, []);
  const [showInternal, setShowInternal] = useState(false);
  // #113: the promoted (RCA library) id set + the client-side "Promoted" filter.
  const [promotedIds, setPromotedIds] = useState<Set<string>>(new Set());
  const [promotedOnly, setPromotedOnly] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  // corr id → external destinations it was filed to (#103 UX-1 "Notified via").
  const [notified, setNotified] = useState<Record<string, TicketLinkRow[]>>({});
  const ws = useWorkspace();

  // Base page + user-loaded pages, deduped (a base refresh can re-include a row).
  const merged = useMemo(() => mergeCorrPages(items, more), [items, more]);

  // Hide internal-stack/self-monitoring objects by default — RCA is for customer
  // networks (decision #76). The toggle reveals them for platform debugging.
  const nonInternal = useMemo(
    () => (showInternal ? merged : merged.filter((o) => !isInternalStackObject(o))),
    [merged, showInternal],
  );
  // #113: optional client-side narrowing to promoted (RCA library) rows.
  const visible = useMemo(
    () => filterPromoted(nonInternal, promotedIds, promotedOnly),
    [nonInternal, promotedIds, promotedOnly],
  );
  const hiddenInternal = merged.length - nonInternal.length;
  const promotedVisible = useMemo(
    () => merged.filter((o) => promotedIds.has(o.correlation_id)).length,
    [merged, promotedIds],
  );

  const columns = useMemo<Column<CorrObject>[]>(() => [
    // UX-2: the human incident handle (same P-XXXXXX id the Inspector, Iris AI
    // and filed tickets use) — operators reference this, never the raw UUID.
    { key: "display_id", header: "ID", width: 84, sortable: true,
      text: (o) => friendlyProblemId(o.correlation_id),
      render: (o) => <span style={mono} title={o.correlation_id}>{friendlyProblemId(o.correlation_id)}</span> },
    { key: "created_at", header: "Updated", width: 160, sortable: true,
      sortValue: (o) => parseTs(o.created_at)?.getTime() || 0,
      render: (o) => <span style={mono}>{fmtDateTime(o.created_at)}</span> },
    { key: "verdict_tier", header: "Status", width: 148, sortable: true, text: (o) => FAULT_NOC[faultOf(o)],
      render: (o) => <StatusChip kind={FAULT_KIND[faultOf(o)]} label={FAULT_NOC[faultOf(o)]} /> },
    // #113: promoted tier badge — this row has a management RCA document (in
    // the RCA Reports library). Membership check only; never re-evaluated here.
    { key: "promoted", header: "RCA doc", width: 84, sortable: true,
      sortValue: (o) => (promotedIds.has(o.correlation_id) ? 1 : 0),
      text: (o) => (promotedIds.has(o.correlation_id) ? "promoted" : ""),
      render: (o) => promotedIds.has(o.correlation_id)
        ? <span title="Promoted real outage — its RCA document is in the RCA Reports library">{pill("Promoted", "#16A34A", true)}</span>
        : <span style={{ color: "var(--muted)" }}>—</span> },
    { key: "quality", header: "Quality", width: 90, sortable: true,
      sortValue: (o) => (o.chaos_fixture ? -1 : QUAL_RANK[qualityOf(o)]),
      // A named chaos fixture is an INTENTIONAL storm source (planned platform
      // drill, e.g. a lab target kept unreachable on purpose): badge it so the
      // NOC never triages it as a customer incident. Auto-ticketing already
      // skips it server-side.
      render: (o) => o.chaos_fixture
        ? <span title={`Planned resilience drill (${o.chaos_fixture}) — not a customer incident`}>
            {pill("planned drill", "#7C3AED")}
          </span>
        : (() => { const q = qualityOf(o); return pill(q, QUAL_TONE[q], q !== "weak"); })() },
    { key: "top_hypothesis", header: "Possible cause", width: 200, sortable: true,
      text: (o) => (o.top_hypothesis === "undetermined" ? "" : signatureName(o.top_hypothesis)),
      render: (o) => o.top_hypothesis === "undetermined"
        ? <span style={{ color: "var(--muted)" }}>Not yet determined</span>
        : <span>{signatureName(o.top_hypothesis)}</span> },
    { key: "owner", header: "Owner", width: 96, sortable: true, text: (o) => o.owner ?? "",
      render: (o) => o.owner ? <span style={{ fontSize: 12.5 }}>{ownerLabel(o.owner)}</span> : "—" },
    // UX-1: which external destinations this incident was filed/paged to.
    { key: "notified", header: "Notified via", width: 118, sortable: true,
      sortValue: (o) => (notified[o.correlation_id] ?? [])
        .reduce((acc, l) => acc + (NOTIFY_RANK[l.state] ?? 0), 0),
      text: (o) => (notified[o.correlation_id] ?? []).map((l) => NOTIFY_FULL[l.system ?? ""] ?? l.system ?? "").join(" "),
      render: (o) => {
        const dests = notified[o.correlation_id] ?? [];
        if (dests.length === 0) return <span style={{ color: "var(--muted)" }}>—</span>;
        return (
          <span style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>
            {dests.map((l) => {
              const { tone, filled } = notifyTone(l.state);
              const full = NOTIFY_FULL[l.system ?? ""] ?? l.system ?? "?";
              const tip = `${full}${l.ticket_number ? ` ${l.ticket_number}` : ""} — ${ticketStateLabel(l.state)}`;
              return <span key={l.system} title={tip}>{pill(NOTIFY_SHORT[l.system ?? ""] ?? full, tone, filled)}</span>;
            })}
          </span>
        );
      } },
    { key: "grounding", header: "Linked by", width: 110, sortable: true, text: (o) => o.grounding ?? "none",
      render: (o) => { const g = o.grounding ?? "none"; return pill(GROUND_NOC[g] ?? g, GROUND_TONE[g] ?? "#7E8AA0"); } },
    { key: "planes", header: "Evidence types", width: 96, align: "right", sortable: true,
      sortValue: (o) => Number(o.plane_count ?? 0),
      render: (o) => <span style={mono}>{Number(o.plane_count ?? 0)}</span> },
    { key: "authority", header: "Evidence source", width: 116, sortable: true,
      sortValue: (o) => (o.debug_excluded ? 0 : o.low_authority ? 1 : o.top_hypothesis !== "undetermined" ? 3 : 2),
      render: (o) => o.debug_excluded ? pill("test check", "#8A93A6")
        : o.low_authority ? pill("weak", "#D97706")
        : o.top_hypothesis !== "undetermined" ? pill("trusted", "#16A34A")
        : <span style={{ color: "var(--muted)" }}>—</span> },
    // Evidence-quality directive (2026-07-18): raw volume is honest but muted —
    // the column is "observations collected", never "signals" (a NOC reads
    // signals as independent clues; these are raw repeats).
    { key: "shape", header: "Obs.", width: 88, align: "right", sortable: true,
      sortValue: (o) => Number(o.signal_count ?? 0),
      render: (o) => <span style={mono} title={`${o.signal_count} raw observations collected — repetition shows persistence, not additional evidence`}>{o.signal_count}</span> },
  ], [notified, promotedIds]);

  // #113: ONE library fetch — the promoted set for the row badge + filter chip.
  // Best-effort: the candidates table renders fully without it.
  useEffect(() => {
    let alive = true;
    api.rcaLibrary(30)
      .then((r) => { if (alive) setPromotedIds(new Set((r?.reports ?? []).map((x) => x.correlation_id))); })
      .catch(() => { /* badge column shows "—" */ });
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    let alive = true;
    // Filter change = a new result set: drop user-loaded pages so page 1 +
    // "Load more" stay a consistent keyset walk of the new filter.
    setMore([]);
    setMoreCursor("");
    // The three reads run in PARALLEL and commit ONCE. They used to be awaited
    // one after another, which cost three serial round trips AND three separate
    // React commits per refresh — each one re-rendering the whole loaded list.
    // Nothing here depends on anything else here, so there was never a reason
    // to serialize them.
    //
    // The summary is the TRUE window totals for the stat chips — real COUNTs,
    // never the capped list length. Tier is deliberately NOT applied so every
    // chip stays clickable while one tier is active; the state filter is applied
    // so the chips describe the same population as the table. Ticket links are a
    // best-effort enrichment — the list renders without them.
    const tick = async () => {
      const [listR, sumR, linkR] = await Promise.allSettled([
        api.correlations(PAGE_SIZE, LIST_WINDOW_S, state || undefined, undefined, undefined, fault || undefined),
        api.correlationsSummary(LIST_WINDOW_S, state || undefined),
        api.ticketLinks(),
      ]);
      if (!alive) return;

      const links: Record<string, TicketLinkRow[]> = {};
      if (linkR.status === "fulfilled") {
        (linkR.value?.links ?? []).forEach((row) => { (links[row.corr_object_id] ??= []).push(row); });
      }

      // One commit. React batches these because they are in the same tick.
      if (listR.status === "fulfilled") {
        setItems(listR.value?.data ?? []);
        setBaseCursor(listR.value?.next_cursor ?? "");
        setListErr(null);
      } else {
        // Clearing to [] beside a Live chip claimed the engine found nothing.
        // Keep the last good page and report the failed refresh.
        setListErr(operatorError(listR.reason, "The candidate list could not be refreshed."));
      }
      setSummary(sumR.status === "fulfilled" ? (sumR.value ?? null) : null);
      if (linkR.status === "fulfilled") setNotified(links);
    };
    tick();
    const id = setInterval(tick, 15_000);
    return () => { alive = false; clearInterval(id); };
  }, [state, fault]);

  // "Load more" — continue the keyset walk after the last loaded page. The
  // auto-refresh only replaces the base page; loaded pages stay put (deduped).
  const nextCursor = more.length > 0 ? moreCursor : baseCursor;
  const loadMore = async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const r = await api.correlations(PAGE_SIZE, LIST_WINDOW_S, state || undefined, undefined, nextCursor, fault || undefined);
      setMore((m) => m.concat(r?.data ?? []));
      setMoreCursor(r?.next_cursor ?? "");
    } catch {
      /* keep what we have; the button stays for a retry */
    } finally {
      setLoadingMore(false);
    }
  };

  const select = (o: CorrObject) => {
    setSel(o.correlation_id);
    if (ws.enabled) {
      // Generic chrome title — the precise NOC cause title ("Possible path
      // slowdown") lives once, in the card below, where the dominant evidence
      // plane is known. Avoids a contradictory second title in the drawer header.
      ws.openInspector(<CorrelationDetail id={o.correlation_id} />, {
        // UX-2: carry the human incident handle in the chrome — the precise NOC
        // cause title still lives once, in the card below.
        title: `Root cause analysis · ${friendlyProblemId(o.correlation_id)}`,
        subtitle: FAULT_NOC[faultOf(o)],
      });
    }
  };

  // Deep link by id (#81 P3G + UI-1): App Observability / Command Center link
  // here as #/investigate/rca?id=<correlation_id> to open ONE RCA.
  //
  // Connect DIRECTLY via the unique id — fire once on mount, independent of the
  // candidate list, its 24h window, its 200-row cap, or its load timing. The
  // previous version gated on the list CONTAINING the target, so any item the
  // windowed/capped list didn't include (e.g. an 11-day-old correlation, or a
  // slow/empty list) silently failed and dumped the user on the full candidate
  // list. Fetching the object by its id can't miss; we keep it in its own state
  // (not the polled list) so the 15s refresh can't drop it and the list's own
  // state/status filters keep working normally.
  const deepLinked = useRef(false);
  const [deepObj, setDeepObj] = useState<CorrObject | null>(null);
  const [deepErr, setDeepErr] = useState<string | null>(null);
  useEffect(() => {
    if (deepLinked.current || !deepId) return;
    deepLinked.current = true;
    let alive = true;
    api.correlationDetail(deepId)
      .then((r) => {
        const obj = r?.object;
        if (!alive) return;
        if (!obj) { setDeepErr(deepId); return; }
        setDeepObj(obj);
        select(obj);
      })
      .catch(() => { if (alive) setDeepErr(deepId); });
    return () => { alive = false; };
  }, [deepId]); // eslint-disable-line react-hooks/exhaustive-deps

  // v1 inline detail: prefer the row from the list, but fall back to the
  // directly-fetched deep-link object so a linked RCA outside the list still renders.
  const selected = !ws.enabled && sel
    ? (merged.find((o) => o.correlation_id === sel) ?? (deepObj?.correlation_id === sel ? deepObj : undefined))
    : undefined;

  // Header KPIs = TRUE window totals from the server rollup (never the capped
  // list length); fall back to loaded-row counts only until the rollup arrives.
  // Memoized: before the rollup arrives these are three full passes over the
  // loaded list, and they were recomputed on EVERY render of the page.
  const loadedFaults = useMemo(() => {
    const c: Record<FaultClaim, number> = { confirmed: 0, suspected: 0, observed: 0 };
    for (const o of visible) c[faultOf(o)]++;
    return c;
  }, [visible]);
  const rConfirmed = summary?.confirmed_fault ?? loadedFaults.confirmed;
  const rSuspected = summary?.suspected_fault ?? loadedFaults.suspected;
  const rUndet = summary?.observed_fault ?? loadedFaults.observed;
  const trueTotal = summary?.total ?? null;
  // The population the TABLE describes (honest "showing X of N"): the active
  // claim's true count when a Fault filter is on, the full window total otherwise.
  const faultTotals: Record<FaultClaim, number | undefined> = {
    confirmed: summary?.confirmed_fault, suspected: summary?.suspected_fault, observed: summary?.observed_fault,
  };
  const tierTotal = summary ? (fault ? faultTotals[fault] ?? null : summary.total) : null;
  const truncated = tierTotal !== null && visible.length < tierTotal;
  return (
    <div className="dm-board cc-board">
      <PageHeader
        icon="target"
        title="RCA Candidates"
        count={trueTotal ?? visible.length}
        actions={<>
          <Chip label={`${trueTotal ?? visible.length} candidates · 24h`} />
          <LiveChip detail="correlation engine" />
          <AskIris topic="rca.candidates" label="RCA Candidates" />
        </>}
      />
      <div className="cc-hero" style={{ paddingTop: 0 }}>
        <NocKpis cols={4}>
          <NocKpi n={trueTotal ?? visible.length} label="Candidates" topic="rca.candidates" />
          <NocKpi n={rConfirmed} label="Confirmed faults" topic="kpi.confirmed-rca" tone={rConfirmed ? "var(--crit)" : "var(--ok)"} />
          <NocKpi n={rSuspected} label="Suspected" topic="kpi.suspected-rca" tone={rSuspected ? "var(--warn)" : undefined} />
          <NocKpi n={rUndet} label="Not confirmed" topic="rca.not-confirmed" />
        </NocKpis>
      </div>
      {deepErr && (
        <div className="cc-panel" style={{ borderColor: "var(--warn)", padding: "10px 13px", marginBottom: 10 }}>
          <span style={{ color: "var(--warn)", fontWeight: 500 }}>RCA not found.</span>{" "}
          <span style={{ color: "var(--muted)", fontSize: 13 }}>
            The linked correlation (<code style={mono}>{deepErr}</code>) is no longer available — it may have been
            resolved and aged out, or you don't have access to it. Showing all current candidates below.
          </span>
        </div>
      )}
      <div className="cc-panel">
        <div className="cc-panel-h">
          <h3 className="cc-panel-t">Candidate queue</h3>
          <span className="cc-panel-meta">
            {truncated
              ? `showing ${visible.length} of ${tierTotal} in 24h`
              : `${visible.length}`}
          </span>
        </div>
        <div style={{ padding: "11px 13px" }}>
          {/* Stat-chip row (owner directive: DON'T HIDE) — true window counts,
              each chip clickable to filter the table to that Fault claim. */}
          <div style={{ display: "flex", gap: 8, marginBottom: 10, flexWrap: "wrap", alignItems: "center" }}>
            <TierChip label="total" n={trueTotal} tone=""
              active={fault === ""} onClick={() => setFault("")}
              title="All candidates in the last 24h (merged duplicates excluded)" />
            <TierChip label="confirmed faults" n={summary?.confirmed_fault ?? null} tone="var(--crit)"
              active={fault === "confirmed"} onClick={() => setFault(fault === "confirmed" ? "" : "confirmed")}
              title="Two independent sources measured the fault; the cause is not determined" />
            <TierChip label="suspected" n={summary?.suspected_fault ?? null} tone="var(--warn)"
              active={fault === "suspected"} onClick={() => setFault(fault === "suspected" ? "" : "suspected")}
              title="A fault is suspected; a second independent source would confirm it" />
            <TierChip label="not confirmed" n={summary?.observed_fault ?? null} tone=""
              active={fault === "observed"} onClick={() => setFault(fault === "observed" ? "" : "observed")}
              title="Something was observed — still gathering evidence" />
            {/* #113: narrow (client-side) to rows with a promoted RCA document */}
            <TierChip label="promoted" n={promotedVisible} tone=""
              active={promotedOnly} onClick={() => setPromotedOnly((v) => !v)}
              title="Promoted real outages — those whose RCA document is in the RCA Reports library" />
            {summary && (
              <span style={{ fontSize: 12.5, color: "var(--muted)", marginLeft: 4 }}>
                {summary.open} open · {summary.closed} resolved
                {/* #111 don't-hide: engine merge tombstones are excluded from the
                    headline counts but disclosed, muted, never silently dropped. */}
                {(summary.merged ?? 0) > 0 && (
                  <span style={{ opacity: 0.7 }}> · {summary.merged.toLocaleString()} merged duplicates</span>
                )}
              </span>
            )}
          </div>
          <div style={{ display: "flex", gap: 8, marginBottom: 10, flexWrap: "wrap" }}>
            <PillSelect
              label="Filter by state" icon="activity" value={state} onChange={setState}
              options={[
                { value: "", label: "All states" },
                { value: "open", label: "Open" },
                { value: "closed", label: "Resolved" },
              ]}
            />
            <PillSelect
              label="Filter by status" icon="target" value={fault} onChange={(v) => setFault(v as FaultClaim | "")}
              options={[
                { value: "", label: "All statuses" },
                { value: "confirmed", label: FAULT_NOC.confirmed },
                { value: "suspected", label: FAULT_NOC.suspected },
                { value: "observed", label: FAULT_NOC.observed },
              ]}
            />
            <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13, color: "var(--muted)", marginLeft: "auto" }}>
              <input type="checkbox" checked={showInternal} onChange={(e) => setShowInternal(e.target.checked)} />
              Show internal/stack{hiddenInternal > 0 && !showInternal ? ` (${hiddenInternal} hidden)` : ""}
            </label>
          </div>
          {listErr && (
            <div className="empty" role="alert" style={{ color: "var(--bad)" }}>
              <strong>Correlation objects could not be loaded.</strong>
              <div style={{ marginTop: 4 }}>{listErr}</div>
              <div style={{ marginTop: 4, color: "var(--muted)" }}>
                Whether any issue is open is UNKNOWN{items.length > 0 ? "; rows below are the last successful read" : ""}.
              </div>
            </div>
          )}
          {visible.length === 0 ? (
            listErr ? null : (
              <div className="empty">
                {merged.length > 0
                  ? "No customer-network issues in this range. Internal stack/self-monitoring objects are hidden — tick “Show internal/stack” to see them."
                  : "No issues in this time range. One appears when related evidence — or a single high-severity sign — shows up across your network."}
              </div>
            )
          ) : (
            <DataTable<CorrObject>
              rows={visible}
              columns={columns}
              rowKey={(o) => o.correlation_id}
              height="58vh"
              ariaLabel="RCA candidates"
              resizable
              onRowClick={select}
              rowClassName={(o) => (sel === o.correlation_id ? "dtv-selected" : "")}
              rowSelected={(o) => sel === o.correlation_id}
              initialSort={{ key: "created_at", dir: "desc" }}
            />
          )}
          {/* Every truncated list SAYS it's truncated and offers the rest. */}
          {nextCursor && (
            <div style={{ display: "flex", justifyContent: "center", marginTop: 10, gap: 10, alignItems: "center" }}>
              <button className="rw-btn" type="button" onClick={loadMore} disabled={loadingMore}>
                {loadingMore ? "Loading…" : `Load ${PAGE_SIZE} more${tierTotal !== null ? ` (${merged.length} of ${tierTotal} loaded)` : ""}`}
              </button>
            </div>
          )}
          {selected && (
            <div style={{ marginTop: 12, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
              <CorrelationDetail id={selected.correlation_id} />
            </div>
          )}
        </div>
      </div>
      <SignatureGaps />
    </div>
  );
}

// SignatureGaps — the #80 undetermined-frequency feed: which recurring evidence
// gap is keeping the engine from a verdict, ranked by how often it happens. Turns
// "we couldn't tell" into a prioritized signature-coverage backlog. Read-only;
// honest empty state when there's nothing undetermined.
function SignatureGaps() {
  const [clusters, setClusters] = useState<UndeterminedCluster[]>([]);
  const [total, setTotal] = useState(0);
  const [loaded, setLoaded] = useState(false);
  // Clearing to [] on failure rendered "the engine is reaching a verdict on what
  // it sees" — praise for the engine, produced by the engine being unreachable.
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const r = await api.undeterminedFrequency(604800, 12);
        if (!alive) return;
        setClusters(r?.clusters ?? []);
        setTotal(r?.total_undetermined ?? 0);
        setErr(null);
      } catch (e) {
        if (alive) setErr(operatorError(e, "This view could not be loaded."));
      } finally {
        if (alive) setLoaded(true);
      }
    };
    tick();
    const id = setInterval(tick, 30_000);
    return () => { alive = false; clearInterval(id); };
  }, []);

  return (
    <div className="cc-panel" style={{ marginTop: 12 }}>
      <div className="cc-panel-h">
        <h3 className="cc-panel-t">Signature coverage gaps</h3>
        <span className="cc-panel-meta">
          {err ? "unavailable" : total > 0 ? `${total} not-confirmed in 7d · ranked by recurrence` : "last 7 days"}
        </span>
      </div>
      <div style={{ padding: "11px 13px" }}>
        {err && clusters.length === 0 ? (
          <div className="empty" role="alert" style={{ color: "var(--bad)" }}>
            <strong>Signature coverage could not be read.</strong>
            <div style={{ marginTop: 4 }}>{err}</div>
            <div style={{ marginTop: 4, color: "var(--muted)" }}>So we don’t know whether there are coverage gaps.</div>
          </div>
        ) : !loaded ? (
          <div className="empty">Loading…</div>
        ) : clusters.length === 0 ? (
          <div className="empty">
            No recurring not-confirmed patterns — the engine is reaching a verdict on what it sees.
            Clusters appear here when incidents repeatedly fall short of a confirmable signature.
          </div>
        ) : (
          <>
            <p style={{ margin: "0 0 10px", fontSize: 12.5, color: "var(--muted)" }}>
              Each row is a recurring shape the engine <em>almost</em> matched but couldn't confirm — the
              nearest signature and what it lacked. Highest-recurrence first: the best candidates to write
              or strengthen next.
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {clusters.map((c) => (
                <div key={c.fingerprint} style={{
                  display: "grid", gridTemplateColumns: "auto 1fr auto", gap: 12, alignItems: "center",
                  padding: "9px 12px", border: "1px solid var(--border)", borderRadius: 8,
                  background: "var(--surface-2, var(--hover))",
                }}>
                  <span title="times this gap-shape recurred" style={{
                    fontVariantNumeric: "tabular-nums", fontWeight: 600, fontSize: 18,
                    minWidth: 34, textAlign: "right", color: "var(--accent)",
                  }}>{c.count}</span>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 500, fontSize: 13, marginBottom: 2 }}>{c.label}</div>
                    <div style={{ fontSize: 12.5, color: "var(--muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {c.top_gaps.length > 0
                        ? <>Missing: {c.top_gaps.map((g) => g.clause).join(" · ")}</>
                        : "no evidence-gap detail recorded"}
                    </div>
                  </div>
                  <span style={{ fontSize: 12.5, color: "var(--fg-subtle, var(--muted))", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}
                    title={c.last_seen ? fmtDateTime(c.last_seen) : ""}>
                    {Number.isFinite(c.avg_signals) ? `${c.avg_signals.toFixed(1)} obs/incident` : ""}
                  </span>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

// CorrelationDetail — the RCA Inspector. TIMELINE-PRIMARY: the cross-plane
// cascade over time is the lead view (what happened first/next, which planes
// agree, what contradicts, what the engine attached vs ignored, how certain the
// timing is). The seam-grounded causal graph is secondary but honest (seams as
// labeled boundary nodes with owner/visibility). Verdict + missing evidence are
// prominent. Read-only: everything shown is engine-recorded.
export function CorrelationDetail({ id }: { id: string }) {
  const [obj, setObj] = useState<CorrObject | null>(null);
  const [timeline, setTimeline] = useState<CorrTimeline | null>(null);
  const [seams, setSeams] = useState<Record<string, Seam>>({});
  const [replay, setReplay] = useState<CorrReplay | null>(null);
  const [replaying, setReplaying] = useState(false);
  const [err, setErr] = useState("");
  const [view, setView] = useState<"operator" | "debug">("operator");
  // Path-causality attribution (P3): the discovered typed SRC→DST path + named
  // on-path cause, read off the canonical RCA report JSON (same tenant-scoped,
  // permission-gated endpoint the PDF renders from). `loaded` gates the honest
  // empty note so it shows only after the fetch settles, never mid-load.
  const [pathAttr, setPathAttr] = useState<RcaPathAttribution | null>(null);
  const [topoCtx, setTopoCtx] = useState<TopologyContext | null>(null);
  const [pathLoaded, setPathLoaded] = useState(false);
  // Event-timeline extras: recorded report times/promotion + the latest
  // verification run — real recorded milestones only (never fabricated).
  const aiEnt = useAIEntitlements();
  const [caseExtras, setCaseExtras] = useState<CaseEventExtras>({});
  // Inventory names for controller-namespace ids (display only, P-424934).
  const deviceNames = useDeviceNames();
  // Seam-ownership registry (#113): owner class → the tenant's actual party.
  const [seamOwners, setSeamOwners] = useState<Record<string, SeamOwnerEntry>>({});

  useEffect(() => {
    let alive = true;
    setObj(null); setTimeline(null); setReplay(null); setErr("");
    setPathAttr(null); setTopoCtx(null); setPathLoaded(false); setCaseExtras({});
    api.rcaReportJson(id)
      .then((r) => {
        if (!alive) return;
        setPathAttr(r.path_attribution ?? null);
        // RCA document v2 §2: the ONE topology model (validated, never trusted
        // raw) — the path view and the print fallback both draw from it.
        setTopoCtx(readTopologyContext(r));
        setPathLoaded(true);
        // The server's recovery times, promotion, title (§3.1 title rule),
        // impact axes, incident lifecycle (own-entity recovery) and gated next
        // actions — read through the one validated read-side (caseExtrasFromReport).
        setCaseExtras((x) => ({ ...x, ...caseExtrasFromReport(r) }));
      })
      .catch(() => { if (alive) setPathLoaded(true); }); // report JSON is best-effort; the rest of the inspector still renders
    // Latest verification run (best-effort) — feeds the event timeline.
    api.verificationStatus(id)
      .then((s) => { if (alive && s?.run) setCaseExtras((x) => ({ ...x, verification: s.run })); })
      .catch(() => { /* verification dormant / not visible — no event */ });
    api.correlationDetail(id)
      .then((r) => { if (alive) setObj(r.object); })
      .catch((e) => { if (alive) setErr(String(e?.message ?? e)); });
    api.correlationTimeline(id)
      .then((t) => { if (alive) setTimeline(t); })
      .catch(() => { /* timeline is best-effort; detail still renders */ });
    // Seam metadata (owner/visibility) — feeds the routing-context derivation.
    api.seams("active")
      .then((list) => { if (alive) { const m: Record<string, Seam> = {}; (list ?? []).forEach((s) => { m[s.seam_id] = s; }); setSeams(m); } })
      .catch(() => { /* seam inventory optional */ });
    // Tenant seam-ownership registry (#113) — best-effort; class labels render without it.
    api.getSeamOwners()
      .then((r) => { if (alive) setSeamOwners(r.seam_owners ?? {}); })
      .catch(() => { /* registry optional */ });
    // NOTE: hop order comes from the BACKEND's service-path spine (contract §7).
    // The UI no longer joins traceroutes or device inventory client-side to guess
    // a path — that inference now lives server-side, with evidence per hop.
    return () => { alive = false; };
  }, [id]);

  const runReplay = async () => {
    setReplaying(true); setReplay(null);
    try { setReplay(await api.correlationReplay(id)); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setReplaying(false); }
  };

  // The matched signature's owner. Its first steps are NOT read here: the page
  // shows the server's evidence-gated plan (next_actions, via caseExtras) —
  // a template's raw first steps never reach the page (significance PR 2).
  const recommendedOwner = useMemo(() => {
    const hyp = parseJSON<any>(obj?.hypotheses, {});
    const ranking = hyp?.ranking ?? {};
    // Owner D1 (2026-11-11): the owner comes from the CAUSAL leader — a
    // background story (standing security finding) never assigns the fix.
    const causalHyps = (ranking.hypotheses ?? []).filter((h: any) => !isContextStory(h?.id, h?.context_story));
    const topHyp = causalHyps.find((h: any) => h.id === obj?.top_hypothesis)
      ?? (obj && obj.top_hypothesis !== "undetermined" ? causalHyps[0] : undefined);
    return (topHyp?.verdict?.owner ?? "") as string;
  }, [obj]);

  // Map the real correlation object/timeline → the workspace data contract, and
  // attach the measured path's graph (buildTopoGraph over the backend spine) and
  // the server's topology context, so the print fallback draws the same picture
  // as the page and the server PDF (RCA document v2 §2).
  const rcaCase = useMemo(() => {
    if (!timeline || !obj) return null;
    const c = buildRcaCase(timeline, obj, seams, recommendedOwner, [], seamOwners,
      { ...caseExtras, ...(deviceNames ? { deviceNames } : {}), ...(topoCtx ? { topologyContext: topoCtx } : {}) });
    const graph = buildTopoGraph(timeline);
    if (!graph.internal && (graph.nodes.length > 0 || graph.edges.length > 0)) c.topoGraph = graph;
    return c;
  }, [timeline, obj, seams, recommendedOwner, seamOwners, caseExtras, deviceNames, topoCtx]);

  if (err) return <div className="empty" role="alert">{err}</div>;
  if (!obj || !timeline || !rcaCase) return <div className="empty" role="status">Loading…</div>;

  const exportPdf = () => {
    if (!rcaCase) return;
    const id = obj.correlation_id || "";
    // Client-side fallback document. It carries the latest recorded operator
    // verdict when one exists; the read is best-effort — a feedback outage must
    // never block an export (the report is still true without the line).
    const printFallback = async (): Promise<boolean> => {
      let verdict: RcaFeedback | undefined;
      try { verdict = (await api.correlationFeedback(id)).feedback?.[0]; } catch { /* optional */ }
      return exportRcaPdf(rcaCase, id, verdict);
    };
    // Canonical server-side report first (typed states, controlled PDF headers,
    // no browser print chrome). The legacy client-side print doc remains only
    // as the last-resort fallback when the backend render fails entirely.
    api.downloadRcaReport(id, friendlyProblemId(id))
      .catch(async (e) => {
        // #113 point 3 — RCA promotion gate. An un-promoted CANDIDATE never
        // becomes a document through any path (the browser-print fallback
        // included): offer the explicit, audited manual promotion instead.
        if (e instanceof RcaNotPromotedError) {
          // The assessment describes the observed fault. It promotes nothing.
          const assess = window.confirm(
            `There is no RCA document for this case.\n\n${e.reason}\n\nExport an Incident Assessment instead? It describes what was observed and what is not known. It promotes nothing and opens no ticket.`,
          );
          if (assess) {
            try {
              await api.downloadRcaReport(id, friendlyProblemId(id), "assessment");
            } catch (e2) {
              alert(e2 instanceof RcaNotPromotedError ? e2.reason : "Could not generate the incident assessment.");
            }
            return;
          }
          const promote = window.confirm(
            `This candidate is not promoted to an RCA document.\n\n${e.reason}\n\nPromote it now? The promotion is recorded under your name and audited.`,
          );
          if (!promote) return;
          try {
            await api.promoteRca(id);
            await api.downloadRcaReport(id, friendlyProblemId(id));
          } catch {
            alert("Promotion or export failed — promoting requires write permission.");
          }
          return;
        }
        const ok = await printFallback();
        if (!ok) alert("Could not generate the incident report.");
      });
  };

  // Deterministic-replay control — a platform/debug tool, surfaced only in Debug View.
  const replayPanel = (
    <div>
      <h3 style={{ margin: "0 0 10px", fontSize: 12.5, letterSpacing: ".04em", textTransform: "uppercase", color: "var(--muted)" }}>
        Determinism replay
      </h3>
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <button className="rw-btn" onClick={runReplay} disabled={replaying}>
          {replaying ? "Replaying…" : "Replay object"}
        </button>
        {replay && (
          <span className={`rw-pill ${replay.clean ? "green" : "red"}`}>
            {replay.clean
              ? `clean — v${replay.stored_version} reproduced bit-perfect`
              : `drift: ${replay.differences.length} difference(s)`}
          </span>
        )}
      </div>
      {replay && !replay.clean && (
        <div style={{ marginTop: 8, fontFamily: "var(--font-mono)", fontSize: 12.5, color: "var(--muted)" }}>
          {replay.differences.map((d) => <div key={d}>· {d}</div>)}
          {!replay.engine_pin_match && (
            <div style={{ marginTop: 4 }}>Engine pin mismatch: built by an older engine — expected evolution, not corruption.</div>
          )}
        </div>
      )}
    </div>
  );

  return (
    <RcaWorkspace
      data={rcaCase}
      correlationId={obj.correlation_id || undefined}
      view={view}
      onView={setView}
      onExportPdf={exportPdf}
      exportDisabled={!timeline}
      debugExtra={replayPanel}
      pathSlot={pathLoaded ? (
        <RcaPathCausality data={pathAttr} timeline={timeline} context={topoCtx} location={rcaCase.brief?.location}
          ownership={rcaCase.ownershipLabel} possibleCause={rcaCase.possiblyCause}
          measuredBreak={rcaCase.measuredBreak} />
      ) : null}
      aiSlot={obj.correlation_id && aiEnt.has("ai.chat") ? <RcaAskAi correlationId={obj.correlation_id} /> : null}
      verifySlot={obj.correlation_id
        ? <RcaVerifyPanel correlationId={obj.correlation_id} suspected={rcaCase.verdictState === "suspected"} />
        : null}
      timeImpactSlot={obj.correlation_id ? <RcaTimeImpact correlationId={obj.correlation_id} /> : null}
      similarSlot={obj.correlation_id ? <RcaSimilarIncidents correlationId={obj.correlation_id} /> : null}
      ticketSlot={obj.correlation_id ? <RcaTicketCard correlationId={obj.correlation_id} /> : null}
      feedbackSlot={obj.correlation_id
        ? (
          <>
            <RcaVerdictFeedback correlationId={obj.correlation_id} correlationVersion={obj.version} />
            <RcaResolutionForm correlationId={obj.correlation_id} />
          </>
        )
        : null}
    />
  );
}
