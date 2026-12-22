// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, CorrObject } from "../services/api";
import { signatureNocTitle, entityLabel, friendlyProblemId } from "../components/rca/labels";
import DataTable, { type Column } from "../components/DataTable";
import { LogTime } from "../lib/logfmt";
import AskIris from "../components/AskIris";
import Icon from "../components/Icon";
import { StatusChip, type StatusKind } from "../components/kit";
import { timeRank } from "./appobs/sortRanks";
import {
  type ActionItem, type RcaState, type OwnerState, type TicketState, type Sev,
  type FaultDomain, type EvidenceState, type CcFilters,
  fmtAge, buildItem, isActionableCorr, bySeverityThenAge, filterItems, activeFilterCount,
  startedAt, sevRank, rcaRank, evidenceRank, ownerRank, ticketRank, affectedDeviceKeys,
  type TicketLinks, NO_TICKET_LINKS, indexTicketLinks, QUEUE_PAGE, truncationNote,
} from "./commandCenter.model";
import { useDeviceLabels, type DeviceNames } from "../lib/deviceNames";
import ProblemPanel, { rcaHref } from "./ProblemPanel";

// Action Queue filter bar — narrows the queue over data already in memory (no
// refetch). Facets map 1:1 to the columns an operator triages by.
const RCA_FILTERS: RcaState[] = ["Confirmed fault", "Suspected", "Blocked", "Correlated", "RCA running", "Resolved"];
const SEV_FILTERS: Sev[] = ["crit", "major", "warn", "ok"];
const FAULT_FILTERS: FaultDomain[] = ["LAN", "SD-WAN", "Data Center", "ISP / Carrier", "Cloud Provider", "Application", "Security", "Unknown"];
const EVID_FILTERS: EvidenceState[] = ["Complete", "Partial", "Single-stream"];
const OWNER_FILTERS: OwnerState[] = ["Missing", "Recommended", "Assigned", "Escalated"];

export function FilterBar({ filters, setFilters, total, shown }: {
  filters: CcFilters; setFilters: (f: CcFilters) => void; total: number; shown: number;
}) {
  const n = activeFilterCount(filters);
  const sel = (key: keyof CcFilters, label: string, opts: string[]) => (
    <label className="cc-filter">
      <span>{label}</span>
      <select value={(filters[key] as string) ?? "all"} onChange={(e) => setFilters({ ...filters, [key]: e.target.value })}>
        <option value="all">All</option>
        {opts.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    </label>
  );
  return (
    <div className="cc-filterbar">
      {sel("rca", "RCA", RCA_FILTERS)}
      {sel("sev", "Severity", SEV_FILTERS)}
      {sel("fault", "Fault domain", FAULT_FILTERS)}
      {sel("evidence", "Evidence", EVID_FILTERS)}
      {sel("owner", "Owner", OWNER_FILTERS)}
      <button type="button" className={`cc-filter-chip${filters.needsAction ? " on" : ""}`}
        aria-pressed={!!filters.needsAction}
        onClick={() => setFilters({ ...filters, needsAction: !filters.needsAction })}
        title="Missing owner, a confirmed incident with no ticket, or RCA blocked on evidence">
        Needs action
      </button>
      <span className="cc-filter-count">{n > 0 ? `${shown} of ${total}` : `${total}`}</span>
      {n > 0 && <button type="button" className="cc-filter-clear" onClick={() => setFilters({})}>Clear ({n})</button>}
    </div>
  );
}

// Command Center — the NOC operational control plane (build-order #18). NOT a raw
// alert table: the primary rows are CORRELATION GROUPS (CorrObjects), each already
// carrying an RCA verdict, owner, blast radius and evidence shortfalls. It answers
// "what's burning, who owns it, what's correlated, what's ticketed, what's blocked,
// what needs human action" — and what to do next. Incidents/ITSM fold in for the
// ticketing-gap view. Premium dark/glass via the app-wide theme tokens (frontpage
// brand consistency) — never a hardcoded palette.
//
// The triage decision logic (RCA-state/owner/ticket derivation, the single-stream
// confirm guard, internal-stack exclusion, the severity sort) lives in the pure,
// unit-tested ./commandCenter.model — this file is the view only.

// ── Badges (token-styled; small uppercase NOC chips) ────────────────────────────
const SEV_TONE: Record<Sev, string> = { crit: "var(--crit)", major: "var(--warn)", warn: "var(--warn)", ok: "var(--fg-subtle)" };
const RCA_TONE: Record<RcaState, string> = {
  "Confirmed fault": "var(--crit)", Suspected: "var(--warn)", Blocked: "var(--warn)",
  Correlated: "var(--accent)", "RCA running": "var(--accent)", New: "var(--fg-subtle)", Resolved: "var(--ok)",
};
// Every chip here is a STATE, so it renders as the kit's StatusChip (icon + word +
// semantic colour, visual language rule 3). The tone tokens the callers pass map
// to their meaning; the accent is not a state colour, so "accent" reads as info.
const TONE_KIND: Record<string, StatusKind> = {
  "var(--crit)": "critical", "var(--bad)": "critical",
  "var(--warn)": "warning",
  "var(--ok)": "ok", "var(--good)": "ok",
  "var(--accent)": "info", "var(--info)": "info",
};
const ccChip = (text: string, tone: string, title?: string) => (
  <StatusChip kind={TONE_KIND[tone] ?? "neutral"} label={text} title={title} />
);
const OWNER_TONE: Record<OwnerState, string> = { Assigned: "var(--ok)", Recommended: "var(--accent)", Missing: "var(--crit)", Escalated: "var(--warn)" };
const TICKET_TONE: Record<TicketState, string> = {
  Ticketed: "var(--ok)", "Ticket pending": "var(--accent)", "Ticket needed": "var(--warn)", Eligible: "var(--accent)",
  "Sync failed": "var(--crit)", "Not eligible": "var(--fg-subtle)", Unknown: "var(--fg-subtle)",
};

// The affected devices' display names, in the order the object lists them: the
// inventory name for an id or a management address, else the friendly label.
export const impactDevices = (a: ActionItem["affected"], labels: DeviceNames | null = null): string[] =>
  [...new Set(affectedDeviceKeys(a).map((k) => labels?.get(k) ?? entityLabel(k)))];

// Names the devices a problem is on (owner ask 2026-11-22: "why are we not
// mentioning the device name"): the first two by name, then a count, then sites.
export const impactLabel = (a: ActionItem["affected"], labels: DeviceNames | null = null): string => {
  const names = impactDevices(a, labels);
  const parts: string[] = [];
  if (names.length) {
    parts.push(names.slice(0, 2).join(", ") + (names.length > 2 ? ` +${names.length - 2}` : ""));
  }
  parts.push(a.sites.length ? `${a.sites.length} site${a.sites.length > 1 ? "s" : ""}` : "site unknown");
  return parts.join(" · ");
};

// ── Action Queue columns (shared DataTable primitive) ───────────────────────────
// The queue renders through components/DataTable — the SAME primitive as every
// other telemetry table — so it inherits the visible column-resize grip (drag or
// ←/→), click-to-sort headers with aria-sort, and the keyboard grid model for
// free, instead of re-hand-rolling them here. The expandable detail row survives
// via DataTable's opt-in expandedKey/renderExpanded master-detail support.
//
// EVERY column sorts SEMANTICALLY, never lexically: the state ladders come from
// the model's exported ranks (sevRank/rcaRank/evidenceRank/ownerRank/ticketRank
// — ascending = work-this-first), time from timeRank (epoch), impact/occurrence
// from real counts, and free text A–Z.
const blastRadius = (a: ActionItem["affected"]): number => affectedDeviceKeys(a).length;

export function queueColumns(labels: DeviceNames | null = null): Column<ActionItem>[] {
  return [
    {
      key: "sev", header: "Sev", width: 62,
      sortValue: (it) => sevRank(it.sev), text: (it) => it.sev,
      render: (it) => <span className="cc-sevdot" style={{ background: SEV_TONE[it.sev] }} title={it.sev} />,
    },
    {
      key: "pid", header: "ID", width: 104,
      sortValue: (it) => shortProblemId(it.corr.correlation_id), text: (it) => it.corr.correlation_id,
      render: (it) => (
        <a className="cc-pid-link" href={rcaHref(it.corr.correlation_id)}
          title={`Problem ${it.corr.correlation_id} — open RCA`}
          onClick={(e) => e.stopPropagation()}>{shortProblemId(it.corr.correlation_id)}</a>
      ),
    },
    {
      key: "title", header: "Problem", width: "minmax(220px,1.6fr)",
      sortValue: (it) => signatureNocTitle(it.corr.top_hypothesis),
      text: (it) => signatureNocTitle(it.corr.top_hypothesis),
      render: (it) => (
        <span className="cc-title">
          {signatureNocTitle(it.corr.top_hypothesis)}
          <span className="cc-occ-inline">×{it.corr.signal_count}</span>
        </span>
      ),
    },
    {
      key: "rca", header: "RCA", width: 124,
      sortValue: (it) => rcaRank(it.rca), text: (it) => it.rca,
      render: (it) => ccChip(it.rca, RCA_TONE[it.rca], `confidence ${(it.corr.top_confidence * 100).toFixed(0)}%`),
    },
    {
      key: "impact", header: "Impact", width: "minmax(180px,1.1fr)",
      // Widest blast radius first — the operator's real ordering, not the label's spelling.
      sortValue: (it) => -blastRadius(it.affected), text: (it) => impactLabel(it.affected, labels),
      render: (it) => (
        <span className="cc-mono cc-dim" title={impactDevices(it.affected, labels).join(", ") || undefined}>
          {impactLabel(it.affected, labels)}
        </span>
      ),
    },
    {
      key: "fault", header: "Domain", width: 132,
      sortValue: (it) => it.fault, text: (it) => it.fault,
      render: (it) => ccChip(it.fault, it.fault === "Unknown" ? "var(--fg-subtle)" : "var(--fg-muted)"),
    },
    {
      key: "evidence", header: "Evidence", width: 120,
      sortValue: (it) => evidenceRank(it.evidence), text: (it) => it.evidence,
      render: (it) => ccChip(it.evidence, it.evidence === "Complete" ? "var(--ok)" : "var(--warn)", it.missing.join(", ")),
    },
    {
      key: "owner", header: "Owner", width: 124,
      sortValue: (it) => ownerRank(it.owner), text: (it) => it.ownerName,
      render: (it) => ccChip(it.ownerName, OWNER_TONE[it.owner]),
    },
    {
      // Absolute start time (owner ask #3). Same instant ageMs is derived from
      // (startedAt = window_start || created_at) — never a second, invented date.
      // Rendered with the shared LogTime so a timestamp reads identically here,
      // in Logs and in Events; sorts by epoch, so it's chronological not lexical.
      key: "started", header: "Started", width: 148,
      sortValue: (it) => timeRank(startedAt(it.corr)), text: (it) => startedAt(it.corr),
      render: (it) => (startedAt(it.corr)
        ? <LogTime ts={startedAt(it.corr)} />
        : <span className="cc-dim">—</span>),
    },
    {
      // Relative age stays alongside the absolute date: "how long has this been
      // burning" and "when exactly did it start" are different operator questions.
      key: "age", header: "Age", width: 66, align: "right",
      sortValue: (it) => it.ageMs, text: (it) => fmtAge(startedAt(it.corr)),
      render: (it) => <span className="cc-mono cc-dim">{fmtAge(startedAt(it.corr))}</span>,
    },
    {
      key: "ticket", header: "Ticket", width: 122,
      sortValue: (it) => ticketRank(it.ticket), text: (it) => it.ticket,
      render: (it) => ccChip(it.ticket, TICKET_TONE[it.ticket]),
    },
    {
      key: "next", header: "Next", width: "minmax(150px,1fr)",
      sortValue: (it) => it.nextAction, text: (it) => it.nextAction,
      render: (it) => <span className="cc-next">{it.nextAction}</span>,
    },
  ];
}

// shortProblemId renders a correlation UUID as a friendly, stable NOC handle
// (P-5564D1) — the SAME scheme the backend AI cites (problemDisplayID in Go) so
// an operator sees one consistent id across the queue, the RCA inspector and
// Iris AI. Display-only: the full UUID stays in the hover title + the RCA
// deep link, which is what the routes/API key on.
const shortProblemId = (corrId: string): string => friendlyProblemId(corrId);

// ── KPI card ────────────────────────────────────────────────────────────────────
// The tile carries the number, the name and nothing else. The sentence that used
// to sit under it ("grouped, not individual alerts", "≥2 evidence streams align")
// now lives in ai/skills/explain/<topic>.md and is one click away on the `(i)` —
// the 2026-09-06 "fewer words, Iris explains" programme.
//
// The `(i)` is a SIBLING of the tile, never a child: the tile is itself a filter
// button, and a button inside a button is invalid DOM.
function CcKpi({ n, label, topic, tone, href, onClick, active }: { n: number | string; label: string; topic?: string; tone?: string; href?: string; onClick?: () => void; active?: boolean }) {
  const body = (
    <>
      <div className="cc-kpi-n" style={tone ? { color: tone } : undefined}>{n}</div>
      <div className="cc-kpi-l">{label}</div>
    </>
  );
  // A KPI that filters the queue is a button (consistent, accessible, counts always
  // match the data it filters). Only the ITSM tile keeps an external href.
  const tile = onClick
    ? <button type="button" className={`cc-kpi cc-kpi-btn${active ? " on" : ""}`} aria-pressed={!!active} onClick={onClick}>{body}</button>
    : href ? <a className="cc-kpi" href={href}>{body}</a> : <div className="cc-kpi">{body}</div>;
  return (
    <div className="cc-kpi-cell">
      {tile}
      {topic && <AskIris topic={topic} label={label} className="cc-kpi-ask" />}
    </div>
  );
}

// ── Main ─────────────────────────────────────────────────────────────────────────
export default function CommandCenter() {
  const [corr, setCorr] = useState<CorrObject[]>([]);
  const [links, setLinks] = useState<TicketLinks>(NO_TICKET_LINKS);
  const [more, setMore] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [filters, setFilters] = useState<CcFilters>({});

  const load = useCallback(async () => {
    try {
      // Ticket state comes from the cases' own ticket links; the incident list
      // (the deprecated incident → ITSM sync) is no longer read here.
      const [cs, tl] = await Promise.all([
        api.correlations(QUEUE_PAGE, 2592000, "open"),
        // Started inside a promise: a failed or missing links read degrades the
        // Ticket column to what it can honestly say, never the whole queue.
        Promise.resolve().then(() => api.ticketLinks(2000)).then((r) => indexTicketLinks(r?.links, r?.complete === true)).catch(() => NO_TICKET_LINKS),
      ]);
      setCorr((cs?.data ?? []).filter(isActionableCorr));
      setMore(!!cs?.next_cursor);
      setLinks(tl);
      setErr(null);
    } catch (e) { setErr((e as Error).message); }
    finally { setLoaded(true); }
  }, []);
  useEffect(() => { load(); const id = setInterval(load, 30_000); return () => clearInterval(id); }, [load]);

  const items = useMemo(() => corr.map((c) => buildItem(c, Date.now(), links)).sort(bySeverityThenAge), [corr, links]);
  // KPIs/pressure reflect the WHOLE queue; the filter bar narrows only the table.
  const visible = useMemo(() => filterItems(items, filters), [items, filters]);
  // A KPI sets its filter on the queue (and toggles off if already active), so its
  // count and the rows shown always come from the SAME data — they can't disagree.
  const labels = useDeviceLabels();
  const columns = useMemo(() => queueColumns(labels), [labels]);
  // Size the queue viewport to its rows (capped) so a short queue has no dead
  // space and a long one windows.
  const queueHeight = Math.min(640, visible.length * 34 + 40);
  const selected = useMemo(() => items.find((it) => it.corr.correlation_id === open), [items, open]);
  const kpiActive = (f: CcFilters) => JSON.stringify(filters) === JSON.stringify(f);
  const applyKpi = (f: CcFilters) => setFilters((cur) => JSON.stringify(cur) === JSON.stringify(f) ? {} : f);

  const critical = items.filter((i) => i.sev === "crit").length;
  const untriaged = items.filter((i) => i.rca === "Correlated" || i.rca === "RCA running" || i.rca === "New").length;
  const suspected = items.filter((i) => i.rca === "Suspected").length;
  const confirmed = items.filter((i) => i.rca === "Confirmed fault").length;
  const blocked = items.filter((i) => i.rca === "Blocked").length;
  const ownerMissing = items.filter((i) => i.owner === "Missing").length;
  const ticketNeeded = items.filter((i) => i.ticket === "Ticket needed").length;
  // From the case's own ticket links (the same join the queue's Ticket column
  // reads), not the deprecated incident → ITSM sync, so the two never disagree.
  const ticketed = items.filter((i) => i.ticket === "Ticketed").length;
  const syncFailed = items.filter((i) => i.ticket === "Sync failed").length;

  const pressure = critical >= 3 ? "Severe" : critical >= 1 ? "Elevated" : suspected > 0 ? "Watch" : "Nominal";
  const pressureTone = pressure === "Severe" ? "var(--crit)" : pressure === "Elevated" ? "var(--warn)" : pressure === "Watch" ? "var(--info)" : "var(--ok)";

  return (
    <div className="dm-board cc-board">
      <div className="cc-hero cc-hero-kit">
        <div className="cc-hero-head">
          <div className="cc-h1-row">
            <span className="kit-ph-tile" aria-hidden><Icon name="home" size={17} /></span>
            <h1 className="cc-h1">Command Center</h1>
            <AskIris topic="page.command-center" label="Command Center" />
          </div>
          {/* Plain outcomes. The NOC term each one is short for lives in its
              tooltip, and the reasoning behind it lives with Iris. */}
          <div className="cc-chips-row">
            {ccChip(pressure, pressureTone, "NOC pressure")}
            {ccChip(`Critical ${critical}`, critical ? "var(--crit)" : "var(--fg-subtle)", "Critical severity")}
            {ccChip(`Unassigned ${ownerMissing}`, ownerMissing ? "var(--crit)" : "var(--ok)", "Owner gap")}
            {ccChip(`No ticket ${ticketNeeded}`, ticketNeeded ? "var(--warn)" : "var(--ok)", "Ticket gap")}
            {ccChip(`Blocked ${blocked}`, blocked ? "var(--warn)" : "var(--ok)", "RCA blocked on missing evidence")}
            <span className="cc-live"><span className="cc-live-dot" /> Live · 30s</span>
          </div>
        </div>
        <div className="cc-kpis">
          {/* KPIs filter the queue below (same data → counts always match) and toggle. */}
          <CcKpi n={items.length} label="Open problems" topic="kpi.correlated-incidents" onClick={() => setFilters({})} active={activeFilterCount(filters) === 0} />
          <CcKpi n={critical} label="Critical" topic="kpi.critical" tone={critical ? "var(--crit)" : undefined} onClick={() => applyKpi({ sev: "crit" })} active={kpiActive({ sev: "crit" })} />
          <CcKpi n={untriaged} label="Untriaged" topic="kpi.untriaged" tone={untriaged ? "var(--warn)" : undefined} onClick={() => applyKpi({ untriaged: true })} active={kpiActive({ untriaged: true })} />
          <CcKpi n={suspected} label="Suspected faults" topic="kpi.suspected-rca" tone={suspected ? "var(--warn)" : undefined} onClick={() => applyKpi({ rca: "Suspected" })} active={kpiActive({ rca: "Suspected" })} />
          <CcKpi n={confirmed} label="Confirmed faults" topic="kpi.confirmed-rca" tone={confirmed ? "var(--crit)" : undefined} onClick={() => applyKpi({ rca: "Confirmed fault" })} active={kpiActive({ rca: "Confirmed fault" })} />
          <CcKpi n={ownerMissing} label="Owner missing" topic="kpi.owner-missing" tone={ownerMissing ? "var(--crit)" : "var(--ok)"} onClick={() => applyKpi({ owner: "Missing" })} active={kpiActive({ owner: "Missing" })} />
          <CcKpi n={blocked} label="RCA blocked" topic="kpi.rca-blocked" tone={blocked ? "var(--warn)" : "var(--ok)"} onClick={() => applyKpi({ rca: "Blocked" })} active={kpiActive({ rca: "Blocked" })} />
          <CcKpi n={`${ticketed}/${ticketed + ticketNeeded}`} label="Ticketed" topic="kpi.ticketed" href="#/admin/integrations" />
        </div>
        {err && <p className="cc-err">{err}</p>}
      </div>

      <div className="cc-panel">
        <div className="cc-panel-h">
          <h3 className="cc-panel-t">Problems</h3>
          <AskIris topic="queue.action-queue" label="Problems" />
          <span className="cc-panel-meta"><a href="#/operations/queue">Open as page →</a></span>
        </div>
        {loaded && items.length > 0 && (
          <FilterBar filters={filters} setFilters={setFilters} total={items.length} shown={visible.length} />
        )}
        {loaded && more && <p className="cc-trunc" role="status" data-testid="queue-truncated">{truncationNote(corr.length, more)}</p>}
        {!loaded ? (
          <div className="cc-empty">Loading…</div>
        ) : items.length === 0 ? (
          <div className="cc-empty">Nothing correlated yet. <AskIris topic="queue.nothing-correlated" label="an empty queue" /></div>
        ) : visible.length === 0 ? (
          <div className="cc-empty">No match for these filters. <button type="button" className="cc-filter-clear" onClick={() => setFilters({})}>Clear filters</button></div>
        ) : (
          <div className="cc-table-wrap">
            <DataTable<ActionItem>
              rows={visible}
              columns={columns}
              rowKey={(it) => it.corr.correlation_id}
              rowHeight={34}
              height={queueHeight}
              ariaLabel="Problems — correlated cases that need action"
              rowAccent={(it) => (it.sev === "crit" ? "var(--crit)" : it.sev === "major" ? "var(--warn)" : undefined)}
              onRowClick={(it) => setOpen(it.corr.correlation_id)}
              rowClassName={(it) => (open === it.corr.correlation_id ? "dtv-selected" : "")}
            />
          </div>
        )}
      </div>

      <div className="cc-panel cc-ticketgap">
        <div className="cc-panel-h"><h3 className="cc-panel-t">Ticketing gap</h3>
          <AskIris topic="ticket.gap" label="Ticketing gap" /></div>
        <div className="cc-kpis cc-kpis-4">
          <CcKpi n={ticketed} label="Ticketed" topic="ticket.ticketed" tone={ticketed ? "var(--ok)" : undefined} />
          <CcKpi n={ticketNeeded} label="Ticket needed" topic="ticket.needed" tone={ticketNeeded ? "var(--warn)" : undefined} />
          <CcKpi n={items.filter((i) => i.ticket === "Not eligible").length} label="Not eligible" topic="ticket.not-eligible" />
          <CcKpi n={syncFailed} label="Sync failed" topic="ticket.sync-failed" tone={syncFailed ? "var(--crit)" : undefined} href="#/admin/integrations" />
        </div>
      </div>
      {selected && <ProblemPanel key={selected.corr.correlation_id} it={selected} onClose={() => setOpen(null)} />}
    </div>
  );
}
