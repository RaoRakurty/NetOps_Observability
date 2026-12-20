// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Deliveries — what auto-ticketing sent, what failed, and the tickets it filed
// (Administration → RCA Tickets → Deliveries). Operational, so never gated
// behind setup: a failing outbox is shown whatever the steps above it say.
//
// Reads (all tenant-filtered server-side from the token; the page never sends
// a tenant):
//   GET /api/tickets/outbox   every outbox row (sent rows are KEPT, so this is
//                             a history, not "what is in flight")
//   GET /api/tickets/links    the tickets filed: root cause → ticket number
//   GET /api/tickets/audit    every recorded transition, filterable by case
//
// HONESTY RULES (carried from the page this replaces):
//   · The outbox is read up to the server's page ceiling (2,000 rows) from the
//     END, where today's failures are. When it holds more, the counts say they
//     describe the newest 2,000 — never a total.
//   · A failed read is "unknown", never "empty".
//   · Retry does what it says, per row (verified against ticketing_http.go):
//     a failed ServiceNow "open ticket" is re-asked with POST
//     /api/correlations/{id}/ticket (it revives a dead letter); a ServiceNow
//     update is re-synced with /ticket/sync, which needs an open ticket; the
//     manual path covers ServiceNow only, so other destinations offer no retry
//     and say so in Details.

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type TicketAuditRow, type TicketLinkRow, type TicketOutboxItem } from "../../../services/api";
import { fmtDateTime } from "../../../lib/time";
import { operatorError } from "../../../lib/errors";
import { OutlinedButton, StatusChip, type StatusKind } from "../../../components/kit";
import ConnectorGlyph from "../../../components/ConnectorGlyph";
import AskIris from "../../../components/AskIris";
import { actionLabel, actorLabel, deliveryStatus, isCloseAction, laneOf, systemLabel } from "../ticketLabels";
import { Note } from "./parts";

/** The server's page ceiling (internal/ticketing store.go MaxPage). */
export const OUTBOX_CEILING = 2000;
const AUDIT_PAGE = 50;
const LINKS_PAGE = 500;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

type View = "failed" | "queued" | "delivered" | "all" | "tickets" | "history";

export function shortId(id: string): string {
  return id && id.length > 12 ? `${id.slice(0, 8)}…` : id || "—";
}
const caseHref = (id: string) => `#/investigate/rca?id=${encodeURIComponent(id)}`;

/** Which retry a row can honestly offer. */
export function retryFor(r: TicketOutboxItem): "create" | "sync" | null {
  if ((r.external_system || "servicenow").toLowerCase() !== "servicenow") return null;
  const lane = laneOf(r.status);
  if (lane !== "failed") return null;
  if (r.action === "create") return "create";
  if (r.action === "update" || r.action === "add_work_note") return "sync";
  return null;
}

/** The audit's result token in plain words. */
export function auditResult(a: TicketAuditRow): { kind: StatusKind; label: string } {
  if (a.error) return { kind: "bad", label: "Refused" };
  switch ((a.result || "").toLowerCase()) {
    case "ok": return { kind: "ok", label: "Done" };
    case "noop_duplicate": return { kind: "neutral", label: "Already sent, skipped" };
    case "noop_stale_after_resolve": return { kind: "neutral", label: "Ticket already resolved, skipped" };
    case "noop_stale_after_close": return { kind: "neutral", label: "Root cause already closed, skipped" };
    case "refused_recovery_not_verified": return { kind: "neutral", label: "Not resolved: recovery not verified" };
    case "dead_letter": return { kind: "bad", label: "Gave up" };
    case "error": return { kind: "bad", label: "Refused" };
    default: return { kind: "neutral", label: a.result || "Not stated" };
  }
}

const LINK_STATE: Record<string, { kind: StatusKind; label: string }> = {
  open: { kind: "info", label: "Open" },
  updated: { kind: "info", label: "Open" },
  // The "no longer observed" note went out; recovery was NOT verified (owner
  // policy 1) and the ticket stays open until a person closes it.
  cleared: { kind: "neutral", label: "No longer observed" },
  resolved: { kind: "ok", label: "Resolved" },
  closed: { kind: "ok", label: "Closed" },
  pending: { kind: "neutral", label: "Being opened" },
  failed: { kind: "bad", label: "Not opened" },
};

function safeHref(u: string | undefined): string | null {
  if (!u) return null;
  try { const x = new URL(u); return x.protocol === "https:" || x.protocol === "http:" ? x.href : null; } catch { return null; }
}

function payloadText(p: Record<string, unknown> | undefined): string {
  if (!p) return "";
  const s = JSON.stringify(p, null, 2);
  return s.length > 4000 ? `${s.slice(0, 4000)}\n…` : s;
}

export default function Deliveries({ onCounts }: { onCounts?: (c: { failed: number; total: number } | null) => void }) {
  const [rows, setRows] = useState<TicketOutboxItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [view, setView] = useState<View | null>(null);
  const [openRow, setOpenRow] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<{ text: string; bad?: boolean } | null>(null);

  const [links, setLinks] = useState<TicketLinkRow[] | null>(null);
  const [linksMore, setLinksMore] = useState(false);
  const [linksErr, setLinksErr] = useState<string | null>(null);

  const [audit, setAudit] = useState<TicketAuditRow[] | null>(null);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditErr, setAuditErr] = useState<string | null>(null);
  const [caseFilter, setCaseFilter] = useState("");
  const [applied, setApplied] = useState("");
  const [filterErr, setFilterErr] = useState<string | null>(null);

  // Read from the END: the outbox is oldest-first and never purged.
  const loadOutbox = useCallback(async () => {
    try {
      const first = await api.ticketsOutbox(OUTBOX_CEILING, 0);
      const t = first.total ?? (first.outbox ?? []).length;
      let r = first.outbox ?? [];
      if (t > r.length) r = (await api.ticketsOutbox(OUTBOX_CEILING, Math.max(0, t - OUTBOX_CEILING))).outbox ?? r;
      setRows(r); setTotal(t); setErr(null);
    } catch (e) {
      setRows(null); setErr(operatorError(e, "The deliveries could not be read."));
    }
  }, []);
  const loadLinks = useCallback(async () => {
    try {
      const r = await api.ticketLinks(LINKS_PAGE);
      setLinks(r.links ?? []); setLinksMore(r.complete === false || !!r.has_more); setLinksErr(null);
    } catch (e) {
      setLinks(null); setLinksErr(operatorError(e, "The filed tickets could not be read."));
    }
  }, []);
  const loadAudit = useCallback(async (corr: string) => {
    try {
      const r = await api.ticketsAudit({ limit: AUDIT_PAGE, offset: 0, corrObjectId: corr || undefined });
      setAudit(r.audit ?? []); setAuditTotal(r.total ?? (r.audit ?? []).length); setAuditErr(null);
    } catch (e) {
      setAudit(null); setAuditErr(operatorError(e, "The history could not be read."));
    }
  }, []);

  useEffect(() => { void loadOutbox(); void loadLinks(); }, [loadOutbox, loadLinks]);
  useEffect(() => { if (view === "history") void loadAudit(applied); }, [view, applied, loadAudit]);

  const counts = useMemo(() => {
    const c = { queued: 0, failed: 0, delivered: 0, other: 0 };
    for (const r of rows ?? []) c[laneOf(r.status)] += 1;
    return c;
  }, [rows]);
  useEffect(() => { onCounts?.(rows === null ? null : { failed: counts.failed, total }); // parent setter
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, counts.failed, total]);

  // Failures first: open on Failed when there are any, else on All.
  const current: View = view ?? (counts.failed > 0 ? "failed" : "all");
  const sample = rows !== null && rows.length < total;

  const shown = useMemo(() => {
    const r = (rows ?? []).filter((x) => current === "all" || laneOf(x.status) === current);
    return [...r].sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || ""));
  }, [rows, current]);

  const retry = async (r: TicketOutboxItem) => {
    const kind = retryFor(r);
    if (!kind) return;
    setBusy(r.id); setNote(null);
    try {
      if (kind === "create") await api.correlationTicketCreate(r.corr_object_id);
      else await api.correlationTicketSync(r.corr_object_id);
      setNote({ text: kind === "create" ? `Asked again to open the ticket for ${shortId(r.corr_object_id)}.` : `Asked ServiceNow to sync the ticket for ${shortId(r.corr_object_id)}.` });
      await loadOutbox();
    } catch (e) {
      setNote({ text: operatorError(e, "That retry was not accepted."), bad: true });
    } finally {
      setBusy(null);
    }
  };

  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text).then(() => setNote({ text: "Copied." })).catch(() => setNote({ text: "Copy is not available in this browser.", bad: true }));
  };

  const applyFilter = () => {
    const v = caseFilter.trim();
    if (v && !UUID_RE.test(v)) { setFilterErr("Paste the whole root-cause id from its page address."); return; }
    setFilterErr(null); setApplied(v);
  };

  const tabs: { id: View; label: string; n?: number }[] = [
    { id: "failed", label: "Failed", n: rows ? counts.failed : undefined },
    { id: "queued", label: "Queued", n: rows ? counts.queued : undefined },
    { id: "delivered", label: "Delivered", n: rows ? counts.delivered : undefined },
    { id: "all", label: "All", n: rows ? rows.length : undefined },
    { id: "tickets", label: "Tickets filed", n: links ? links.length : undefined },
    { id: "history", label: "History" },
  ];

  return (
    <div className="rct-deliveries">
      <div className="rct-tabs" role="tablist" aria-label="Deliveries">
        {tabs.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={current === t.id}
            className={`rct-tab${current === t.id ? " active" : ""}${t.id === "failed" && (t.n ?? 0) > 0 ? " bad" : ""}`}
            onClick={() => setView(t.id)} data-testid={`deliveries-tab-${t.id}`}>
            {t.label}
            {t.n !== undefined && <span className="rct-tab-n">{t.n.toLocaleString()}</span>}
          </button>
        ))}
        <span className="rct-tabs-end"><AskIris topic="ticketing.outbox" label="Deliveries" /></span>
      </div>

      {note && <Note tone={note.bad ? "bad" : undefined} role={note.bad ? "alert" : "status"}>{note.text}</Note>}

      {(current === "failed" || current === "queued" || current === "delivered" || current === "all") && (
        <>
          {err && <Note tone="bad" role="alert">{err} What is in the outbox is unknown, not empty.</Note>}
          {sample && <Note data-testid="deliveries-sample">Counted over the newest {rows!.length.toLocaleString()} of {total.toLocaleString()} deliveries.</Note>}
          {rows === null && !err ? (
            <p className="rct-empty" role="status">Reading deliveries…</p>
          ) : rows !== null && rows.length === 0 ? (
            <p className="rct-empty">Nothing has been sent yet.</p>
          ) : rows !== null && shown.length === 0 ? (
            <p className="rct-empty">{current === "failed" ? "No failed deliveries." : current === "queued" ? "Nothing is waiting." : "None."}</p>
          ) : rows !== null && (
            <table className="rct-table" aria-label="Ticket deliveries">
              <thead>
                <tr>
                  <th scope="col">Root cause</th>
                  <th scope="col">Destination</th>
                  <th scope="col">Action</th>
                  <th scope="col">State</th>
                  <th scope="col">Updated</th>
                  <th scope="col"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => {
                  const st = deliveryStatus(r.status);
                  const kind = retryFor(r);
                  const open = openRow === r.id;
                  return [
                    <tr key={r.id} className={open ? "open" : ""} data-testid={`delivery-${r.id}`}>
                      <th scope="row"><a href={caseHref(r.corr_object_id)} title={r.corr_object_id} className="rct-mono">{shortId(r.corr_object_id)}</a></th>
                      <td><span className="rct-dest"><ConnectorGlyph connector={r.external_system} size={16} />{systemLabel(r.external_system)}</span></td>
                      <td>{actionLabel(r.action, r.external_system)}</td>
                      <td>
                        <StatusChip kind={st.kind} label={st.label} title={st.title} />
                        {r.last_error && laneOf(r.status) !== "delivered" && <span className="rct-refusal" title={r.last_error}>{r.last_error}</span>}
                      </td>
                      <td className="rct-quiet">{r.updated_at ? fmtDateTime(r.updated_at) : "—"}</td>
                      <td className="rct-cell-actions">
                        {kind && (
                          <OutlinedButton icon="refresh" onClick={() => { void retry(r); }} disabled={busy === r.id} testId={`delivery-retry-${r.id}`}>
                            {busy === r.id ? "Retrying…" : "Retry"}
                          </OutlinedButton>
                        )}
                        <OutlinedButton onClick={() => setOpenRow(open ? null : r.id)} testId={`delivery-details-${r.id}`}>
                          {open ? "Hide" : "Details"}
                        </OutlinedButton>
                      </td>
                    </tr>,
                    open && (
                      <tr key={`${r.id}-d`} className="rct-detail-row">
                        <td colSpan={6}>
                          <dl className="rct-review">
                            <dt>Attempts</dt><dd>{r.retry_count}{r.max_retries > 0 ? ` of ${r.max_retries}` : ""}</dd>
                            {laneOf(r.status) === "queued" && r.next_retry_at && (<><dt>Next attempt</dt><dd>{fmtDateTime(r.next_retry_at)}</dd></>)}
                            <dt>Refusal</dt><dd>{r.last_error || "None recorded"}</dd>
                            <dt>First queued</dt><dd>{r.created_at ? fmtDateTime(r.created_at) : "—"}</dd>
                            <dt>Delivery key</dt><dd className="rct-mono">{r.idempotency_key || "—"}</dd>
                            {!kind && laneOf(r.status) === "failed" && (<><dt>Retry</dt><dd>{isCloseAction(r.action) ? `Not offered: Correlix sends a close once. Finish the ticket in ${systemLabel(r.external_system)}.` : (r.external_system || "").toLowerCase() === "servicenow" ? "Not offered for this action." : `Not available for ${systemLabel(r.external_system)} yet: the next sweep sends it again once the destination is fixed.`}</dd></>)}
                          </dl>
                          {r.payload && (
                            <div className="rct-payload">
                              <div className="rct-payload-head">
                                <span>What was sent</span>
                                <OutlinedButton onClick={() => copy(JSON.stringify(r.payload, null, 2))}>Copy</OutlinedButton>
                              </div>
                              <pre className="rct-pre">{payloadText(r.payload)}</pre>
                            </div>
                          )}
                        </td>
                      </tr>
                    ),
                  ];
                })}
              </tbody>
            </table>
          )}
        </>
      )}

      {current === "tickets" && (
        <>
          {linksErr && <Note tone="bad" role="alert">{linksErr} The filed tickets are unknown, not none.</Note>}
          {links === null && !linksErr ? (
            <p className="rct-empty" role="status">Reading filed tickets…</p>
          ) : links !== null && links.length === 0 ? (
            <p className="rct-empty">No ticket has been filed yet.</p>
          ) : links !== null && (
            <>
              <table className="rct-table" aria-label="Tickets filed">
                <thead><tr><th scope="col">Root cause</th><th scope="col">Destination</th><th scope="col">Ticket</th><th scope="col">State</th><th scope="col">Last sync</th></tr></thead>
                <tbody>
                  {links.map((l) => {
                    const st = LINK_STATE[(l.state || "").toLowerCase()] ?? { kind: "neutral" as StatusKind, label: l.state || "Not stated" };
                    const href = safeHref(l.url);
                    return (
                      <tr key={`${l.corr_object_id}-${l.system}`}>
                        <th scope="row"><a href={caseHref(l.corr_object_id)} title={l.corr_object_id} className="rct-mono">{shortId(l.corr_object_id)}</a></th>
                        <td><span className="rct-dest"><ConnectorGlyph connector={l.system} size={16} />{systemLabel(l.system)}</span></td>
                        <td className="rct-mono">{href ? <a href={href} target="_blank" rel="noopener noreferrer">{l.ticket_number || "Open"}</a> : (l.ticket_number || "—")}</td>
                        <td><StatusChip kind={st.kind} label={st.label} /></td>
                        <td className="rct-quiet">{l.last_synced_at ? fmtDateTime(l.last_synced_at) : "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {linksMore && <Note>Showing the first {links.length.toLocaleString()}; there are more.</Note>}
            </>
          )}
        </>
      )}

      {current === "history" && (
        <>
          <div className="rct-toolbar">
            <input className="rct-input rct-input-wide" value={caseFilter} onChange={(e) => setCaseFilter(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") applyFilter(); }} placeholder="Filter by root-cause id" aria-label="Filter by root-cause id" />
            <OutlinedButton onClick={applyFilter}>Filter</OutlinedButton>
            {applied && <OutlinedButton onClick={() => { setCaseFilter(""); setApplied(""); setFilterErr(null); }}>Clear</OutlinedButton>}
          </div>
          {filterErr && <Note tone="bad" role="alert">{filterErr}</Note>}
          {auditErr && <Note tone="bad" role="alert">{auditErr} The history is unknown, not empty.</Note>}
          {audit === null && !auditErr ? (
            <p className="rct-empty" role="status">Reading history…</p>
          ) : audit !== null && audit.length === 0 ? (
            <p className="rct-empty">{applied ? "Nothing recorded for that root cause." : "Nothing recorded yet."}</p>
          ) : audit !== null && (
            <>
              <table className="rct-table" aria-label="Ticket history">
                <thead><tr><th scope="col">When</th><th scope="col">Root cause</th><th scope="col">Destination</th><th scope="col">Action</th><th scope="col">By</th><th scope="col">Result</th></tr></thead>
                <tbody>
                  {audit.map((a) => {
                    const res = auditResult(a);
                    return (
                      <tr key={a.id}>
                        <th scope="row" className="rct-quiet">{a.at ? fmtDateTime(a.at) : "—"}</th>
                        <td><a href={caseHref(a.corr_object_id)} title={a.corr_object_id} className="rct-mono">{shortId(a.corr_object_id)}</a></td>
                        <td>{systemLabel(a.external_system)}</td>
                        <td>{actionLabel(a.action, a.external_system)}</td>
                        <td>{actorLabel(a.actor)}</td>
                        <td><StatusChip kind={res.kind} label={res.label} title={a.error || a.result || undefined} />{a.error && <span className="rct-refusal" title={a.error}>{a.error}</span>}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              <Note>{audit.length < auditTotal ? `The ${audit.length} newest of ${auditTotal.toLocaleString()} recorded actions.` : `${auditTotal.toLocaleString()} recorded action${auditTotal === 1 ? "" : "s"}.`}</Note>
            </>
          )}
        </>
      )}
    </div>
  );
}
