// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RcaTicketCard — the live external-ticket card for the RCA detail window (#78).
// It shows whether THIS correlation object has a ServiceNow incident (status,
// number → deep link, last sync + verdict), the action audit trail, and gives
// an operator with infrastructure:write a Create / Sync button that ENQUEUES the
// action to the outbox (ticketing never blocks correlation — the worker drains
// it). Self-contained slot like RcaTimeImpact: fetches its own data, renders an
// honest empty state, never invents a ticket that isn't there.
//
// UI-words sweep 5 (tracker 270): the ONE explanatory note on this card is the
// empty state. Everything else it prints — the last-sync timestamp, the "queued"
// acknowledgement and the action-history rows — is a STATED FACT the server or
// the operator's own click produced, so it wears `.fact-line`, not `.rw-note`.
// The word budget counts notes, and a timestamp is not a lesson.

import { fmtDateTime } from "../../lib/time";
import { useCallback, useEffect, useState } from "react";
import { api, type CorrelationTickets, type TicketStatus, type TicketResolveVerification } from "../../services/api";
import { ticketStateLabel, ticketStateTone, ticketActionLabel } from "./labels";

// A ticket is "live" (sync, not create) when it is open or updated.
const isLive = (state?: string) => state === "open" || state === "updated";

const SYSTEM_LABEL: Record<string, string> = { servicenow: "ServiceNow", pagerduty: "PagerDuty", slack: "Slack", jira: "Jira" };

// Destinations a person can resolve from here (governance policy 1, P1-3).
const RESOLVABLE = new Set(["servicenow", "pagerduty", "jira"]);
const MAX_REASON = 500;
const VERIFICATIONS: Array<{ value: TicketResolveVerification; label: string }> = [
  { value: "service_restored", label: "I checked that the service works end to end" },
  { value: "component_recovered", label: "The failed component is back; I did not check the service" },
  { value: "not_verified", label: "I did not check recovery" },
];

// Who did it, for the history: a person reads by name, the system by nothing.
const actorName = (actor?: string) => (actor && actor.startsWith("user:") ? actor.slice(5) : "");

function fmtWhen(iso?: string | null): string {
  if (!iso) return "—";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "—";
  return fmtDateTime(t);
}

export default function RcaTicketCard({ correlationId }: { correlationId: string }) {
  const [data, setData] = useState<CorrelationTickets | null>(null);
  const [err, setErr] = useState("");
  const [canWrite, setCanWrite] = useState(false);
  const [busy, setBusy] = useState(false);
  const [queued, setQueued] = useState("");
  // The open resolve form: which destination, the reason and what was checked.
  const [resolving, setResolving] = useState<string>("");
  const [reason, setReason] = useState("");
  const [verification, setVerification] = useState<TicketResolveVerification | "">("");

  const load = useCallback(() => {
    if (!correlationId) return;
    api.correlationTickets(correlationId)
      .then((r) => setData(r))
      .catch(() => setErr("unavailable"));
  }, [correlationId]);

  useEffect(() => {
    setData(null); setErr(""); setQueued("");
    load();
    // Permissions gate the action buttons (infrastructure:write = level ≥ 2).
    api.permissions()
      .then((p) => setCanWrite((p.permissions?.infrastructure ?? 0) >= 2))
      .catch(() => setCanWrite(false));
  }, [correlationId, load]);

  const act = async (kind: "create" | "sync") => {
    setBusy(true); setQueued("");
    try {
      if (kind === "create") await api.correlationTicketCreate(correlationId);
      else await api.correlationTicketSync(correlationId);
      setQueued(kind === "create" ? "Ticket creation queued — the worker will open it shortly."
        : "Sync queued — the open ticket will update shortly.");
      // The action is enqueued, not synchronous; re-poll shortly to reflect it.
      setTimeout(load, 2500);
    } catch (e: any) {
      setQueued(`Could not queue the action: ${String(e?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  const openResolve = (system: string) => {
    setResolving(system); setReason(""); setVerification(""); setQueued("");
  };
  const submitResolve = async () => {
    if (!resolving || !reason.trim() || !verification) return;
    setBusy(true);
    try {
      const r = await api.ticketLinkResolve({
        corr_object_id: correlationId, external_system: resolving, reason: reason.trim(), verification,
      });
      setQueued(r.already_queued ? "A resolve is already queued for this ticket."
        : `Resolve queued for ${SYSTEM_LABEL[resolving] ?? resolving}, recorded under your name.`);
      setResolving("");
      setTimeout(load, 2500);
    } catch (e: any) {
      setQueued(`Could not resolve: ${String(e?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  if (err) return <div className="rw-panel"><h3>External ticket</h3><div className="fact-line" role="status">Ticket status unavailable.</div></div>;
  if (!data) return <div className="rw-panel"><h3>External ticket</h3><div className="fact-line" role="status">Loading ticket status…</div></div>;

  const st: TicketStatus = data.status ?? { state: "not_created" };
  const created = st.state && st.state !== "not_created";
  const live = isLive(st.state);
  const audit = data.audit ?? [];
  // Every destination this RCA was filed to (#103): prefer the destinations
  // array; older backends only carry the primary status (+ optional PagerDuty).
  const dests: TicketStatus[] = data.destinations
    ?? [...(created ? [st] : []), ...(data.pagerduty ? [data.pagerduty] : [])];

  return (
    <div className="rw-panel">
      <h3>{dests.length > 1 ? "External tickets & paging" : "External ticket"}</h3>

      {dests.length === 0 ? (
        <>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span className={`rw-pill ${ticketStateTone(st.state)}`}>{ticketStateLabel(st.state)}</span>
          </div>
          <div className="rw-note">No external ticket opened for this RCA yet.</div>
        </>
      ) : (
        <div style={{ display: "grid", gap: 8 }}>
          {dests.map((d) => (
            <div key={d.system ?? "servicenow"} style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span className={`rw-pill ${ticketStateTone(d.state)}`}>{ticketStateLabel(d.state)}</span>
              {d.ticket_number && (
                d.url
                  ? <a className="rw-value mono" href={d.url} target="_blank" rel="noreferrer" aria-label={`${d.ticket_number}, opens in new tab`} style={{ color: "var(--rw-blue)" }}>{d.ticket_number} <span aria-hidden="true">↗</span></a>
                  : <span className="rw-value mono">{d.ticket_number}</span>
              )}
              {d.system && <span className="fact-line" style={{ margin: 0 }}>in {SYSTEM_LABEL[d.system] ?? d.system}</span>}
              <span className="fact-line" style={{ margin: 0, marginLeft: "auto" }} title="last synced">{fmtWhen(d.last_synced_at)}</span>
              {canWrite && isLive(d.state) && RESOLVABLE.has(d.system ?? "servicenow") && resolving !== (d.system ?? "servicenow") && (
                <button className="rw-btn" disabled={busy} onClick={() => openResolve(d.system ?? "servicenow")}
                  aria-label={`Resolve in ${SYSTEM_LABEL[d.system ?? "servicenow"] ?? d.system}`}>
                  Resolve…
                </button>
              )}
            </div>
          ))}
          {resolving && (
            <form className="rw-panel" style={{ display: "grid", gap: 10, marginTop: 4 }}
              aria-label={`Resolve in ${SYSTEM_LABEL[resolving] ?? resolving}`}
              onSubmit={(e) => { e.preventDefault(); void submitResolve(); }}>
              <label style={{ display: "grid", gap: 4 }}>
                <span className="rw-key">1. Why are you resolving it?</span>
                <textarea value={reason} maxLength={MAX_REASON} rows={3} required
                  onChange={(e) => setReason(e.target.value)} aria-label="Reason" />
                <span className="fact-line" style={{ margin: 0 }}>{reason.length} / {MAX_REASON}</span>
              </label>
              <fieldset style={{ border: 0, padding: 0, margin: 0, display: "grid", gap: 4 }}>
                <legend className="rw-key">2. What did you check?</legend>
                {VERIFICATIONS.map((v) => (
                  <label key={v.value} style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <input type="radio" name="verification" value={v.value}
                      checked={verification === v.value} onChange={() => setVerification(v.value)} />
                    {v.label}
                  </label>
                ))}
              </fieldset>
              <div className="fact-line" style={{ margin: 0 }}>
                The ticket records your name, the time and your reason. Correlix does not treat this as a measured recovery.
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button type="submit" className="rw-btn primary" disabled={busy || !reason.trim() || !verification}>
                  {busy ? "Queuing…" : "3. Resolve"}
                </button>
                <button type="button" className="rw-btn" disabled={busy} onClick={() => setResolving("")}>Cancel</button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* Action — create when none/failed, sync when an open ticket exists. */}
      {canWrite && (
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 12, flexWrap: "wrap" }}>
          {live ? (
            <button className="rw-btn" disabled={busy} onClick={() => act("sync")}>
              {busy ? "Queuing…" : "Sync ticket"}
            </button>
          ) : (
            <button className="rw-btn primary" disabled={busy} onClick={() => act("create")}>
              {busy ? "Queuing…" : created ? "Retry create" : "Create ticket"}
            </button>
          )}
          {queued && <span className="fact-line" role="status" aria-live="polite" style={{ margin: 0 }}>{queued}</span>}
        </div>
      )}
      {!canWrite && queued && <div className="fact-line" role="status" aria-live="polite">{queued}</div>}

      {/* Action history — the compliance trail (most recent first). */}
      {audit.length > 0 && (
        <div style={{ marginTop: 14 }}>
          <div className="rw-key" style={{ marginBottom: 6 }}>History</div>
          <div style={{ display: "grid", gap: 4 }}>
            {audit.slice().reverse().slice(0, 6).map((a, i) => (
              <div key={i} className="fact-line" style={{ margin: 0, display: "flex", gap: 8, flexWrap: "wrap" }}>
                <span style={{ fontFamily: "var(--rw-mono)" }}>{fmtWhen(a.at)}</span>
                <span><b>{ticketActionLabel(a.action)}</b></span>
                <span style={{ color: a.result === "ok" ? "var(--rw-green)" : a.result === "dead_letter" ? "var(--rw-red)" : "var(--rw-muted)" }}>
                  {a.result === "ok" ? "ok" : a.result}
                </span>
                {actorName(a.actor) && <span>by {actorName(a.actor)}</span>}
                {a.reason && <span>— {a.reason}</span>}
                {a.error && <span style={{ color: "var(--rw-red)" }}>{a.error}</span>}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
