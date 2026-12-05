// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SecurityNotifications — Security → Notifications (tracker 501 / A5): who is
// told about a security observation, how loudly and when, and what was sent.
//
//   - DELIVERY: the route table (critical → every destination; warning → chat
//     + email; digest → chat + email) against the destinations THIS workspace
//     has set up, so "critical reaches SMS" reads as "sent" or "not set up";
//   - CLASSES: every observation type with its severity and delivery (the
//     class × delivery matrix, as data from /policy);
//   - EPISODES: what happened recently, with acknowledge-with-a-note.
//
// Everything explanatory (what "digest" means, why a critical advisory pages)
// is behind the (i) — ai/skills/explain/security.notifications*.md.

import { useEffect, useMemo, useState } from "react";
import "./Security.css";
import { api, SecNotifyEpisode, SecNotifyPolicy, SecNotifyType } from "../../services/api";
import DataTable, { Column } from "../../components/DataTable";
import { operatorError } from "../../lib/errors";
import AskIris from "../../components/AskIris";
import { PageHeader, StatusChip } from "../../components/kit";
import type { StatusKind } from "../../components/kit";

export const LANES: { id: string; label: string }[] = [
  { id: "chat", label: "Slack / Teams" },
  { id: "paging", label: "PagerDuty" },
  { id: "email", label: "Email" },
  { id: "sms", label: "SMS" },
];

const ROUTE_LABEL: Record<string, string> = { critical: "Critical", warning: "Warning", digest: "Daily digest" };
const DELIVERY_LABEL: Record<string, string> = { immediate: "Immediately", digest: "Daily digest", shown: "Shown only" };

export function severityKind(sev: string): StatusKind {
  if (sev === "critical") return "critical";
  if (sev === "warning") return "warning";
  return "info";
}

/** One cell of the delivery table: sent / not set up / not used. */
export function laneCell(routeLanes: string[], configured: string[], lane: string): "sent" | "not-set-up" | "no" {
  if (!routeLanes.includes(lane)) return "no";
  return configured.includes(lane) ? "sent" : "not-set-up";
}

export default function SecurityNotifications() {
  const [policy, setPolicy] = useState<SecNotifyPolicy | null>(null);
  const [episodes, setEpisodes] = useState<SecNotifyEpisode[]>([]);
  const [state, setState] = useState<"open" | "resolved">("open");
  const [err, setErr] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [ackFor, setAckFor] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    api.securityNotifyPolicy()
      .then((p) => { if (alive) setPolicy(p); })
      .catch((e: unknown) => { if (alive) setErr(operatorError(e, "The notification policy could not be loaded.")); });
    return () => { alive = false; };
  }, []);

  const loadEpisodes = () => {
    let alive = true;
    api.securityNotifyEpisodes(state)
      .then((r) => { if (alive) setEpisodes(Array.isArray(r?.episodes) ? r.episodes : []); })
      .catch((e: unknown) => { if (alive) setErr(operatorError(e, "Recent notifications could not be loaded.")); })
      .finally(() => { if (alive) setLoaded(true); });
    return () => { alive = false; };
  };
  useEffect(loadEpisodes, [state]);

  const typeTitle = useMemo(() => {
    const m: Record<string, SecNotifyType> = {};
    for (const t of policy?.types ?? []) m[t.id] = t;
    return m;
  }, [policy]);

  const ack = async (id: string) => {
    setMsg(null);
    try {
      const ep = await api.ackSecurityNotifyEpisode(id, note.trim());
      setEpisodes((list) => list.map((e) => (e.id === id ? ep : e)));
      setAckFor(null); setNote("");
      setMsg("Acknowledged.");
    } catch (e) {
      setErr(operatorError(e, "The acknowledgement could not be saved."));
    }
  };

  const typeColumns = useMemo<Column<SecNotifyType>[]>(() => [
    { key: "title", header: "Observation", sortable: true, text: (t) => t.title, render: (t) => t.title },
    { key: "category", header: "Area", width: 150, sortable: true, text: (t) => t.category, render: (t) => t.category.replace(/_/g, " ") },
    {
      key: "severity", header: "Severity", width: 120, sortable: true, text: (t) => t.severity,
      render: (t) => <StatusChip kind={severityKind(t.severity)} label={t.severity} />,
    },
    { key: "delivery", header: "Delivery", width: 140, sortable: true, text: (t) => t.delivery, render: (t) => DELIVERY_LABEL[t.delivery] ?? t.delivery },
  ], []);

  const epColumns = useMemo<Column<SecNotifyEpisode>[]>(() => [
    {
      key: "severity", header: "Severity", width: 120, sortable: true, text: (e) => e.severity,
      render: (e) => <StatusChip kind={severityKind(e.severity)} label={e.severity} />,
    },
    {
      key: "what", header: "What", sortable: true, text: (e) => e.summary || typeTitle[e.type]?.title || e.type,
      render: (e) => <span title={(e.details ?? []).join("\n")}>{e.summary || typeTitle[e.type]?.title || e.type}</span>,
    },
    { key: "device", header: "Device", width: 150, sortable: true, text: (e) => e.device_name || e.device_id || "", render: (e) => e.device_name || e.device_id || "—" },
    { key: "opened", header: "Opened", width: 170, sortable: true, text: (e) => e.opened_at, render: (e) => new Date(e.opened_at).toLocaleString() },
    { key: "notified", header: "Sent as", width: 110, sortable: true, text: (e) => e.notified, render: (e) => e.notified },
    {
      key: "ack", header: "Acknowledged", width: 220, text: (e) => e.acked_by ?? "",
      render: (e) => e.acked_at
        // The server applies the username gate: a name for an administrator or
        // auditor and a person in this workspace, else "a user" — never an id.
        ? <span title={e.ack_note ?? ""}>{e.acked_by || "a user"}{e.ack_note ? ` — ${e.ack_note}` : ""}</span>
        : <button className="btn" type="button" onClick={() => { setAckFor(e.id); setNote(""); }}>Acknowledge</button>,
    },
  ], [typeTitle]);

  const configured = policy?.configured_lanes ?? [];

  return (
    <div className="sec dm-board">
      <PageHeader icon="bell" title="Notifications" />

      {err && <div className="empty" role="alert" style={{ color: "var(--bad)" }}>{err}</div>}

      <div className="card">
        <h2>Who is told</h2>
        <p className="mini-meta">
          Critical reaches every destination you set up.
          <AskIris topic="security.notifications" label="security notifications" />
        </p>
        {policy && (
          <table className="ds-table" aria-label="Delivery routes" style={{ width: "100%" }}>
            <thead>
              <tr><th>Message</th>{LANES.map((l) => <th key={l.id}>{l.label}</th>)}</tr>
            </thead>
            <tbody>
              {(policy.routes ?? []).map((r) => (
                <tr key={r.key}>
                  <td>{ROUTE_LABEL[r.key] ?? r.key}</td>
                  {LANES.map((l) => {
                    const cell = laneCell(r.lanes, configured, l.id);
                    return (
                      <td key={l.id}>
                        {cell === "sent" ? <StatusChip kind="ok" label="Sent" />
                          : cell === "not-set-up" ? <StatusChip kind="neutral" label="Not set up" />
                            : <span className="sec-line">—</span>}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h2>How loud</h2>
        {policy ? (
          <DataTable rows={policy.types ?? []} columns={typeColumns} rowKey={(t) => t.id} height={360} ariaLabel="Observation classes" />
        ) : !err ? <div className="empty" role="status">Loading…</div> : null}
      </div>

      <div className="card">
        <h2>Recent notifications</h2>
        <div className="sec-toolbar">
          <button className={state === "open" ? "btn accent" : "btn"} type="button" aria-pressed={state === "open"} onClick={() => setState("open")}>Open</button>
          <button className={state === "resolved" ? "btn accent" : "btn"} type="button" aria-pressed={state === "resolved"} onClick={() => setState("resolved")}>Resolved</button>
          {msg && <span className="sec-line" role="status">{msg}</span>}
        </div>
        {ackFor && (
          <div className="sec-toolbar" aria-label="Acknowledge">
            <input aria-label="Acknowledgement note" value={note} maxLength={500} placeholder="Note (optional)"
              onChange={(e) => setNote(e.target.value)}
              style={{ flex: 1, padding: 8, color: "var(--fg)", border: "1px solid var(--panel-border)", borderRadius: 6, background: "var(--bg)" }} />
            <button className="btn accent" type="button" onClick={() => void ack(ackFor)}>Confirm</button>
            <button className="btn" type="button" onClick={() => setAckFor(null)}>Cancel</button>
          </div>
        )}
        {!loaded ? (
          <div className="empty" role="status">Loading…</div>
        ) : episodes.length === 0 ? (
          <div className="empty">Nothing {state === "open" ? "open" : "resolved"} right now.</div>
        ) : (
          <DataTable rows={episodes} columns={epColumns} rowKey={(e) => e.id} height={420} ariaLabel="Recent notifications" />
        )}
      </div>
    </div>
  );
}
