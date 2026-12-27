// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// IncidentPanel — one incident, in the look of the Logs event view: what it is, where,
// who has it, the lifecycle actions and the timeline. It reads its own timeline by
// incident id; `onChanged` refreshes the list after an action.

import { systemLabel } from "../pages/admin/ticketLabels";
import { useCallback, useEffect, useState } from "react";
import { api, type Incident, type TimelineEntry } from "../services/api";
import { severityKey } from "../theme/severity";
import { operatorError } from "../lib/errors";
import { useAIEntitlements } from "../lib/aiEntitlements";
import { useDevicePlaces } from "../lib/deviceNames";
import { friendlyIncidentId } from "../components/rca/labels";
import { askIrisAbout } from "../components/AskIris";
import { Card, KvList } from "../components/event/EventSections";
import { HistoryCard, RecordPanel, TextAction, fact, newestFirst, personName, when, type People, type RecordEntry } from "../components/event/RecordDetail";
import { SOURCE_LABEL, channelLabel, incidentTitle, incidentWhere, isActiveIncident, ownerText, queueText, statusText } from "./incidentsModel";

type Action = "ack" | "resolve" | "investigate" | "close" | "reopen" | "note" | "assign";

/** The question "Ask Iris" sends: the incident's own title (trimmed, one line) and
 *  what the operator wants next. */
export function incidentQuestion(inc: Pick<Incident, "title" | "severity">): string {
  const title = (inc.title || "").replace(/\s+/g, " ").trim().slice(0, 160) || "this incident";
  return `Explain the ${(inc.severity || "").trim() || "open"} incident "${title}": what is happening, who is affected and what should I check next?`;
}

const text = (v: unknown): string => (v === undefined || v === null ? "" : String(v));

/** One timeline row in plain words. */
export function incidentEntry(ev: TimelineEntry, people: People | undefined): RecordEntry {
  const base = { key: ev.id, at: ev.at };
  if (ev.kind === "sync") {
    const ticket = ev.external_id ? `${ev.provider ?? ""} ${ev.external_id}`.trim() : "";
    const failed = ev.status === "dropped" || ev.status === "failed" || ev.status === "dead";
    const what = [ev.type, ticket, ev.status].filter(Boolean).join(" · ");
    return {
      ...base, pill: ev.direction === "inbound" ? "From ticket" : "To ticket", tone: failed ? "warning" : "accent",
      text: failed && ev.reason ? `${what} — ${ev.reason}` : what,
    };
  }
  const p = ev.payload ?? {};
  const who = personName(ev.actor, people);
  switch (ev.event_type) {
    case "status_change":
      return { ...base, who, pill: statusText(text(p.to)), text: text(p.note), tone: p.to === "resolved" || p.to === "closed" ? "ok" : "accent" };
    case "note": return { ...base, who, pill: "Note", text: text(p.note) };
    case "assignment": return { ...base, who, pill: "Owner", text: text(p.owner) };
    case "sync": return { ...base, who, pill: "Ticket", text: [p.system, p.external_ticket_id, p.sync_status].map(text).filter(Boolean).join(" · ") };
    case "notified": return { ...base, who, pill: "Notified", text: channelLabel(text(p.channel)) };
    case "dedup": return { ...base, who, pill: "Happened again", text: "" };
    case "created": {
      const reported = text(p.reported_severity) && `Reported as ${text(p.reported_severity)}, stored as ${text(p.severity)}`;
      return { ...base, who, pill: "Opened", text: [SOURCE_LABEL[text(p.source_type)], reported].filter(Boolean).join(" · "), tone: "warning" };
    }
    default: return { ...base, who, pill: text(ev.event_type).replace(/_/g, " ") || "Event", text: "" };
  }
}

export default function IncidentPanel({ incident, onChanged, onClose }: { incident: Incident; onChanged?: () => void; onClose: () => void }) {
  const [inc, setInc] = useState<Incident>(incident);
  const [timeline, setTimeline] = useState<TimelineEntry[] | null>(null);
  const [people, setPeople] = useState<People>({});
  const [readError, setReadError] = useState("");
  const [note, setNote] = useState("");
  const [owner, setOwner] = useState(incident.owner ?? "");
  const [acting, setActing] = useState(false);
  const [error, setError] = useState("");
  const ent = useAIEntitlements();
  const places = useDevicePlaces();

  const reload = useCallback(async () => {
    try {
      const d = await api.getIncidentTimeline(incident.id);
      setInc(d.incident);
      setTimeline(d.timeline ?? []);
      setPeople(d.people ?? {});
      setReadError("");
    } catch (e) {
      setReadError(operatorError(e, "The timeline could not be read."));
    }
  }, [incident.id]);
  useEffect(() => { void reload(); }, [reload]);

  const act = async (action: Action, body: { note?: string; owner?: string } = {}) => {
    setActing(true);
    setError("");
    try {
      await api.incidentAction(incident.id, action, body);
      if (action === "note") setNote("");
      await reload();
      onChanged?.();
    } catch (e) {
      setError(operatorError(e, "The action could not be completed."));
    } finally {
      setActing(false);
    }
  };
  const button = (action: Action, label: string, primary = false) => (
    <button type="button" className={`evd-btn${primary ? " evd-btn-primary" : ""}`} disabled={acting} onClick={() => act(action)}>{label}</button>
  );

  const open = isActiveIncident(inc);
  const where = incidentWhere(inc, places);
  const title = incidentTitle(inc, places);
  const done = inc.status === "resolved" || inc.status === "closed";

  return (
    <RecordPanel
      testId="incident-panel"
      tone={severityKey(inc.severity)}
      severity={inc.severity}
      title={title}
      chips={[
        { key: "status", label: statusText(inc.status), icon: done ? "check" : "pulse", tone: done ? "ok" : "warning" },
        { key: "id", label: friendlyIncidentId(inc.id), icon: "tag" },
        { key: "owner", label: ownerText(inc), icon: "user" },
      ]}
      actions={(
        <>
          {open && inc.status !== "acknowledged" && inc.status !== "investigating" && button("ack", "Acknowledge")}
          {open && inc.status !== "investigating" && button("investigate", "Investigate")}
          {open && button("resolve", "Resolve", true)}
          {inc.status === "resolved" && button("close", "Close incident")}
          {inc.status === "resolved" && button("reopen", "Reopen")}
          {ent.has("ai.chat") && (
            <button type="button" className="evd-btn" data-testid="ask-iris-incident" aria-label="Ask Iris about this incident"
              onClick={() => { askIrisAbout(incidentQuestion({ ...inc, title })); onClose(); }}>
              Ask Iris
            </button>
          )}
        </>
      )}
      message={error}
      onClose={onClose}
      tabs={[
        {
          id: "Overview", icon: "list", content: (
            <>
              {inc.description && <Card icon="doc" title="What happened"><p className="evd-what-text rec-what rec-text">{inc.description}</p></Card>}
              <div className="evd-grid3">
                <Card icon="server" title="Where" testId="incident-panel-where">
                  <KvList rows={[fact("device", "Device", where.device || "No device named"), fact("site", "Site", where.site)]} />
                </Card>
                <Card icon="clock" title="Timing">
                  <KvList rows={[
                    fact("first", "Opened", when(inc.first_seen_at)), fact("last", "Last seen", when(inc.last_seen_at)),
                    ...(inc.resolved_at ? [fact("resolved", "Resolved", when(inc.resolved_at))] : []),
                    fact("count", "Occurrences", inc.occurrences),
                  ]} />
                </Card>
                <Card icon="user" title="Handling">
                  <KvList rows={[
                    fact("owner", "Owner", ownerText(inc)),
                    ...(isActiveIncident(inc) && queueText(inc) ? [fact("queue", "Queue", queueText(inc))] : []),
                    fact("source", "Opened by", SOURCE_LABEL[inc.source_type] ?? inc.source_type),
                    fact("notified", "Notified", (inc.notified_via ?? []).map(channelLabel).join(", ") || "None recorded"),
                  ]} />
                  {inc.external_ticket_id && (
                    <p className="rec-link" data-testid="incident-ticket">
                      {/^https:\/\//i.test(inc.external_url ?? "")
                        ? <a href={inc.external_url} target="_blank" rel="noreferrer">{systemLabel(inc.external_system ?? "")} {inc.external_ticket_id}</a>
                        : <span>{systemLabel(inc.external_system ?? "")} {inc.external_ticket_id}</span>}
                    </p>
                  )}
                </Card>
              </div>
              <Card icon="wrench" title="Update">
                <div className="rec-forms">
                  <TextAction
                    label="Owner" placeholder="Username" button="Assign" maxLength={64} value={owner} onChange={setOwner}
                    disabled={acting || !owner.trim() || owner.trim() === (inc.owner ?? "")}
                    onSubmit={() => act("assign", { owner: owner.trim() })}
                  />
                  <TextAction
                    label="New note" placeholder="Add a note to the timeline…" button="Add note" maxLength={2000} value={note} onChange={setNote}
                    disabled={acting || !note.trim()} onSubmit={() => act("note", { note })}
                  />
                </div>
              </Card>
              <HistoryCard entries={timeline && newestFirst(timeline.map((e) => incidentEntry(e, people)))} error={readError} />
            </>
          ),
        },
        {
          id: "Technical Details", icon: "code", content: (
            <>
              <Card icon="fingerprint" title="Identity">
                <KvList rows={[
                  // The handle Slack cards and the Incidents list show (INC-…); the
                  // internal id stays available for support underneath.
                  fact("event_id", "Incident ID", friendlyIncidentId(inc.id), { mono: true, copy: true, secondary: inc.id ? `Full reference ${inc.id}` : undefined }),
                  fact("rule", "Source", inc.source_id),
                  fact("sync", "Ticket sync", inc.external_system ? inc.sync_status : ""),
                  fact("synced", "Last synced", when(inc.last_synced_at)),
                ]} />
              </Card>
              {(timeline ?? []).some((e) => e.correlation_id) && (
                <Card icon="link" title="Ticket sync trace">
                  <KvList rows={(timeline ?? []).filter((e) => e.correlation_id).map((e) =>
                    fact(`trace-${e.id}`, when(e.at), e.correlation_id, { mono: true, copy: true }))} />
                </Card>
              )}
            </>
          ),
        },
      ]}
    />
  );
}
