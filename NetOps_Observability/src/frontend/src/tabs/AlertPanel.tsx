// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// AlertPanel — one alert episode and its triage actions, in the look of the Logs event
// view. It keeps its own copy of the episode so a triage answer shows at once;
// `onUpdated` reflects every change back into the table.

import { useEffect, useState } from "react";
import { api, type AlertEpisode } from "../services/api";
import { severityKey } from "../theme/severity";
import { operatorError } from "../lib/errors";
import AskIris from "../components/AskIris";
import EvIcon from "../components/event/EvIcon";
import { Card, KvList } from "../components/event/EventSections";
import { HistoryCard, RecordPanel, TextAction, fact, newestFirst, personName, when, type People, type RecordEntry } from "../components/event/RecordDetail";
import { alertSummary, isSuppressed, statusLabel } from "./alertsModel";

// Snooze presets, customer-facing.
const SNOOZE_OPTIONS = [
  { label: "30 minutes", minutes: 30 },
  { label: "2 hours", minutes: 120 },
  { label: "8 hours", minutes: 480 },
  { label: "24 hours", minutes: 1440 },
];

/** The steps the episode itself recorded, newest first. Only facts with a time. */
export function alertHistory(ep: AlertEpisode, people: People | undefined): RecordEntry[] {
  const out: RecordEntry[] = [
    { key: "first", at: ep.first_seen, pill: "First seen", text: "", tone: severityKey(ep.state) },
  ];
  if (ep.count > 1) out.push({ key: "last", at: ep.last_seen, pill: "Last seen", text: `Fired ${ep.count} times in all`, tone: severityKey(ep.state) });
  if (ep.acknowledged_by && ep.acknowledged_at) {
    out.push({ key: "ack", at: ep.acknowledged_at, pill: "Acknowledged", text: "", who: personName(ep.acknowledged_by, people), tone: "accent" });
  }
  (ep.notes ?? []).forEach((n, i) => out.push({ key: `note-${i}`, at: n.at, pill: "Note", text: n.text, who: personName(n.by, people) }));
  return newestFirst(out);
}

export default function AlertPanel({ episode, people, deviceName, title, onUpdated, onViewLogs, onClose }: {
  episode: AlertEpisode;
  people?: People;
  /** The device's inventory name. The internal id is never shown (owner, 2026-11-23). */
  deviceName?: string;
  title: string;
  onUpdated?: (ep: AlertEpisode) => void;
  onViewLogs?: () => void;
  onClose: () => void;
}) {
  const [ep, setEp] = useState<AlertEpisode>(episode);
  const [named, setNamed] = useState<People>({});
  const [assignee, setAssignee] = useState(episode.assigned_to ?? "");
  const [snoozeMin, setSnoozeMin] = useState(SNOOZE_OPTIONS[1].minutes);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => setEp(episode), [episode]);
  // A refresh every few seconds must not wipe a name being typed.
  useEffect(() => setAssignee(episode.assigned_to ?? ""), [episode.id, episode.assigned_to]);

  const run = async (fn: () => Promise<AlertEpisode & { people?: People }>) => {
    setBusy(true);
    setErr("");
    try {
      const { people: who, ...next } = await fn();
      setNamed((p) => ({ ...p, ...who }));
      setEp(next);
      onUpdated?.(next);
      return true;
    } catch (e) {
      setErr(operatorError(e, "The action could not be completed."));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const known = { ...people, ...named };
  const acked = !!ep.acknowledged_by;
  const snoozed = !!ep.snoozed_until && Date.parse(ep.snoozed_until) > Date.now();
  const paused = !isSuppressed(ep) ? "" : ep.muted
    ? `Notifications paused by ${ep.muted_by ? personName(ep.muted_by, known) : "a team member"}.`
    : `Notifications paused until ${when(ep.snoozed_until)}.`;
  const summary = ep.summary ? alertSummary(ep, deviceName || ep.resource || "") : "";
  const firing = ep.status === "active";

  return (
    <RecordPanel
      testId="alert-panel"
      tone={severityKey(ep.state)}
      severity={ep.state}
      title={title}
      note={paused || undefined}
      chips={[
        { key: "status", label: statusLabel(ep.status), icon: firing ? "pulse" : "check", tone: firing ? "warning" : ep.status === "cleared" ? "ok" : "neutral" },
        ...(ep.flapping ? [{ key: "flapping", label: "Flapping", icon: "refresh" as const, tone: "warning" as const }] : []),
        { key: "owner", label: ep.assigned_to || "Unassigned", icon: "user" },
      ]}
      actions={(
        <>
          <button type="button" className="evd-btn evd-btn-primary" disabled={busy} onClick={() => run(() => api.episodeAck(ep.id, !acked))}>
            <EvIcon name="check" size={16} /> {acked ? "Undo acknowledge" : "Acknowledge"}
          </button>
          <button
            type="button" className="evd-btn" disabled={busy}
            title="Pauses notifications for this episode only — it stays visible in the queue"
            onClick={() => run(() => api.episodeMute(ep.id, !ep.muted))}
          >
            {ep.muted ? "Resume notifications" : "Mute notifications"}
          </button>
          {onViewLogs && ep.resource && (
            <button type="button" className="evd-btn" onClick={onViewLogs}><EvIcon name="list" size={16} /> View logs</button>
          )}
        </>
      )}
      message={err}
      onClose={onClose}
      tabs={[
        {
          id: "Overview", icon: "list", content: (
            <>
              {summary && <Card icon="doc" title="What happened"><p className="evd-what-text rec-what">{summary}</p></Card>}
              <div className="evd-grid3">
                <Card icon="server" title="Device">
                  <KvList rows={[fact("device", "Name", ep.resource ? deviceName || ep.resource : "Platform"), fact("monitor", "Monitor", ep.signal)]} />
                </Card>
                <Card icon="clock" title="Timing">
                  <KvList rows={[fact("first", "First seen", when(ep.first_seen)), fact("last", "Last seen", when(ep.last_seen)), fact("count", "Occurrences", ep.count)]} />
                </Card>
                <Card icon="user" title="Handling" aside={paused ? <AskIris topic="alerts.notifications-paused" label="paused notifications" /> : undefined}>
                  <KvList rows={[
                    fact("ack", "Acknowledged", acked ? personName(ep.acknowledged_by, known) : "No", { secondary: acked ? when(ep.acknowledged_at) : undefined }),
                    ...(ep.assigned_to ? [fact("assigned", "Assigned to", ep.assigned_to)] : []),
                    fact("notify", "Notifications", paused ? "Paused" : "On"),
                  ]} />
                </Card>
              </div>
              <Card icon="wrench" title="Triage">
                <div className="rec-forms">
                  <TextAction
                    label="Assignee" placeholder="Username" maxLength={64} value={assignee} onChange={setAssignee}
                    button={assignee.trim() || !ep.assigned_to ? "Assign" : "Clear assignee"}
                    disabled={busy || assignee.trim() === (ep.assigned_to ?? "")}
                    onSubmit={() => run(() => api.episodeAssign(ep.id, assignee.trim()))}
                  />
                  <div className="rec-form">
                    <select className="app-select" aria-label="Snooze duration" value={snoozeMin} onChange={(e) => setSnoozeMin(Number(e.target.value))}>
                      {SNOOZE_OPTIONS.map((o) => <option key={o.minutes} value={o.minutes}>{o.label}</option>)}
                    </select>
                    <button
                      type="button" className="evd-btn" disabled={busy}
                      title="Pauses notifications until the time passes — the episode stays visible"
                      onClick={() => run(() => api.episodeSnooze(ep.id, new Date(Date.now() + snoozeMin * 60_000).toISOString()))}
                    >
                      Snooze
                    </button>
                    {snoozed && <button type="button" className="evd-btn" disabled={busy} onClick={() => run(() => api.episodeSnooze(ep.id, ""))}>Clear snooze</button>}
                  </div>
                  <TextAction
                    label="New note" placeholder="Add a note for the next engineer…" button="Add note" maxLength={2000} value={note} onChange={setNote}
                    disabled={busy || !note.trim()}
                    onSubmit={async () => { if (await run(() => api.episodeNote(ep.id, note.trim()))) setNote(""); }}
                  />
                </div>
              </Card>
              <HistoryCard entries={alertHistory(ep, known)} />
            </>
          ),
        },
        {
          id: "Technical Details", icon: "code", content: (
            <Card icon="fingerprint" title="Identity">
              <KvList rows={[
                fact("event_id", "Alert ID", ep.id, { mono: true, copy: true }),
                fact("state", "Severity", ep.state),
                fact("status", "State", statusLabel(ep.status)),
                fact("flips", "State changes", ep.flip_count),
              ]} />
            </Card>
          ),
        },
      ]}
    />
  );
}
