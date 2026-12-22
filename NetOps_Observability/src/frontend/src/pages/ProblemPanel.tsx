// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// ProblemPanel — one correlated problem from the queue, in the look of the Logs event
// view: what correlated, what it touches, what is missing and the next step. The full
// case stays on the RCA page; every fact here comes from the same model the queue row
// uses (commandCenter.model) and the case's own path view.

import { useEffect, useState, type MouseEvent } from "react";
import { api } from "../services/api";
import type { SeverityKey } from "../theme/severity";
import { operatorError } from "../lib/errors";
import { useDeviceLabels } from "../lib/deviceNames";
import { entityLabel, friendlyProblemId, signatureNocTitle } from "../components/rca/labels";
import AskIris from "../components/AskIris";
import EvIcon from "../components/event/EvIcon";
import { Card, KvList } from "../components/event/EventSections";
import { RecordPanel, fact, when } from "../components/event/RecordDetail";
import { problemReferenceRows, problemSupportRows } from "./problemIdentity";
import { affectedDeviceKeys, fmtAge, startedAt, type ActionItem, type Sev } from "./commandCenter.model";

// Each link opens the exact place that resolves it, never a bare list. The topology
// canvas keeps its own search state, so its link carries no focus it would ignore.
export const rcaHref = (corrId: string) => `#/investigate/rca?id=${encodeURIComponent(corrId)}`;
export const topoHref = () => "#/investigate/topology";
export const deviceStatusHref = (entity: string) => `#/infrastructure/devices?q=${encodeURIComponent(entity)}`;

const TONE: Record<Sev, { key: SeverityKey; word: string }> = {
  crit: { key: "critical", word: "Critical" }, major: { key: "error", word: "Major" },
  warn: { key: "warning", word: "Warning" }, ok: { key: "ok", word: "OK" },
};

// CreateTicketButton enqueues a ServiceNow incident for this correlation (#78),
// permission-gated (infrastructure:write). Without write it links to the RCA page,
// where the ticket card explains the status. The action is enqueued, not
// synchronous — the outbox worker opens it shortly.
export function CreateTicketButton({ corrId, label = "Create ticket", cls = "evd-btn" }: { corrId: string; label?: string; cls?: string }) {
  const [canWrite, setCanWrite] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  useEffect(() => {
    let live = true;
    api.permissions()
      .then((p) => { if (live) setCanWrite((p.permissions?.infrastructure ?? 0) >= 2); })
      .catch(() => { if (live) setCanWrite(false); });
    return () => { live = false; };
  }, []);
  const create = async (e: MouseEvent) => {
    e.stopPropagation();
    setBusy(true); setMsg("");
    try {
      await api.correlationTicketCreate(corrId);
      setMsg("Ticket queued. It opens shortly.");
    } catch (err) {
      setMsg(operatorError(err, "The ticket could not be queued."));
    } finally { setBusy(false); }
  };
  if (canWrite === false) {
    return <a className={cls} href={rcaHref(corrId)} onClick={(e) => e.stopPropagation()}>Open ticket…</a>;
  }
  return (
    <>
      <button className={cls} type="button" disabled={busy || canWrite === null} onClick={create}>{busy ? "Queuing…" : label}</button>
      {msg && <span className="evd-action-msg" role="status">{msg}</span>}
    </>
  );
}

type Evidence = { reason: string; domains: string[] };

export default function ProblemPanel({ it, onClose }: { it: ActionItem; onClose: () => void }) {
  const c = it.corr;
  const id = c.correlation_id;
  const labels = useDeviceLabels();
  const devices = affectedDeviceKeys(it.affected);
  const name = (d: string) => labels?.get(d) ?? entityLabel(d);
  const [ev, setEv] = useState<Evidence | null>(null);
  const [evErr, setEvErr] = useState("");
  useEffect(() => {
    let live = true;
    setEv(null);
    setEvErr("");
    api.rcaPathView(id)
      .then((v) => {
        if (!live) return;
        const domains = (v.path?.edges ?? []).map((e) => e.label?.trim()).filter((l): l is string => !!l);
        setEv({ reason: v.summary?.trim() || v.title?.trim() || "", domains: [...new Set(domains)].slice(0, 4) });
      })
      .catch((e) => { if (live) setEvErr(operatorError(e, "The evidence could not be read.")); });
    return () => { live = false; };
  }, [id]);
  const tone = TONE[it.sev];
  const wantsTicket = it.ticket === "Ticket needed" || /ticket|escalat/i.test(it.nextAction);
  const started = startedAt(c);

  return (
    <RecordPanel
      testId="problem-panel"
      tone={tone.key}
      severity={tone.word}
      title={signatureNocTitle(c.top_hypothesis)}
      chips={[
        { key: "rca", label: it.rca, icon: "network" },
        { key: "id", label: friendlyProblemId(id), icon: "tag" },
        { key: "owner", label: it.ownerName, icon: "user" },
      ]}
      actions={(
        <>
          <a className="evd-btn evd-btn-primary" href={rcaHref(id)}><EvIcon name="external" size={16} /> Open RCA</a>
          <a className="evd-btn" href={topoHref()}><EvIcon name="network" size={16} /> View topology</a>
          {wantsTicket && <CreateTicketButton corrId={id} label="Open ticket" />}
        </>
      )}
      onClose={onClose}
      tabs={[
        {
          id: "Overview", icon: "list", content: (
            <>
              <Card icon="arrow-right" title="Next action" aside={<AskIris topic="queue.next-action" label="Next action" />}>
                <p className="evd-what-text rec-what">{it.nextAction}</p>
              </Card>
              <div className="evd-grid3">
                <Card icon="server" title="Impacted entities">
                  {devices.length > 0 ? (
                    <ul className="rec-links">
                      {devices.slice(0, 12).map((d) => <li key={d}><a href={deviceStatusHref(d)} title={`Open ${name(d)} status`}>{name(d)}</a></li>)}
                      {devices.length > 12 && <li className="evd-muted">and {devices.length - 12} more</li>}
                    </ul>
                  ) : <p className="evd-muted">No device mapped yet.</p>}
                  {it.affected.sites.length > 0 && <KvList rows={[fact("sites", "Sites", it.affected.sites.join(", "))]} />}
                </Card>
                <Card icon="clock" title="Timing">
                  <KvList rows={[fact("started", "Started", when(started)), fact("age", "Age", fmtAge(started)), fact("last", "Last evidence", when(c.window_end))]} />
                </Card>
                <Card icon="grid" title="Assessment">
                  <KvList rows={[fact("domain", "Domain", it.fault), fact("owner", "Owner", it.ownerName), fact("ticket", "Ticket", it.ticket)]} />
                </Card>
              </div>
              <Card icon="layers" title="Evidence" aside={<AskIris topic="queue.evidence" label="Evidence" />} testId="problem-evidence">
                {evErr ? <p className="evd-muted" role="alert">{evErr}</p>
                  : ev === null ? <p className="evd-muted">Reading evidence…</p>
                  : ev.reason && <p className="evd-what-text rec-text">{ev.reason}</p>}
                <KvList rows={[
                  fact("observations", "Observations", `${c.signal_count} correlated observation${c.signal_count === 1 ? "" : "s"} across ${c.node_count} node${c.node_count === 1 ? "" : "s"}`),
                  ...(ev && ev.domains.length > 0 ? [fact("linked", "Linked by", ev.domains.join(", "))] : []),
                  fact("missing", "Missing", it.missing.join(", ") || "Nothing named"),
                ]} />
              </Card>
            </>
          ),
        },
        {
          id: "Technical Details", icon: "code", content: (
            <>
              {/* What a NOC engineer quotes: the short Problem ID (search and
                  Iris find a problem by it), the pattern in plain words, and
                  which saved analysis this panel shows. */}
              <Card icon="fingerprint" title="Reference">
                <KvList rows={problemReferenceRows(id, c)} />
              </Card>
              {/* Build and data versions, for Correlix support only. */}
              <Card icon="code" title="For Correlix support">
                <KvList rows={problemSupportRows(id, c)} />
              </Card>
            </>
          ),
        },
      ]}
    />
  );
}
