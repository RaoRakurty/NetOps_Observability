// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// BgpSessions — the routers' OWN BGP sessions, full width at the top of the
// BGP tab (Protocol Monitoring PR 2, owner 2026-12-09). It reads
// GET /api/protocols/bgp/sessions and renders what that answered:
//
//   router · peer (by name, address underneath) · peer AS · state (the FSM
//   state by name, and what it means) · admin status · how long · the last
//   failure reason, on the row · prefixes received · changes in the window
//   and the last one · the session's own open case.
//
// Worst first (the server's order): stuck sessions, then ones coming up, then
// flapping ones, then those an operator shut down, then the steady rest. The
// internet-view sections below it (RIPEstat, origin checks, paths, reserved
// addresses, approved providers) are unchanged.
//
// SECURITY (§3 / §15): device names, peer addresses, reasons and server notes
// are remote-authored text rendered as escaped React text. No innerHTML.

import { useEffect, useMemo, useRef, useState } from "react";
import { api, type BgpSession, type BgpSessionsResponse, type Device } from "../../services/api";
import { Segmented, Stat, StatStrip } from "../../components/ui";
import { Panel } from "../../components/board/panels";
import AskIris from "../../components/AskIris";
import { fmtDateTime } from "../../lib/time";
import { operatorError } from "../../lib/errors";
import { deviceIndex, type DeviceIndex } from "../protocols/protocolsModel";
import { IGP_WINDOWS, windowLabel, type AdjacencyCases } from "../igp/igpModel";
import {
  adminLabel, bgpStateHint, bgpStateLabel, bgpTone, bgpVerdict, changesView, coverageGaps, howLong,
  needsAttention, peerView, prefixesCell, reasonView, sessionCase,
} from "./bgpSessionsModel";

/** Rows shown before "show all": every row that needs attention, and enough
 *  steady ones to see the fleet is there. */
const FIRST_STEADY = 10;

/** A NOC screen left open during an outage must not go stale in silence. */
const REFRESH_MS = 60_000;

const rcaHref = (corrId: string) => `#/investigate/rca?id=${encodeURIComponent(corrId)}`;

type Load =
  | { state: "loading" }
  | { state: "error"; note: string }
  | { state: "ready"; data: BgpSessionsResponse };

function SessionRow({ s, idx, nowMs, windowSeconds, cases }: {
  s: BgpSession; idx: DeviceIndex; nowMs: number; windowSeconds: number; cases?: AdjacencyCases;
}) {
  const own = idx.idOf(s.device_id) ?? idx.idOf(s.device);
  const site = own ? idx.siteOf(own) : "";
  const peer = peerView(s, idx);
  const tone = bgpTone(s);
  const long = howLong(s, nowMs);
  const reason = reasonView(s);
  const hint = reason ? "" : bgpStateHint(s);
  const chg = changesView(s, windowSeconds);
  const ref = sessionCase(s, idx, cases);
  return (
    <tr data-tone={tone} data-health={s.health} data-testid="bgp-session-row">
      <td className="bgp-wrap">
        {own ? idx.nameOf(own) : s.device}
        {s.vrf && s.vrf !== "default" && <div className="fact-line">VRF {s.vrf}</div>}
        {site && <div className="fact-line">{site}</div>}
      </td>
      <td className="bgp-peer">
        <span className={peer.named ? "" : "mono"}>{peer.name}</span>
        {peer.raw && <div className="fact-line mono" title="The neighbour address the router reports">{peer.raw}</div>}
      </td>
      <td className="mono bgp-nowrap">{s.peer_as != null ? `AS${s.peer_as}` : "—"}</td>
      <td>
        <span className="igp-state bgp-fsm bgp-nowrap" data-tone={tone}>{bgpStateLabel(s)}</span>
        <div className="fact-line">{bgpVerdict(s)}</div>
      </td>
      <td className="bgp-nowrap" data-tone={s.admin === "stop" ? "warn" : ""}>{adminLabel(s)}</td>
      <td className="bgp-when">
        {long.text || "—"}
        {long.at && <div className="fact-line">{long.lead}{fmtDateTime(long.at)}</div>}
      </td>
      <td className="bgp-reason">
        {reason ? (
          <>
            {reason.text}
            {reason.at && <div className="fact-line">{reason.source ? `${reason.source}, ` : ""}{fmtDateTime(reason.at)}</div>}
          </>
        ) : hint ? (
          <span className="fact-line igp-hint">{hint}</span>
        ) : (
          "—"
        )}
      </td>
      <td className={s.prefixes_received != null ? "mono" : "fact-line"}>{prefixesCell(s.prefixes_received)}</td>
      <td className="bgp-changes" data-tone={s.changes > 0 ? "warn" : ""}>
        <span className="mono">{chg.text}</span>
        {chg.detail && <div className="fact-line">{chg.detail}</div>}
        {s.last_change && <div className="fact-line">last {fmtDateTime(s.last_change)}</div>}
      </td>
      <td className="bgp-nowrap">{ref ? <a className="chip-link" href={rcaHref(ref.id)} title={ref.title}>{ref.handle}</a> : "—"}</td>
    </tr>
  );
}

export interface BgpSessionsProps {
  /** Open cases, indexed per neighbour (protocolsModel.adjacencyCases). */
  cases?: AdjacencyCases;
  /** The caller's inventory, for names and sites; read here when absent. */
  devices?: Device[];
  defaultWindow?: string;
}

export default function BgpSessions({ cases, devices: given, defaultWindow = "1h" }: BgpSessionsProps) {
  const [win, setWin] = useState<string>(defaultWindow);
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [own, setOwn] = useState<Device[]>([]);
  const [all, setAll] = useState(false);
  const [tick, setTick] = useState(0);
  const shownWin = useRef<string | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setTick((t) => t + 1), REFRESH_MS);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (given) return;
    let alive = true;
    Promise.resolve().then(() => api.devices())
      .then((d) => { if (alive) setOwn(Array.isArray(d) ? d : []); })
      .catch(() => { /* names fall back to ids */ });
    return () => { alive = false; };
  }, [given]);

  useEffect(() => {
    let alive = true;
    // A new window starts from "loading"; a refresh keeps the rows on screen
    // until the new answer replaces them.
    if (shownWin.current !== win) setLoad({ state: "loading" });
    Promise.resolve().then(() => api.bgpSessions({ since: win }))
      .then((r) => {
        if (!alive) return;
        shownWin.current = win;
        setLoad(r && Array.isArray(r.sessions) ? { state: "ready", data: r } : { state: "error", note: "The session list came back empty-handed." });
      })
      .catch((e: unknown) => { if (alive) setLoad({ state: "error", note: operatorError(e, "The BGP sessions could not be read.") }); });
    return () => { alive = false; };
  }, [win, tick]);

  const idx = useMemo(() => deviceIndex(given ?? own), [given, own]);
  const data = load.state === "ready" ? load.data : undefined;
  const sessions = useMemo(() => data?.sessions ?? [], [data]);
  const urgent = useMemo(() => sessions.filter(needsAttention), [sessions]);
  const steady = useMemo(() => sessions.filter((s) => !needsAttention(s)), [sessions]);
  const shown = all ? sessions : [...urgent, ...steady.slice(0, FIRST_STEADY)];
  const hidden = sessions.length - shown.length;
  const nowMs = data ? Date.parse(data.now) || Date.now() : Date.now();
  const gaps = coverageGaps(data);
  const c = data?.counts;

  return (
    <div className="bgp-sessions" data-testid="bgp-sessions" data-state={load.state}>
      <Panel
        title="Your BGP sessions"
        action={(
          <span className="bgp-sessions-tools">
            <Segmented value={win} options={IGP_WINDOWS} onChange={setWin} ariaLabel="BGP time window" />
            <AskIris topic="bgp.peer-states" label="BGP peer state" />
          </span>
        )}
      >
        {load.state === "loading" && <div className="empty" role="status">Reading your routers' BGP sessions…</div>}
        {load.state === "error" && <div className="empty" role="alert" style={{ color: "var(--bad)" }}>{load.note}</div>}
        {data && !data.coverage.live_series && (
          <div className="empty igp-notwired" role="status">
            <span className="badge">Not collected</span> {data.notes[0] ?? "No BGP session state is collected for your routers."}
          </div>
        )}
        {data && data.coverage.live_series && (
          <>
            <StatStrip>
              <Stat label="Sessions" value={String(c?.total ?? 0)} />
              <Stat label="Established" value={String(c?.established ?? 0)} tone={(c?.established ?? 0) > 0 ? "good" : ""} />
              <Stat label="Not established" value={String(c?.down ?? 0)} tone={(c?.down ?? 0) > 0 ? "bad" : ""} />
              {(c?.starting ?? 0) > 0 && <Stat label="Coming up" value={String(c?.starting)} tone="warn" />}
              {(c?.admin_down ?? 0) > 0 && <Stat label="Shut down by an operator" value={String(c?.admin_down)} />}
              <Stat label={`Changed in ${windowLabel(data.window_seconds)}`} value={String(c?.changing ?? 0)} tone={(c?.changing ?? 0) > 0 ? "warn" : ""} />
            </StatStrip>
            <div className="ds-table-wrap">
              <table className="ds-table bgp-sessions-table">
                <thead>
                  <tr>
                    <th scope="col">Router</th>
                    <th scope="col">Peer</th>
                    <th scope="col">Peer AS</th>
                    <th scope="col">State</th>
                    <th scope="col">Admin</th>
                    <th scope="col">How long</th>
                    <th scope="col">Last error</th>
                    <th scope="col">Prefixes received</th>
                    <th scope="col">Changes ({windowLabel(data.window_seconds)})</th>
                    <th scope="col">Case</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((s) => (
                    <SessionRow key={`${s.device} ${s.vrf ?? ""} ${s.peer}`} s={s} idx={idx} nowMs={nowMs}
                      windowSeconds={data.window_seconds} cases={cases} />
                  ))}
                </tbody>
              </table>
            </div>
            {hidden > 0 && (
              <button type="button" className="btn-ghost" onClick={() => setAll(true)}>
                Show all {sessions.length} sessions
              </button>
            )}
            {urgent.length === 0 && (
              <p className="fact-line" data-testid="bgp-all-steady">
                All {sessions.length} sessions steady in the last {windowLabel(data.window_seconds)}.
              </p>
            )}
            {(gaps.length > 0 || data.notes.length > 0 || data.truncated) && (
              <ul className="mini-meta igp-notes">
                {gaps.map((n) => <li key={n}>{n}</li>)}
                {data.notes.map((n) => <li key={n}>{n}</li>)}
              </ul>
            )}
          </>
        )}
      </Panel>
    </div>
  );
}
