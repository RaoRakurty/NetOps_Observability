// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// IgpAdjacencies — the OSPF / IS-IS adjacency view (Project 4 D item 11).
//
// It reads /api/protocols/{proto}/{adjacencies,summary,health} and renders
// exactly what those answered — no more. The panel exists because the PromQL
// board above it cannot tell "0 adjacencies down" apart from "nothing is
// watching this protocol": `count(...) or vector(0)` renders both as a green 0.
// Here an uncollected source is a COVERAGE CHIP that says "not collected" and a
// count that says "not collected", never a digit.
//
// HONESTY (the five states, the InvestigationLanes vocabulary):
//   loading / error / not_connected / empty / ready. "not connected" (neither
//   evidence class answered) and "empty" (they answered and the window was
//   quiet) are different facts and are never collapsed.
//
// SECURITY (§3 / §15): every value below — device ids, neighbour ids, interface
// names, server notes — is remote-authored text rendered as an escaped React
// text node. No innerHTML, no dangerouslySetInnerHTML.

import { useEffect, useMemo, useState } from "react";
import {
  api,
  type Device,
  type IgpAdjacency,
  type IgpAdjacenciesResponse,
  type IgpHealthResponse,
  type IgpProto,
  type IgpSummaryResponse,
} from "../../services/api";
import { Segmented, Stat, StatStrip } from "../../components/ui";
import { Panel } from "../../components/board/panels";
import AskIris from "../../components/AskIris";
import { fmtDateTime } from "../../lib/time";
import { attentionReason, deviceIndex, needsAttention, type DeviceIndex } from "../protocols/protocolsModel";
import {
  IGP_WINDOWS,
  PEER_LABEL,
  PROTO_LABEL,
  adjCounts,
  adjTone,
  caseFor,
  linkRows,
  neighbourName,
  neighbourRawId,
  sinceView,
  stateHint,
  uptimeView,
  verdictLabel,
  classifyAdjacencies,
  classifyHealth,
  classifySummary,
  areasCell,
  areasView,
  countOrNotCollected,
  coverageChips,
  currentStateLabel,
  fmtRate,
  holdLabel,
  igpError,
  igpLoading,
  isMeasured,
  lsdbView,
  spfView,
  stateSourceLabel,
  timelineTicks,
  timerCell,
  timersView,
  windowLabel,
  worstFirst,
  type AdjacencyCases,
  type DepthView,
  type IgpResult,
  type LinkRow,
} from "./igpModel";

// ── the shared state renderer ───────────────────────────────────────────────

function StateBlock({ result, children }: { result: IgpResult<unknown>; children?: React.ReactNode }) {
  switch (result.state) {
    case "loading":
      return <div className="empty" role="status">Loading…</div>;
    case "error":
      return <div className="empty" role="alert" style={{ color: "var(--bad)" }}>{result.note}</div>;
    case "not_connected":
      return (
        <div className="empty igp-notwired" role="status">
          <span className="badge">Not collected</span> {result.note}
        </div>
      );
    case "empty":
      return <div className="empty" role="status">{result.note}</div>;
    default:
      return <>{children}</>;
  }
}

// ── coverage strip ──────────────────────────────────────────────────────────

function CoverageStrip({ coverage, notes }: { coverage?: IgpAdjacenciesResponse["coverage"]; notes?: string[] }) {
  const chips = coverageChips(coverage, notes);
  return (
    <ul className="igp-coverage" aria-label="Evidence coverage">
      {chips.map((c) => (
        <li
          key={c.id}
          className="igp-cov-chip"
          data-source={c.id}
          data-collected={c.collected ? "yes" : "no"}
          title={c.detail}
        >
          <span className="igp-cov-label">{c.label}</span>
          <span className="igp-cov-state">{c.collected ? "collected" : "not collected"}</span>
        </li>
      ))}
    </ul>
  );
}

// ── timeline ────────────────────────────────────────────────────────────────

function Timeline({ ticks }: { ticks: ReturnType<typeof timelineTicks> }) {
  if (ticks.length === 0) {
    return <span className="fact-line">No change in window.</span>;
  }
  return (
    <span className="igp-timeline" aria-label={`${ticks.length} adjacency changes, oldest first`}>
      {ticks.map((t) => (
        <span
          key={t.key}
          className="igp-tick"
          data-state={t.state}
          title={`${t.ts} — ${t.state} (${t.source})`}
        >
          {t.state === "up" ? "▲" : t.state === "down" ? "▼" : "•"}
        </span>
      ))}
    </span>
  );
}

// ── the advanced depth panels ───────────────────────────────────────────────
//
// One renderer for the two counting blocks (LSDB size, SPF runs). A block that
// was not collected prints the server's reason and NO number — not a dash that
// could be mistaken for a measurement, and never a 0.

function DepthCount({ title, view }: { title: string; view: DepthView }) {
  if (!view.collected) {
    return (
      <div className="igp-depth" data-block={title} data-collected="no">
        <span className="mini-meta igp-depth-title">{title}</span>
        <div className="empty igp-notwired" role="status">
          <span className="badge">Not collected</span> {view.note}
        </div>
      </div>
    );
  }
  return (
    <div className="igp-depth" data-block={title} data-collected="yes">
      <span className="mini-meta igp-depth-title">{title}</span>
      <span className="igp-depth-value mono">{view.value}</span>
      {view.detail && <span className="fact-line">{view.detail}</span>}
      {view.scopes.length > 0 && (
        <ul className="fact-line igp-depth-scopes" aria-label={`${title} by ${view.scopeLabel}`}>
          {view.scopes.map((sc) => (
            <li key={sc.scope}>
              <span className="mono">{sc.scope}</span>: <span className="mono">{sc.count}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function TimersPanel({ result }: { result: IgpResult<IgpHealthResponse> }) {
  const h = result.data;
  if (!h) return null;
  const view = timersView(h.timers, h.coverage?.timers ?? false, h.protocol);
  return (
    <Panel title="IGP timers">
      {!view.collected ? (
        <div className="empty igp-notwired" role="status">
          <span className="badge">Not collected</span> {view.note}
        </div>
      ) : (
        <>
          <table className="ds-table igp-timers">
            <thead>
              <tr>
                <th scope="col">{view.scopeHeading}</th>
                {view.kind === "adjacency" ? (
                  <>
                    <th scope="col">Interface</th>
                    <th scope="col">Level</th>
                    <th scope="col">Hold remaining</th>
                  </>
                ) : (
                  <>
                    <th scope="col">Hello</th>
                    <th scope="col">Dead</th>
                  </>
                )}
              </tr>
            </thead>
            <tbody>
              {view.rows.map((row) => (
                <tr key={`${row.device} ${row.scope}`}>
                  {view.kind === "interface" ? (
                    <td>
                      {/* The interface NAME; the ospfIfTable index it is keyed by
                          stays visible underneath for checking against the MIB. */}
                      <span className="mono">{row.ifname || row.scope || "—"}</span>
                      {row.ifname && row.scope && <div className="fact-line mono">index {row.scope}</div>}
                    </td>
                  ) : (
                    <td className="mono">{row.scope || "—"}</td>
                  )}
                  {view.kind === "adjacency" ? (
                    <>
                      <td className="mono">{row.ifname || "—"}</td>
                      <td className="mono">{row.level || "—"}</td>
                      <td className="mono">{timerCell(row.hold_seconds)}</td>
                    </>
                  ) : (
                    <>
                      <td className="mono">{timerCell(row.hello_seconds)}</td>
                      <td className="mono">{timerCell(row.dead_seconds)}</td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {view.caveat && <p className="mini-meta igp-timer-caveat">{view.caveat}</p>}
        </>
      )}
    </Panel>
  );
}

// ── health block ────────────────────────────────────────────────────────────

function HealthBlock({ result }: { result: IgpResult<IgpHealthResponse> }) {
  const h = result.data;
  const nowMs = h ? Date.parse(h.now) || Date.now() : Date.now();
  const up = uptimeView(h?.device_uptime_seconds, nowMs);
  return (
    <Panel title="Device IGP health">
      <StateBlock result={result}>
        {h && (
          <>
            <StatStrip>
              <Stat label="Neighbors" value={countOrNotCollected(h.neighbor_count)} />
              <Stat
                label="Adjacencies up"
                value={countOrNotCollected(h.adjacencies_up)}
                tone={isMeasured(h.adjacencies_up) && h.adjacencies_up > 0 ? "good" : ""}
              />
              <Stat
                label="Adjacencies down"
                value={countOrNotCollected(h.adjacencies_down)}
                tone={isMeasured(h.adjacencies_down) && h.adjacencies_down > 0 ? "bad" : ""}
              />
              {isMeasured(h.adjacencies_forming) && h.adjacencies_forming > 0 && (
                <Stat label="Forming" value={String(h.adjacencies_forming)} tone="warn" />
              )}
              <Stat label="Flaps in window" value={String(h.flaps)} tone={h.flaps > 0 ? "warn" : ""} />
              <Stat label="Stability" value={h.stability ? h.stability.score.toFixed(1) : "—"} />
            </StatStrip>
            <div className="igp-depth-row">
              <DepthCount title="LSDB / LSP count" view={lsdbView(h.lsdb, h.coverage?.lsdb ?? false)} />
              <DepthCount title="SPF runs" view={spfView(h.spf_runs, h.coverage?.spf_runs ?? false, h.window_seconds)} />
            </div>
            {h.stability?.basis && <p className="mini-meta">{h.stability.basis}</p>}
            <table className="ds-table">
              <tbody>
                <tr>
                  <th scope="row">Device</th>
                  <td className="mono">{h.device_name || h.device}</td>
                </tr>
                <tr>
                  <th scope="row">{h.protocol === "isis" ? "IS-IS area addresses" : "OSPF areas"}</th>
                  {/* Area membership now has its own collected series. It is a
                      different fact from `levels` below, which is derived from
                      the adjacency labels — where this router HAS a neighbour. */}
                  <td>{areasView(h.areas, h.coverage?.areas ?? false).value}</td>
                </tr>
                <tr>
                  <th scope="row">{h.protocol === "isis" ? "Levels with an adjacency" : "Adjacency levels"}</th>
                  <td>{h.levels && h.levels.length ? h.levels.join(", ") : "not collected"}</td>
                </tr>
                <tr>
                  <th scope="row">Uptime</th>
                  <td>
                    {up.text}
                    {up.rebootedAt !== null && <> — last reboot {fmtDateTime(up.rebootedAt)}</>}
                  </td>
                </tr>
                <tr>
                  <th scope="row">Adjacency changes</th>
                  <td className="mono">{h.adjacency_changes}</td>
                </tr>
                <tr>
                  <th scope="row">Last change</th>
                  <td>{h.last_change ? fmtDateTime(h.last_change) : "none in window"}</td>
                </tr>
              </tbody>
            </table>
            {(h.notes ?? []).length > 0 && (
              <ul className="mini-meta igp-notes">
                {h.notes.map((n) => <li key={n}>{n}</li>)}
              </ul>
            )}
          </>
        )}
      </StateBlock>
    </Panel>
  );
}

// ── the view ────────────────────────────────────────────────────────────────

export interface IgpAdjacenciesProps {
  proto: IgpProto;
  /** Initial ?since= token. Must be one the server accepts (1m..7d). */
  defaultWindow?: string;
  /** Open cases, indexed per NEIGHBOUR (protocolsModel.adjacencyCases). */
  cases?: AdjacencyCases;
}

const rcaHref = (corrId: string) => `#/investigate/rca?id=${encodeURIComponent(corrId)}`;

// ── one link's cells ────────────────────────────────────────────────────────
//
// A row is a LINK: the two ends of one adjacency, paired by the server where
// the caller's own inventory settles it, worst end first. Every cell names the
// router by name and keeps the raw id (address / system-id) underneath.

function RouterCell({ a, idx }: { a: IgpAdjacency; idx: DeviceIndex }) {
  const id = idx.idOf(a.device);
  const site = id ? idx.siteOf(id) : "";
  return (
    <td>
      {id ? idx.nameOf(id) : a.device}
      {a.ifname && <div className="fact-line mono">{a.ifname}</div>}
      {site && <div className="fact-line">{site}</div>}
    </td>
  );
}

function NeighbourCell({ a, idx }: { a: IgpAdjacency; idx: DeviceIndex }) {
  const peerId = a.peer_device ? idx.idOf(a.peer_device) : undefined;
  const name = peerId ? idx.nameOf(peerId) : neighbourName(a);
  const raw = name !== (a.peer || "") ? (a.peer || neighbourRawId(a)) : "";
  return (
    <td>
      <span className={a.peer_name || peerId ? "" : "mono"}>{name}</span>
      {a.peer_ifname && <div className="fact-line mono">{a.peer_ifname}</div>}
      {raw && <div className="fact-line mono" title="The neighbour id the router reports">{raw}</div>}
    </td>
  );
}

function VerdictCell({ link, proto, idx }: { link: LinkRow; proto: IgpProto; idx: DeviceIndex }) {
  const { a, b } = link;
  const hint = stateHint(a, proto) || (b ? stateHint(b, proto) : "");
  const flaps = a.flaps + (b?.flaps ?? 0);
  const nameOf = (raw: string) => {
    const id = idx.idOf(raw);
    return id ? idx.nameOf(id) : raw;
  };
  return (
    <td>
      <span className="igp-state" data-tone={adjTone(a) || (a.state_source === "live_series" ? "" : "warn")}>
        {a.state_source === "live_series" ? verdictLabel(a, proto) : attentionReason(a, proto)}
      </span>
      {a.state_source === "live_series" && flaps > 0 && (
        <div className="fact-line">{flaps === 1 ? "Flapped once" : `Flapped ${flaps}×`} in the window</div>
      )}
      {b && (
        <div className="fact-line">
          {nameOf(b.device)} sees:{" "}
          <span className="igp-state" data-tone={adjTone(b)}>
            {b.state_source === "live_series" ? verdictLabel(b, proto) : currentStateLabel(b)}
          </span>
        </div>
      )}
      {hint && <div className="fact-line igp-hint">{hint}</div>}
    </td>
  );
}

function SinceCell({ a, nowMs }: { a: IgpAdjacency; nowMs: number }) {
  const v = sinceView(a, nowMs);
  if (!v.text) return <td>—</td>;
  const live = a.state_source === "live_series";
  const lead = live && a.health === "gone"
    ? "last seen "
    : live && a.up === false
      ? (a.below_since_at_least ? "before " : "since ")
      : "last change ";
  return (
    <td>
      {v.text}
      {v.at && <div className="fact-line">{lead}{fmtDateTime(v.at)}</div>}
    </td>
  );
}

function UptimeCell({ link, nowMs, idx }: { link: LinkRow; nowMs: number; idx: DeviceIndex }) {
  const ends = [link.a, ...(link.b ? [link.b] : [])];
  return (
    <td>
      {ends.map((e, i) => {
        const u = uptimeView(e.device_uptime_seconds, nowMs);
        const id = idx.idOf(e.device);
        return (
          <div key={e.device + i} className={i === 0 ? "" : "fact-line"} data-recent-reboot={u.recent ? "yes" : "no"}>
            {link.b && <>{id ? idx.nameOf(id) : e.device}: </>}
            {u.text}
            {u.rebootedAt !== null && (
              <span className={u.recent ? "igp-reboot-recent" : "fact-line"}> · rebooted {fmtDateTime(u.rebootedAt)}</span>
            )}
          </div>
        );
      })}
    </td>
  );
}

function CaseCell({ link, idx, cases }: { link: LinkRow; idx: DeviceIndex; cases?: AdjacencyCases }) {
  const ref = caseFor(link.a, idx.idOf(link.a.device), cases) ?? (link.b ? caseFor(link.b, idx.idOf(link.b.device), cases) : undefined);
  return <td>{ref ? <a className="chip-link" href={rcaHref(ref.id)} title={ref.title}>{ref.handle}</a> : "—"}</td>;
}

export default function IgpAdjacencies({ proto, defaultWindow = "24h", cases }: IgpAdjacenciesProps) {
  const [win, setWin] = useState<string>(defaultWindow);
  const [device, setDevice] = useState<string>("");
  const [devices, setDevices] = useState<Device[]>([]);

  const [adj, setAdj] = useState<IgpResult<IgpAdjacenciesResponse>>(igpLoading);
  const [sum, setSum] = useState<IgpResult<IgpSummaryResponse>>(igpLoading);
  const [health, setHealth] = useState<IgpResult<IgpHealthResponse>>(igpLoading);

  // The device picker reads the caller's OWN inventory; a device that is not in
  // it cannot be selected, and the server 404s it anyway.
  useEffect(() => {
    let alive = true;
    api.devices()
      .then((d) => { if (alive) setDevices(Array.isArray(d) ? d : []); })
      .catch(() => { if (alive) setDevices([]); }); // the picker degrades to "all devices"
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    let alive = true;
    setAdj(igpLoading);
    setSum(igpLoading);
    Promise.resolve(api.igpAdjacencies(proto, { device: device || undefined, since: win }))
      .then((r) => { if (alive) setAdj(classifyAdjacencies(r)); })
      .catch((e) => { if (alive) setAdj(igpError(e)); });
    Promise.resolve(api.igpSummary(proto, { since: win }))
      .then((r) => { if (alive) setSum(classifySummary(r)); })
      .catch((e) => { if (alive) setSum(igpError(e)); });
    return () => { alive = false; };
  }, [proto, device, win]);

  useEffect(() => {
    if (!device) { setHealth(igpLoading); return; }
    let alive = true;
    setHealth(igpLoading);
    Promise.resolve(api.igpHealth(proto, device, { since: win }))
      .then((r) => { if (alive) setHealth(classifyHealth(r)); })
      .catch((e) => { if (alive) setHealth(igpError(e)); });
    return () => { alive = false; };
  }, [proto, device, win]);

  const payload = adj.data;
  const rows = useMemo(() => worstFirst(payload?.adjacencies ?? []), [payload]);
  const counts = useMemo(
    () => adjCounts(payload?.adjacencies, payload?.coverage?.live_series ?? false),
    [payload],
  );
  const idx = useMemo(() => deviceIndex(devices), [devices]);
  const links = useMemo(() => linkRows(rows), [rows]);
  const attention = useMemo(
    () => links.filter((l) => needsAttention(l.a) || (l.b ? needsAttention(l.b) : false)),
    [links],
  );
  const nowMs = payload ? Date.parse(payload.now) || Date.now() : Date.now();
  const nameOf = (raw: string) => {
    const id = idx.idOf(raw);
    return id ? idx.nameOf(id) : raw;
  };

  return (
    <div className="igp-view" data-proto={proto} data-state={adj.state}>
      <div className="igp-controls">
        <Segmented
          value={win}
          options={IGP_WINDOWS}
          onChange={setWin}
          ariaLabel={`${PROTO_LABEL[proto]} time window`}
        />
        <label className="igp-device-pick">
          <span className="fact-line">Device</span>
          <select value={device} onChange={(e) => setDevice(e.target.value)} aria-label="Device">
            <option value="">All devices</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>{d.name || d.id}</option>
            ))}
          </select>
        </label>
        <AskIris topic="igp.coverage" label={`${PROTO_LABEL[proto]} evidence`} />
      </div>

      <Panel title="Needs attention">
        <StateBlock result={adj}>
          {attention.length === 0 ? (
            <div className="empty" role="status" data-testid="igp-all-steady">
              {rows.length === 0
                ? `No ${PROTO_LABEL[proto]} adjacency reported in the last ${payload ? windowLabel(payload.window_seconds) : "window"}.`
                : `All ${rows.length} adjacencies steady in the last ${payload ? windowLabel(payload.window_seconds) : "window"}.`}
            </div>
          ) : (
            <div className="ds-table-wrap">
              <table className="ds-table igp-attention">
                <thead>
                  <tr>
                    <th scope="col">Router</th>
                    <th scope="col">{PEER_LABEL[proto]}</th>
                    <th scope="col">What</th>
                    <th scope="col">How long</th>
                    <th scope="col">Uptime</th>
                    <th scope="col">Case</th>
                  </tr>
                </thead>
                <tbody>
                  {attention.map((l) => (
                    <tr key={l.key} data-attention={adjTone(l.a) || "warn"}>
                      <RouterCell a={l.a} idx={idx} />
                      <NeighbourCell a={l.a} idx={idx} />
                      <VerdictCell link={l} proto={proto} idx={idx} />
                      <SinceCell a={l.a} nowMs={nowMs} />
                      <UptimeCell link={l} nowMs={nowMs} idx={idx} />
                      <CaseCell link={l} idx={idx} cases={cases} />
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </StateBlock>
      </Panel>

      <StatStrip>
        <Stat label="Adjacencies reported" value={String(counts.reported)} />
        <Stat
          label="Up now"
          value={countOrNotCollected(counts.up)}
          tone={isMeasured(counts.up) && counts.up > 0 ? "good" : ""}
        />
        <Stat
          label="Down now"
          value={countOrNotCollected(counts.down)}
          tone={isMeasured(counts.down) && counts.down > 0 ? "bad" : ""}
        />
        {isMeasured(counts.forming) && counts.forming > 0 && (
          <Stat label="Forming" value={String(counts.forming)} tone="warn" />
        )}
        <Stat label="Flaps in window" value={String(counts.flaps)} tone={counts.flaps > 0 ? "warn" : ""} />
      </StatStrip>

      <CoverageStrip coverage={payload?.coverage} notes={payload?.notes} />

      {/* The full table only once there is one: loading, error and "not
          collected" are already stated, once, by "Needs attention" above. */}
      {adj.state === "ready" && (
      <details className="igp-more">
        <summary>All adjacencies ({links.length})</summary>
      <Panel title={`${PROTO_LABEL[proto]} adjacencies`}>
        <StateBlock result={adj}>
          <div className="ds-table-wrap">
            <table className="ds-table igp-all">
              <thead>
                <tr>
                  <th scope="col">Router</th>
                  <th scope="col">{PEER_LABEL[proto]}</th>
                  {proto === "isis" && <th scope="col">Level</th>}
                  <th scope="col">
                    State <AskIris topic={proto === "isis" ? "isis.adjacency-states" : "ospf.neighbor-states"} label={`${PROTO_LABEL[proto]} states`} />
                  </th>
                  {/* OSPF-MIB has no per-neighbour timer column, so this
                      column exists only where a per-adjacency timer can be
                      collected at all. */}
                  {proto === "isis" && <th scope="col">Hold remaining</th>}
                  <th scope="col">Flaps</th>
                  <th scope="col">How long</th>
                  <th scope="col">Uptime</th>
                  <th scope="col">Timeline (oldest → newest)</th>
                </tr>
              </thead>
              <tbody>
                {links.map((l) => (
                  <tr key={l.key} data-tone={adjTone(l.a)} data-source={l.a.state_source}>
                    <RouterCell a={l.a} idx={idx} />
                    <NeighbourCell a={l.a} idx={idx} />
                    {proto === "isis" && <td>{l.a.level || "—"}</td>}
                    <td>
                      <span className="igp-state" data-tone={adjTone(l.a)}>
                        {l.a.state_source === "live_series" ? verdictLabel(l.a, proto) : currentStateLabel(l.a)}
                      </span>{" "}
                      <span className="mini-meta">({stateSourceLabel(l.a)})</span>
                      {l.b && (
                        <div className="fact-line">
                          {nameOf(l.b.device)} sees:{" "}
                          <span className="igp-state" data-tone={adjTone(l.b)}>
                            {l.b.state_source === "live_series" ? verdictLabel(l.b, proto) : currentStateLabel(l.b)}
                          </span>
                        </div>
                      )}
                    </td>
                    {proto === "isis" && <td className="mono">{holdLabel(l.a)}</td>}
                    <td className="mono">{l.a.flaps + (l.b?.flaps ?? 0)}</td>
                    <SinceCell a={l.a} nowMs={nowMs} />
                    <UptimeCell link={l} nowMs={nowMs} idx={idx} />
                    <td><Timeline ticks={timelineTicks(l.a)} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {payload?.truncated && (
            <p className="mini-meta">
              Showing the first {payload.limit} events — the window holds more.
            </p>
          )}
          {(payload?.notes ?? []).length > 0 && (
            <ul className="mini-meta igp-notes">
              {payload!.notes.map((n) => <li key={n}>{n}</li>)}
            </ul>
          )}
        </StateBlock>
      </Panel>
      </details>
      )}

      {device && <HealthBlock result={health} />}
      {device && <TimersPanel result={health} />}

      <details className="igp-more">
        <summary>By device</summary>
      <Panel title={`${PROTO_LABEL[proto]} by device`}>
        <StateBlock result={sum}>
          <div className="ds-table-wrap">
            <table className="ds-table">
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col">Adjacencies</th>
                  <th scope="col">Down</th>
                  <th scope="col">Forming</th>
                  <th scope="col">Flaps</th>
                  <th scope="col">Changes</th>
                  <th scope="col">LSDB</th>
                  <th scope="col">SPF / hour</th>
                  <th scope="col">{proto === "isis" ? "Area addresses" : "Areas"}</th>
                  <th scope="col">Last change</th>
                </tr>
              </thead>
              <tbody>
                {(sum.data?.devices ?? []).map((d) => (
                  <tr key={d.device}>
                    <td>{nameOf(d.device)}</td>
                    <td className="mono">{countOrNotCollected(d.adjacencies)}</td>
                    <td
                      className="mono"
                      data-tone={isMeasured(d.down_adjacencies) && d.down_adjacencies > 0 ? "bad" : ""}
                    >
                      {countOrNotCollected(d.down_adjacencies)}
                    </td>
                    <td className="mono" data-tone={isMeasured(d.forming_adjacencies) && d.forming_adjacencies > 0 ? "warn" : ""}>
                      {countOrNotCollected(d.forming_adjacencies)}
                    </td>
                    <td className="mono">{d.flaps}</td>
                    <td className="mono">{d.changes}</td>
                    {/* Per device, not per fleet: a router that reports no LSDB
                        series says "not collected" on its own row while its
                        neighbour shows a real count. */}
                    <td className="mono">{countOrNotCollected(d.lsp_count)}</td>
                    {/* A RATE over the window, never the lifetime counter: a
                        router up for a year has run SPF tens of thousands of
                        times, which says nothing about now. */}
                    <td className="mono">
                      {isMeasured(d.spf_per_hour) ? fmtRate(d.spf_per_hour) : isMeasured(d.spf_runs) ? "rate not read" : "not collected"}
                    </td>
                    <td className="mono">{areasCell(d.areas)}</td>
                    <td>{d.last_change ? fmtDateTime(d.last_change) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {sum.data?.truncated && (
            <p className="fact-line">
              This roll-up is partial — see the notes below for what it covers.
            </p>
          )}
          {(sum.data?.notes ?? []).length > 0 && (
            <ul className="mini-meta igp-notes">
              {sum.data!.notes.map((n) => <li key={n}>{n}</li>)}
            </ul>
          )}
        </StateBlock>
      </Panel>
      </details>
    </div>
  );
}
