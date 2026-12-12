// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// PeersPanel — "Who carries your traffic" (BGP ops tracker #4): your
// carriers, and the routers' own BMP feed where one is exported.
//
// The routers' polled BGP sessions moved OUT of this card on 2026-12-09
// (Protocol Monitoring PR 2): they are the full-width session table at the top
// of the BGP tab (BgpSessions.tsx), which shows the FSM state by name, the
// reason, how long and the case. This card was half-width and cut off the
// Learned, Withdrawn and Last-change columns; what stays here is what only it
// has — the BMP feed (Adj-RIB-In: the transition reason and the route
// counters, pushed by the router itself) and who carries your prefixes.
//
// The heading is the NOC admin's question, not the protocol's name (owner,
// 2026-09-06). "BMP" and "Adj-RIB-In" still appear in the secondary line and
// the row tooltips.
//
// THE BMP STATES (peersState in the model), because the difference between
// them is the whole value of the block:
//   bmp_off        — FEATURE_BMP is off: the block is not drawn at all. The
//                    session table above already answers "are my sessions up";
//                    an absent optional feed is not a finding.
//   bmp_denied     — the receiver IS running; this caller may not read it.
//   bmp_unreadable — the receiver is enabled and did not answer. A BROKEN feed.
//   no_exporter    — the receiver is up but no router is exporting to it.
//   no_peers       — sessions exist but we have seen no peer state.
//   rows           — real rows.
//
// The middle two used to be the first one (tracker 295): a catch-all put "the
// BMP receiver is off (FEATURE_BMP)" on the screen for a 502. Off and broken
// are opposite instructions, so the status decides which, via `bmpProbeFrom`
// (404 = the route is not served = the flag is off; anything else = it is
// served and the read failed).

import { useCallback, useEffect, useState } from "react";
import { api, type BgpBmpSessionsResp, type BgpIncident } from "../../services/api";
import { operatorError } from "../../lib/errors";
import { Chip } from "../../components/noc";
import {
  bmpProbeFrom, peerRowsFromSessions, peersState, transitSet, type BmpProbe, type PeerRow,
} from "./bgpAlerts.model";
import { Section, ShowAll, SubBlock, useCap } from "./Section";
import AskIris from "../../components/AskIris";
import { deviceDisplayName, useDeviceNames } from "../../lib/deviceNames";

/** Rows shown before the operator asks for the rest (one-page view, 2026-09-03). */
const FIRST_PEERS = 12;
const FIRST_TRANSIT = 6;

function stateChip(r: PeerRow) {
  if (r.state === "up") return <Chip label="Up" tone="var(--ok)" title="The session is established." />;
  if (r.state === "down") return <Chip label="Down" tone="var(--crit)" title="The router reported this session down." />;
  return (
    <Chip
      label="Not reported"
      tone="var(--muted)"
      title="Nothing has told us the state of this session. That is a missing measurement, not a healthy neighbor."
    />
  );
}

export function PeersPanel({ incidents }: { incidents?: BgpIncident[] }) {
  // BMP rows carry the device id; an operator reads the hostname.
  const devNames = useDeviceNames();
  const [sessions, setSessions] = useState<BgpBmpSessionsResp | null>(null);
  const [bmp, setBmp] = useState<BmpProbe>("ok");
  const [bmpErr, setBmpErr] = useState("");
  const [busy, setBusy] = useState(true);
  const [at, setAt] = useState<number | null>(null);

  const load = useCallback(() => {
    let alive = true;
    setBusy(true); setBmpErr("");
    api.bgpBmpSessions()
      .then((d) => { if (alive) { setSessions(d); setBmp("ok"); setBmpErr(""); } })
      .catch((e: unknown) => {
        if (!alive) return;
        setSessions(null);
        const probe = bmpProbeFrom(e);
        setBmp(probe);
        // A flag that is off is not a failure and has no failure to report; the
        // other two do, and the operator needs the reason, not just the fact.
        setBmpErr(probe === "not_enabled" ? "" : operatorError(e, "The BMP receiver did not answer."));
      })
      .finally(() => { if (alive) { setBusy(false); setAt(Date.now()); } });
    return () => { alive = false; };
  }, []);
  useEffect(load, [load]);

  const rows = peerRowsFromSessions(sessions?.sessions);
  const state = peersState({ bmp, sessions: sessions?.sessions.length ?? 0, rows: rows.length });

  const withTransit = (incidents ?? []).filter((i) => transitSet(i).length > 0);
  const peerCap = useCap(rows, FIRST_PEERS);
  const transitCap = useCap(withTransit, FIRST_TRANSIT);

  return (
    <Section
      id="peers"
      title="Who carries your traffic"
      sub="Your upstream carriers, and the routers' BMP feed"
      updatedAt={at}
    >
      {/* The BMP feed — drawn only when a receiver is (meant to be) running.
          With FEATURE_BMP off the session table above is the whole answer. */}
      {!busy && state !== "bmp_off" && (
      <SubBlock title="Router feed (BMP)">

        {state === "bmp_denied" && (
          <p className="fact-line fact-bad" role="alert">
            <b>Neighbor state is being collected, but not for this account.</b>{" "}
            The BMP receiver is running and refused this read, so this list is
            empty for you — not for the network. Ask an administrator to include the
            BGP feed in your access.
          </p>
        )}
        {state === "bmp_unreadable" && (
          <p className="fact-line fact-bad" role="alert">
            <b>The BMP receiver is switched on and did not answer.</b>{" "}
            Neighbor state is missing because the feed is broken, not because the
            fleet is quiet. This one needs someone to look at it.
            {bmpErr && <> {bmpErr}</>}
          </p>
        )}
        {state === "no_exporter" && (
          <div className="empty">
            No router is sending its BMP feed yet. An empty feed, not a converged network.
          </div>
        )}
        {state === "no_peers" && (
          <div className="empty">
            {sessions?.sessions.length} router session(s) are open; none has reported a neighbour yet.
          </div>
        )}

        {rows.length > 0 && (
          <ul className="bgp-bmp-rows">
            {peerCap.rows.map((r) => (
              <li key={r.key} title="Reported by the router's own BMP export (Adj-RIB-In).">
                <div className="bgp-bmp-head">
                  {stateChip(r)}
                  <span>{r.device ? deviceDisplayName(r.device, devNames) : "—"}</span>
                  <span aria-hidden="true">→</span>
                  <span className="mono">{r.peer || "—"}</span>
                  {r.peerAs ? <span className="mono">AS{r.peerAs}</span> : null}
                </div>
                {r.state === "down" && r.reason && <div className="fact-line">Reason: {r.reason}</div>}
                <div className="fact-line">
                  {r.announced ?? "—"} learned · {r.withdrawn ?? "—"} withdrawn
                  {r.changedAt ? <> · changed {new Date(r.changedAt).toLocaleString()}</> : null}
                </div>
              </li>
            ))}
          </ul>
        )}
        <ShowAll cap={peerCap} noun="peers" />

        {sessions?.coverage?.notes?.length ? (
          <ul className="fact-line" style={{ marginBottom: 0, paddingLeft: 18 }}>
            {sessions.coverage.notes.map((n, i) => <li key={i}>{n}</li>)}
          </ul>
        ) : null}
      </SubBlock>
      )}

      <SubBlock title="Carriers on your watched prefixes">
        {withTransit.length === 0 ? (
          <div className="empty">
            No paths observed yet, so we cannot say who carries them. Nothing is assumed.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {transitCap.rows.map((inc) => (
              <div key={inc.prefix} style={{
                display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap",
                padding: "6px 8px", borderRadius: 6, border: "1px solid var(--border)",
              }}>
                <span className="mono" style={{ minWidth: 160 }}>{inc.prefix}</span>
                {inc.class === "route_leak" && (
                  <Chip label="Carrier changed" tone="var(--warn)" title={inc.summary} />
                )}
                {inc.class === "visibility_loss" && (
                  <Chip label="Flapping or withdrawn" tone="var(--warn)" title={inc.summary} />
                )}
                {transitSet(inc).slice(0, 10).map((t) => (
                  <span key={t.asn} className="mono" title={t.adjacent
                    ? "Your direct upstream — the hop next to the origin."
                    : "Seen further up the path."} style={{
                    padding: "2px 8px", borderRadius: 999, fontSize: 13,
                    border: "1px solid var(--border)",
                    background: t.adjacent ? "color-mix(in srgb, var(--accent) 14%, transparent)" : "var(--surface)",
                  }}>
                    AS{t.asn}
                  </span>
                ))}
              </div>
            ))}
            <ShowAll cap={transitCap} noun="prefixes" />
          </div>
        )}
        <p className="mini-meta">
          The highlighted AS is your direct upstream.
          <AskIris topic="bgp.transit-observed" label="Who carries your traffic" />
        </p>
      </SubBlock>
    </Section>
  );
}

export default PeersPanel;
