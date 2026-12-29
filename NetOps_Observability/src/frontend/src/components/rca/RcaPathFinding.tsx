// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useState } from "react";
import { hopObservation, pathChain, type ChainMark, type PathFinding, type PathHop } from "./caseBrief";
import { NextCheck } from "./RcaBriefCard";
import { fmtDateTime } from "../../lib/time";
import "./RcaPathFinding.css";

// RcaPathFinding — the case's measured path (server: internal/rca
// measured_path.go). It draws what was measured and nothing else: silent hops
// are one dashed gap, red is only a device's own deny record, and with no trace
// there is no path to draw.

const reading = (v: number | undefined, unit: string) => (v === undefined ? "—" : `${Number.isInteger(v) ? v : v.toFixed(1)} ${unit}`);
type Filter = "all" | "replied" | "silent";

// Marks draws one chain. pick is absent on the other path: the table shows the first one.
function Marks({ chain, label, picked, pick }: { chain: ChainMark[]; label: string; picked?: string; pick?: (key: string) => void }) {
  return (
    <ol className="rpf-chain" aria-label={label}>
      {chain.map((m) => (
        <li key={m.key} className="rpf-step">
          {m.wire !== "none" && <span className={`rpf-wire ${m.wire}`} aria-hidden="true" />}
          <button type="button" className={`rpf-node ${m.tone}${picked === m.key ? " picked" : ""}`} aria-pressed={picked === m.key}
            disabled={!pick || m.ttls.length === 0} onClick={() => pick?.(picked === m.key ? "" : m.key)}>
            <span className="rpf-dot">{m.mark}</span>
            <span className="rpf-name">{m.name}</span>
            {m.sub && <span className="rpf-sub">{m.sub}</span>}
            {m.tone === "denied" && <span className="rpf-deny">Deny</span>}
          </button>
        </li>
      ))}
    </ol>
  );
}

export default function RcaPathFinding({ finding }: { finding: PathFinding }) {
  const [picked, setPicked] = useState<string>("");
  const [filter, setFilter] = useState<Filter>("all");
  const chain = pathChain(finding);
  const p = finding.path;
  const pickedTtls = chain.find((m) => m.key === picked)?.ttls ?? [];
  const other = p?.other ? pathChain({ ...finding, deniedBy: undefined, path: { ...p, ...p.other } }) : [];
  const silent = p ? p.hops.some((h) => !h.replied) : false;
  const shown = (h: PathHop) => filter === "all" || (filter === "replied") === h.replied;

  return (
    <div className={`rpf ${finding.state}`} data-testid="rca-path-finding" data-state={finding.state}>
      <div className="rpf-bar">
        <div>
          <h4 className="rpf-headline">{finding.headline}</h4>
          {p && (
            <div className="rpf-scope">
              {p.vantage} to {p.target ?? p.destination} · {p.flow ? `${p.flow} trace, ` : ""}measured {fmtDateTime(p.observedAt)}
              {p.relation !== "during" && <b> · {p.relation} the failure</b>}
            </div>
          )}
        </div>
        <span className="rpf-badge">{finding.badge}</span>
      </div>
          <p className="rpf-statement">{finding.statement}</p>
          {chain.length > 0 && <Marks chain={chain} label="Measured path" picked={picked} pick={setPicked} />}
          {p?.other && (
            <>
              <p className="rpf-other"><b>Other path of this check</b> · measured {fmtDateTime(p.other.observedAt)}</p>
              <Marks chain={other} label="Other path of this check" />
            </>
          )}
      <div className="rpf-body">
        <div className="rpf-main">
          {p && (
            <>
              <div className="rpf-tools">
                <h5>Hop details</h5>
                {silent && (
                  <div role="group" aria-label="Show hops" className="rpf-filter">
                    {([["all", "All"], ["replied", "Replied"], ["silent", "No reply"]] as [Filter, string][]).map(([k, label]) => (
                      <button key={k} type="button" aria-pressed={filter === k} onClick={() => setFilter(k)}>{label}</button>
                    ))}
                  </div>
                )}
              </div>
              <div className="rw-table-wrap">
                <table className="rpf-table">
                  <thead><tr><th>Hop</th><th>Device</th><th>Address</th><th>Lowest RTT</th><th>Lost replies</th><th>Observation</th></tr></thead>
                  <tbody>
                    {p.hops.filter(shown).map((h) => (
                      <tr key={h.ttl} className={`${h.role === "denied" ? "denied" : ""}${pickedTtls.includes(h.ttl) ? " picked" : ""}`}>
                        <td>{h.ttl}</td>
                        <td>{h.name ? <b>{h.name}</b> : h.replied ? "Not in the inventory" : "Unknown"}</td>
                        <td>{h.address ?? "—"}</td><td>{reading(h.rtt, "ms")}</td><td>{reading(h.loss, "%")}</td>
                        <td>{hopObservation(h)}</td>
                      </tr>
                    ))}
                    <tr><td>—</td><td><b>Target</b></td><td>{p.destination}</td><td>—</td><td>—</td><td>{p.reached ? "Reached" : "Not reached by this trace"}</td></tr>
                  </tbody>
                </table>
              </div>
              {silent && <p className="rpf-note">No reply is not proof of packet loss at that router.</p>}
            </>
          )}
          {finding.membership.length > 0 && (
            <div className="rw-table-wrap">
              <table className="rpf-table">
                <thead><tr><th>Device or transport</th><th>Relation</th><th>Peer</th></tr></thead>
                <tbody>{finding.membership.map((m, i) => <tr key={i}><td><b>{m.name}</b></td><td>{m.relation}</td><td>{m.peer ?? "—"}</td></tr>)}</tbody>
              </table>
            </div>
          )}
        </div>
        {finding.why.length > 0 && (
          <aside className="rpf-why">
            <h5>{finding.whyTitle}</h5>
            <dl>{finding.why.map((w, i) => <div key={i}><dt>{w.label}</dt><dd>{w.text}</dd></div>)}</dl>
          </aside>
        )}
      </div>
      {finding.next.check && <div className="rpf-next"><h5>Next check</h5><NextCheck next={finding.next} /></div>}
    </div>
  );
}
