// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useEffect, useMemo, useState } from "react";
import "./Security.css";
import {
  api, SecFacets, SecFinding, SecPosture, SecTrend, Seam,
} from "../../services/api";
import { Group, Panel } from "../../components/board/panels";
import { fmtDateTime } from "../../lib/time";
import { operatorError } from "../../lib/errors";
import {
  CoverageCard, EvidenceLane, FindingRow, SeamStrip,
} from "./parts";
import AskIris from "../../components/AskIris";
import LaneHealth from "./LaneHealth";
import SeamGroups from "./SeamGroups";
import {
  coverageOf, facetKeys, facetTotal,
  mapFacetRows, seamCards, topExposures, trendPoints,
} from "./model";

import { PageHeader } from "../../components/kit";
// Security Overview (P3-T8). In the order an operator asks: how much of the
// estate did we actually assess · is the assessing lane running · what is
// failing, by lane · where does the estate meet untrusted networks.
//
// Security is self-contained (owner decision 2026-12-03): no security verdict
// is correlation evidence, so this page shows no "exposure story" and no
// correlation object. The CTEM funnel was removed the same day: its "Validate"
// stage was a hard-coded 0 (nothing probes reachability) and "Mobilize" meant
// only that a seam owner was resolvable — numbers that claimed work nobody did.
//
// WORD SWEEP (2026-09-06, tracker 270). The page states the numbers and the
// verdicts; every sentence that explained WHAT a lane, a seam or a coverage gap
// IS moved verbatim into ai/skills/explain/ and is one click away on the `(i)`.
// The claims did not change — only where the words live.
//
// Honesty rules (enforced in model.ts, rendered here):
//  · Coverage leads. An unassessed asset is UNKNOWN — the page says so in words
//    and renders it in the neutral ramp, never green, never a bare 0.
//  · Every panel that has no data says WHY it has none instead of drawing a
//    reassuring empty chart.
// Tenant isolation (§3a): every call is scoped server-side by the bearer token.
// The page never asks for another tenant's data and never renders a total it
// was not given.

const LANES: { key: string; title: string; match: (c?: string) => boolean }[] = [
  { key: "posture", title: "Hardening & posture", match: (c) => (c ?? "").toLowerCase() === "posture" },
  { key: "exposure", title: "Seam exposure", match: (c) => (c ?? "").toLowerCase() === "exposure" },
];

export default function SecurityOverview() {
  const [posture, setPosture] = useState<SecPosture | null>(null);
  const [facets, setFacets] = useState<SecFacets | null>(null);
  const [findings, setFindings] = useState<SecFinding[]>([]);
  const [trend, setTrend] = useState<SecTrend | null>(null);
  const [seams, setSeams] = useState<Seam[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  // Confirming or rejecting a proposed seam grouping is infrastructure:write on
  // the server. The control is hidden rather than offered and then 403'd.
  const [canWriteSeams, setCanWriteSeams] = useState(false);

  useEffect(() => {
    let alive = true;
    // Everything is "current verdicts only" — the overview answers "what is
    // true now", never a history the operator did not ask for.
    const q = { current: true } as const;
    Promise.all([
      api.securityPosture().catch((e: Error) => { throw e; }),
      api.securityFindingFacets(q).catch(() => null),
      api.securityFindings({ ...q, limit: 100 }).catch(() => null),
      api.securityFindingTrend(q, "1d").catch(() => null),
      api.seams("active").catch(() => null),
    ]).then(([p, f, list, t, sm]) => {
      if (!alive) return;
      setPosture(p);
      setFacets(f);
      setFindings(list?.items ?? []);
      setTrend(t);
      setSeams(sm);
      setErr(null);
    }).catch((e: Error) => {
      if (alive) setErr(operatorError(e, "The security overview could not be loaded."));
    }).finally(() => {
      if (alive) setLoaded(true);
    });
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    let alive = true;
    api.permissions()
      .then((p) => { if (alive) setCanWriteSeams((p.permissions?.infrastructure ?? 0) >= 2); })
      .catch(() => { if (alive) setCanWriteSeams(false); });
    return () => { alive = false; };
  }, []);

  const coverage = useMemo(() => coverageOf(posture), [posture]);
  const seamStrip = useMemo(() => seamCards(facets, seams), [facets, seams]);
  const points = useMemo(() => trendPoints(trend), [trend]);
  const laneFindings = useMemo(
    () => LANES.map((l) => ({ ...l, rows: topExposures(findings.filter((f) => l.match(f.evidence_class)), 4) })),
    [findings],
  );
  const frameworks = useMemo(() => mapFacetRows(facets?.framework), [facets]);

  // One lane's server-side count.
  const laneCount = (key: string): number => facets?.evidence_class?.[key] ?? 0;

  if (err) {
    return (
      <div className="sec">
        <Panel title="Security Overview">
          <div className="empty" role="alert" style={{ color: "var(--bad)" }}>{err}</div>
        </Panel>
      </div>
    );
  }
  if (!loaded) {
    return <div className="sec"><Panel title="Security Overview"><div className="empty" role="status">Loading…</div></Panel></div>;
  }

  return (
    <div className="sec dm-board"><PageHeader icon="shield" title="Security Overview" />
      <Group title="Assessment coverage" hue="#e11d48">
        <div className="sec-band">
          <CoverageCard coverage={coverage} />
        </div>
        <p className="sec-line" style={{ margin: 0 }} role="status">
          {posture?.last_scan?.time
            ? <>Last assessment {fmtDateTime(posture.last_scan.time)} · scan {posture.last_scan.scan_id || "—"}</>
            : <>No assessment has run yet.<AskIris topic="sec.no-assessment" label="no assessment yet" /></>}
        </p>
        {/* The producer behind every number above: is it running, when did it
            last run, and was what it produced stored. Rendered here
            rather than in its own page because an operator judging coverage is
            already asking the question this panel answers. */}
        <LaneHealth />
      </Group>

      <Group title="Findings by lane" hue="#8b5cf6">
        <div className="sec-lanes">
          {laneFindings.map((l) => (
            <EvidenceLane
              key={l.key}
              title={l.title}
              count={`${laneCount(l.key).toLocaleString()} current`}
              tone={l.rows.length > 0 ? "bad" : ""}
              topic="sec.lane-no-producer"
              // The badge comes from the SERVER-SIDE facet and the rows are
              // filtered client-side out of the first page of findings, so a
              // lane with a real count can legitimately have no row here. The
              // card used to read "12 current" above "No verdicts yet.".
              empty={laneCount(l.key) > 0
                ? "None in the newest findings on this page — open the lane to see them."
                : "No verdicts yet."}
            >
              {l.rows.length > 0
                ? l.rows.map((f) => <FindingRow key={f.id} finding={f} />)
                : undefined}
            </EvidenceLane>
          ))}
          <EvidenceLane
            title="Standards coverage"
            count={`${frameworks.length} tagged`}
            topic="sec.standards-untagged"
            empty="No standards tags yet."
          >
            {frameworks.length > 0 ? (
              <div>
                {frameworks.slice(0, 6).map((f) => (
                  <div key={f.key} className="sec-row" style={{ cursor: "default" }}>
                    <span className="sec-stripe" aria-hidden="true" />
                    <span className="sec-main"><b>{f.label}</b></span>
                    <span className="fix">{f.count.toLocaleString()}</span>
                  </div>
                ))}
              </div>
            ) : undefined}
          </EvidenceLane>
        </div>
      </Group>

      <Group title="Exposure by seam" hue="#f59e0b">
        <SeamStrip cards={seamStrip} />
        <p className="sec-line" style={{ margin: 0 }}>
          Unassessed seams show <span className="sec-unassessed">—</span>
          <AskIris topic="seam.exposure" label="exposure by seam" />
        </p>
        {/* The redundancy roll-up over the same seams: which of them carry the
            same traffic as a pair, and which pairings are still only proposed. */}
        <SeamGroups canWrite={canWriteSeams} />
      </Group>

      <Group title="Verdict trend" hue="#14b8a6">
        <Panel title="Verdicts per day">
          {points.length === 0 ? (
            <div className="empty">
              No assessment history in range.
              <AskIris topic="sec.trend-no-history" label="the verdict trend" />
            </div>
          ) : (
            <table className="ds-table" aria-label="Verdict trend by day">
              <thead>
                <tr><th scope="col">Day</th><th scope="col">Fail</th><th scope="col">Warning</th><th scope="col">Pass</th><th scope="col">Total</th></tr>
              </thead>
              <tbody>
                {points.map((p) => (
                  <tr key={p.t}>
                    <th scope="row" style={{ fontWeight: 500, textAlign: "left" }}>{p.t}</th>
                    <td>{p.fail.toLocaleString()}</td>
                    <td>{p.warn.toLocaleString()}</td>
                    <td>{p.pass.toLocaleString()}</td>
                    <td>{p.total.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
        <p className="sec-line" style={{ margin: 0 }}>
          {facetTotal(facets?.severity)} current findings across {facetKeys(facets?.seam)} scored seams.
        </p>
      </Group>
    </div>
  );
}
