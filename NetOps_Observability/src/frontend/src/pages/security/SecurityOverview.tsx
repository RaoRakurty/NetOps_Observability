// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useEffect, useMemo, useState } from "react";
import "./Security.css";
import {
  api, SecFacets, SecOverview, SecTrend, Seam,
} from "../../services/api";
import { fmtDate, fmtDateTime } from "../../lib/time";
import { operatorError } from "../../lib/errors";
import { SeamStrip } from "./parts";
import AskIris from "../../components/AskIris";
import LaneHealth from "./LaneHealth";
import SeamGroups from "./SeamGroups";
import { facetKeys, facetTotal, seamCards, trendPoints } from "./model";
import {
  AdvisoriesPanel, AttentionStrip, ConfigurationPanel, CoveragePanel, RecentNotifications, TopFixes,
} from "./OverviewPanels";
import { PageHeader } from "../../components/kit";

// Security Overview — the front page of the security chain (owner design,
// approved 2026-12-03), in the order an operator asks:
//   1. what needs attention now (open CRITICAL items, each a count + a link);
//   2. the advisory picture and 3. the configuration picture;
//   4. one ranked list of fixes; 5. the recent security notifications;
//   6. what Correlix could not check, and why;
// then the two panels that still add information the six do not: exposure by
// seam (with the seam-group roll-up) and the findings trend.
//
// Sections 1–6 come from ONE read, GET /api/security/overview, which composes
// the existing security read APIs server-side under the caller's own request,
// so every number is scoped exactly as its source is (§3a) and the username
// gate on acknowledgements is applied before anything reaches the browser.
//
// Removed in the redesign (each duplicated by a section above): the assessment
// coverage card (→ Configuration, "Assessed N of M"), findings by lane (→ Top
// fixes + Configuration) and standards coverage (→ Compliance, which scores it).
//
// Security is self-contained (owner decision 2026-12-03): nothing here is
// correlation evidence. Honesty rules: counts, never "% compliant" or "secure";
// a section that could not be read says why instead of showing a zero; an item
// whose producer does not exist yet says "Coming with …".

export default function SecurityOverview() {
  const [ov, setOv] = useState<SecOverview | null>(null);
  const [ovErr, setOvErr] = useState<string | null>(null);
  const [facets, setFacets] = useState<SecFacets | null>(null);
  const [trend, setTrend] = useState<SecTrend | null>(null);
  const [seams, setSeams] = useState<Seam[] | null>(null);
  const [loaded, setLoaded] = useState(false);
  // Confirming or rejecting a proposed seam grouping is infrastructure:write on
  // the server. The control is hidden rather than offered and then 403'd.
  const [canWriteSeams, setCanWriteSeams] = useState(false);

  useEffect(() => {
    let alive = true;
    const q = { current: true } as const;
    Promise.all([
      api.securityOverview().catch((e: Error) => {
        if (alive) setOvErr(operatorError(e, "The security overview could not be loaded."));
        return null;
      }),
      api.securityFindingFacets(q).catch(() => null),
      api.securityFindingTrend(q, "1d").catch(() => null),
      api.seams("active").catch(() => null),
    ]).then(([o, f, t, sm]) => {
      if (!alive) return;
      setOv(o);
      setFacets(f);
      setTrend(t);
      setSeams(sm);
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

  const seamStrip = useMemo(() => seamCards(facets, seams), [facets, seams]);
  const points = useMemo(() => trendPoints(trend), [trend]);

  if (!loaded) {
    return (
      <div className="sec dm-board">
        <PageHeader icon="shield" title="Security Overview" />
        <div className="empty" role="status">Loading…</div>
      </div>
    );
  }

  return (
    <div className="sec dm-board sec-overview">
      <PageHeader
        icon="shield"
        title="Security Overview"
        subtitle={ov ? <span className="sec-line">As of {fmtDateTime(ov.generated_at)}</span> : undefined}
      />
      {ovErr && <p className="sec-line sec-ov-err" role="alert">{ovErr}</p>}

      {ov && (
        <>
          <AttentionStrip items={ov.attention} />
          <div className="sec-ov-cols">
            <AdvisoriesPanel p={ov.advisories} />
            <ConfigurationPanel drift={ov.configuration.drift} hardening={ov.configuration.hardening} />
          </div>
          <TopFixes fixes={ov.fixes} />
          <RecentNotifications n={ov.notifications} />
          <CoveragePanel rows={ov.coverage}>
            {/* The producer behind the hardening numbers: is it running, when
                did it last run, and was what it produced stored. */}
            <LaneHealth />
          </CoveragePanel>
        </>
      )}

      <section className="sec-ov" aria-labelledby="sec-ov-seam-h">
        <div className="sec-ov-h">
          <h2 id="sec-ov-seam-h">Exposure by seam</h2>
          <AskIris topic="seam.exposure" label="exposure by seam" />
        </div>
        <SeamStrip cards={seamStrip} />
        <p className="sec-line" style={{ margin: 0 }}>
          {facetTotal(facets?.severity)} current findings across {facetKeys(facets?.seam)} scored seams · unassessed seams show <span className="sec-unassessed">—</span>
        </p>
        {/* The redundancy roll-up over the same seams: which of them carry the
            same traffic as a pair, and which pairings are still only proposed. */}
        <SeamGroups canWrite={canWriteSeams} />
      </section>

      <section className="sec-ov" aria-labelledby="sec-ov-trend-h">
        <div className="sec-ov-h">
          <h2 id="sec-ov-trend-h">Findings over time</h2>
        </div>
        {points.length === 0 ? (
          <div className="empty">
            No assessment history in range.
            <AskIris topic="sec.trend-no-history" label="the findings trend" />
          </div>
        ) : (
          <div className="sec-ov-tablewrap">
            <table className="ds-table sec-ov-table" aria-label="Findings by day">
              <thead>
                <tr><th scope="col">Day (UTC)</th><th scope="col">Fail</th><th scope="col">Warning</th><th scope="col">Pass</th><th scope="col">Total</th></tr>
              </thead>
              <tbody>
                {points.map((p) => (
                  <tr key={p.t}>
                    {/* Buckets are UTC days (the API's date_histogram has no time
                        zone), so the date is read in UTC: a local reading would
                        shift a midnight bucket onto the previous day. */}
                    <th scope="row" style={{ fontWeight: 500, textAlign: "left" }}>{fmtDate(p.t, { mode: "utc" })}</th>
                    <td>{p.fail.toLocaleString()}</td>
                    <td>{p.warn.toLocaleString()}</td>
                    <td>{p.pass.toLocaleString()}</td>
                    <td>{p.total.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
