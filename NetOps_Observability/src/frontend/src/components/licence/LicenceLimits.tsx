// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// LicenceLimits — how much room is left. Only limits the product enforces get a
// row; the others are one line and live in License details.

import AskIris from "../AskIris";
import {
  bandTone, capitalise, limitPhrase, notMeasuredText, raisedBy, sortedCeilings, usageBand, usageBar,
} from "../../pages/licence.model";
import type { LicenceCeiling, LicenceView } from "../../services/api";

/** The Devices page filters on this label (pages/Devices.tsx). */
export const OVER_LIMIT_DEVICES = "#/infrastructure/devices?q=Over%20license%20limit";

function Row({ row, view }: { row: LicenceCeiling; view: LicenceView }) {
  const bar = usageBar(row);
  const phrase = limitPhrase(row, view);
  const raised = raisedBy(row);
  const listed = row.name === "devices" && row.soft && row.over ? view.over_ceiling_devices ?? [] : [];
  return (
    <li className={`lic-limit lic-${bandTone(usageBand(row))}`}>
      <span className="lic-limit-name">{capitalise(row.label)}</span>
      {/* Decorative: the number beside it carries the value. */}
      {bar.kind === "measured" && (
        <span className="lic-bar" aria-hidden="true"><span className="lic-bar-fill" style={{ width: `${bar.percent}%` }} /></span>
      )}
      <span className="lic-limit-num">{bar.kind === "unmeasured" ? notMeasuredText(bar.reason) : bar.text}</span>
      {(phrase || raised) && (
        <span className="lic-limit-more">
          {phrase && <strong>{phrase.text}</strong>}
          {phrase?.devicesLink && <a href={OVER_LIMIT_DEVICES}>View devices</a>}
          {raised && <span>{raised}</span>}
        </span>
      )}
      {listed.length > 0 && (
        <details className="lic-limit-more">
          <summary>Show {listed.length} {listed.length === 1 ? "device" : "devices"}</summary>
          <ul className="lic-names">{listed.map((d) => <li key={d.device_id}>{d.name || d.device_id}</li>)}</ul>
        </details>
      )}
    </li>
  );
}

export default function LicenceLimits({ view, onDetails }: { view: LicenceView; onDetails: () => void }) {
  const rows = sortedCeilings(view.ceilings);
  const enforced = rows.filter((r) => r.enforced);
  const others = rows.length - enforced.length;
  return (
    <section className="lic-sec" aria-label="Limits">
      <h2>Limits<AskIris topic="licence.ceilings" label="Limits" /></h2>
      {rows.length === 0
        ? <p className="lic-line">The server listed no limits. Refresh to read them again.</p>
        : <ul className="lic-limits">{enforced.map((r) => <Row key={r.name} row={r} view={view} />)}</ul>}
      {view.scope === "tenant" && <p className="lic-line lic-quiet">Counts your tenant only. Limits are shared.</p>}
      {others > 0 && (
        <p className="lic-line lic-quiet">
          {others} more {others === 1 ? "limit is" : "limits are"} in the license but not enforced.{" "}
          <button type="button" className="lic-link" onClick={onDetails}>View</button>
        </p>
      )}
    </section>
  );
}
