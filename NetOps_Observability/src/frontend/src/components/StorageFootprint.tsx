// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// StorageFootprint.tsx — bytes on disk, MEASURED from each store.
//
// Moved here from Data Protection on 2026-12-09 (owner decision D2): a
// footprint is a capacity question, not a recovery one, and it sits with the
// rest of the platform's own health on Stack Health. The data and its honesty
// rule are unchanged: each figure was read back from the store that owns the
// bytes, and a store nobody could weigh says why — never a zero.
//
// GATE: GET /api/system/storage/measured is platform-admin only, like the
// page that hosts it; a refusal renders as a sentence, not a crash.

import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type StorageMeasuredReport, type StorageReading } from "../services/api";
import Icon from "./Icon";
import AskIris from "./AskIris";
import { operatorError } from "../lib/errors";
import {
  compressionRatio,
  fmtAgo,
  fmtBytes,
  fmtRatio,
  measured,
  measuredTotalLabel,
  notMeasuredText,
  scopeLabel,
  storeLabel,
  unmeasuredBytesText,
} from "../pages/dataProtection.model";

/** Rows shown before the operator asks for the rest. */
const STORE_CAP = 12;

function ReadingSize({ r }: { r: StorageReading }) {
  const m = measured(r.bytes_on_disk, r.detail);
  if (!m.measured) return <span className="dp-unmeasured">{unmeasuredBytesText(r.detail)}</span>;
  return <span className="mono">{fmtBytes(m.value)}</span>;
}

/** Where the bytes are inside one store, with the MEASURED ratio where it exists. */
function ComponentBreakdown({ r }: { r: StorageReading }) {
  const comps = r.components ?? [];
  if (comps.length === 0) return null;
  return (
    <details className="dp-details">
      <summary>Where the bytes are · {comps.length} largest</summary>
      <ul className="dp-parts">
        {comps.map((c) => {
          const ratio = compressionRatio(c);
          return (
            <li key={c.name} className="dp-part">
              <span className="dp-part-n mono">{c.name}</span>
              <span className="mono">{fmtBytes(c.bytes_on_disk)}</span>
              {c.rows !== null && <span className="dp-fine">{c.rows} rows</span>}
              {ratio !== null && <span className="dp-fine">{fmtRatio(ratio)} (measured)</span>}
            </li>
          );
        })}
      </ul>
    </details>
  );
}

function StorageRow({ r, now }: { r: StorageReading; now: number }) {
  const taken = fmtAgo(r.sampled_at, now) ?? r.sampled_at;
  return (
    <>
      <tr>
        <th scope="row">{storeLabel(r.store)}</th>
        <td>{scopeLabel(r.scope)}</td>
        <td className="num"><ReadingSize r={r} /></td>
        <td><span className="mono">{taken}</span></td>
        <td>
          {r.source
            ? <span className="dp-audit">{r.source}</span>
            : <span className="dp-unmeasured">{notMeasuredText("nothing was read, so there is no query to name")}</span>}
        </td>
      </tr>
      {(r.components ?? []).length > 0 && (
        <tr className="dp-parts-row">
          <td colSpan={5}><ComponentBreakdown r={r} /></td>
        </tr>
      )}
    </>
  );
}

export default function StorageFootprint() {
  const [report, setReport] = useState<StorageMeasuredReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [all, setAll] = useState(false);

  const load = useCallback(() => {
    setNow(Date.now());
    api.storageMeasured()
      .then((r) => { setReport(r); setErr(null); })
      .catch((e: unknown) => setErr(operatorError(e, "The measured bytes on disk could not be read.")));
  }, []);
  useEffect(() => { load(); }, [load]);

  const readings = report?.readings ?? [];
  const sorted = useMemo(
    () => [...readings].sort((a, b) => (b.bytes_on_disk ?? -1) - (a.bytes_on_disk ?? -1)),
    [readings],
  );
  const rows = all ? sorted : sorted.slice(0, STORE_CAP);

  return (
    <div className="card sh-card" data-section="storage">
      <div className="pw-head">
        <span className="pw-head-icon"><Icon name="archive" size={18} /></span>
        <div>
          <h2>Storage<AskIris topic="backup.measured-bytes" label="Storage" /></h2>
          <p className="pw-sub">Bytes on disk, measured from each store — never estimated.</p>
        </div>
      </div>
      {err ? (
        <p className="sh-note err">
          <Icon name="alerts" size={14} /> {err}{" "}
          <button type="button" className="dp-more" onClick={load}>Read it again</button>
        </p>
      ) : !report ? (
        <p className="dp-loading">Reading the bytes on disk…</p>
      ) : (
        <div className="dp-storage">
          <div className="dp-facts">
            <div className="dp-fact">
              <span className="dp-fact-k">{measuredTotalLabel(report.unmeasured_stores)}</span>
              <span className="dp-fact-v">
                <span className="mono">{fmtBytes(report.total_measured_bytes)}</span>
                <span className="dp-fine"> · taken {fmtAgo(report.generated_at, now) ?? report.generated_at}</span>
              </span>
            </div>
            <div className="dp-fact">
              <span className="dp-fact-k">Not weighed</span>
              <span className="dp-fact-v">
                {report.unmeasured_stores.length === 0 ? (
                  <span className="dp-pill dp-good">Every store weighed</span>
                ) : (
                  <span className="dp-badges">
                    {report.unmeasured_stores.map((s) => <span key={s} className="dp-pill dp-warn">{storeLabel(s)}</span>)}
                  </span>
                )}
              </span>
            </div>
          </div>
          {readings.length === 0 ? (
            <p className="dp-fine">{report.measurement_note}</p>
          ) : (
            <details className="dp-details">
              <summary>Bytes by store · {readings.length}</summary>
              <p className="dp-fine">{report.measurement_note}</p>
              <div className="dp-tblwrap">
                <table className="dp-tbl" aria-label="Bytes on disk by store">
                  <thead>
                    <tr>
                      <th scope="col">Store</th>
                      <th scope="col">Scope</th>
                      <th scope="col" className="num">Bytes on disk</th>
                      <th scope="col">Taken</th>
                      <th scope="col">Read from</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => <StorageRow key={`${r.store}:${r.scope}`} r={r} now={now} />)}
                  </tbody>
                </table>
              </div>
              {sorted.length > STORE_CAP && (
                <button type="button" className="dp-more" onClick={() => setAll((v) => !v)}>
                  {all ? "Show fewer stores" : `Show all ${sorted.length} stores`}
                </button>
              )}
            </details>
          )}
        </div>
      )}
    </div>
  );
}
