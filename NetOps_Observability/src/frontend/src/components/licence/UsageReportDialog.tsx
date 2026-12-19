// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// UsageReportDialog — what was used over a period, for a renewal. Usage is read
// only when this opens. A meter nobody counted says why and is never a zero.

import { useEffect, useState } from "react";
import { api, type LicenceUsageView } from "../../services/api";
import { operatorError } from "../../lib/errors";
import {
  DEFAULT_USAGE_PERIOD, INSTALLATION_TENANT, USAGE_PERIODS,
  fmtMeter, measured, notMeasuredText, periodFor, snapshotAge, usageRows,
} from "../../pages/licence.model";
import Icon from "../Icon";
import { Modal, Skeleton } from "../ui";

const TENANT_METER = "monitored_devices_unique";

function TenantTable({ view }: { view: LicenceUsageView }) {
  const rows = view.tenants ?? [];
  if (view.scope !== "platform" || rows.length === 0) return null;
  return (
    <table className="lic-tbl">
      <thead><tr><th>Tenant</th><th>Monitored devices</th></tr></thead>
      <tbody>
        {rows.map((t) => {
          const meter = (t.meters ?? []).find((m) => m.meter === TENANT_METER);
          const value = measured(meter?.value, meter?.reason);
          return (
            <tr key={t.tenant_id || "installation"}>
              <th scope="row">
                {t.tenant_id === INSTALLATION_TENANT ? "Whole installation" : t.label}
                {t.tenant_id === INSTALLATION_TENANT && <span className="lic-quiet lic-block">Includes devices without a tenant</span>}
              </th>
              <td>{value.measured ? fmtMeter(value.value, "monitored_devices") : notMeasuredText(value.reason)}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export default function UsageReportDialog({ onClose }: { onClose: () => void }) {
  const [period, setPeriod] = useState<string>(DEFAULT_USAGE_PERIOD);
  const [view, setView] = useState<LicenceUsageView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    // A slow answer for a period the reader has left must not replace this one's.
    let live = true;
    setView(null);
    setError(null);
    api.licenceUsage(periodFor(period))
      .then((v) => { if (live) setView(v); })
      .catch((e: unknown) => { if (live) setError(operatorError(e, "The usage could not be read.")); });
    return () => { live = false; };
  }, [period]);

  const download = () => {
    setDownloading(true);
    setDownloadError(null);
    api.downloadLicenceUsageReport(periodFor(period))
      .catch((e: unknown) => setDownloadError(operatorError(e, "The report could not be made.")))
      .finally(() => setDownloading(false));
  };

  const rows = usageRows(view, "entitlement");
  return (
    <Modal title="Usage report" onClose={onClose}>
      <div className="lic-dlg">
        <label className="lic-field">
          <span>Period</span>
          <select className="lic-input" value={period} onChange={(e) => setPeriod(e.target.value)}>
            {USAGE_PERIODS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
        </label>
        {error && <div className="lic-failure" role="alert"><strong>{error}</strong></div>}
        {!view && !error && <div aria-busy="true"><Skeleton w="100%" h={120} /></div>}
        {view && (
          <>
            {view.store_error && (
              <div className="lic-failure" role="alert"><strong>Part of this period could not be read.</strong><span>{view.store_error}</span></div>
            )}
            {rows.length === 0
              ? <p className="lic-line">No usage recorded for this period.</p>
              : (
                <dl className="lic-dl">
                  {rows.map((r) => (
                    <div key={r.name}>
                      <dt>{r.label}</dt>
                      <dd>
                        {r.amount.measured ? r.text : notMeasuredText(r.amount.reason)}
                        {r.note && <span className="lic-quiet lic-block">{r.note}</span>}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            <TenantTable view={view} />
            <p className="lic-line lic-quiet">{snapshotAge(view) ?? "Nothing recorded yet. The first reading comes within an hour."}</p>
            {!view.key && view.key_note && <p className="lic-line">{view.key_note}</p>}
          </>
        )}
        {downloadError && <div className="lic-failure" role="alert"><strong>{downloadError}</strong></div>}
        <div className="lic-actions">
          <button type="button" className="btn" onClick={onClose}>Close</button>
          <button type="button" className="btn accent" disabled={downloading || !view?.key} onClick={download}>
            <Icon name="arrow-down" size={14} /> {downloading ? "Preparing…" : "Download signed report"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
