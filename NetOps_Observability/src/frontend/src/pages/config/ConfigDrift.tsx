// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// ConfigDrift — the fleet-wide "Config drift" list (Infrastructure section).
//
// One row per device: its SYNC verdict (is the running config the golden one —
// in sync / drifted / no baseline / unknown + reason, owner 2026-12-02), when
// it was checked, when it was last backed up, the golden baseline, and per row
// "Sync now" (a read-only comparison; nothing stored) and, while drifted, the
// golden-vs-running diff. Filter chips narrow by verdict; the list is
// cursor-paginated and rows are APPENDED, never re-ordered.
//
// Honesty: "Unknown" is a first-class state and carries its reason. An empty
// result says which filter emptied it. A device missing from this list has not
// been assessed; it is not thereby in sync.
//
// Tenant isolation (§3a) is enforced server-side: this page sends no tenant and
// offers no cross-tenant control.
//
// Feature flag: the endpoint family is dormant unless FEATURE_CONFIG_BACKUP is
// set on the backend. A 404/501 renders as the calm "not enabled" card.

import FeatureOffNotice from "../../components/FeatureOffNotice";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, type ConfigDriftPage, type ConfigDriftRow, type ConfigSyncDiff } from "../../services/api";
import { Group, Panel } from "../../components/board/panels";
import { fmtDateTime } from "../../lib/time";
import { ConfigDiffView } from "../../components/ConfigDiffView";
import {
  FEATURE_LABEL,
  FEATURE_OFF_HINT,
  SYNC_FILTERS,
  actionErrorMessage,
  ageShort,
  checkedLine,
  classifyError,
  shortSha,
  syncBadge,
} from "./configModel";
import { runSyncNow, syncDoneMessage } from "./syncNow";

import { PageHeader, StatusChip } from "../../components/kit";
import { DeviceLoginStatus } from "./BackupLogin";
const PAGE_SIZE = 100;

/** Deep link into the device inventory, which pre-filters on ?q=… */
export function deviceHref(row: ConfigDriftRow): string {
  return `#/infrastructure/devices?q=${encodeURIComponent(row.device_name || row.device_id)}`;
}

export default function ConfigDrift() {
  const [state, setState] = useState("");
  const [rows, setRows] = useState<ConfigDriftRow[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [total, setTotal] = useState(0);
  const [off, setOff] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  // Guards against an out-of-order response overwriting a newer one.
  const reqId = useRef(0);
  const [checking, setChecking] = useState<string | null>(null);
  const [note, setNote] = useState<{ bad: boolean; text: string } | null>(null);
  const [drift, setDrift] = useState<{ diff: ConfigSyncDiff; title: string } | null>(null);

  const load = useCallback(async (st: string, cur?: string) => {
    const my = ++reqId.current;
    setBusy(true);
    try {
      const page: ConfigDriftPage = await api.configDriftList({
        state: st || undefined,
        cursor: cur || undefined,
        limit: PAGE_SIZE,
      });
      if (my !== reqId.current) return;
      const items = Array.isArray(page.items) ? page.items : [];
      setRows((prev) => (cur ? [...prev, ...items] : items));
      setCursor(page.next_cursor ?? null);
      setTotal(Number(page.total) || 0);
      setOff(false);
      setErr(null);
    } catch (e) {
      if (my !== reqId.current) return;
      if (classifyError(e) === "off") {
        setOff(true);
        setErr(null);
      } else {
        setErr(String((e as Error).message ?? e));
      }
      if (!cur) {
        setRows([]);
        setCursor(null);
        setTotal(0);
      }
    } finally {
      if (my === reqId.current) {
        setBusy(false);
        setLoaded(true);
      }
    }
  }, []);

  useEffect(() => { void load(state); }, [state, load]);

  // One row's "Sync now", followed to its verdict; the row is refreshed by
  // reloading the current filter (the order never changes).
  const syncRow = async (r: ConfigDriftRow) => {
    setChecking(r.device_id);
    setNote(null);
    try {
      const out = await runSyncNow(r.device_id, { start: api.configSync, status: api.configStatus });
      const name = r.device_name || r.device_id;
      if (out.kind === "done") setNote({ bad: false, text: `${name}: ${syncDoneMessage(out.status)}` });
      else setNote({ bad: out.kind === "failed", text: `${name}: ${out.message}` });
      await load(state);
    } finally {
      setChecking(null);
    }
  };

  const showDrift = async (r: ConfigDriftRow) => {
    setNote(null);
    try {
      const d = await api.configSyncDiff(r.device_id);
      setDrift({ diff: d, title: `${r.device_name || r.device_id}: golden ${shortSha(d.from)} → running` });
    } catch (e) {
      setNote({ bad: true, text: actionErrorMessage(e) });
    }
  };

  const chosen = SYNC_FILTERS.find((f) => f.value === state);

  if (off) {
    return (
      <div className="dm-board">
        <Panel title="Config drift">
          <FeatureOffNotice feature={FEATURE_LABEL} purpose={FEATURE_OFF_HINT} />
        </Panel>
      </div>
    );
  }

  return (
    <div className="dm-board"><PageHeader icon="git-compare" title="Config Drift" />
      {/* The device login backups use — first, because nothing below fills
          without it. It is set on Administration → Discovery → Device Logins. */}
      <Group title="Device login">
        <DeviceLoginStatus />
      </Group>
      <Group title="Config drift" hue="#0EA5E9">
        <div className="cfg-toolbar" role="group" aria-label="Filter by sync state">
          {SYNC_FILTERS.map((f) => (
            <button
              key={f.value || "all"}
              type="button"
              className={`btn${state === f.value ? " accent" : ""}`}
              aria-pressed={state === f.value}
              onClick={() => setState(f.value)}
            >
              {f.label}
            </button>
          ))}
        </div>

        {err ? (
          <div className="empty cfg-bad" role="alert">{err}</div>
        ) : !loaded ? (
          <div className="empty" role="status">Loading configuration state…</div>
        ) : rows.length === 0 ? (
          <div className="empty">
            {state
              ? `No device is in the "${chosen?.label ?? state}" state. Clear the filter to see the whole fleet.`
              : "No device has a configuration record yet. An empty list means nothing was captured — not that the fleet is in sync."}
          </div>
        ) : (
          <>
            <div className="ds-table-wrap">
              <table className="ds-table" aria-label="Configuration drift by device">
                <thead>
                  <tr>
                    <th scope="col">Device</th>
                    <th scope="col">Sync</th>
                    <th scope="col">Checked</th>
                    <th scope="col">Last backup</th>
                    <th scope="col">Golden</th>
                    <th scope="col">Detail</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const badge = syncBadge(r);
                    const age = badge.state === "drifted" ? ageShort(r.drift_since) : "";
                    const kind = badge.state === "unknown" && r.last_error ? "warn" : badge.kind;
                    const name = r.device_name || r.device_id;
                    return (
                      <tr key={r.device_id}>
                        <th scope="row" style={{ textAlign: "left", fontWeight: 500 }}>
                          <a className="dtv-link" href={deviceHref(r)} title="Open the device Configuration panel">
                            {name}
                          </a>
                        </th>
                        <td><StatusChip kind={kind} label={age ? `${badge.label} · ${age}` : badge.label} title={badge.help} /></td>
                        <td title={r.last_checked_at ? fmtDateTime(r.last_checked_at) : ""}>{checkedLine(r)}</td>
                        <td title={r.last_sha || ""}>{r.last_capture_at ? fmtDateTime(r.last_capture_at) : "never"}</td>
                        <td className="mono" title={r.golden_sha || ""}>{r.golden_sha ? `★ ${shortSha(r.golden_sha)}` : "none"}</td>
                        <td>{r.last_error || ""}</td>
                        <td>
                          <div className="cfg-actions">
                            <button
                              type="button" className="btn" disabled={checking !== null || !!r.checking}
                              aria-label={`Check ${name} against golden now`}
                              onClick={() => { void syncRow(r); }}
                            >
                              {checking === r.device_id || r.checking ? "Checking…" : "Sync now"}
                            </button>
                            {r.diff_available && (
                              <button
                                type="button" className="btn" aria-label={`Show how ${name} differs from golden`}
                                onClick={() => { void showDrift(r); }}
                              >
                                View drift
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="cfg-toolbar">
              <button
                type="button" className="btn" disabled={!cursor || busy}
                onClick={() => { void load(state, cursor ?? undefined); }}
              >
                {cursor ? (busy ? "Loading…" : "Load more") : "All rows loaded"}
              </button>
              <span className="mini-meta" role="status">
                {rows.length.toLocaleString()} of {total.toLocaleString()} device
                {total === 1 ? "" : "s"} shown — more rows are added as you scroll; the order never changes.
              </span>
            </div>
          </>
        )}

        {note && <p className={`mini-meta cfg-note${note.bad ? " cfg-bad" : ""}`} role="status">{note.text}</p>}
        {drift && <div className="cfg-detail"><ConfigDiffView diff={drift.diff} title={drift.title} /></div>}
      </Group>
    </div>
  );
}
