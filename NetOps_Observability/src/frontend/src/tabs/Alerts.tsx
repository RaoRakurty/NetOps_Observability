// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useCallback, useEffect, useMemo, useState } from "react";
import { fmtDateTime } from "../lib/time";
import { api, AlertEpisode } from "../services/api";
import { severityColor, severityRank, SEVERITY_TONES } from "../theme/severity";
import DataTable, { Column } from "../components/DataTable";
import { useWorkspace } from "../context/workspace";
import { NocHeader, NocKpis, NocKpi, LiveChip } from "../components/noc";
import { StatusChip, severityStatus } from "../components/kit";
import AskIris from "../components/AskIris";
import EvIcon from "../components/event/EvIcon";
import type { People } from "../components/event/RecordDetail";
import AlertPanel from "./AlertPanel";
import Logs from "./Logs";
import { operatorError } from "../lib/errors";
import { useDeviceNames } from "../lib/deviceNames";
import { useIsPhone } from "../lib/useIsPhone";
import {
  ALERT_TABS, type AlertsTab, type AlertFilters, type AlertView,
  isSuppressed, statusLabel, statusKind, toAlertView, alertTiles, filterAlerts, facetValues, activeAlertFilterCount,
} from "./alertsModel";

// Operations → Active Alerts, grouped by EPISODE: repeated firings of the same
// (resource, signal, state) collapse into one row with first/last/count, flap
// detection and triage (acknowledge / assign / mute / snooze / notes). Muting or
// snoozing pauses NOTIFICATIONS only — the episode stays visible with its paused
// state shown honestly.
//
// Laid out the way the Logs page was redone (owner, 2026-11-22): severity tiles
// that filter, tabs that map onto the episode API's own status filter, one
// search box with quick filters over the loaded rows, two-line rows with the
// device by NAME, and a side panel for one episode.

// Labeled, mode-aware time rendering (lib/time is the single time authority —
// never a bare toLocaleString, which shows an unlabeled ambiguous clock).
const fmt = (iso?: string) => (iso ? fmtDateTime(iso) : "—");

export default function Alerts() {
  const [items, setItems] = useState<AlertEpisode[]>([]);
  const [people, setPeople] = useState<People>({});
  const [total, setTotal] = useState(0);
  const [truncated, setTruncated] = useState(false);
  // null = the raw-alert read did not return a list: the firing count is unknown,
  // so the header chip leaves it out instead of printing "undefined" or a false 0.
  const [rawFiring, setRawFiring] = useState<number | null>(0);
  // Open alerts no longer observed whose recovery is not verified (held).
  const [rawUnverified, setRawUnverified] = useState(0);
  const [tab, setTab] = useState<AlertsTab>("active");
  const [filters, setFilters] = useState<AlertFilters>({});
  const [sel, setSel] = useState<string | null>(null);
  // loadErr — this page's OWN failure state. It cannot be delegated to the
  // top-level health indicator: that polls /healthz, which stays 200 while a
  // route-scoped 500 takes this feed down. Without it an alerts outage rendered
  // green zeros and "all monitored conditions are within threshold".
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const ws = useWorkspace();
  const names = useDeviceNames();
  const isPhone = useIsPhone();

  const load = useCallback(async () => {
    try {
      const [ep, raw] = await Promise.all([api.alertEpisodes(tab), api.alerts()]);
      setItems(ep.episodes ?? []);
      setPeople(ep.people ?? {});
      setTotal(ep.total ?? (ep.episodes ?? []).length);
      setTruncated(!!ep.truncated);
      setRawFiring(Array.isArray(raw) ? raw.filter((a) => a.state !== "unverified").length : null);
      setRawUnverified(Array.isArray(raw) ? raw.filter((a) => a.state === "unverified").length : 0);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(operatorError(e, "Alerts could not be loaded."));
    } finally {
      setLoaded(true);
    }
  }, [tab]);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      if (alive) await load();
    };
    tick();
    const id = setInterval(tick, 10000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [load]);

  // A triage response replaces the row in place (no full refetch needed).
  const onUpdated = useCallback((ep: AlertEpisode) => {
    setItems((prev) => prev.map((x) => (x.id === ep.id ? ep : x)));
  }, []);

  const views = useMemo(() => items.map((e) => toAlertView(e, names)), [items, names]);
  const shown = useMemo(() => filterAlerts(views, filters), [views, filters]);
  const tiles = useMemo(() => alertTiles(items, truncated, total), [items, truncated, total]);
  const deviceFacet = useMemo(() => facetValues(views, (v) => v.device), [views]);
  const monitorFacet = useMemo(() => facetValues(views, (v) => v.episode.signal), [views]);
  const set = (patch: Partial<AlertFilters>) => setFilters((f) => ({ ...f, ...patch }));

  const columns = useMemo<Column<AlertView>[]>(() => {
    const sevCell = (v: AlertView) => <StatusChip kind={severityStatus(v.episode.state)} label={v.episode.state} />;
    const statusCell = (v: AlertView) => {
      const e = v.episode;
      return (
        <span style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>
          <StatusChip kind={statusKind(e.status)} label={statusLabel(e.status)} />
          {e.flapping && <StatusChip kind="warning" label="Flapping" title={`Rapid state changes detected (${e.flip_count ?? 0} flips)`} />}
          {isSuppressed(e) && (
            <StatusChip
              kind="neutral"
              label={e.muted ? "Notifications paused" : `Snoozed until ${fmt(e.snoozed_until)}`}
              title="Notifications are paused for this episode. It stays visible here."
            />
          )}
          {e.acknowledged_by && <StatusChip kind="ok" label={`Ack · ${e.acknowledged_by}`} />}
          {/* An assignee is a fact, not a state: neutral. */}
          {e.assigned_to && <StatusChip kind="neutral" label={`→ ${e.assigned_to}`} title={`Assigned to ${e.assigned_to}`} />}
        </span>
      );
    };
    const countCell = (v: AlertView) => (
      <span className="badge" title={`${v.episode.count} firing${v.episode.count === 1 ? "" : "s"} folded into this episode`}>
        ×{v.episode.count}
      </span>
    );
    const alertCell = (v: AlertView) => (
      <div className="lv-two">
        <span className="al-title" title={v.title}>{v.title}</span>
        <span className="lv-line lv-detail-line al-detail" title={v.detail}>{v.detail}</span>
      </div>
    );
    if (isPhone) {
      return [{
        key: "alert", header: "Alert", sortable: true, sortValue: (v) => Date.parse(v.episode.last_seen) || 0,
        render: (v) => (
          <div className="lv-phone-cell">
            <div className="lv-phone-top">{sevCell(v)} {countCell(v)} <span className="al-when">{fmt(v.episode.last_seen)}</span></div>
            {alertCell(v)}
            {statusCell(v)}
          </div>
        ),
      }];
    }
    return [
      { key: "state", header: "Severity", width: 104, sortable: true,
        text: (v) => v.episode.state, sortValue: (v) => severityRank(v.episode.state), render: sevCell },
      { key: "alert", header: "Alert", sortable: true, text: (v) => `${v.title} ${v.detail}`, render: alertCell },
      { key: "device", header: "Device", width: 170, sortable: true, text: (v) => v.device,
        render: (v) => (
          <span className="al-device">{v.device}</span>
        ) },
      { key: "count", header: "Count", width: 84, sortable: true,
        text: (v) => String(v.episode.count), sortValue: (v) => v.episode.count, render: countCell },
      { key: "status", header: "Status", width: 230, sortable: true, text: (v) => v.episode.status, render: statusCell },
      { key: "last", header: "Since", width: 172, sortable: true,
        sortValue: (v) => Date.parse(v.episode.last_seen) || 0,
        render: (v) => (
          <div className="lv-two al-since">
            <span title="First seen">{fmt(v.episode.first_seen)}</span>
            <span className="al-last" title="Last seen">{fmt(v.episode.last_seen)}</span>
          </div>
        ) },
    ];
  }, [isPhone]);

  const selected = sel ? items.find((e) => e.id === sel) : undefined;
  const selectedView = selected ? toAlertView(selected, names) : undefined;

  const active = items.filter((e) => e.status === "active");
  const eCrit = active.filter((e) => e.state === "critical" || e.state === "error").length;
  const eFlap = items.filter((e) => e.flapping && e.status !== "closed").length;
  const ePaused = items.filter((e) => isSuppressed(e) && e.status !== "closed").length;
  const tabMeta = ALERT_TABS.find((t) => t.id === tab) ?? ALERT_TABS[0];
  const nFilters = activeAlertFilterCount(filters);

  return (
    <div className="dm-board cc-board">
      <NocHeader
        title="Active Alerts"
        topic="page.active-alerts"
        icon="bell"
        count={loadErr ? undefined : active.length}
        chips={
          <>
            {loadErr ? (
              <StatusChip
                kind="critical"
                label="Feed unavailable"
                title="The alert episode API did not answer — the counts below are unknown, not zero."
              />
            ) : (
              <StatusChip
                kind={active.length ? "warning" : "ok"}
                label={
                  rawFiring === null
                    ? `Episodes ${active.length}`
                    : `Firing ${rawFiring}${rawUnverified > 0 ? ` · Not verified ${rawUnverified}` : ""} · Episodes ${active.length}`
                }
                title="Currently-firing alerts, folded into episodes. Not verified: alerts no longer observed whose recovery is not verified; they stay open and send nothing."
              />
            )}
            {!loadErr && <LiveChip detail="rule evaluation" />}
          </>
        }
      >
        {/* On a failed read every KPI is UNKNOWN — a green zero would be a claim
            about the network that the API never made. The em dash says so; what
            "unknown" means for each tile is one click away on its (i). */}
        <NocKpis cols={4}>
          <NocKpi n={loadErr ? "—" : active.length} label="Active episodes" topic="alerts.active-episodes" tone={loadErr ? "var(--fg-subtle)" : active.length ? "var(--warn)" : "var(--ok)"} />
          <NocKpi n={loadErr ? "—" : eCrit} label="Critical" topic="alerts.critical" tone={loadErr ? "var(--fg-subtle)" : eCrit ? "var(--crit)" : undefined} />
          <NocKpi n={loadErr ? "—" : eFlap} label="Flapping" topic="alerts.flapping" tone={loadErr ? "var(--fg-subtle)" : eFlap ? "var(--warn)" : undefined} />
          <NocKpi n={loadErr ? "—" : ePaused} label="Notifications paused" topic="alerts.notifications-paused" tone={loadErr ? "var(--fg-subtle)" : ePaused ? "var(--fg-subtle)" : undefined} />
        </NocKpis>
      </NocHeader>
      <div className="cc-panel">
        <div className="lv-subtabs" role="group" aria-label="Episode status">
          {ALERT_TABS.map((t) => (
            <button key={t.id} type="button" className="lv-subtab" aria-pressed={tab === t.id}
              onClick={() => { setTab(t.id); setSel(null); }}>
              {t.label}
              {tab === t.id && loaded && !loadErr && (
                <span className="lv-subtab-n" aria-hidden="true"> ({truncated ? `${items.length} of ${total}` : items.length})</span>
              )}
            </button>
          ))}
        </div>
        <div style={{ padding: "11px 13px" }}>
          {/* Severity tiles over the loaded episodes: a tile filters the list, and
              the note says whether the counts are every episode or only the loaded ones. */}
          {!loadErr && items.length > 0 && (
            <div className="lv-tiles-wrap" data-testid="alerts-severity-tiles">
              <div className="lv-tiles" role="group" aria-label="Severity of the loaded episodes">
                {tiles.tiles.map((t) => {
                  const on = filters.severity === t.id;
                  return (
                    <button key={t.id} type="button" className={`lv-tile lv-tile-${t.id}`} aria-pressed={on}
                      aria-label={`${t.label}: ${t.count}. ${on ? "Showing only these; press to show all" : "Press to show only these"}`}
                      onClick={() => set({ severity: on ? undefined : t.id })}>
                      <span className="lv-tile-ico" aria-hidden="true"><EvIcon name={SEVERITY_TONES[t.id].icon} size={20} /></span>
                      <span className="lv-tile-txt">
                        <span className="lv-tile-n">{t.count.toLocaleString()}</span>
                        <span className="lv-tile-k">{t.label}</span>
                      </span>
                    </button>
                  );
                })}
              </div>
              <p className="lv-tiles-note">{tiles.note}</p>
            </div>
          )}
          {!loadErr && items.length > 0 && (
            <div className="lv-filters" data-testid="alerts-filters">
              <input className="form-input al-search" type="search" placeholder="Search alerts, devices, people"
                aria-label="Search alerts" value={filters.q ?? ""} onChange={(e) => set({ q: e.target.value })} />
              <select aria-label="Device" value={filters.device ?? ""} onChange={(e) => set({ device: e.target.value || undefined })}>
                <option value="">All devices</option>
                {deviceFacet.map((o) => <option key={o.value} value={o.value}>{o.value} ({o.count})</option>)}
              </select>
              <select aria-label="Monitor" value={filters.monitor ?? ""} onChange={(e) => set({ monitor: e.target.value || undefined })}>
                <option value="">All monitors</option>
                {monitorFacet.map((o) => <option key={o.value} value={o.value}>{o.value} ({o.count})</option>)}
              </select>
              <label className="al-check"><input type="checkbox" checked={!!filters.flapping} onChange={(e) => set({ flapping: e.target.checked || undefined })} /> Flapping</label>
              <label className="al-check"><input type="checkbox" checked={!!filters.paused} onChange={(e) => set({ paused: e.target.checked || undefined })} /> Paused</label>
              <label className="al-check"><input type="checkbox" checked={!!filters.unassigned} onChange={(e) => set({ unassigned: e.target.checked || undefined })} /> Unassigned</label>
              <span className="al-scope">In these {items.length.toLocaleString()} loaded episodes</span>
              {nFilters > 0 && <button type="button" className="btn-ghost" onClick={() => setFilters({})}>Clear filters</button>}
            </div>
          )}
          {loadErr && (
            <div className="empty" role="alert" style={{ color: "var(--bad)" }}>
              <strong>Alert episodes could not be loaded.</strong>
              <div style={{ marginTop: 4 }}>{loadErr}</div>
              <div style={{ marginTop: 4, color: "var(--muted)" }}>
                Unknown, not all-clear.{items.length > 0 ? " Rows below may be stale." : ""}
                <AskIris topic="alerts.feed-unavailable" label="an unavailable alert feed" />
              </div>
            </div>
          )}
          {/* "within threshold" is a claim only a SUCCESSFUL read can support. */}
          {items.length === 0 ? (
            loadErr || !loaded ? null : (
              <div className="empty">
                {tabMeta.empty}
                <AskIris topic="alerts.nothing-firing" label="an empty alert list" />
              </div>
            )
          ) : shown.length === 0 ? (
            <div className="empty">No episode matches these filters. <button type="button" className="btn-ghost" onClick={() => setFilters({})}>Clear filters</button></div>
          ) : (
            <DataTable<AlertView>
              rows={shown}
              columns={columns}
              rowKey={(v) => v.id}
              rowHeight={isPhone ? 96 : 48}
              height="58vh"
              ariaLabel="Alert episodes"
              onRowClick={(v) => setSel(v.id)}
              rowAccent={(v) => severityColor(v.episode.state)}
              rowClassName={(v) => (sel === v.id ? "dtv-selected" : "")}
              initialSort={{ key: "last", dir: "desc" }}
            />
          )}
          {truncated && !loadErr && (
            <p className="lv-tiles-note" data-testid="alerts-truncated">Showing {items.length.toLocaleString()} of {total.toLocaleString()} episodes — the newest first.</p>
          )}
        </div>
      </div>
      {selected && selectedView && (
        <AlertPanel
          key={selected.id}
          episode={selected}
          people={people}
          deviceName={selectedView.device}
          title={selectedView.title}
          onUpdated={onUpdated}
          onClose={() => setSel(null)}
          onViewLogs={
            selected.resource && ws.enabled
              ? () => ws.openDrawer(<Logs initialQuery={`host:"${selected.resource}"`} initialSignal="syslog" rangeMinutes={60} />, { title: `Logs · ${selectedView.device}` })
              : undefined
          }
        />
      )}
    </div>
  );
}
