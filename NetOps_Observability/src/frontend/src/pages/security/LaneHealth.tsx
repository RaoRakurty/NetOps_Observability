// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// LaneHealth — the security PRODUCER lane's own health, on Security Overview.
//
// WHY THIS EXISTS. Every number on this page is downstream of one process: the
// lane that assesses devices and publishes evidence onto the bus. Until now
// nothing in the console said whether that process was running, when it last
// ran, or whether what it produced was actually stored — the exact class of
// failure the 2026-09-02 outage was (every container read healthy while the
// engine consumed nothing for three hours). A page that renders numbers out of
// a lane it cannot see is reporting a measurement it has no evidence for.
//
// Security is self-contained (owner decision 2026-12-03): the lane's verdicts
// go to the findings store only, never to the correlation engine. "New or
// changed" below is the finding-episode transition count, not anything sent to
// correlation.
//
// WORD SWEEP (2026-09-06, tracker 270): the honesty rules below did not change,
// but the sentences that STATED them on screen now live in ai/skills/explain/
// (lane.*.md) behind the `(i)`. The screen keeps the fact and the action.
//
// HONESTY RULES, in the order they bite:
//   · 404 means the lane is NOT ENABLED on this deployment. It is not an idle
//     lane and not an empty result — the routes are not registered at all while
//     FEATURE_SECURITY_LANE is off, and the panel says exactly that.
//   · `findings_emitted: 0` is read next to `devices_assessed`. A run that
//     assessed nothing measured nothing; it is never rendered as "clear".
//   · `outcome: skipped` keeps the PREVIOUS run's numbers (the lane refuses to
//     blank a row it did not re-measure), so the row is labelled as carrying
//     the last real result rather than a fresh one.
//   · A queued scan whose result has not appeared is reported as still queued,
//     never as a completed scan with no findings.
//
// §3a: the status read is tenant-filtered server-side — a tenant administrator
// sees only its own row, the platform owner sees one row per tenant. The scan
// is refused (400) for a cross-tenant caller, because a scan writes
// tenant-attributed evidence and the attribution must be unambiguous.

import { useCallback, useEffect, useRef, useState } from "react";
import { api, SecLaneScanStatus, SecLaneStatus } from "../../services/api";
import { Panel } from "../../components/board/panels";
import { fmtDateTime } from "../../lib/time";
import { httpFailure, operatorError } from "../../lib/errors";
import AskIris from "../../components/AskIris";

/** How the lane read ended. `off` is a deployment fact, not a failure. */
type LoadState =
  | { kind: "loading" }
  | { kind: "off" }
  | { kind: "denied" }
  | { kind: "error"; message: string }
  | { kind: "ready"; status: SecLaneStatus };

/** What the operator's own "Scan now" is doing right now. */
type ScanState =
  | { kind: "idle" }
  | { kind: "queued"; seg: string; since: number }
  | { kind: "done"; row: SecLaneScanStatus }
  | { kind: "pending"; seg: string }
  | { kind: "refused"; message: string };

const OUTCOME_TONE: Record<string, string> = {
  ok: "chip-ok",
  partial: "chip-warn",
  error: "chip-crit",
  skipped: "",
};

/** The counters an operator reads to judge whether the verdicts were stored. */
const COUNTERS: { key: string; label: string; bad?: boolean }[] = [
  { key: "scan_runs_total", label: "Scan runs" },
  { key: "emitted_posture", label: "Hardening published" },
  { key: "emitted_exposure", label: "Exposure published" },
  { key: "ungroundable_total", label: "Refused: unidentifiable", bad: true },
  { key: "findings_truncated_total", label: "Over the cap", bad: true },
  { key: "emit_failures_total", label: "Publish failed", bad: true },
  { key: "dead_lettered_total", label: "Dead-lettered", bad: true },
  { key: "lost_total", label: "No durable copy", bad: true },
];

// ── the read boundary (2026-11-25) ──────────────────────────────────────────
// The panel used to trust the response shape: a body with no `tenants` array,
// or a missing number, threw while rendering and took the page down. Now the
// answer is checked once, here. Not an object, or no tenants list → the lane
// answered but its status could not be read (an honest error, never a page
// crash). A missing number stays missing (NaN → "not stated"), never zero.
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : NaN);
const optNum = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const str = (v: unknown): string => (typeof v === "string" ? v : "");

function readRow(raw: Record<string, unknown>): SecLaneScanStatus {
  return {
    tenant_id: str(raw.tenant_id),
    tenant_seg: str(raw.tenant_seg),
    last_scan_id: str(raw.last_scan_id),
    last_scan_at: str(raw.last_scan_at),
    outcome: str(raw.outcome),
    trigger: str(raw.trigger),
    duration_ms: num(raw.duration_ms),
    findings_emitted: num(raw.findings_emitted),
    transitions_emitted: optNum(raw.transitions_emitted),
    unchanged_suppressed: optNum(raw.unchanged_suppressed),
    findings_truncated: num(raw.findings_truncated),
    devices_assessed: num(raw.devices_assessed),
    errors: Array.isArray(raw.errors) ? raw.errors.filter((e): e is string => typeof e === "string") : undefined,
  };
}

/** The lane status as the panel can render it, or null when the answer has no
 *  readable shape. Exported for the malformed-payload tests. */
export function readLaneStatus(raw: unknown): SecLaneStatus | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (!Array.isArray(r.tenants)) return null;
  const metrics: Record<string, number> = {};
  if (r.metrics && typeof r.metrics === "object" && !Array.isArray(r.metrics)) {
    for (const [k, v] of Object.entries(r.metrics as Record<string, unknown>)) {
      if (typeof v === "number" && Number.isFinite(v)) metrics[k] = v;
    }
  }
  return {
    enabled: r.enabled === true,
    interval_seconds: num(r.interval_seconds),
    max_findings_per_tenant: num(r.max_findings_per_tenant),
    topic: str(r.topic),
    metrics,
    metrics_scope: r.metrics_scope === "tenant" || r.metrics_scope === "platform" ? r.metrics_scope : undefined,
    tenants: r.tenants
      .filter((t): t is Record<string, unknown> => !!t && typeof t === "object" && !Array.isArray(t))
      .map(readRow),
  };
}

/** A count, or "not stated" when the lane did not send one. */
function count(n: number): string {
  return Number.isFinite(n) ? n.toLocaleString() : "not stated";
}

function secs(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "not stated";
  if (n % 60 === 0) return `${n / 60} min`;
  return `${n} s`;
}

/** A run's finding changes (owner D2): new, changed or cleared findings versus
 *  unchanged ones. Both are stored. A lane older than D2 sends neither field,
 *  and that is shown as not stated — never as zero. */
function findingChanges(row: SecLaneScanStatus): string {
  if (row.transitions_emitted === undefined) return "not stated";
  const sent = row.transitions_emitted.toLocaleString();
  if (row.unchanged_suppressed === undefined) return sent;
  return `${sent} · ${row.unchanged_suppressed.toLocaleString()} unchanged`;
}

function TenantRow({ row }: { row: SecLaneScanStatus }) {
  const skipped = row.outcome === "skipped";
  return (
    <tr>
      <th scope="row" style={{ fontWeight: 500, textAlign: "left" }}>{row.tenant_seg || row.tenant_id}</th>
      <td>
        <span className={`chip ${OUTCOME_TONE[row.outcome] ?? ""}`}>{row.outcome || "not stated"}</span>
        {skipped && <AskIris topic="lane.skipped-run" label="a skipped run" />}
      </td>
      <td>{row.trigger || "not stated"}</td>
      <td>{row.last_scan_at ? fmtDateTime(row.last_scan_at) : "never"}</td>
      <td>{row.duration_ms > 0 ? `${row.duration_ms.toLocaleString()} ms` : "not measured"}</td>
      <td>{count(row.devices_assessed)}</td>
      <td>
        {count(row.findings_emitted)}
        {row.findings_truncated > 0 && <span className="sec-line"> · {row.findings_truncated.toLocaleString()} over the cap</span>}
      </td>
      <td>{findingChanges(row)}</td>
    </tr>
  );
}

export default function LaneHealth({ pollMs = 4000, maxPolls = 15 }: { pollMs?: number; maxPolls?: number }) {
  const [load, setLoad] = useState<LoadState>({ kind: "loading" });
  const [scan, setScan] = useState<ScanState>({ kind: "idle" });
  const [busy, setBusy] = useState(false);
  const polls = useRef(0);

  const read = useCallback(async (): Promise<SecLaneStatus | null> => {
    try {
      const st = readLaneStatus(await api.securityLaneStatus());
      if (!st) {
        setLoad({ kind: "error", message: "The security lane answered, but its status could not be read." });
        return null;
      }
      setLoad({ kind: "ready", status: st });
      return st;
    } catch (e) {
      const f = httpFailure(e);
      if (f?.status === 404) setLoad({ kind: "off" });
      else if (f?.status === 403) setLoad({ kind: "denied" });
      else setLoad({ kind: "error", message: operatorError(e, "The security lane status could not be read.") });
      return null;
    }
  }, []);

  useEffect(() => { void read(); }, [read]);

  // While a scan the operator started is in flight, re-read the lane until the
  // tenant's row carries a run that started after the request. Bounded: a scan
  // whose result never appears is reported as still queued, not as finished.
  useEffect(() => {
    if (scan.kind !== "queued") return;
    polls.current = 0;
    const id = setInterval(() => {
      polls.current += 1;
      void read().then((st) => {
        if (!st) return;
        const row = st.tenants.find((t) => t.tenant_seg === scan.seg);
        const at = row?.last_scan_at ? Date.parse(row.last_scan_at) : NaN;
        if (row && Number.isFinite(at) && at >= scan.since) {
          setScan({ kind: "done", row });
        } else if (polls.current >= maxPolls) {
          setScan({ kind: "pending", seg: scan.seg });
        }
      });
    }, pollMs);
    return () => clearInterval(id);
  }, [scan, read, pollMs, maxPolls]);

  const startScan = useCallback(async () => {
    setBusy(true);
    setScan({ kind: "idle" });
    // The clock the run is compared against is taken BEFORE the request, so a
    // run already recorded cannot be mistaken for the one just asked for.
    const since = Date.now() - 1000;
    try {
      const res = await api.securityScan();
      const row = await read();
      const seg = res.tenant_seg;
      const fresh = row?.tenants.find((t) => t.tenant_seg === seg);
      const at = fresh?.last_scan_at ? Date.parse(fresh.last_scan_at) : NaN;
      if (fresh && Number.isFinite(at) && at >= since) setScan({ kind: "done", row: fresh });
      else setScan({ kind: "queued", seg, since });
    } catch (e) {
      const f = httpFailure(e);
      if (f?.status === 429) {
        setScan({ kind: "refused", message: "A scan is already queued or running for this tenant." });
      } else if (f?.status === 400) {
        setScan({ kind: "refused", message: operatorError(e, "A scan writes tenant-attributed evidence — select a tenant before starting one.") });
      } else {
        setScan({ kind: "refused", message: operatorError(e, "The scan could not be started.") });
      }
    } finally {
      setBusy(false);
    }
  }, [read]);

  if (load.kind === "loading") {
    return <Panel title="Security lane"><div className="empty" role="status">Reading the lane status…</div></Panel>;
  }
  if (load.kind === "off") {
    return (
      <Panel title="Security lane">
        <div className="empty">
          The security lane is not enabled here. A platform administrator can turn on “Security findings” in Platform › Features.
          <AskIris topic="lane.not-enabled" label="the security lane" />
        </div>
      </Panel>
    );
  }
  if (load.kind === "denied") {
    return (
      <Panel title="Security lane">
        <div className="empty">Reading the lane status needs administration access.</div>
      </Panel>
    );
  }
  if (load.kind === "error") {
    return (
      <Panel title="Security lane">
        <div className="empty" role="alert" style={{ color: "var(--bad)" }}>
          {load.message} The lane's state is unknown, not idle.
        </div>
      </Panel>
    );
  }

  const st = load.status;
  const scanAction = (
    <button
      type="button"
      className="btn accent"
      onClick={() => void startScan()}
      disabled={busy || scan.kind === "queued"}
    >
      {busy ? "Starting…" : scan.kind === "queued" ? "Scan running…" : "Scan now"}
    </button>
  );

  return (
    <Panel title="Security lane" action={scanAction}>
      <p className="sec-line" style={{ marginTop: 0 }}>
        Every {secs(st.interval_seconds)} · <code>{st.topic}</code> ·{" "}
        {count(st.max_findings_per_tenant)} findings per run
        <AskIris topic="lane.security-lane" label="the security lane" />
      </p>

      {scan.kind === "refused" && (
        <p className="sec-line" role="alert" style={{ color: "var(--bad)" }}>{scan.message}</p>
      )}
      {scan.kind === "queued" && (
        <p className="sec-line" role="status">
          Scan queued for {scan.seg}. The row below updates when it finishes.
        </p>
      )}
      {scan.kind === "pending" && (
        <p className="sec-line" role="status">
          Scan accepted for {scan.seg}; no completed run recorded yet.
          <AskIris topic="lane.scan-pending" label="a pending scan" />
        </p>
      )}
      {scan.kind === "done" && (
        <p className="sec-line" role="status">
          Scan finished {scan.row.outcome === "ok" ? "cleanly" : `with outcome ${scan.row.outcome}`} —{" "}
          {count(scan.row.findings_emitted)} finding{scan.row.findings_emitted === 1 ? "" : "s"} published
          from {count(scan.row.devices_assessed)} device{scan.row.devices_assessed === 1 ? "" : "s"} assessed.
          {scan.row.transitions_emitted !== undefined && (
            <> {scan.row.transitions_emitted.toLocaleString()} new, changed or cleared
              {scan.row.unchanged_suppressed !== undefined && <>; {scan.row.unchanged_suppressed.toLocaleString()} unchanged</>}.</>
          )}
          {scan.row.devices_assessed === 0 && <AskIris topic="lane.assessed-nothing" label="a scan that assessed nothing" />}
        </p>
      )}

      {st.tenants.length === 0 ? (
        <div className="empty">
          The lane has recorded no run yet.
          <AskIris topic="lane.no-run-yet" label="a lane that has never run" />
        </div>
      ) : (
        <table className="ds-table" aria-label="Security lane, last run per tenant">
          <thead>
            <tr>
              <th scope="col">Tenant</th>
              <th scope="col">Outcome</th>
              <th scope="col">Started by</th>
              <th scope="col">Last run</th>
              <th scope="col">Duration</th>
              <th scope="col">Devices assessed</th>
              <th scope="col">Findings published</th>
              <th scope="col">New, changed or cleared</th>
            </tr>
          </thead>
          <tbody>
            {st.tenants.map((t) => <TenantRow key={t.tenant_id || t.tenant_seg} row={t} />)}
          </tbody>
        </table>
      )}

      {st.tenants.some((t) => (t.errors?.length ?? 0) > 0) && (
        <div style={{ marginTop: "var(--sp-2)" }}>
          {st.tenants.filter((t) => (t.errors?.length ?? 0) > 0).map((t) => (
            <div key={`err-${t.tenant_id || t.tenant_seg}`} className="sec-line">
              <b>{t.tenant_seg || t.tenant_id}</b> — reported unassessed, not clear
              <AskIris topic="lane.errors-unassessed" label="checks that reported unassessed" />
              <ul>{(t.errors ?? []).map((e, i) => <li key={i}>{e}</li>)}</ul>
            </div>
          ))}
        </div>
      )}

      <table className="ds-table" aria-label="Security lane counters" style={{ marginTop: "var(--sp-2)" }}>
        <thead>
          <tr><th scope="col">Counter</th><th scope="col">Total since start</th></tr>
        </thead>
        <tbody>
          {COUNTERS.map((c) => {
            // A counter the server did NOT send is not a zero. The platform
            // totals are absent from a tenant admin's block by design, and
            // printing 0 for "No durable copy" would assert that nothing was
            // ever lost — a claim this page cannot make.
            const v = st.metrics?.[c.key];
            return (
              <tr key={c.key}>
                <th scope="row" style={{ fontWeight: 500, textAlign: "left" }}>{c.label}</th>
                {v === undefined ? (
                  <td className="mini-meta" title="This counter is platform-wide; it is not shown for a single tenant.">not shown</td>
                ) : (
                  <td style={c.bad && v > 0 ? { color: "var(--bad)" } : undefined}>{v.toLocaleString()}</td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="mini-meta" style={{ marginBottom: 0 }}>
        {st.metrics_scope === "platform"
          ? "Totals since this process started, not the last run — across every tenant."
          : "Totals since this process started, not the last run — for your tenant only. Platform-wide counters are not shown here."}
        <AskIris topic="lane.counters" label="the lane counters" />
      </p>
    </Panel>
  );
}
