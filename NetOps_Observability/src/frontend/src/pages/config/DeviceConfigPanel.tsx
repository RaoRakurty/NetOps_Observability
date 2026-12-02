// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceConfigPanel — the "Configuration" tab of the device detail page.
//
// What it gives an operator, in one place: the SYNC verdict (is the running
// config the golden one — in sync / drifted / no baseline / unknown + reason,
// owner 2026-12-02), when it was checked and how, a one-click "Sync now" (a
// read-only comparison; nothing stored) and, while drifted, the golden-vs-
// running diff; then the backup side: when the last capture landed, which
// version is the golden baseline, a one-click backup, the version history, and
// — per row — the captured text, a unified diff against the previous version or
// against golden, and promotion to golden.
//
// AUTO BASELINE (owner decision 2026-12-01). A device with no golden gets its
// first successful backup as the baseline automatically; that version carries a
// neutral "Auto baseline" chip and a one-line hint, and "Set golden" stays on
// every version (the auto baseline included, to adopt it) — the operator's
// choice always replaces an automatic one.
//
// SECURITY (§3 zero trust / §15 LLM02-adjacent). Configuration text is written
// by the DEVICE. It is redacted server-side, but this component still treats it
// as hostile input: every byte of config text and every diff line is rendered
// as an escaped React text node inside <pre>. There is no innerHTML, no
// dangerouslySetInnerHTML and no markup parsing anywhere on this path.
//
// FEATURE FLAG. The backend family is dormant unless FEATURE_CONFIG_BACKUP is
// set. A 404/501 is therefore a PRODUCT state — "not enabled on this
// deployment" — rendered as a calm card, never as an error toast.
//
// PERMISSIONS. Reads need infrastructure:read. Backup and golden need
// infrastructure:write; the client gate is a courtesy only — a server 403 is
// caught and shown inline, because the client is never the authority.

import FeatureOffNotice from "../../components/FeatureOffNotice";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  type ConfigDiffResult,
  type ConfigStatus,
  type ConfigText,
  type ConfigVersion,
  type Device,
} from "../../services/api";
import { useWorkspace } from "../../context/workspace";
import { ConfigDiffView } from "../../components/ConfigDiffView";
import { StatusChip } from "../../components/kit";
import { fmtDateTime } from "../../lib/time";
import { runBackupNow } from "./backupNow";
import { runSyncNow, syncDoneMessage } from "./syncNow";
import {
  AUTO_BASELINE_HINT,
  AUTO_BASELINE_LABEL,
  BACKUP_LOGIN_HREF,
  DRIFT_LABEL,
  DRIFT_HELP,
  FEATURE_LABEL,
  FEATURE_OFF_HINT,
  NO_GOLDEN_YET,
  NO_PERMISSION_MESSAGE,
  actionErrorMessage,
  ageShort,
  checkedLine,
  classifyError,
  driftOf,
  driftTone,
  fmtBytes,
  fmtChurn,
  isAutoBaseline,
  shortSha,
  syncBadge,
} from "./configModel";

type Notice = { tone: "good" | "bad"; text: string; loginLink?: boolean };
type DiffView = { diff: ConfigDiffResult; title: string };

// ── read-only, escaped text blocks ──────────────────────────────────────────

/** One captured configuration, rendered as escaped text with a copy button. */
export function ConfigTextView({ doc }: { doc: ConfigText }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    try {
      void navigator.clipboard?.writeText(doc.text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* clipboard unavailable — the text is selectable regardless */
    }
  };
  return (
    <div className="ccw-code">
      <div className="ccw-code-h">
        <span className="mono" title={doc.sha}>
          {shortSha(doc.sha)} · {fmtDateTime(doc.captured_at)} · {fmtBytes(doc.size_bytes)}
          {doc.golden ? (isAutoBaseline(doc) ? " · golden (auto)" : " · golden") : ""}
        </span>
        <button type="button" className="btn" onClick={copy} aria-label={`Copy configuration ${shortSha(doc.sha)}`}>
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      {/* Untrusted device text — escaped React text node, never an HTML sink. */}
      <pre className="ccw-pre" aria-label={`Configuration ${shortSha(doc.sha)}`}><code>{doc.text}</code></pre>
    </div>
  );
}

// The unified diff view lives in components/ so the Iris answer surface reuses
// it (tracker 337 N-E3); re-exported here so existing imports keep working.
export { ConfigDiffView };

// ── the panel ───────────────────────────────────────────────────────────────

export default function DeviceConfigPanel({ device }: { device: Device }) {
  const ws = useWorkspace();
  const [status, setStatus] = useState<ConfigStatus | null>(null);
  const [versions, setVersions] = useState<ConfigVersion[]>([]);
  const [goldenSha, setGoldenSha] = useState<string | null>(null);
  const [goldenAuto, setGoldenAuto] = useState(false);
  const [off, setOff] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [canWrite, setCanWrite] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [text, setText] = useState<ConfigText | null>(null);
  const [diff, setDiff] = useState<DiffView | null>(null);
  const [confirmSha, setConfirmSha] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const alive = useRef(true);

  const load = useCallback(async () => {
    try {
      const [st, page] = await Promise.all([api.configStatus(device.id), api.configVersions(device.id)]);
      if (!alive.current) return;
      setStatus(st);
      setVersions(Array.isArray(page.items) ? page.items : []);
      setGoldenSha(page.golden_sha ?? null);
      setGoldenAuto(Boolean(page.golden_sha) && page.golden_auto === true);
      setOff(false);
      setErr(null);
    } catch (e) {
      if (!alive.current) return;
      if (classifyError(e) === "off") {
        setOff(true);
        setErr(null);
      } else {
        setErr(String((e as Error).message ?? e));
      }
    } finally {
      if (alive.current) setLoaded(true);
    }
  }, [device.id]);

  useEffect(() => {
    alive.current = true;
    void load();
    api.permissions()
      .then((p) => { if (alive.current) setCanWrite((p.permissions?.infrastructure ?? 0) >= 2); })
      .catch(() => { if (alive.current) setCanWrite(false); });
    return () => {
      alive.current = false;
    };
  }, [load]);

  // Opening a version / diff: prefer the docked Inspector when the shell offers
  // one, and ALWAYS keep an inline copy so the content is never hidden.
  const showText = (doc: ConfigText) => {
    setText(doc);
    setDiff(null);
    if (ws.enabled) {
      ws.openInspector(<ConfigTextView doc={doc} />, {
        title: `Configuration ${shortSha(doc.sha)}`,
        subtitle: device.name || device.id,
      });
    }
  };

  const openVersion = async (v: ConfigVersion) => {
    setNotice(null);
    try {
      const doc = await api.configVersion(device.id, v.sha);
      if (alive.current) showText(doc);
    } catch (e) {
      if (alive.current) setNotice({ tone: "bad", text: actionErrorMessage(e) });
    }
  };

  const openDiff = async (from: string, to: string, title: string) => {
    setNotice(null);
    try {
      const d = await api.configDiff(device.id, from, to);
      if (!alive.current) return;
      setText(null);
      setDiff({ diff: d, title });
      if (ws.enabled) ws.openInspector(<ConfigDiffView diff={d} title={title} />, { title, subtitle: device.name || device.id });
    } catch (e) {
      if (alive.current) setNotice({ tone: "bad", text: actionErrorMessage(e) });
    }
  };

  // Follows the capture to its end (backupNow.ts): the result — a new version
  // or the reason it failed — is shown here, not a "queued" that never resolves.
  const backup = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const out = await runBackupNow(device.id, { start: api.configBackup, status: api.configStatus });
      if (!alive.current) return;
      if (out.kind === "done") {
        setNotice({ tone: "good", text: `Backed up${out.status.last_sha ? ` — version ${shortSha(out.status.last_sha)}` : ""}.` });
      } else if (out.kind === "failed") {
        setNotice({ tone: "bad", text: out.message, loginLink: out.loginMissing });
      } else {
        setNotice({ tone: "good", text: out.message });
      }
      await load();
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  // "Sync now": one read-only comparison with golden, followed to its verdict
  // (syncNow.ts). Nothing is stored; a drifted result does not take a backup.
  const syncNow = async () => {
    setSyncing(true);
    setNotice(null);
    try {
      const out = await runSyncNow(device.id, { start: api.configSync, status: api.configStatus });
      if (!alive.current) return;
      if (out.kind === "done") setNotice({ tone: "good", text: syncDoneMessage(out.status) });
      else if (out.kind === "failed") setNotice({ tone: "bad", text: out.message, loginLink: out.loginMissing });
      else setNotice({ tone: "good", text: out.message });
      await load();
    } finally {
      if (alive.current) setSyncing(false);
    }
  };

  const openSyncDiff = async () => {
    setNotice(null);
    try {
      const d = await api.configSyncDiff(device.id);
      if (!alive.current) return;
      const title = `golden ${shortSha(d.from)} → running`;
      setText(null);
      setDiff({ diff: d, title });
      if (ws.enabled) ws.openInspector(<ConfigDiffView diff={d} title={title} />, { title, subtitle: device.name || device.id });
    } catch (e) {
      if (alive.current) setNotice({ tone: "bad", text: actionErrorMessage(e) });
    }
  };

  const promoteGolden = async (sha: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const r = await api.configSetGolden(device.id, sha);
      if (!alive.current) return;
      setGoldenSha(r.golden_sha);
      setGoldenAuto(false); // a manual choice is never automatic
      setConfirmSha(null);
      setNotice({ tone: "good", text: `Golden baseline set to ${shortSha(r.golden_sha)}. Drift is now measured against this version.` });
      await load();
    } catch (e) {
      if (!alive.current) return;
      setNotice({ tone: "bad", text: actionErrorMessage(e) });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  if (off) {
    return (
      <section className="cfg-panel" aria-label="Configuration">
        <h3 className="cfg-h">Configuration</h3>
        <FeatureOffNotice feature={FEATURE_LABEL} purpose={FEATURE_OFF_HINT} />
      </section>
    );
  }

  if (err) {
    return (
      <section className="cfg-panel" aria-label="Configuration">
        <h3 className="cfg-h">Configuration</h3>
        <div className="empty cfg-bad" role="alert">{err}</div>
      </section>
    );
  }

  if (!loaded) {
    return (
      <section className="cfg-panel" aria-label="Configuration">
        <h3 className="cfg-h">Configuration</h3>
        <div className="empty" role="status">Loading configuration history…</div>
      </section>
    );
  }

  const sync = syncBadge(status);
  const driftAge = sync.state === "drifted" ? ageShort(status?.drift_since) : "";
  const syncKind = sync.state === "unknown" && status?.last_error ? "warn" : sync.kind;

  return (
    <section className="cfg-panel" aria-label="Configuration">
      <h3 className="cfg-h">Configuration</h3>

      <div className="cfg-summary" data-testid="cfg-sync-summary">
        <StatusChip kind={syncKind} label={driftAge ? `${sync.label} · ${driftAge}` : sync.label} title={sync.help} />
        <span className="mini-meta" data-testid="cfg-sync-checked">{checkedLine(status)}</span>
        <button
          type="button"
          className="btn"
          onClick={() => { void syncNow(); }}
          disabled={syncing || busy || canWrite === false}
          aria-label={`Check the configuration of ${device.name || device.id} against golden now`}
        >
          {syncing ? "Checking…" : "Sync now"}
        </button>
        {status?.diff_available && (
          <button
            type="button"
            className="btn"
            onClick={() => { void openSyncDiff(); }}
            aria-label={`Show how ${device.name || device.id} differs from golden`}
          >
            View drift
          </button>
        )}
      </div>

      <div className="cfg-summary">
        <span className="mini-meta">
          Last capture {status?.last_capture_at ? fmtDateTime(status.last_capture_at) : "never"}
        </span>
        <span className="mini-meta">
          {goldenSha
            ? <>Golden baseline <span className="mono" title={goldenSha}>★ {shortSha(goldenSha)}</span></>
            : NO_GOLDEN_YET}
        </span>
        {goldenSha && goldenAuto && (
          <StatusChip kind="neutral" label={AUTO_BASELINE_LABEL} title={AUTO_BASELINE_HINT} />
        )}
        {status?.next_scheduled_at && (
          <span className="mini-meta">Next scheduled {fmtDateTime(status.next_scheduled_at)}</span>
        )}
        <button
          type="button"
          className="btn"
          onClick={() => { void backup(); }}
          disabled={busy || canWrite === false}
          aria-label={`Back up the configuration of ${device.name || device.id} now`}
        >
          {busy ? "Backing up…" : "Back up now"}
        </button>
      </div>

      {goldenSha && goldenAuto && (
        <p className="mini-meta cfg-note">{AUTO_BASELINE_HINT}</p>
      )}
      {status?.last_error && (
        <p className="mini-meta cfg-note" role="status">Unknown because: {status.last_error}</p>
      )}
      {canWrite === false && (
        <p className="mini-meta cfg-note" role="status">{NO_PERMISSION_MESSAGE}</p>
      )}
      <p className={`mini-meta cfg-note${notice?.tone === "bad" ? " cfg-bad" : ""}`} role="status" aria-live="polite">
        {notice?.text ?? ""}
        {notice?.loginLink && <> <a className="dtv-link" href={BACKUP_LOGIN_HREF}>Set the backup login</a></>}
      </p>

      {versions.length === 0 ? (
        <div className="empty">
          No configuration has been captured from this device yet. An empty history means nothing was
          collected — not that the configuration is unchanged.
        </div>
      ) : (
        <div className="ds-table-wrap">
          <table className="ds-table" aria-label={`Configuration versions for ${device.name || device.id}`}>
            <thead>
              <tr>
                <th scope="col">Version</th>
                <th scope="col">Captured</th>
                <th scope="col">Size</th>
                <th scope="col">Status</th>
                <th scope="col">Drift</th>
                <th scope="col">Changes</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {versions.map((v, i) => {
                const short = shortSha(v.sha);
                const d = driftOf(v.drift);
                const prev = versions[i + 1];
                const isGolden = v.golden || v.sha === goldenSha;
                // The auto baseline keeps "Set golden" so an operator can adopt
                // it; a manual golden is already the operator's choice.
                const autoGolden = isGolden && (isAutoBaseline(v) || (v.sha === goldenSha && goldenAuto));
                return (
                  <tr key={v.sha}>
                    <th scope="row" className="mono cfg-sha" title={v.sha}>
                      {isGolden && <span title="Golden baseline" aria-label="Golden baseline">★ </span>}
                      {short}
                      {autoGolden && (
                        <>
                          {" "}
                          <StatusChip kind="neutral" label={AUTO_BASELINE_LABEL} title={AUTO_BASELINE_HINT} />
                        </>
                      )}
                    </th>
                    <td>{fmtDateTime(v.captured_at)}</td>
                    <td>{fmtBytes(v.size_bytes)}</td>
                    <td>
                      {v.status === "ok"
                        ? <span className="badge good">ok</span>
                        : <span className="badge bad" title={v.error || "The capture failed."}>failed</span>}
                    </td>
                    <td><span className={`badge ${driftTone(d)}`} title={DRIFT_HELP[d]}>{DRIFT_LABEL[d]}</span></td>
                    <td className="mono">{fmtChurn(v.added, v.removed)}</td>
                    <td>
                      <div className="cfg-actions">
                        <button
                          type="button" className="btn" aria-label={`View version ${short}`}
                          onClick={() => { void openVersion(v); }}
                        >
                          View
                        </button>
                        {prev && (
                          <button
                            type="button" className="btn"
                            aria-label={`Compare version ${short} with the previous version`}
                            onClick={() => { void openDiff(prev.sha, v.sha, `${shortSha(prev.sha)} → ${short}`); }}
                          >
                            Diff previous
                          </button>
                        )}
                        {goldenSha && goldenSha !== v.sha && (
                          <button
                            type="button" className="btn"
                            aria-label={`Compare version ${short} with the golden baseline`}
                            onClick={() => { void openDiff(goldenSha, v.sha, `golden ${shortSha(goldenSha)} → ${short}`); }}
                          >
                            Diff golden
                          </button>
                        )}
                        {(!isGolden || autoGolden) && v.status === "ok" && canWrite !== false && (
                          confirmSha === v.sha ? (
                            <>
                              <button
                                type="button" className="btn accent" disabled={busy}
                                aria-label={`Confirm version ${short} as the golden baseline`}
                                onClick={() => { void promoteGolden(v.sha); }}
                              >
                                Confirm
                              </button>
                              <button
                                type="button" className="btn"
                                aria-label={`Cancel setting version ${short} as the golden baseline`}
                                onClick={() => setConfirmSha(null)}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button" className="btn"
                              aria-label={`Set version ${short} as the golden baseline`}
                              onClick={() => setConfirmSha(v.sha)}
                            >
                              Set golden
                            </button>
                          )
                        )}
                      </div>
                      {confirmSha === v.sha && (
                        <p className="mini-meta cfg-note" role="status">
                          Promoting {short} makes it the baseline every future capture is measured against.
                        </p>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Inline fallback: when the shell has no docked Inspector the content is
          rendered here instead, so an opened version/diff is never hidden. */}
      {!ws.enabled && diff && <div className="cfg-detail"><ConfigDiffView diff={diff.diff} title={diff.title} /></div>}
      {!ws.enabled && text && <div className="cfg-detail"><ConfigTextView doc={text} /></div>}
    </section>
  );
}
