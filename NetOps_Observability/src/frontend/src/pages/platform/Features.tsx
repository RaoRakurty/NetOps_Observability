// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Features — Platform → Configuration → Features (tracker 348; owner
// 2026-10-05: every feature switchable from the GUI, customers never edit
// .env, env = install defaults only).
//
// GATE. /api/platform/features and /api/platform/restart are
// requirePlatformAdmin: the switches are platform-global, so the page lives in
// the provider-only Platform section (docs/design/ADMIN_IA_2026-09-05.md §1).
//
// HONESTY RULES:
//   · A switch that applies after a restart shows what is RUNNING and what
//     will run after the restart until the restart happens — never a value
//     that is not running.
//   · A switch that reaches into the network (device logins, packet capture,
//     write actions) asks for confirmation before it turns on.
//   · After a restart the page re-reads the server and shows the result it
//     reads, not the result it expected.

import { useMemo, useState } from "react";
import { type PlatformFeature } from "../../services/api";
import { fmtDateTime } from "../../lib/time";
import { Modal } from "../../components/ui";
import { groupFeatures, applyLabel, sourceLine, pendingLine, switchValue, lockedLine, toggleDisabled, confirmText } from "./featuresModel";
import { useFeatureSwitches } from "./useFeatureSwitches";
import { IRIS_MODELS_ROUTE } from "../../iris/connectModel";
import { PlatformAlertsNotice } from "../../components/PlatformAlertsNotice";
import ConfigSyncCadence, { CONFIG_SYNC_ENV } from "./ConfigSyncCadence";

import { PageHeader } from "../../components/kit";
export default function Features() {
  const { load, busy, rowError, save: saveEnv, restart, requestRestart } = useFeatureSwitches();
  const [confirm, setConfirm] = useState<PlatformFeature | null>(null);
  const save = (f: PlatformFeature, value: boolean, acknowledged: boolean) => saveEnv(f.env, value, acknowledged);

  const onToggle = (f: PlatformFeature) => {
    const next = !switchValue(f);
    if (next && f.risky) {
      setConfirm(f);
      return;
    }
    void save(f, next, false);
  };

  const groups = useMemo(() => (load.kind === "ready" ? groupFeatures(load.data.features) : []), [load]);

  if (load.kind === "loading") return <div className="empty">Loading…</div>;
  if (load.kind === "denied") return <div className="empty">Only the platform administrator can change features.</div>;
  if (load.kind === "error") return <div className="empty" role="alert">{load.message}</div>;
  const { data } = load;

  return (
    <div className="features-page" style={{ fontSize: 14, maxWidth: 1100 }}><PageHeader icon="toggle" title="Features" />
      {/* The model connection moved to Administration → Iris → AI models
          (owner 2026-11-19, "consolidate"); the on/off switches stay here. */}
      <p className="fact-line" data-testid="features-iris-models-link" style={{ margin: "0 0 12px" }}>
        Iris&apos;s model and key: <a href={IRIS_MODELS_ROUTE}>Administration → Iris → AI models</a>.
      </p>
      {/* Correlix's own alerts reaching nobody is platform-admin business. */}
      <PlatformAlertsNotice />
      <ol className="fact-line" style={{ margin: "0 0 16px", paddingLeft: 20, lineHeight: 1.7 }}>
        <li>Turn a feature on or off below. It is saved at once.</li>
        <li>Most features apply at once. Some apply after a restart — they say so.</li>
        <li>When a restart is needed, use the button at the top.</li>
      </ol>

      {data.store_load_error && (
        <div className="cc-panel" role="alert" style={{ padding: "10px 12px", marginBottom: 12, borderColor: "var(--bad)" }}>
          {data.store_load_error}
        </div>
      )}

      {(data.restart_pending || restart.kind !== "idle") && (
        <div className="cc-panel" data-testid="restart-banner" style={{ padding: "12px 14px", marginBottom: 16, display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
          {restart.kind === "restarting" ? (
            <span>Restarting Correlix… this page will update when it is back.</span>
          ) : restart.kind === "done" ? (
            <span>Correlix restarted. The new settings are running.</span>
          ) : restart.kind === "failed" ? (
            <span role="alert">{restart.message}</span>
          ) : data.can_restart ? (
            <>
              <span>Some changes apply after a restart. Pages reconnect when Correlix is back, usually within a minute or two.</span>
              <button
                className="btn"
                onClick={() => void requestRestart()}
              >
                Restart now
              </button>
            </>
          ) : (
            <span>Some changes apply after a restart. Restart the Correlix service from the host to apply them.</span>
          )}
        </div>
      )}

      {groups.map((g) => (
        <section key={g.name} className="cc-panel" style={{ padding: "12px 14px", marginBottom: 14 }}>
          <h3 style={{ margin: "0 0 8px", fontSize: 15 }}>{g.name}</h3>
          <div role="list">
            {g.features.map((f) => {
              const pending = pendingLine(f);
              const locked = lockedLine(f);
              return (
                <div
                  key={f.env}
                  role="listitem"
                  data-testid={`feature-${f.env}`}
                  style={{ display: "grid", gridTemplateColumns: "minmax(0,1fr) auto", gap: 12, padding: "10px 0", borderTop: "1px solid var(--border)" }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600 }}>
                      {f.label}
                      {f.risky && <span className="chip chip-warn" style={{ marginLeft: 8, fontSize: 12.5 }}>Asks to confirm</span>}
                    </div>
                    <div>{f.help}</div>
                    <div className="fact-line" style={{ marginTop: 2 }}>
                      {applyLabel(f)} · {sourceLine(f, fmtDateTime)}
                    </div>
                    {pending && <div style={{ marginTop: 2, color: "var(--warn)" }}>{pending}</div>}
                    {locked && <div data-testid={`feature-locked-${f.env}`} style={{ marginTop: 2, color: "var(--warn)" }}>{locked}</div>}
                    {rowError?.env === f.env && <div role="alert" style={{ marginTop: 2, color: "var(--bad)" }}>{rowError.message}</div>}
                    {/* The page is switches only; a feature's one setting opens from its row. */}
                    {f.env === CONFIG_SYNC_ENV && <ConfigSyncCadence />}
                  </div>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: busy ? "wait" : "pointer" }}>
                    <span>{switchValue(f) ? "On" : "Off"}</span>
                    <input
                      type="checkbox"
                      role="switch"
                      aria-label={f.label}
                      checked={switchValue(f)}
                      disabled={busy !== null || restart.kind === "restarting" || toggleDisabled(f)}
                      onChange={() => onToggle(f)}
                      style={{ width: 20, height: 20 }}
                    />
                  </label>
                </div>
              );
            })}
          </div>
        </section>
      ))}

      {confirm && (
        <Modal title={`Turn on ${confirm.label}?`} onClose={() => setConfirm(null)}>
          <p style={{ fontSize: 14 }}>{confirm.help}</p>
          <p style={{ fontSize: 14 }}>{confirmText(confirm)}</p>
          <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
            <button className="btn-ghost" onClick={() => setConfirm(null)}>Cancel</button>
            <button
              className="btn"
              onClick={() => {
                const f = confirm;
                setConfirm(null);
                void save(f, true, true);
              }}
            >
              Turn on
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
