// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// ConfigSyncCadence — the "Configuration sync" row's settings link and dialog
// (owner decision 2026-12-02 (3): the Features page stays on/off switches; the
// cadence is a small dialog opened from the row).
//
// How often sync checks every device's running configuration against its
// golden baseline: one of 5, 15, 30 or 60 minutes. It is platform-wide, so only
// the platform administrator may change it — the server is the authority
// (can_edit, and a 403 on PUT); the dialog only reflects it.

import { useEffect, useState } from "react";
import { api, type ConfigSyncSettings } from "../../services/api";
import { Modal } from "../../components/ui";
import { operatorError } from "../../lib/errors";

/** The env name of the row this control belongs to. */
export const CONFIG_SYNC_ENV = "FEATURE_CONFIG_SYNC";

export function cadenceLabel(minutes: number): string {
  return minutes >= 60 ? `${minutes / 60} h` : `${minutes} min`;
}

export default function ConfigSyncCadence() {
  const [settings, setSettings] = useState<ConfigSyncSettings | null>(null);
  const [open, setOpen] = useState(false);
  const [choice, setChoice] = useState<number>(30);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    api.configSyncSettings()
      .then((s) => { if (alive) setSettings(s); })
      .catch(() => { if (alive) setSettings(null); }); // module off: no link, the switch says enough
    return () => { alive = false; };
  }, []);

  if (!settings) return null;

  const save = async () => {
    setSaving(true);
    setErr(null);
    try {
      const s = await api.configSetSyncSettings(choice);
      setSettings(s);
      setOpen(false);
    } catch (e) {
      setErr(operatorError(e, "The setting was not saved."));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div style={{ marginTop: 2 }}>
      <button
        type="button"
        className="btn-ghost"
        data-testid="config-sync-cadence-link"
        onClick={() => { setChoice(settings.cadence_minutes); setErr(null); setOpen(true); }}
      >
        Checks every {cadenceLabel(settings.cadence_minutes)} · {settings.can_edit ? "Change" : "Details"}
      </button>
      {open && (
        <Modal title="Configuration sync interval" onClose={() => setOpen(false)}>
          <fieldset style={{ border: 0, padding: 0, margin: "0 0 12px", fontSize: 14 }} disabled={!settings.can_edit || saving}>
            <legend style={{ marginBottom: 8 }}>Check every device against its golden baseline every</legend>
            {settings.allowed.map((m) => (
              <label key={m} style={{ display: "flex", alignItems: "center", gap: 8, padding: "4px 0" }}>
                <input
                  type="radio" name="config-sync-cadence" value={m}
                  checked={choice === m} onChange={() => setChoice(m)}
                />
                {cadenceLabel(m)}
              </label>
            ))}
          </fieldset>
          {!settings.can_edit && <p style={{ fontSize: 14 }}>Only the platform administrator can change this.</p>}
          {err && <p role="alert" style={{ fontSize: 14, color: "var(--bad)" }}>{err}</p>}
          <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
            <button className="btn-ghost" onClick={() => setOpen(false)}>Cancel</button>
            {settings.can_edit && (
              <button className="btn" disabled={saving || choice === settings.cadence_minutes} onClick={() => { void save(); }}>
                {saving ? "Saving…" : "Save"}
              </button>
            )}
          </div>
        </Modal>
      )}
    </div>
  );
}
