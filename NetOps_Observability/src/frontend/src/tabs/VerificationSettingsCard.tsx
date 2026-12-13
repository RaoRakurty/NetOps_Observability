// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// VerificationSettingsCard — Administration → Settings.
//
// Active verification is the platform logging in to a device to CHECK a
// hypothesis a correlation case made ("the interface really is down"), instead
// of inferring it from telemetry alone. It needs two things a tenant owns: the
// opt-in, set here, and a read-only device login, set once for every feature
// under Administration → Discovery → Device Logins. The refusal an operator hits
// without the opt-in names this page ("active verification is not enabled for
// this tenant — opt in under Settings"), which is the wording used here.
//
// THREE HONESTY RULES, enforced in lib/verificationSettings.ts:
//
//  1. The card names the account verification signs in with, never a secret. A
//     sign-in saved here before 2026-12-13 is still in use until it is removed.
//  2. UNKNOWN IS NOT OFF. When the config store could not be read the server
//     says so (`config_unavailable` + `config_error`) and what it returned is
//     NOT the stored state. The card then shows the reason and disables every
//     control, because a save on top of an unread configuration would overwrite
//     a setting nobody has seen.
//  3. The tenant opt-in and the platform capability are separate facts. A
//     tenant that has opted in while FEATURE_ACTIVE_VERIFICATION is off has a
//     stored intent and nothing running; the card says exactly that rather than
//     showing a green "on".
//
// GATE. The write is requireAdmin and TENANT-scoped (a tenant admin configures
// its own tenant, never another's) and every save is audited server-side.

import { useCallback, useEffect, useState } from "react";
import { api, type VerificationSettings, type VerificationSettingsPatch } from "../services/api";
import Icon from "../components/Icon";
import { Modal } from "../components/ui";
import { operatorError } from "../lib/errors";
import AskIris from "../components/AskIris";
import { canEdit, runState, signInState } from "../lib/verificationSettings";
import { BACKUP_LOGIN_HREF } from "../pages/config/configModel";

const TONE: Record<string, string> = {
  ok: "var(--ok)",
  warn: "var(--warn)",
  off: "var(--muted)",
  unknown: "var(--warn)",
};

export function VerificationSettingsForm({ onSaved }: { onSaved?: (v: VerificationSettings) => void }) {
  const [stored, setStored] = useState<VerificationSettings | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const v = await api.verificationSettings();
      setStored(v);
      setEnabled(!!v.enabled);
      setLoadFailed(false);
      setErr(null);
    } catch (e) {
      setLoadFailed(true);
      setErr(operatorError(e, "The verification settings could not be read."));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const editable = canEdit(stored) && !busy;

  const save = async (patch: VerificationSettingsPatch) => {
    setSaved(false);
    setErr(null);
    setBusy(true);
    try {
      const next = await api.setVerificationSettings(patch);
      setStored(next);
      // Removing the older sign-in must not discard an unsaved opt-in change.
      if (patch.enabled !== undefined) setEnabled(!!next.enabled);
      setSaved(true);
      onSaved?.(next);
      setTimeout(() => setSaved(false), 2500);
    } catch (e) {
      setErr(operatorError(e, "The verification settings were not saved."));
    } finally {
      setBusy(false);
    }
  };

  const state = runState(stored);
  const signIn = signInState(stored);

  return (
    <div>
      <p className="adm-line">
        Signs in to a device to check what a case claims.
        <AskIris topic="verify.active-verification" label="active verification" />
      </p>

      <p style={{ fontSize: "var(--fs-meta)", color: TONE[state.tone] ?? "var(--muted)" }} role="status">
        {state.text}
      </p>

      {stored?.config_unavailable && (
        <p role="alert" style={{ fontSize: "var(--fs-meta)", color: "var(--crit)" }}>
          {stored.config_error || "The stored verification settings could not be read."} These are not the stored settings.
        </p>
      )}

      {err && <p role="alert" style={{ fontSize: "var(--fs-meta)", color: "var(--crit)" }}>{err}</p>}
      {saved && <p role="status" style={{ fontSize: "var(--fs-meta)", color: "var(--ok)" }}>Saved.</p>}

      {loadFailed ? (
        <button className="btn" onClick={() => void load()}>Read the settings again</button>
      ) : (
        <>
          <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14, marginBottom: 12 }}>
            <input
              type="checkbox"
              checked={enabled}
              disabled={!editable}
              aria-label="Verify cases against this tenant's devices"
              onChange={(e) => setEnabled(e.target.checked)}
            />
            <span>Verify cases against this tenant&apos;s devices</span>
          </label>

          <p style={{ fontSize: 14 }} data-testid="verify-sign-in">
            {signIn.text}{" "}
            {signIn.kind !== "unknown" && <a className="dtv-link" href={BACKUP_LOGIN_HREF}>Device Logins</a>}
          </p>

          <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
            <button
              className="btn-primary"
              disabled={!editable || enabled === !!stored?.enabled}
              onClick={() => void save({ enabled })}
            >
              Save
            </button>
            {signIn.kind === "older" && (
              <button className="btn" disabled={!editable} onClick={() => void save({ clear_ssh: true })}>
                Remove the older sign-in
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}

export default function VerificationSettingsCard() {
  const [open, setOpen] = useState(false);
  const [state, setState] = useState<VerificationSettings | null>(null);

  useEffect(() => {
    let alive = true;
    api.verificationSettings()
      .then((v) => { if (alive) setState(v); })
      .catch(() => { if (alive) setState(null); });
    return () => { alive = false; };
  }, []);

  const summary = runState(state);

  return (
    <div className="card" style={{ display: "flex", alignItems: "center", gap: 12 }}>
      <div style={{ width: 34, height: 34, borderRadius: 8, background: "var(--surface-2)", display: "grid", placeItems: "center" }}>
        <Icon name="check" size={20} />
      </div>
      <div style={{ flex: 1 }}>
        <h3 style={{ fontWeight: 600, fontSize: "inherit", margin: 0 }}>Active verification</h3>
        <div className="adm-line">
          {summary.text}
          <AskIris topic="verify.active-verification" label="active verification" />
        </div>
      </div>
      <button className="btn" onClick={() => setOpen(true)}>Configure</button>
      {open && (
        <Modal title="Active verification" onClose={() => setOpen(false)}>
          <VerificationSettingsForm onSaved={setState} />
          <div style={{ textAlign: "right", marginTop: 8 }}>
            <button className="btn" onClick={() => setOpen(false)}>Close</button>
          </div>
        </Modal>
      )}
    </div>
  );
}
