// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceSignIn — how a workspace's people sign in to devices (owner, 2026-12-13).
// The default asks for the person's own login each time. A workspace may save an
// account for packet captures instead; Connect always asks. The server takes the
// workspace from the caller (§3a), so this card sends no tenant.

import { useCallback, useEffect, useState } from "react";
import {
  api, type BackupLoginInput, type BackupLoginView, type CaptureAccount, type DeviceSignInMode, type DeviceSignInView,
} from "../../services/api";
import { operatorError } from "../../lib/errors";
import { StatusChip } from "../../components/kit";
import { DeviceAccountForm } from "./DeviceAccountForm";

/** Which account a capture uses now, and whether that is what was chosen. */
export function captureSummary(v: DeviceSignInView, capture: BackupLoginView | null, device: BackupLoginView | null): { ok: boolean; text: string } {
  if (v.mode === "session") return { ok: true, text: "Connect and packet capture ask once, until the person signs out." };
  if (v.mode === "correlix") {
    return v.directory
      ? { ok: true, text: "People sign in to their devices with the password of their Correlix sign-in." }
      : { ok: false, text: "Nobody can sign in to Correlix with AD, LDAP or TACACS+ now, so people are asked." };
  }
  if (v.mode !== "saved") return { ok: true, text: "Packet capture asks for the person's own device login." };
  const from = v.capture_account === "device" ? device : capture;
  if (from?.scope === "tenant" && from.login.configured) {
    return { ok: true, text: `Packet capture signs in as ${from.login.username ?? "?"}.` };
  }
  return {
    ok: false,
    text: v.capture_account === "device"
      ? "This workspace has no device login of its own, so packet capture still asks."
      : "No account is saved yet, so packet capture still asks.",
  };
}

const CHIP: Partial<Record<DeviceSignInMode, string>> = { session: "Asks once", correlix: "Correlix sign-in" };

function Choice({ name, checked, disabled, onPick, title, children }: {
  name: string; checked: boolean; disabled: boolean; onPick: () => void; title: string; children?: string;
}) {
  return (
    <label className="signin-choice">
      <input type="radio" name={name} checked={checked} disabled={disabled} onChange={onPick} />
      <span><strong>{title}</strong>{children && <span className="mini-meta">{children}</span>}</span>
    </label>
  );
}

export default function DeviceSignIn() {
  const [view, setView] = useState<DeviceSignInView | null>(null);
  const [capture, setCapture] = useState<BackupLoginView | null>(null);
  const [device, setDevice] = useState<BackupLoginView | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ bad: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    try {
      const v = await api.deviceSignIn();
      if (v.workspace) {
        const [c, d] = await Promise.all([api.captureLogin(), api.configBackupLogin()]);
        setCapture(c);
        setDevice(d);
      }
      setView(v);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(operatorError(e, "How people sign in to devices could not be loaded."));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const run = async (what: () => Promise<void>, done: string, failed: string): Promise<boolean> => {
    setBusy(true);
    setNotice(null);
    try {
      await what();
      setNotice({ bad: false, text: done });
      return true;
    } catch (e) {
      setNotice({ bad: true, text: operatorError(e, failed) });
      return false;
    } finally {
      setBusy(false);
    }
  };
  const choose = (mode: DeviceSignInMode, account: CaptureAccount) => {
    void run(async () => {
      // The device login above may have changed since this card was loaded.
      if (mode === "saved" && account === "device") setDevice(await api.configBackupLogin());
      setView(await api.setDeviceSignIn(mode, account));
    }, "Saved.", "The choice was not saved.");
  };

  const heading = <h3 id="signin-h" style={{ margin: "20px 0 8px", fontSize: 16 }}>Device sign-in</h3>;
  if (loadErr) return <section aria-labelledby="signin-h">{heading}<p className="empty cfg-bad" role="alert">{loadErr}</p></section>;
  if (!view) return <section aria-labelledby="signin-h">{heading}<p className="empty" role="status">Loading…</p></section>;
  if (!view.workspace) {
    return <section aria-labelledby="signin-h">{heading}<p className="empty" role="note">Each workspace chooses this. Open one workspace to see or change it.</p></section>;
  }

  const summary = captureSummary(view, capture, device);
  const locked = busy || !view.can_edit;
  const saved = view.mode === "saved";
  return (
    <section aria-labelledby="signin-h" style={{ fontSize: 14 }} data-testid="device-signin">
      {heading}
      <p style={{ display: "flex", alignItems: "center", gap: 10, margin: "4px 0 10px" }}>
        <StatusChip kind={summary.ok ? "ok" : "warn"} label={saved ? (summary.ok ? "Saved account" : "Account needed") : CHIP[view.mode] ?? "Asks each time"} />
        <span>{summary.text}</span>
      </p>
      <div role="radiogroup" aria-labelledby="signin-h" className="signin-choices">
        <Choice name="signin-mode" checked={view.mode === "ask"} disabled={locked} onPick={() => choose("ask", view.capture_account)} title="Ask each time">
          Connect and packet capture ask for the person's own device login. The device's log names that person.
        </Choice>
        <Choice name="signin-mode" checked={view.mode === "session"} disabled={locked} onPick={() => choose("session", view.capture_account)} title="Ask once per session">
          Correlix keeps the login in memory until the person signs out, for this workspace's devices only. It is never stored. Needs HTTPS.
        </Choice>
        <Choice name="signin-mode" checked={view.mode === "correlix"} disabled={locked || !view.directory} onPick={() => choose("correlix", view.capture_account)} title="Use the Correlix sign-in">
          {view.directory
            ? "People who sign in to Correlix with AD, LDAP or TACACS+ use that password on this workspace's devices, once the device's fingerprint below is confirmed. Anyone else is asked. Needs HTTPS."
            : "Needs people to sign in to Correlix with AD, LDAP or TACACS+."}
        </Choice>
        <Choice name="signin-mode" checked={saved} disabled={locked} onPick={() => choose("saved", view.capture_account)} title="Use a saved account for packet capture">
          Everyone with infrastructure write access can capture without a device login. The device's log names the account; the audit log names the person. Connect still asks.
        </Choice>
      </div>
      {saved && (
        <div className="signin-account">
          <div role="radiogroup" aria-label="Account for packet capture" className="signin-choices">
            <Choice name="signin-account" checked={view.capture_account === "capture"} disabled={locked} onPick={() => choose("saved", "capture")} title="A separate account">
              Recommended: a capture needs more rights than backup does, so the backup account can stay read-only.
            </Choice>
            <Choice name="signin-account" checked={view.capture_account === "device"} disabled={locked} onPick={() => choose("saved", "device")} title="The device login above">
              That account then needs the rights a capture needs.
            </Choice>
          </div>
          {view.capture_account === "capture" && view.can_edit && capture && (
            <DeviceAccountForm idPrefix="cl" login={capture.login} busy={busy}
              onSave={(body: BackupLoginInput) => run(async () => setCapture(await api.setCaptureLogin(body)), "Saved. Start a capture to check it works.", "The account was not saved.")}
              onRemove={async () => { await run(async () => setCapture(await api.clearCaptureLogin()), "Account removed.", "The account was not removed."); }} />
          )}
        </div>
      )}
      <p className={`mini-meta cfg-note${notice?.bad ? " cfg-bad" : ""}`} role="status" aria-live="polite">
        {notice?.text ?? (view.can_edit ? "" : "Only the workspace administrator can change this.")}
      </p>
    </section>
  );
}
