// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// BackupLogin — the DEVICE LOGIN: the read-only SSH account every feature that
// reads a device logs in with — configuration backup and sync, diagnostics and
// TAC collection (Administration → Discovery → Device Logins). Connect and packet
// capture never use it: they ask each user for their own login.
// Owner rule 2026-12-07: a customer never puts a login in .env; this card is
// the only place it is set.
//
// Before this card the login could only be set in deployment/docker/.env,
// which a customer never edits, so on a real install every backup failed with
// no way to fix it from the product (owner report 2026-11-30).
//
// What it shows: whether backups can log in, and with which source (this
// workspace's own login, the platform default, or the install-time one). What
// it edits: the caller's OWN scope — the server derives the scope from the
// principal (§3a); this card sends no tenant.
//
// SECURITY (§8). The password / key are write-only: the server never returns
// them, the inputs are cleared after a save, and nothing here logs them. An
// empty secret on an update keeps the stored one.

import { useCallback, useEffect, useState } from "react";
import { api, type BackupLoginInput, type BackupLoginView } from "../../services/api";
import { fmtDateTime } from "../../lib/time";
import { operatorError } from "../../lib/errors";
import { OutlinedButton, StatusChip } from "../../components/kit";
import { BACKUP_LOGIN_HREF } from "./configModel";

type Method = "password" | "key";

/** The one-line answer to "can backups log in here, and as what?". */
export function loginSummary(v: BackupLoginView): { ok: boolean; text: string } {
  const own = v.login.configured
    ? `${v.login.username ?? "?"} (${v.login.method === "password" ? "password" : "SSH key"})` +
      (v.login.updated_at ? `, set ${fmtDateTime(v.login.updated_at)}${v.login.updated_by ? ` by ${v.login.updated_by}` : ""}` : "")
    : "";
  switch (v.effective) {
    case "tenant":
    case "platform":
      if (v.login.configured) {
        return {
          ok: true,
          text: v.scope === "platform"
            ? `Correlix logs in to devices as ${own}. This is the platform default: every workspace without its own login uses it.`
            : `Correlix logs in to devices as ${own}.`,
        };
      }
      return { ok: true, text: "Correlix uses the platform default device login, set by your platform administrator. You can set this workspace's own login below." };
    case "install":
      return { ok: true, text: "A temporary login set by Correlix support is in use. Set your own login below; it replaces it." };
    default:
      return { ok: false, text: "No login is set, so Correlix cannot back up or diagnose any device yet." };
  }
}

export default function BackupLogin() {
  const [view, setView] = useState<BackupLoginView | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [username, setUsername] = useState("");
  const [method, setMethod] = useState<Method>("password");
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ bad: boolean; text: string } | null>(null);

  const apply = (v: BackupLoginView) => {
    setView(v);
    setUsername(v.login.username ?? "");
    setMethod(v.login.method === "key" || v.login.method === "key+password" ? "key" : "password");
  };

  const load = useCallback(async () => {
    try {
      apply(await api.configBackupLogin());
      setLoadErr(null);
    } catch (e) {
      setLoadErr(operatorError(e, "The device login could not be loaded."));
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  const clearSecrets = () => { setPassword(""); setKey(""); setPassphrase(""); };

  const save = async () => {
    setBusy(true);
    setNotice(null);
    const body: BackupLoginInput = { username: username.trim() };
    if (method === "password" && password) body.password = password;
    if (method === "key" && key) {
      body.private_key = key;
      if (passphrase) body.passphrase = passphrase;
    }
    try {
      apply(await api.configSetBackupLogin(body));
      clearSecrets();
      setNotice({ bad: false, text: "Saved. Back up a device now to check the login works." });
    } catch (e) {
      setNotice({ bad: true, text: operatorError(e, "The login was not saved.") });
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    setNotice(null);
    try {
      apply(await api.configClearBackupLogin());
      clearSecrets();
      setNotice({ bad: false, text: "Login removed." });
    } catch (e) {
      setNotice({ bad: true, text: operatorError(e, "The login was not removed.") });
    } finally {
      setBusy(false);
    }
  };

  if (loadErr) return <p className="empty cfg-bad" role="alert">{loadErr}</p>;
  if (!view) return <p className="empty" role="status">Loading the device login…</p>;

  const summary = loginSummary(view);
  const configured = view.login.configured;
  const secretMissing = method === "password" ? !password : !key;
  const canSave = !busy && username.trim() !== "" && (configured || !secretMissing);

  return (
    <section aria-label="Device login" style={{ fontSize: 14 }}>
      <p style={{ display: "flex", alignItems: "center", gap: 10, margin: "4px 0 10px" }}>
        <StatusChip kind={summary.ok ? "ok" : "bad"} label={summary.ok ? "Login set" : "No login"} />
        <span>{summary.text}</span>
      </p>
      <ol style={{ margin: "0 0 12px", paddingLeft: 22, lineHeight: 1.6 }}>
        <li>On your devices, create a read-only account that may run <span className="mono">show</span> commands such as <span className="mono">show running-config</span> (or the vendor's equivalent). Correlix never changes a device's configuration.</li>
        <li>Enter the account below. The password or key is sealed when saved and is never shown again.</li>
        <li>It is used for configuration backup and sync, diagnostics and TAC collection. <strong>Connect</strong> and packet capture ask each user for their own login instead. To check it, click <strong>Back up now</strong> on a device (Infrastructure → Devices).</li>
      </ol>

      {!view.can_edit ? (
        <p className="mini-meta cfg-note" role="note">
          {view.scope === "platform"
            ? "Only the platform administrator can change the platform default login."
            : "Changing the login needs infrastructure write access."}
        </p>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); if (canSave) void save(); }} autoComplete="off">
          <div className="form-grid" style={{ maxWidth: 720 }}>
            <div className="form-field">
              <label className="form-label" htmlFor="bl-user">Username</label>
              <input id="bl-user" className="form-input" value={username} maxLength={64} autoComplete="off"
                onChange={(e) => setUsername(e.target.value)} placeholder="e.g. backup-ro" />
            </div>
            <div className="form-field">
              <span className="form-label" id="bl-method">Sign in with</span>
              <span role="radiogroup" aria-labelledby="bl-method" style={{ display: "flex", gap: 16, alignItems: "center", minHeight: 34 }}>
                <label><input type="radio" name="bl-method" checked={method === "password"} onChange={() => setMethod("password")} /> Use a password</label>
                <label><input type="radio" name="bl-method" checked={method === "key"} onChange={() => setMethod("key")} /> Use an SSH key</label>
              </span>
            </div>
            {method === "password" ? (
              <div className="form-field">
                <label className="form-label" htmlFor="bl-pw">Password</label>
                <input id="bl-pw" type="password" className="form-input" value={password} maxLength={256}
                  autoComplete="new-password" onChange={(e) => setPassword(e.target.value)}
                  placeholder={configured ? "Leave blank to keep the saved one" : ""} />
              </div>
            ) : (
              <>
                <div className="form-field wide">
                  <label className="form-label" htmlFor="bl-key">Private key (OpenSSH or PEM)</label>
                  <textarea id="bl-key" className="form-input mono" rows={5} value={key} spellCheck={false}
                    autoComplete="off" onChange={(e) => setKey(e.target.value)}
                    placeholder={configured ? "Leave blank to keep the saved one" : "-----BEGIN OPENSSH PRIVATE KEY-----"} />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="bl-pass">Key passphrase (if any)</label>
                  <input id="bl-pass" type="password" className="form-input" value={passphrase} maxLength={256}
                    autoComplete="new-password" onChange={(e) => setPassphrase(e.target.value)} />
                </div>
              </>
            )}
          </div>
          <div className="cfg-toolbar">
            <button type="submit" className="btn accent" disabled={!canSave}>
              {busy ? "Saving…" : "Save login"}
            </button>
            {configured && (
              <OutlinedButton onClick={() => { void remove(); }} disabled={busy}>Remove login</OutlinedButton>
            )}
          </div>
        </form>
      )}
      <p className={`mini-meta cfg-note${notice?.bad ? " cfg-bad" : ""}`} role="status" aria-live="polite">
        {notice?.text ?? ""}
      </p>
    </section>
  );
}

/**
 * DeviceLoginStatus — the one-line answer on pages that USE the login (Config
 * Drift): set or not, and a link to the one place it is changed. The login is
 * edited only on Administration → Discovery → Device Logins.
 */
export function DeviceLoginStatus() {
  const [view, setView] = useState<BackupLoginView | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    api.configBackupLogin().then(setView).catch(() => setFailed(true));
  }, []);
  if (failed) return null; // a reader without access simply sees no line
  if (!view) return <p className="empty" role="status">Loading the device login…</p>;
  const summary = loginSummary(view);
  return (
    <p style={{ display: "flex", alignItems: "center", gap: 10, margin: "4px 0", fontSize: 14 }}>
      <StatusChip kind={summary.ok ? "ok" : "bad"} label={summary.ok ? "Login set" : "No login"} />
      <span>{summary.text}</span>
      <a className="dtv-link" href={BACKUP_LOGIN_HREF}>{summary.ok ? "Change it in Device Logins" : "Set the device login"}</a>
    </p>
  );
}
