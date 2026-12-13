// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceAccountForm — one saved device account: username, and a password or an
// SSH key. Used for the device login and for the account for packet captures.
//
// SECURITY (§8): the secrets are write-only. The server never returns them, the
// fields are cleared after a save, and an empty one keeps what is stored.

import { useState } from "react";
import type { BackupLoginInput, BackupLoginView } from "../../services/api";
import { OutlinedButton } from "../../components/kit";

type Method = "password" | "key";

type FormProps = {
  idPrefix: string;
  login: BackupLoginView["login"];
  busy: boolean;
  /** Resolves true when the server stored it. */
  onSave: (body: BackupLoginInput) => Promise<boolean>;
  onRemove: () => Promise<void>;
};

/** A changed account starts the form again, with nothing typed left in it. */
export function DeviceAccountForm(props: FormProps) {
  const { username, method, updated_at } = props.login;
  return <AccountFields key={`${username ?? ""}|${method ?? ""}|${updated_at ?? ""}`} {...props} />;
}

function AccountFields({ idPrefix, login, busy, onSave, onRemove }: FormProps) {
  const [username, setUsername] = useState(login.username ?? "");
  const [method, setMethod] = useState<Method>(login.method === "key" || login.method === "key+password" ? "key" : "password");
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const [passphrase, setPassphrase] = useState("");

  const configured = login.configured;
  const secretMissing = method === "password" ? !password : !key;
  const canSave = !busy && username.trim() !== "" && (configured || !secretMissing);

  const save = async () => {
    const body: BackupLoginInput = { username: username.trim() };
    if (method === "password" && password) body.password = password;
    if (method === "key" && key) {
      body.private_key = key;
      if (passphrase) body.passphrase = passphrase;
    }
    if (await onSave(body)) { setPassword(""); setKey(""); setPassphrase(""); }
  };

  return (
    <form onSubmit={(e) => { e.preventDefault(); if (canSave) void save(); }} autoComplete="off">
      <div className="form-grid" style={{ maxWidth: 720 }}>
        <div className="form-field">
          <label className="form-label" htmlFor={`${idPrefix}-user`}>Username</label>
          <input id={`${idPrefix}-user`} className="form-input" value={username} maxLength={64} autoComplete="off"
            onChange={(e) => setUsername(e.target.value)} placeholder="e.g. backup-ro" />
        </div>
        <div className="form-field">
          <span className="form-label" id={`${idPrefix}-method`}>Sign in with</span>
          <span role="radiogroup" aria-labelledby={`${idPrefix}-method`} style={{ display: "flex", flexWrap: "wrap", gap: "4px 16px", alignItems: "center", minHeight: 34, whiteSpace: "nowrap" }}>
            <label><input type="radio" name={`${idPrefix}-method`} checked={method === "password"} onChange={() => setMethod("password")} /> Use a password</label>
            <label><input type="radio" name={`${idPrefix}-method`} checked={method === "key"} onChange={() => setMethod("key")} /> Use an SSH key</label>
          </span>
        </div>
        {method === "password" ? (
          <div className="form-field">
            <label className="form-label" htmlFor={`${idPrefix}-pw`}>Password</label>
            <input id={`${idPrefix}-pw`} type="password" className="form-input" value={password} maxLength={256}
              autoComplete="new-password" onChange={(e) => setPassword(e.target.value)}
              placeholder={configured ? "Leave blank to keep the saved one" : ""} />
          </div>
        ) : (
          <>
            <div className="form-field wide">
              <label className="form-label" htmlFor={`${idPrefix}-key`}>Private key (OpenSSH or PEM)</label>
              <textarea id={`${idPrefix}-key`} className="form-input mono" rows={5} value={key} spellCheck={false}
                autoComplete="off" onChange={(e) => setKey(e.target.value)}
                placeholder={configured ? "Leave blank to keep the saved one" : "-----BEGIN OPENSSH PRIVATE KEY-----"} />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor={`${idPrefix}-pass`}>Key passphrase (if any)</label>
              <input id={`${idPrefix}-pass`} type="password" className="form-input" value={passphrase} maxLength={256}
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
          <OutlinedButton onClick={() => { void onRemove(); }} disabled={busy}>Remove login</OutlinedButton>
        )}
      </div>
    </form>
  );
}
