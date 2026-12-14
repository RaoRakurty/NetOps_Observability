// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceLoginPrompt — asks for the person's own device login when an action needs
// one and none is saved (owner, 2026-12-14). The server decides: it answers
// DEVICE_LOGIN_REQUIRED, and the action is sent again with what was typed. With a
// saved login nobody sees this.
//
// SECURITY (§8): what is typed lives in this component until it is sent, and
// nowhere else in the browser.

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { DeviceLoginAnswer } from "../services/api";
import { DeviceLoginNeededError } from "../services/deviceLogin";
import { Modal } from "./ui";
import { OutlinedButton } from "./kit";

type Asked = { kept: boolean; without: string; answer: (a: DeviceLoginAnswer | null) => void };

/**
 * withLogin(start) runs start, and again with a login if the server asks for one.
 * It resolves to undefined when the person closes the prompt: nothing was started.
 * Render `prompt` in the same component.
 */
export function useDeviceLogin(without: string): {
  withLogin: <T>(start: (login: DeviceLoginAnswer) => Promise<T>) => Promise<T | undefined>;
  prompt: ReactNode;
} {
  const [asked, setAsked] = useState<Asked | null>(null);
  const open = useRef<Asked | null>(null);
  // A page that goes away answers "closed", so no action waits forever.
  useEffect(() => () => { open.current?.answer(null); }, []);

  const withLogin = useCallback(async <T,>(start: (login: DeviceLoginAnswer) => Promise<T>): Promise<T | undefined> => {
    try {
      return await start({});
    } catch (e) {
      if (!(e instanceof DeviceLoginNeededError)) throw e;
      const answer = await new Promise<DeviceLoginAnswer | null>((resolve) => {
        const a: Asked = { kept: e.kept, without, answer: (v) => { open.current = null; setAsked(null); resolve(v); } };
        open.current = a;
        setAsked(a);
      });
      return answer === null ? undefined : start(answer);
    }
  }, [without]);

  return { withLogin, prompt: asked && <Prompt asked={asked} /> };
}

function Prompt({ asked }: { asked: Asked }) {
  const [username, setUsername] = useState("");
  const [useKey, setUseKey] = useState(false);
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const ready = username.trim() !== "" && (useKey ? key.trim() !== "" : password !== "");

  const submit = () => {
    const name = username.trim();
    asked.answer({ login: useKey ? { username: name, key, ...(passphrase ? { passphrase } : {}) } : { username: name, password } });
  };

  return (
    <Modal title="Device login" subtitle="No login is saved for this device. Use your own." onClose={() => asked.answer(null)}>
      <form autoComplete="off" style={{ display: "grid", gap: 14 }} data-testid="device-login-prompt" onSubmit={(e) => { e.preventDefault(); if (ready) submit(); }}>
        <div className="seg-mini" style={{ justifySelf: "start" }} role="radiogroup" aria-label="Sign in to the device with">
          {[false, true].map((k) => (
            <button key={String(k)} type="button" role="radio" aria-checked={useKey === k} className={useKey === k ? "on" : ""} onClick={() => setUseKey(k)}>
              {k ? "Private key" : "Password"}
            </button>
          ))}
        </div>
        <div className="form-field">
          <label className="form-label" htmlFor="dlp-user">Device username</label>
          <input id="dlp-user" className="form-input" value={username} maxLength={64} autoComplete="off" spellCheck={false} onChange={(e) => setUsername(e.target.value)} />
        </div>
        {useKey && (
          <div className="form-field">
            <label className="form-label" htmlFor="dlp-key">Private key</label>
            <textarea id="dlp-key" className="form-input mono" rows={4} value={key} autoComplete="off" spellCheck={false}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" onChange={(e) => setKey(e.target.value)} />
          </div>
        )}
        <div className="form-field">
          <label className="form-label" htmlFor="dlp-secret">{useKey ? "Passphrase (optional)" : "Device password"}</label>
          <input id="dlp-secret" type="password" className="form-input" maxLength={256} autoComplete="off" aria-describedby="dlp-hint"
            value={useKey ? passphrase : password} onChange={(e) => (useKey ? setPassphrase : setPassword)(e.target.value)} />
          <span className="form-hint" id="dlp-hint">{asked.kept ? "Kept in memory until you sign out, for confirmed devices only. Never stored." : "Used for this action only. Never stored."}</span>
        </div>
        <div className="cfg-toolbar">
          <button type="submit" className="btn accent" disabled={!ready}>Sign in</button>
          <OutlinedButton onClick={() => asked.answer({ without_login: true })}>{asked.without}</OutlinedButton>
        </div>
      </form>
    </Modal>
  );
}
