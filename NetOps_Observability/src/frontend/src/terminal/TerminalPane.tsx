// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TerminalPane — one pane of the console: the sign-in card until the session
// opens, then the terminal itself. The pane owns nothing long-lived: its
// TerminalSession is created and disposed by the workspace.

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import Icon from "../components/Icon";
import type { Credentials, TerminalSession } from "./session";

export interface PaneDevice { id: string; name: string; address: string }

/** The sign-in card. Credentials go to the session's memory only. */
function ConnectCard({ device, defaultUser, onConnect, busy, error }: {
  device: PaneDevice; defaultUser: string; onConnect: (c: Credentials) => void; busy: boolean; error: string | null;
}) {
  const [username, setUsername] = useState(defaultUser);
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [port, setPort] = useState(22);
  const [useKey, setUseKey] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const canGo = !!username.trim() && (useKey ? !!key.trim() : !!password) && port >= 1 && port <= 65535;

  return (
    <form className="ct-connect" onSubmit={(e) => { e.preventDefault(); if (canGo && !busy) onConnect({ username, password: useKey ? "" : password, key: useKey ? key : "", passphrase: useKey ? passphrase : "", port }); }}>
      <div className="ct-connect-head">
        <span className="ct-connect-icon" aria-hidden><Icon name="code" size={18} /></span>
        <div>
          <div className="ct-connect-title">{device.name}</div>
          <div className="ct-connect-addr">{device.address || "No address"} · SSH</div>
        </div>
      </div>
      <div className="ct-connect-row">
        <label className="ct-field">
          <span>Username</span>
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus={!defaultUser} spellCheck={false} />
        </label>
        <label className="ct-field ct-field-port">
          <span>Port</span>
          <input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value) || 22)} />
        </label>
      </div>
      <div className="ct-seg" role="radiogroup" aria-label="Sign in with">
        <button type="button" role="radio" aria-checked={!useKey} className={!useKey ? "on" : ""} onClick={() => setUseKey(false)}>Password</button>
        <button type="button" role="radio" aria-checked={useKey} className={useKey ? "on" : ""} onClick={() => setUseKey(true)}>Private key</button>
      </div>
      {useKey ? (
        <>
          <label className="ct-field">
            <span>Private key</span>
            <textarea rows={4} value={key} onChange={(e) => setKey(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" spellCheck={false} />
          </label>
          <label className="ct-field">
            <span>Passphrase</span>
            <input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} placeholder="Optional" autoComplete="off" />
          </label>
        </>
      ) : (
        <label className="ct-field">
          <span>Password</span>
          <span className="ct-pw">
            <input type={showPw ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus={!!defaultUser} />
            <button type="button" onClick={() => setShowPw((s) => !s)} aria-label={showPw ? "Hide password" : "Show password"} aria-pressed={showPw} tabIndex={-1}>
              <Icon name={showPw ? "eye-off" : "eye"} size={15} />
            </button>
          </span>
        </label>
      )}
      {error && <p className="ct-error" role="alert">{error}</p>}
      <div className="ct-connect-foot">
        <span className="ct-note">Sent once over the encrypted connection. Never stored.</span>
        <button type="submit" className="ct-primary" disabled={!canGo || busy}>{busy ? "Connecting…" : "Connect"}</button>
      </div>
    </form>
  );
}

export default function TerminalPane({ session, device, active, defaultUser, onActivate, onUser }: {
  session: TerminalSession;
  device: PaneDevice;
  active: boolean;
  defaultUser: string;
  onActivate: () => void;
  onUser: (u: string) => void;
}) {
  const host = useRef<HTMLDivElement | null>(null);
  const st = useSyncExternalStore(session.subscribe, session.getState);
  const [started, setStarted] = useState(false);

  useEffect(() => {
    if (started && host.current) void session.mount(host.current);
  }, [session, started]);
  useEffect(() => { if (active && st.phase === "open") session.focus(); }, [active, st.phase, session]);

  const showCard = !started || (st.phase === "error" && st.openedAt === null && !st.canReconnect);

  return (
    <div className={`ct-pane${active ? " active" : ""}`} onMouseDown={onActivate} data-testid="terminal-pane">
      {showCard && !started ? (
        <div className="ct-pane-center">
          <ConnectCard device={device} defaultUser={defaultUser} busy={false} error={null}
            onConnect={(c) => { onUser(c.username.trim()); setStarted(true); setTimeout(() => { void session.connect(c); }, 0); }} />
        </div>
      ) : null}
      <div ref={host} className="ct-xterm" hidden={!started} aria-label={`Terminal for ${device.name}`} />
      {started && st.phase === "connecting" && <div className="ct-pane-overlay" role="status"><span className="ct-spinner" aria-hidden />Connecting to {device.name}…</div>}
      {started && (st.phase === "closed" || st.phase === "error") && st.canReconnect && (
        <div className="ct-pane-banner" role="status">
          <span>{st.messageKind === "error" && st.message ? st.message : "The session ended."}</span>
          <button type="button" className="ct-primary ct-small" onClick={() => { void session.reconnect(); }} data-testid="terminal-reconnect">Reconnect</button>
        </div>
      )}
    </div>
  );
}
