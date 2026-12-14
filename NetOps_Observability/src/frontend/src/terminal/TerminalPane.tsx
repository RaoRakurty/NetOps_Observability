// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TerminalPane — one pane of the console: the sign-in card until the session
// opens, then the terminal itself. The pane owns nothing long-lived: its
// TerminalSession is created and disposed by the workspace.

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import Icon from "../components/Icon";
import type { Credentials, KeptLogin, SessionDeps, TerminalSession } from "./session";

export interface PaneDevice { id: string; name: string; address: string }

/** The sign-in card. Credentials go to the session's memory only. */
const sentence = (s: string) => `${s.charAt(0).toUpperCase()}${s.slice(1)}.`;

function ConnectCard({ device, defaultUser, kept, onForget, onConnect, busy, error }: {
  device: PaneDevice; defaultUser: string; kept: KeptLogin; onForget: () => void;
  onConnect: (c: Credentials) => void; busy: boolean; error: string | null;
}) {
  const [username, setUsername] = useState(defaultUser);
  const [password, setPassword] = useState("");
  const [key, setKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [port, setPort] = useState(22);
  const [useKey, setUseKey] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const useSession = !!kept.username;
  const canGo = (useSession || (!!username.trim() && (useKey ? !!key.trim() : !!password))) && port >= 1 && port <= 65535;
  const nothing = { username: "", password: "", key: "", passphrase: "", port, useSession: true };

  return (
    <form className="ct-connect" onSubmit={(e) => { e.preventDefault(); if (canGo && !busy) onConnect(useSession ? nothing : { username, password: useKey ? "" : password, key: useKey ? key : "", passphrase: useKey ? passphrase : "", port }); }}>
      <div className="ct-connect-head">
        <span className="ct-connect-icon" aria-hidden><Icon name="code" size={18} /></span>
        <div>
          <div className="ct-connect-title">{device.name}</div>
          <div className="ct-connect-addr">{device.address || "No address"} · SSH</div>
        </div>
      </div>
      {useSession ? (
        <div className="ct-connect-row">
          <p className="ct-kept" data-testid="terminal-kept-login">Signs in as <strong>{kept.username}</strong>, {kept.correlix ? "your Correlix sign-in." : "the login you typed earlier."}</p>
          <label className="ct-field ct-field-port">
            <span>Port</span>
            <input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value) || 22)} />
          </label>
        </div>
      ) : (<>
      {kept.reason && <p className="ct-kept" role="note">{sentence(kept.reason)}</p>}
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
      </>)}
      {error && <p className="ct-error" role="alert">{error}</p>}
      <div className="ct-connect-foot">
        {useSession
          ? <button type="button" className="ct-link" onClick={onForget}>Use another login</button>
          : <span className="ct-note">{kept.once_per_session ? "Kept in memory until you sign out. Never stored." : "Sent once over the encrypted connection. Never stored."}</span>}
        <button type="submit" className="ct-primary" disabled={!canGo || busy}>{busy ? "Connecting…" : "Connect"}</button>
      </div>
    </form>
  );
}

const ASKS: KeptLogin = { once_per_session: false };

export default function TerminalPane({ session, device, deps, active, defaultUser, onActivate, onUser }: {
  session: TerminalSession;
  deps: Pick<SessionDeps, "keptLogin" | "forgetLogin">;
  device: PaneDevice;
  active: boolean;
  defaultUser: string;
  onActivate: () => void;
  onUser: (u: string) => void;
}) {
  const host = useRef<HTMLDivElement | null>(null);
  const st = useSyncExternalStore(session.subscribe, session.getState);
  const [started, setStarted] = useState(false);
  // null while it is being looked up. A failed lookup asks, as always.
  const [kept, setKept] = useState<KeptLogin | null>(deps.keptLogin ? null : ASKS);
  useEffect(() => {
    if (started || !deps.keptLogin) return;
    let live = true;
    deps.keptLogin(device.id).then((k) => { if (live) setKept(k); }, () => { if (live) setKept(ASKS); });
    return () => { live = false; };
  }, [deps, device.id, started]);
  const forget = () => {
    setKept((k) => ({ once_per_session: !!k?.once_per_session }));
    if (kept?.correlix) return; // it stays the choice for the next connection
    void deps.forgetLogin?.(device.id).catch(() => undefined); // typing a new one replaces it anyway
  };
  // A kept login that failed is not simply sent again: the device may have
  // rejected it. The card says what can be used now.
  const signInAgain = () => { setKept(deps.keptLogin ? null : ASKS); setStarted(false); };

  useEffect(() => {
    if (started && host.current) void session.mount(host.current);
  }, [session, started]);
  useEffect(() => { if (active && st.phase === "open") session.focus(); }, [active, st.phase, session]);

  const showCard = !started || (st.phase === "error" && st.openedAt === null && !st.canReconnect);

  return (
    <div className={`ct-pane${active ? " active" : ""}`} onMouseDown={onActivate} data-testid="terminal-pane">
      {showCard && !started && kept ? (
        <div className="ct-pane-center">
          <ConnectCard device={device} defaultUser={defaultUser} kept={kept} onForget={forget} busy={false} error={null}
            onConnect={(c) => { if (!c.useSession) onUser(c.username.trim()); setStarted(true); setTimeout(() => { void session.connect(c); }, 0); }} />
        </div>
      ) : null}
      <div ref={host} className="ct-xterm" hidden={!started} aria-label={`Terminal for ${device.name}`} />
      {started && st.phase === "connecting" && <div className="ct-pane-overlay" role="status"><span className="ct-spinner" aria-hidden />Connecting to {device.name}…</div>}
      {started && (st.phase === "closed" || st.phase === "error") && st.canReconnect && (
        <div className="ct-pane-banner" role="status">
          <span>{st.messageKind === "error" && st.message ? st.message : "The session ended."}</span>
          {st.usesSessionLogin
            ? <button type="button" className="ct-primary ct-small" onClick={signInAgain} data-testid="terminal-sign-in">Connect again</button>
            : <button type="button" className="ct-primary ct-small" onClick={() => { void session.reconnect(); }} data-testid="terminal-reconnect">Reconnect</button>}
        </div>
      )}
    </div>
  );
}
