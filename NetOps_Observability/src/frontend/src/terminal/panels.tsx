// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The console's small panels: status bar, search bar, snippets, settings and
// the multi-line paste confirmation. Each is a plain component over props.

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import Icon from "../components/Icon";
import type { SessionState, TerminalSession } from "./session";
import { FONT_FAMILIES, MAX_SNIPPET_CHARS, pasteLines, type Snippet, type TerminalPrefs } from "./prefs";
import { TERMINAL_THEMES } from "./themes";
import type { PaneDevice } from "./TerminalPane";

/** "Connected", "Connecting", … — the word that always rides with the dot. */
export function phaseWord(s: Pick<SessionState, "phase" | "openedAt">): string {
  switch (s.phase) {
    case "idle": return "Not connected";
    case "connecting": return "Connecting";
    case "open": return "Connected";
    case "closed": return "Closed";
    case "error": return s.openedAt === null ? "Failed" : "Disconnected";
  }
}
export function phaseTone(p: SessionState["phase"]): "ok" | "warn" | "bad" | "off" {
  return p === "open" ? "ok" : p === "connecting" ? "warn" : p === "error" ? "bad" : "off";
}

/** 0:07, 12:03, 1:02:09 */
export function fmtDuration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  const mm = h ? String(m).padStart(2, "0") : String(m);
  return `${h ? `${h}:` : ""}${mm}:${String(sec).padStart(2, "0")}`;
}

/** A short form of an SSH server banner: "SSH-2.0-Cisco-1.25" → "Cisco-1.25". */
export function shortServer(v: string | null): string | null {
  if (!v) return null;
  return v.replace(/^SSH-\d+\.\d+-/, "").slice(0, 32) || null;
}

export function StatusBar({ session, device }: { session: TerminalSession | null; device: PaneDevice | null }) {
  const noop = () => () => undefined;
  const st = useSyncExternalStore(session?.subscribe ?? noop, session?.getState ?? (() => null));
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (st?.phase !== "open") return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [st?.phase]);
  if (!session || !st || !device) return <footer className="ct-status" />;
  const since = st.openedAt ? fmtDuration((st.phase === "open" ? now : st.closedAt ?? now) - st.openedAt) : null;
  const server = shortServer(st.serverVersion);
  return (
    <footer className="ct-status" data-testid="terminal-status">
      <span className="ct-status-item"><span className="ct-dot" data-tone={phaseTone(st.phase)} aria-hidden />{phaseWord(st)}</span>
      <span className="ct-status-item ct-strong">{device.name}</span>
      {device.address && <span className="ct-status-item ct-mono">{device.address}</span>}
      <span className="ct-status-item" title={st.serverVersion ?? "SSH protocol 2"}>SSH-2{server ? ` · ${server}` : ""}</span>
      {st.hostKey && (
        <span className="ct-status-item ct-mono" title={`${st.hostKey.firstSeen ? "Host key recorded on first connect" : "Host key verified"}: ${st.hostKey.fingerprint}`}>
          <Icon name={st.hostKey.firstSeen ? "key" : "lock"} size={13} />{st.hostKey.fingerprint.replace(/^SHA256:/, "").slice(0, 10)}…
        </span>
      )}
      <span className="ct-spacer" />
      {since && <span className="ct-status-item ct-mono" title="Session duration"><Icon name="clock" size={13} />{since}</span>}
      {st.transport && (
        <span className="ct-status-item" data-testid="terminal-transport"
          title={st.transport === "http"
            ? "Connected over a secure HTTPS stream — WebSockets are blocked on this network (proxy, VPN or firewall)"
            : "Connected over a WebSocket"}>
          {st.transport === "http" ? "Secure stream" : "WebSocket"}
        </span>
      )}
      <span className="ct-status-item ct-mono" title="Terminal size">{st.cols}×{st.rows}</span>
      <span className="ct-status-item" title={st.renderer === "webgl" ? "GPU (WebGL) renderer" : "DOM renderer (WebGL unavailable)"}>{st.renderer === "webgl" ? "WebGL" : "DOM"}</span>
    </footer>
  );
}

export function SearchBar({ session, onClose }: { session: TerminalSession; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [cs, setCs] = useState(false);
  const [rx, setRx] = useState(false);
  const [miss, setMiss] = useState(false);
  const ref = useRef<HTMLInputElement | null>(null);
  useEffect(() => { ref.current?.focus(); return () => session.clearFind(); }, [session]);
  const go = (dir: "next" | "prev") => {
    let ok = false;
    try { ok = session.find(q, dir, { caseSensitive: cs, regex: rx }); } catch { ok = false; }
    setMiss(!!q && !ok);
  };
  return (
    <div className="ct-search" role="search" data-testid="terminal-search">
      <Icon name="search" size={14} />
      <input ref={ref} value={q} placeholder="Find in output" aria-label="Find in output" spellCheck={false}
        className={miss ? "miss" : ""}
        onChange={(e) => { setQ(e.target.value); setMiss(false); }}
        onKeyDown={(e) => {
          if (e.key === "Enter") { e.preventDefault(); go(e.shiftKey ? "prev" : "next"); }
          if (e.key === "Escape") { e.preventDefault(); onClose(); session.focus(); }
        }} />
      <button type="button" className={`ct-chip${cs ? " on" : ""}`} aria-pressed={cs} title="Match case" onClick={() => setCs(!cs)}>Aa</button>
      <button type="button" className={`ct-chip${rx ? " on" : ""}`} aria-pressed={rx} title="Regular expression" onClick={() => setRx(!rx)}>.*</button>
      <button type="button" className="ct-icon" title="Previous (Shift+Enter)" aria-label="Previous match" onClick={() => go("prev")}><Icon name="arrow-up" size={14} /></button>
      <button type="button" className="ct-icon" title="Next (Enter)" aria-label="Next match" onClick={() => go("next")}><Icon name="arrow-down" size={14} /></button>
      <button type="button" className="ct-icon" title="Close (Esc)" aria-label="Close search" onClick={() => { onClose(); session.focus(); }}><Icon name="close" size={14} /></button>
    </div>
  );
}

export function SnippetsPanel({ snippets, onUse, onChange, onClose }: {
  snippets: Snippet[]; onUse: (s: Snippet) => void; onChange: (s: Snippet[]) => void; onClose: () => void;
}) {
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [cmd, setCmd] = useState("");
  const add = () => {
    if (!name.trim() || !cmd.trim()) return;
    onChange([...snippets, { id: `u-${Date.now().toString(36)}`, name: name.trim(), command: cmd.slice(0, MAX_SNIPPET_CHARS) }]);
    setName(""); setCmd(""); setAdding(false);
  };
  return (
    <div className="ct-pop" role="dialog" aria-label="Snippets" data-testid="terminal-snippets" onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
      <div className="ct-pop-head"><span>Snippets</span><span className="ct-pop-hint">Typed at the prompt — you press Enter</span></div>
      <ul className="ct-snips">
        {snippets.map((s) => (
          <li key={s.id}>
            <button type="button" className="ct-snip" onClick={() => onUse(s)} title={s.command}>
              <span className="ct-snip-name">{s.name}</span>
              <span className="ct-snip-cmd">{s.command}</span>
            </button>
            <button type="button" className="ct-icon ct-snip-del" aria-label={`Remove ${s.name}`} title="Remove" onClick={() => onChange(snippets.filter((x) => x.id !== s.id))}><Icon name="close" size={13} /></button>
          </li>
        ))}
        {snippets.length === 0 && <li className="ct-empty">No snippets.</li>}
      </ul>
      {adding ? (
        <div className="ct-snip-form">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" aria-label="Snippet name" maxLength={80} autoFocus />
          <textarea value={cmd} onChange={(e) => setCmd(e.target.value)} placeholder="show interfaces status" aria-label="Command" rows={2} spellCheck={false} />
          <div className="ct-row-end">
            <button type="button" className="ct-ghost" onClick={() => setAdding(false)}>Cancel</button>
            <button type="button" className="ct-primary ct-small" onClick={add} disabled={!name.trim() || !cmd.trim()}>Add</button>
          </div>
        </div>
      ) : (
        <button type="button" className="ct-ghost ct-add" onClick={() => setAdding(true)}><Icon name="plus" size={14} />New snippet</button>
      )}
    </div>
  );
}

export function SettingsPanel({ prefs, onChange, onClose }: { prefs: TerminalPrefs; onChange: (p: TerminalPrefs) => void; onClose: () => void }) {
  const set = <K extends keyof TerminalPrefs>(k: K, v: TerminalPrefs[K]) => onChange({ ...prefs, [k]: v });
  return (
    <div className="ct-pop ct-pop-settings" role="dialog" aria-label="Terminal settings" data-testid="terminal-settings" onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
      <div className="ct-pop-head"><span>Appearance</span></div>
      <div className="ct-themes" role="radiogroup" aria-label="Theme">
        {TERMINAL_THEMES.map((t) => (
          <button key={t.id} type="button" role="radio" aria-checked={prefs.theme === t.id} className={`ct-theme${prefs.theme === t.id ? " on" : ""}`} onClick={() => set("theme", t.id)}>
            <span className="ct-swatch" style={{ background: t.xterm.background, color: t.xterm.foreground }} aria-hidden>
              <i style={{ background: t.xterm.red }} /><i style={{ background: t.xterm.green }} /><i style={{ background: t.xterm.blue }} /><i style={{ background: t.xterm.yellow }} />
            </span>
            {t.label}
          </button>
        ))}
      </div>
      <div className="ct-set-grid">
        <label>Font
          <select value={prefs.fontFamily} onChange={(e) => set("fontFamily", e.target.value)}>
            {FONT_FAMILIES.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
          </select>
        </label>
        <label>Size
          <span className="ct-stepper">
            <button type="button" aria-label="Smaller text" onClick={() => set("fontSize", Math.max(11, prefs.fontSize - 1))}>−</button>
            <output aria-live="polite">{prefs.fontSize}px</output>
            <button type="button" aria-label="Larger text" onClick={() => set("fontSize", Math.min(18, prefs.fontSize + 1))}>+</button>
          </span>
        </label>
        <label>Line height
          <select value={prefs.lineHeight} onChange={(e) => set("lineHeight", Number(e.target.value))}>
            {[1, 1.1, 1.2, 1.25, 1.3, 1.4, 1.5].map((n) => <option key={n} value={n}>{n.toFixed(2)}</option>)}
          </select>
        </label>
        <label>Cursor
          <span className="ct-seg ct-seg-sm" role="radiogroup" aria-label="Cursor style">
            {(["block", "bar", "underline"] as const).map((c) => (
              <button key={c} type="button" role="radio" aria-checked={prefs.cursorStyle === c} className={prefs.cursorStyle === c ? "on" : ""} onClick={() => set("cursorStyle", c)}>{c[0].toUpperCase() + c.slice(1)}</button>
            ))}
          </span>
        </label>
        <label>Scrollback
          <select value={prefs.scrollback} onChange={(e) => set("scrollback", Number(e.target.value))}>
            {[1000, 5000, 10000, 25000, 50000].map((n) => <option key={n} value={n}>{n.toLocaleString()} lines</option>)}
          </select>
        </label>
      </div>
      <div className="ct-checks">
        <label><input type="checkbox" checked={prefs.cursorBlink} onChange={(e) => set("cursorBlink", e.target.checked)} />Blinking cursor</label>
        <label><input type="checkbox" checked={prefs.copyOnSelect} onChange={(e) => set("copyOnSelect", e.target.checked)} />Copy on select</label>
        <label><input type="checkbox" checked={prefs.pasteProtection} onChange={(e) => set("pasteProtection", e.target.checked)} />Confirm multi-line paste</label>
      </div>
    </div>
  );
}

export function PasteConfirm({ text, onPaste, onCancel }: { text: string; onPaste: () => void; onCancel: () => void }) {
  const lines = pasteLines(text);
  const preview = text.replace(/\r\n?/g, "\n").split("\n").slice(0, 8).join("\n");
  const ok = useRef<HTMLButtonElement | null>(null);
  useEffect(() => { ok.current?.focus(); }, []);
  return (
    <div className="ct-confirm" role="alertdialog" aria-label="Confirm paste" data-testid="terminal-paste-confirm"
      onKeyDown={(e) => { if (e.key === "Escape") { e.preventDefault(); onCancel(); } }}>
      <div className="ct-confirm-card">
        <div className="ct-confirm-title">Paste {lines} line{lines === 1 ? "" : "s"}?</div>
        <p className="ct-confirm-sub">Each line runs on the device when it arrives.</p>
        <pre className="ct-confirm-pre">{preview}{lines > 8 ? "\n…" : ""}</pre>
        <div className="ct-row-end">
          <button type="button" className="ct-ghost" onClick={onCancel}>Cancel</button>
          <button type="button" className="ct-primary ct-small" ref={ok} onClick={onPaste}>Paste</button>
        </div>
      </div>
    </div>
  );
}
