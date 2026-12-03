// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TerminalSession — one SSH session: an xterm.js terminal, its add-ons, and the
// WebSocket to the Go gateway (/api/devices/{id}/ssh, device_ssh.go). The wire
// protocol is the gateway's, unchanged:
//
//   client → server   text   first frame: {username, password|key, passphrase, port, cols, rows}
//                     text   {type:"resize", cols, rows}
//                     binary keystrokes (UTF-8)
//   server → client   text   {type:"error"|"status"|"hostkey"|"connected", …}
//                     binary device output
//
// SECURITY
//   · The socket URL carries only a one-time ticket (POST …/ssh-ticket); the
//     session JWT never appears in a URL (nginx logs request lines).
//   · Credentials live only in this object's memory, for this tab's life, so
//     Reconnect can resend them after a dropped connection. They are never
//     written to storage, never logged, and are wiped on dispose(). Reconnect is
//     always an operator action: no automatic credential replay, so a wrong
//     password can never loop into a device lockout.
//   · Device output is written to the terminal as bytes; links open with
//     noopener; nothing from the device is ever rendered as HTML.
//
// RESOURCES: dispose() closes the socket, disconnects the ResizeObserver,
// removes every listener and disposes the terminal and its add-ons. The WebGL
// renderer falls back to the DOM renderer when WebGL is unavailable or its
// context is lost.

import type { ITerminalOptions, Terminal as XTerm } from "@xterm/xterm";
import type { TerminalPrefs } from "./prefs";
import { fontCss } from "./prefs";
import { themeById } from "./themes";

export type Phase = "idle" | "connecting" | "open" | "closed" | "error";
export type Renderer = "webgl" | "dom";

export interface Credentials {
  username: string;
  password: string;
  key: string;
  passphrase: string;
  port: number;
}

export interface SessionState {
  phase: Phase;
  renderer: Renderer;
  /** Epoch ms when the shell opened; null before. */
  openedAt: number | null;
  closedAt: number | null;
  /** The last error or status line from the gateway. */
  message: string | null;
  messageKind: "error" | "status" | null;
  hostKey: { fingerprint: string; firstSeen: boolean } | null;
  serverVersion: string | null;
  cols: number;
  rows: number;
  /** The operator closed it (vs a drop): no Reconnect prompt. */
  closedByUser: boolean;
  canReconnect: boolean;
}

/** The pieces of xterm.js the session uses — a seam so tests can run without a
 *  real canvas. */
export interface TerminalLike {
  cols: number;
  rows: number;
  options: ITerminalOptions;
  open(el: HTMLElement): void;
  write(data: string | Uint8Array, cb?: () => void): void;
  writeln(data: string): void;
  paste(text: string): void;
  focus(): void;
  clear(): void;
  getSelection(): string;
  hasSelection(): boolean;
  onData(cb: (d: string) => void): { dispose(): void };
  onSelectionChange(cb: () => void): { dispose(): void };
  loadAddon(addon: unknown): void;
  dispose(): void;
  unicode?: { activeVersion: string };
}

export interface SessionDeps {
  getTicket(deviceId: string): Promise<{ ticket: string }>;
  openSocket(url: string): WebSocket;
  createTerminal(opts: ITerminalOptions): TerminalLike;
  /** Resolve once the terminal font can be measured (xterm sizes its grid from
   *  glyph metrics at open; a late font means a wrong grid). Optional. */
  fontsReady?(fontCss: string, sizePx: number): Promise<void>;
  /** Optional add-ons; absent in tests. */
  addons?: () => Promise<{
    fit: { fit(): void; proposeDimensions?(): { cols: number; rows: number } | undefined };
    search: { findNext(t: string, o?: object): boolean; findPrevious(t: string, o?: object): boolean; clearDecorations?(): void };
    extras: unknown[];
    webgl: (() => { onContextLoss(cb: () => void): void; dispose(): void }) | null;
  }>;
  location?: { protocol: string; host: string };
}

/** The WebSocket URL for a device terminal. The ONLY credential in it is the
 *  one-time ticket — never the session JWT. */
/** Shown when the WebSocket fails before it opens, after a ticket was issued. */
export const SOCKET_BLOCKED_MESSAGE =
  "Couldn't open a live connection to Correlix. A proxy, VPN or firewall between your browser and Correlix may be blocking WebSockets.";

export function sshSocketUrl(deviceId: string, ticket: string, loc: { protocol: string; host: string } = location): string {
  const proto = loc.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${loc.host}/api/devices/${encodeURIComponent(deviceId)}/ssh?ticket=${encodeURIComponent(ticket)}`;
}

export function terminalOptions(p: TerminalPrefs): ITerminalOptions {
  return {
    fontFamily: fontCss(p.fontFamily),
    fontSize: p.fontSize,
    lineHeight: p.lineHeight,
    letterSpacing: 0,
    cursorStyle: p.cursorStyle,
    cursorBlink: p.cursorBlink,
    cursorInactiveStyle: "outline",
    scrollback: p.scrollback,
    theme: themeById(p.theme).xterm,
    allowProposedApi: true, // unicode11 + search decorations
    macOptionIsMeta: true,
    rightClickSelectsWord: true,
    smoothScrollDuration: 80,
    fastScrollModifier: "shift",
    drawBoldTextInBrightColors: true,
    minimumContrastRatio: 1,
  };
}

const RESIZE_DEBOUNCE_MS = 40;
// WebSocket.OPEN, as a constant: the debounced resize can fire after the page
// (or a test) has torn the WebSocket global down, and reading it then throws.
const WS_OPEN = 1;
const enc = new TextEncoder();

export class TerminalSession {
  readonly deviceId: string;
  private deps: SessionDeps;
  private prefs: TerminalPrefs;
  private term: TerminalLike | null = null;
  private ws: WebSocket | null = null;
  private creds: Credentials | null = null;
  private fit: { fit(): void } | null = null;
  private search: { findNext(t: string, o?: object): boolean; findPrevious(t: string, o?: object): boolean; clearDecorations?(): void } | null = null;
  private webgl: { dispose(): void } | null = null;
  private observer: ResizeObserver | null = null;
  private resizeTimer: ReturnType<typeof setTimeout> | null = null;
  private disposers: (() => void)[] = [];
  private listeners = new Set<() => void>();
  private disposed = false;
  private state: SessionState = {
    phase: "idle", renderer: "dom", openedAt: null, closedAt: null, message: null, messageKind: null,
    hostKey: null, serverVersion: null, cols: 80, rows: 24, closedByUser: false, canReconnect: false,
  };
  /** Paste interception: the workspace asks the operator, then calls back. */
  onPasteRequest: ((text: string, accept: () => void) => void) | null = null;

  constructor(deviceId: string, prefs: TerminalPrefs, deps: SessionDeps) {
    this.deviceId = deviceId;
    this.prefs = prefs;
    this.deps = deps;
  }

  // ── state for React (useSyncExternalStore) ────────────────────────────────
  subscribe = (fn: () => void): (() => void) => { this.listeners.add(fn); return () => { this.listeners.delete(fn); }; };
  getState = (): SessionState => this.state;
  private set(patch: Partial<SessionState>): void {
    this.state = { ...this.state, ...patch };
    for (const fn of this.listeners) fn();
  }

  // ── mounting ──────────────────────────────────────────────────────────────
  /** Create the terminal in `host`. Idempotent per host. */
  async mount(host: HTMLElement): Promise<void> {
    if (this.term || this.disposed) return;
    if (this.deps.fontsReady) {
      try { await this.deps.fontsReady(fontCss(this.prefs.fontFamily), this.prefs.fontSize); } catch { /* measure with what is there */ }
      if (this.term || this.disposed) return;
    }
    const term = this.deps.createTerminal(terminalOptions(this.prefs));
    this.term = term;
    term.open(host);
    if (this.deps.addons) {
      try {
        const a = await this.deps.addons();
        if (this.disposed) return;
        term.loadAddon(a.fit);
        term.loadAddon(a.search);
        for (const x of a.extras) term.loadAddon(x);
        if (term.unicode) term.unicode.activeVersion = "11";
        this.fit = a.fit;
        this.search = a.search;
        if (a.webgl) {
          try {
            const gl = a.webgl();
            gl.onContextLoss(() => { gl.dispose(); this.webgl = null; this.set({ renderer: "dom" }); });
            term.loadAddon(gl);
            this.webgl = gl;
            this.set({ renderer: "webgl" });
          } catch {
            this.set({ renderer: "dom" }); // no WebGL2: the DOM renderer carries on
          }
        }
      } catch {
        /* add-ons failed to load: the bare terminal still works */
      }
    }
    // Keystrokes → device.
    const d1 = term.onData((d) => { if (this.ws?.readyState === WS_OPEN) this.ws.send(enc.encode(d)); });
    const d2 = term.onSelectionChange(() => {
      if (this.prefs.copyOnSelect && term.hasSelection()) void navigator.clipboard?.writeText(term.getSelection()).catch(() => undefined);
    });
    this.disposers.push(() => d1.dispose(), () => d2.dispose());

    // Paste protection: catch the paste before xterm sends it.
    const onPaste = (e: ClipboardEvent) => {
      const text = e.clipboardData?.getData("text/plain") ?? "";
      if (!this.onPasteRequest || !/[\r\n]/.test(text) || !this.prefs.pasteProtection) return;
      e.preventDefault();
      e.stopPropagation();
      this.onPasteRequest(text, () => this.term?.paste(text));
    };
    host.addEventListener("paste", onPaste, true);
    this.disposers.push(() => host.removeEventListener("paste", onPaste, true));

    // Smooth resizing: follow the host box, debounced; tell the PTY.
    if (typeof ResizeObserver !== "undefined") {
      this.observer = new ResizeObserver(() => this.scheduleFit());
      this.observer.observe(host);
    }
    this.scheduleFit();
  }

  private scheduleFit(): void {
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.resizeTimer = setTimeout(() => this.fitNow(), RESIZE_DEBOUNCE_MS);
  }

  /** Fit to the host now and, if the grid changed, resize the PTY. */
  fitNow(): void {
    const term = this.term;
    if (!term || this.disposed) return;
    try { this.fit?.fit(); } catch { /* host not laid out yet */ }
    if (term.cols !== this.state.cols || term.rows !== this.state.rows) {
      this.set({ cols: term.cols, rows: term.rows });
      if (this.ws?.readyState === WS_OPEN) this.ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
    }
  }

  // ── connecting ────────────────────────────────────────────────────────────
  async connect(creds: Credentials): Promise<void> {
    if (this.disposed || this.state.phase === "connecting" || this.state.phase === "open") return;
    this.creds = { ...creds, username: creds.username.trim() };
    await this.open();
  }

  /** Operator-initiated: a fresh ticket, the in-memory credentials resent. */
  async reconnect(): Promise<void> {
    if (!this.creds || this.disposed || this.state.phase === "connecting" || this.state.phase === "open") return;
    this.term?.writeln("\r\n\x1b[2m— reconnecting —\x1b[0m");
    await this.open();
  }

  private async open(): Promise<void> {
    const creds = this.creds;
    if (!creds) return;
    this.set({ phase: "connecting", message: null, messageKind: null, closedByUser: false, canReconnect: false, closedAt: null });
    let ticket: string;
    try {
      ({ ticket } = await this.deps.getTicket(this.deviceId));
    } catch {
      this.set({ phase: "error", message: "Could not start the terminal session.", messageKind: "error", canReconnect: true });
      return;
    }
    if (this.disposed) return;
    const ws = this.deps.openSocket(sshSocketUrl(this.deviceId, ticket, this.deps.location ?? location));
    ws.binaryType = "arraybuffer";
    this.ws = ws;
    let gotError = false;

    ws.onopen = () => {
      const t = this.term;
      ws.send(JSON.stringify({
        username: creds.username,
        password: creds.key ? "" : creds.password,
        key: creds.key,
        passphrase: creds.key ? creds.passphrase : "",
        port: creds.port,
        cols: t?.cols ?? 80,
        rows: t?.rows ?? 24,
      }));
      this.set({ phase: "open", openedAt: Date.now() });
      t?.focus();
    };
    ws.onmessage = (ev: MessageEvent) => {
      if (typeof ev.data === "string") {
        let msg: Record<string, unknown>;
        try { msg = JSON.parse(ev.data); } catch { return; }
        if (msg.type === "error") {
          gotError = true;
          const m = String(msg.message ?? "The session failed.");
          this.set({ message: m, messageKind: "error" });
          this.term?.writeln(`\r\n\x1b[31m✗ ${m}\x1b[0m`);
        } else if (msg.type === "status") {
          const m = String(msg.message ?? "");
          this.set({ message: m, messageKind: "status" });
          this.term?.writeln(`\r\n\x1b[33m• ${m}\x1b[0m`);
        } else if (msg.type === "hostkey") {
          this.set({ hostKey: { fingerprint: String(msg.fingerprint ?? ""), firstSeen: !!msg.first_seen } });
        } else if (msg.type === "connected") {
          this.set({ serverVersion: typeof msg.server_version === "string" ? msg.server_version : null });
        }
        return;
      }
      this.term?.write(new Uint8Array(ev.data as ArrayBuffer));
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      const byUser = this.state.closedByUser;
      this.set({ phase: gotError ? "error" : "closed", closedAt: Date.now(), canReconnect: !byUser && !this.disposed });
      if (!this.disposed) this.term?.writeln("\r\n\x1b[2m— session closed —\x1b[0m");
    };
    ws.onerror = () => {
      // The ticket was just issued, so device login is on and the operator is
      // signed in: a socket that fails before it opens is the BROWSER failing
      // to reach Correlix over a WebSocket — typically a proxy, VPN or TLS-
      // inspecting gateway that passes HTTPS but drops the Upgrade (lab,
      // 2026-12-03: tickets reached nginx, no socket ever did). Say that.
      if (this.state.phase !== "open") this.set({ message: SOCKET_BLOCKED_MESSAGE, messageKind: "error" });
    };
  }

  /** Operator closes the session (keeps the tab and its scrollback). */
  disconnect(): void {
    if (!this.ws) return;
    this.set({ closedByUser: true });
    try { this.ws.close(1000, "closed by operator"); } catch { /* already closing */ }
  }

  // ── operator actions ──────────────────────────────────────────────────────
  /** Type text at the prompt without pressing Enter (snippets). */
  type(text: string): void {
    if (this.ws?.readyState === WS_OPEN) this.ws.send(enc.encode(text));
    this.term?.focus();
  }
  pasteText(text: string): void { this.term?.paste(text); }
  focus(): void { this.term?.focus(); }
  clear(): void { this.term?.clear(); }
  copySelection(): string {
    const sel = this.term?.hasSelection() ? this.term.getSelection() : "";
    if (sel) void navigator.clipboard?.writeText(sel).catch(() => undefined);
    return sel;
  }
  find(text: string, dir: "next" | "prev", opts: { caseSensitive?: boolean; regex?: boolean } = {}): boolean {
    if (!this.search || !text) return false;
    const c = themeById(this.prefs.theme).chrome;
    const o = { ...opts, decorations: { matchOverviewRuler: c.muted, activeMatchColorOverviewRuler: c.accent, matchBorder: c.muted, activeMatchBorder: c.accent } };
    return dir === "next" ? this.search.findNext(text, o) : this.search.findPrevious(text, o);
  }
  clearFind(): void { this.search?.clearDecorations?.(); }

  applyPrefs(p: TerminalPrefs): void {
    this.prefs = p;
    const t = this.term;
    if (!t) return;
    const o = terminalOptions(p);
    for (const k of ["fontFamily", "fontSize", "lineHeight", "cursorStyle", "cursorBlink", "scrollback", "theme"] as const) {
      (t.options as Record<string, unknown>)[k] = o[k];
    }
    this.scheduleFit();
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.creds = null;
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.observer?.disconnect();
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
      try { ws.close(1000, "tab closed"); } catch { /* already closed */ }
    }
    for (const d of this.disposers.splice(0)) { try { d(); } catch { /* best effort */ } }
    try { this.webgl?.dispose(); } catch { /* context already gone */ }
    try { this.term?.dispose(); } catch { /* already disposed */ }
    this.term = null;
    this.listeners.clear();
  }

  /** True while credentials are held (for tests: they must be gone after dispose). */
  get holdsCredentials(): boolean { return this.creds !== null; }
}

export type { XTerm };
