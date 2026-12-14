// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TerminalSession — one SSH session: an xterm.js terminal, its add-ons, and the
// connection to the Go gateway (device_ssh.go + internal/devicessh). Two
// transports carry the SAME gateway protocol (transport.ts):
//
//   WebSocket (primary)      /api/devices/{id}/ssh?ticket=…
//   HTTPS streaming          /api/devices/{id}/ssh/sessions[/stream|/input|/resize]
//
// Connect tries the WebSocket first. If it errors or closes BEFORE it opens, or
// has not opened within WS_OPEN_TIMEOUT_MS, the session falls back to HTTPS
// streaming automatically with a FRESH one-time ticket (tickets are single
// use) and the credentials still in memory — the operator retypes nothing.
// Once a WebSocket failure has been followed by a working fallback, this
// browser session remembers it (sessionStorage) and later terminals go
// straight to HTTPS. Only when BOTH fail does the console say so, naming what
// failed. (Lab, 2026-12-03: a VPN pool passed HTTPS but dropped every Upgrade.)
//
// WebSocket wire protocol (unchanged):
//   client → server   text   first frame: {username, password|key, passphrase, port, cols, rows}
//                     text   {type:"resize", cols, rows}
//                     binary keystrokes (UTF-8)
//   server → client   text   {type:"error"|"status"|"hostkey"|"connected", …}
//                     binary device output
//
// SECURITY
//   · The socket URL carries only a one-time ticket (POST …/ssh-ticket); the
//     session JWT never appears in a URL (nginx logs request lines). The HTTP
//     transport's session id rides a header, never a URL.
//   · Credentials live only in this object's memory, for this tab's life, so
//     Reconnect (and the automatic fallback) can resend them. They are never
//     written to storage, never logged, and are wiped on dispose(). Reconnect is
//     always an operator action: no automatic credential replay after a
//     session has opened, so a wrong password can never loop into a device
//     lockout — the fallback replays them at most once, and only when the
//     WebSocket never reached the gateway at all.
//   · Device output is written to the terminal as bytes; links open with
//     noopener; nothing from the device is ever rendered as HTML.
//
// RESOURCES: dispose() closes the transport, disconnects the ResizeObserver,
// removes every listener and disposes the terminal and its add-ons. The WebGL
// renderer falls back to the DOM renderer when WebGL is unavailable or its
// context is lost.

import type { ITerminalOptions, Terminal as XTerm } from "@xterm/xterm";
import type { TerminalPrefs } from "./prefs";
import { fontCss } from "./prefs";
import { themeById } from "./themes";
import {
  DEFAULT_HTTP_TIMING, HttpStreamTransport, WebSocketTransport,
  type ConnectFrame, type HttpDeps, type HttpTiming, type Transport, type TransportEvents, type TransportKind,
} from "./transport";

export type { TransportKind } from "./transport";

export type Phase = "idle" | "connecting" | "open" | "closed" | "error";
export type Renderer = "webgl" | "dom";

export interface Credentials {
  username: string;
  password: string;
  key: string;
  passphrase: string;
  port: number;
  /** The login typed earlier in this session, which only the server has. */
  useSession?: boolean;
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
  /** This connection uses the login typed earlier in this session. */
  usesSessionLogin: boolean;
  /** What carries the session: "websocket", "http" (HTTPS streaming), or null before one connected. */
  transport: TransportKind | null;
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

/** Where the "WebSockets are blocked here" memory lives (sessionStorage in the app). */
export interface FlagStore {
  getItem(k: string): string | null;
  setItem(k: string, v: string): void;
  removeItem(k: string): void;
}

/** The login typed earlier in this session: whether one is kept, and whose. */
export interface KeptLogin { once_per_session: boolean; username?: string; correlix?: boolean; reason?: string }

export interface SessionDeps {
  /** Absent: the console always asks. */
  keptLogin?(deviceId: string): Promise<KeptLogin>;
  forgetLogin?(deviceId: string): Promise<KeptLogin>;
  getTicket(deviceId: string): Promise<{ ticket: string }>;
  openSocket(url: string): WebSocket;
  /** The HTTPS-streaming fallback. Absent: WebSocket only (no fallback). */
  http?: HttpDeps;
  /** Per-browser-session memory that WebSockets are blocked. Optional. */
  storage?: FlagStore | null;
  /** How long the WebSocket may take to open before falling back (default 4 s). */
  wsOpenTimeoutMs?: number;
  /** HTTP transport tunables (tests). */
  httpTiming?: HttpTiming;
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

/** Shown when the WebSocket fails before it opens and no fallback is wired. */
export const SOCKET_BLOCKED_MESSAGE =
  "Couldn't open a live connection to Correlix. A proxy, VPN or firewall between your browser and Correlix may be blocking WebSockets.";

/** Shown only when BOTH transports failed — says what each one did. */
export function bothTransportsFailedMessage(ws: "error" | "timeout" | "skipped", http: string): string {
  const wsPart = ws === "timeout" ? "the WebSocket did not open in time"
    : ws === "skipped" ? "WebSockets were already found blocked in this browser session"
    : "the WebSocket was refused before it opened";
  return `Couldn't open a live connection to Correlix: ${wsPart}, and the secure-stream (HTTPS) fallback failed too (${http}). A proxy, VPN or firewall between your browser and Correlix may be blocking it.`;
}

/** sessionStorage key: WebSockets were proven blocked from this browser session. */
export const WS_BLOCKED_KEY = "correlix.terminal.wsBlocked";
export const WS_OPEN_TIMEOUT_MS = 4000;

/** The WebSocket URL for a device terminal. The ONLY credential in it is the
 *  one-time ticket — never the session JWT. */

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
const enc = new TextEncoder();

export class TerminalSession {
  readonly deviceId: string;
  private deps: SessionDeps;
  private prefs: TerminalPrefs;
  private term: TerminalLike | null = null;
  private transport: Transport | null = null;
  /** Bumped per connect attempt: events from a superseded attempt are ignored. */
  private attempt = 0;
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
    hostKey: null, serverVersion: null, cols: 80, rows: 24, closedByUser: false, canReconnect: false, usesSessionLogin: false, transport: null,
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
    const d1 = term.onData((d) => { if (this.state.phase === "open") this.transport?.send(enc.encode(d)); });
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
      if (this.state.phase === "open") this.transport?.resize(term.cols, term.rows);
    }
  }

  // ── connecting ────────────────────────────────────────────────────────────
  async connect(creds: Credentials): Promise<void> {
    if (this.disposed || this.state.phase === "connecting" || this.state.phase === "open") return;
    this.creds = { ...creds, username: creds.username.trim() };
    this.set({ usesSessionLogin: !!creds.useSession });
    await this.open();
  }

  /** Operator-initiated: a fresh ticket, the in-memory credentials resent. */
  async reconnect(): Promise<void> {
    if (!this.creds || this.disposed || this.state.phase === "connecting" || this.state.phase === "open") return;
    this.term?.writeln("\r\n\x1b[2m— reconnecting —\x1b[0m");
    await this.open();
  }

  private wsBlocked(): boolean {
    try { return this.deps.storage?.getItem(WS_BLOCKED_KEY) === "1"; } catch { return false; }
  }
  private rememberWsBlocked(blocked: boolean): void {
    try {
      if (blocked) this.deps.storage?.setItem(WS_BLOCKED_KEY, "1");
      else this.deps.storage?.removeItem(WS_BLOCKED_KEY);
    } catch { /* storage unavailable: just no memory */ }
  }

  private frame(creds: Credentials): ConnectFrame {
    const t = this.term;
    return {
      username: creds.username,
      password: creds.key ? "" : creds.password,
      key: creds.key,
      passphrase: creds.key ? creds.passphrase : "",
      port: creds.port,
      cols: t?.cols ?? 80,
      rows: t?.rows ?? 24,
      ...(creds.useSession ? { use_session_login: true } : {}),
    };
  }

  /** The handlers one connect attempt reports through; stale attempts are muted. */
  private events(attempt: number, kind: TransportKind): TransportEvents & { gotError(): boolean } {
    let gotError = false;
    const live = () => attempt === this.attempt && !this.disposed;
    return {
      gotError: () => gotError,
      onOpen: () => {
        if (!live()) return;
        this.set({ phase: "open", openedAt: Date.now(), transport: kind });
        this.term?.focus();
      },
      onControl: (msg) => {
        if (!live()) return;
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
      },
      onData: (bytes) => { if (live()) this.term?.write(bytes); },
      onClose: () => {
        if (!live()) return;
        this.transport = null;
        const byUser = this.state.closedByUser;
        this.set({ phase: gotError ? "error" : "closed", closedAt: Date.now(), canReconnect: !byUser && !this.disposed });
        this.term?.writeln("\r\n\x1b[2m— session closed —\x1b[0m");
      },
    };
  }

  private async open(): Promise<void> {
    const creds = this.creds;
    if (!creds) return;
    const attempt = ++this.attempt;
    this.set({ phase: "connecting", message: null, messageKind: null, closedByUser: false, canReconnect: false, closedAt: null, transport: null });
    const fail = (message: string) => {
      if (attempt !== this.attempt || this.disposed) return;
      this.set({ phase: "error", message, messageKind: "error", canReconnect: true });
    };

    // 1. WebSocket — unless this browser session already learned it is blocked.
    //    connect() resolves once the socket is started (as it always has); the
    //    fallback, if needed, continues from the socket's outcome.
    if (this.deps.http && this.wsBlocked()) {
      await this.openHttp(creds, attempt, "skipped");
      return;
    }
    let ticket: string;
    try {
      ({ ticket } = await this.deps.getTicket(this.deviceId));
    } catch {
      fail("Could not start the terminal session.");
      return;
    }
    if (this.disposed || attempt !== this.attempt) return;
    const ws = new WebSocketTransport(
      this.deps.openSocket(sshSocketUrl(this.deviceId, ticket, this.deps.location ?? location)),
      () => this.frame(creds), this.events(attempt, "websocket"), this.deps.wsOpenTimeoutMs ?? WS_OPEN_TIMEOUT_MS,
    );
    this.transport = ws;
    void ws.outcome.then((outcome) => {
      if (outcome === "open" || this.disposed || attempt !== this.attempt) return;
      this.transport = null;
      if (!this.deps.http) {
        // No fallback wired: the WebSocket failing before it opened is the
        // browser failing to reach Correlix (the ticket was just issued, so
        // device login is on and the operator is signed in).
        fail(SOCKET_BLOCKED_MESSAGE);
        return;
      }
      return this.openHttp(creds, attempt, outcome);
    });
  }

  /** 2. HTTPS streaming, with a FRESH ticket (the WebSocket's was spent or is
   *  about to expire) and the same in-memory credentials. */
  private async openHttp(creds: Credentials, attempt: number, wsResult: "error" | "timeout" | "skipped"): Promise<void> {
    const fail = (message: string) => {
      if (attempt !== this.attempt || this.disposed) return;
      this.set({ phase: "error", message, messageKind: "error", canReconnect: true });
    };
    const http = this.deps.http;
    if (!http) return;
    let ticket: string;
    try {
      ({ ticket } = await this.deps.getTicket(this.deviceId));
    } catch {
      fail("Could not start the terminal session.");
      return;
    }
    if (this.disposed || attempt !== this.attempt) return;
    const tr = new HttpStreamTransport(this.deviceId, http, this.events(attempt, "http"), this.deps.httpTiming ?? DEFAULT_HTTP_TIMING);
    this.transport = tr;
    const fallback = wsResult === "skipped" ? "remembered" : wsResult === "timeout" ? "ws_timeout" : "ws_error";
    const res = await tr.open(ticket, this.frame(creds), fallback);
    if (this.disposed || attempt !== this.attempt) { tr.dispose(); return; }
    if (res.ok) {
      if (wsResult !== "skipped") this.rememberWsBlocked(true);
      return;
    }
    this.transport = null;
    if (res.kind === "refused") {
      // Correlix answered: the device (or a cap) refused. Say it like the
      // WebSocket's error frame would.
      this.term?.writeln(`\r\n\x1b[31m✗ ${res.message}\x1b[0m`);
      fail(res.message);
      return;
    }
    // Neither transport reached Correlix. Forget the memory so the next
    // Reconnect tries the WebSocket again — the network may have changed.
    this.rememberWsBlocked(false);
    fail(bothTransportsFailedMessage(wsResult, res.message));
  }

  /** Operator closes the session (keeps the tab and its scrollback). */
  disconnect(): void {
    if (!this.transport) return;
    this.set({ closedByUser: true });
    this.transport.close();
  }

  // ── operator actions ──────────────────────────────────────────────────────
  /** Type text at the prompt without pressing Enter (snippets). */
  type(text: string): void {
    if (this.state.phase === "open") this.transport?.send(enc.encode(text));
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
    this.attempt++;
    if (this.transport) {
      const t = this.transport;
      this.transport = null;
      try { t.dispose(); } catch { /* already closed */ }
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
