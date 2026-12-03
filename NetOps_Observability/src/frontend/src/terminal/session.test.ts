// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// session.test.ts — the SSH session against a fake socket and a fake terminal.
// What has to hold: the URL carries only the one-time ticket; the first frame is
// the credentials, then keystrokes are binary and resizes are control frames;
// gateway frames update state; Reconnect is an operator action with a FRESH
// ticket; credentials are gone after dispose; multi-line pastes are held for
// confirmation; the WebGL renderer falls back to DOM.

import { describe, it, expect, vi, beforeEach } from "vitest";
import { SOCKET_BLOCKED_MESSAGE, TerminalSession, sshSocketUrl, terminalOptions, type SessionDeps, type TerminalLike } from "./session";
import { DEFAULT_PREFS } from "./prefs";

class FakeSocket {
  static OPEN = 1;
  readyState = 0;
  binaryType = "";
  sent: (string | Uint8Array)[] = [];
  closed = false;
  url: string;
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) { this.url = url; }
  send(d: string | Uint8Array) { this.sent.push(d); }
  close() { this.closed = true; this.readyState = 3; this.onclose?.(); }
  // helpers
  open() { this.readyState = 1; this.onopen?.(); }
  text(o: unknown) { this.onmessage?.({ data: JSON.stringify(o) }); }
  bytes(s: string) { this.onmessage?.({ data: new TextEncoder().encode(s).buffer }); }
  drop() { this.readyState = 3; this.onclose?.(); }
}

function fakeTerminal() {
  const data: ((d: string) => void)[] = [];
  const t = {
    cols: 100, rows: 30, options: {} as Record<string, unknown>,
    written: [] as (string | Uint8Array)[], lines: [] as string[], pasted: [] as string[],
    open: vi.fn(), focus: vi.fn(), clear: vi.fn(), dispose: vi.fn(), loadAddon: vi.fn(),
    write(d: string | Uint8Array) { this.written.push(d); },
    writeln(d: string) { this.lines.push(d); },
    paste(s: string) { this.pasted.push(s); },
    getSelection: () => "", hasSelection: () => false,
    onData(cb: (d: string) => void) { data.push(cb); return { dispose: vi.fn() }; },
    onSelectionChange: () => ({ dispose: vi.fn() }),
    type(d: string) { data.forEach((cb) => cb(d)); },
  };
  return t;
}

let sockets: FakeSocket[];
let term: ReturnType<typeof fakeTerminal>;
let tickets: number;
const deps = (extra: Partial<SessionDeps> = {}): SessionDeps => ({
  getTicket: async () => ({ ticket: `tk-${++tickets}` }),
  openSocket: (url) => { const s = new FakeSocket(url); sockets.push(s); return s as unknown as WebSocket; },
  createTerminal: () => term as unknown as TerminalLike,
  location: { protocol: "https:", host: "correlix.example" },
  ...extra,
});
const CREDS = { username: " ops ", password: "s3cret", key: "", passphrase: "", port: 22 };
const flush = () => new Promise((r) => setTimeout(r, 0));

// No global WebSocket at all: the session must never read it (a resize timer
// can outlive the page that created it).
beforeEach(() => {
  delete (globalThis as { WebSocket?: unknown }).WebSocket;
  sockets = [];
  term = fakeTerminal();
  tickets = 0;
});

async function openSession(d = deps()) {
  const s = new TerminalSession("dev-1", DEFAULT_PREFS, d);
  await s.mount(document.createElement("div"));
  await s.connect(CREDS);
  sockets[0].open();
  return s;
}

describe("TerminalSession — wire protocol", () => {
  it("the socket URL carries only the one-time ticket", async () => {
    await openSession();
    expect(sockets[0].url).toBe("wss://correlix.example/api/devices/dev-1/ssh?ticket=tk-1");
    expect(sshSocketUrl("a/b", "x&token=jwt", { protocol: "http:", host: "h" })).toBe("ws://h/api/devices/a%2Fb/ssh?ticket=x%26token%3Djwt");
  });

  it("sends the credentials first (trimmed user, the PTY size), then keystrokes as bytes", async () => {
    const s = await openSession();
    const first = JSON.parse(sockets[0].sent[0] as string);
    expect(first).toEqual({ username: "ops", password: "s3cret", key: "", passphrase: "", port: 22, cols: 100, rows: 30 });
    term.type("show ver\r");
    expect(new TextDecoder().decode(sockets[0].sent[1] as Uint8Array)).toBe("show ver\r");
    expect(s.getState().phase).toBe("open");
    expect(s.getState().transport).toBe("websocket");
  });

  it("a key sign-in sends the key and passphrase, never a password", async () => {
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps());
    await s.mount(document.createElement("div"));
    await s.connect({ username: "ops", password: "leftover", key: "KEY", passphrase: "pp", port: 2222 });
    sockets[0].open();
    expect(JSON.parse(sockets[0].sent[0] as string)).toMatchObject({ password: "", key: "KEY", passphrase: "pp", port: 2222 });
  });

  it("a changed grid sends one resize control frame", async () => {
    const s = await openSession();
    term.cols = 132; term.rows = 40;
    s.fitNow();
    s.fitNow();
    const resizes = sockets[0].sent.filter((x) => typeof x === "string" && x.includes("resize"));
    expect(resizes).toEqual([JSON.stringify({ type: "resize", cols: 132, rows: 40 })]);
  });

  it("device output is written as bytes; gateway frames update the state", async () => {
    const s = await openSession();
    sockets[0].bytes("Router#");
    expect(new TextDecoder().decode(term.written[0] as Uint8Array)).toBe("Router#");
    sockets[0].text({ type: "hostkey", fingerprint: "SHA256:abc", first_seen: true });
    sockets[0].text({ type: "connected", server_version: "SSH-2.0-Cisco-1.25" });
    expect(s.getState().hostKey).toEqual({ fingerprint: "SHA256:abc", firstSeen: true });
    expect(s.getState().serverVersion).toBe("SSH-2.0-Cisco-1.25");
    sockets[0].text({ type: "error", message: "ssh handshake failed: auth" });
    sockets[0].drop();
    expect(s.getState()).toMatchObject({ phase: "error", message: "ssh handshake failed: auth", messageKind: "error", canReconnect: true });
  });

  it("a malformed control frame is ignored", async () => {
    const s = await openSession();
    sockets[0].onmessage?.({ data: "{not json" });
    expect(s.getState().phase).toBe("open");
  });
});

describe("TerminalSession — reconnect and cleanup", () => {
  it("Reconnect is operator-initiated and uses a fresh ticket with the same credentials", async () => {
    const s = await openSession();
    sockets[0].drop();
    expect(s.getState()).toMatchObject({ phase: "closed", canReconnect: true });
    expect(sockets).toHaveLength(1); // nothing reconnects by itself
    await s.reconnect();
    expect(sockets).toHaveLength(2);
    expect(sockets[1].url).toContain("ticket=tk-2");
    sockets[1].open();
    expect(JSON.parse(sockets[1].sent[0] as string).password).toBe("s3cret");
  });

  it("closing on purpose offers no reconnect", async () => {
    const s = await openSession();
    s.disconnect();
    expect(s.getState()).toMatchObject({ phase: "closed", closedByUser: true, canReconnect: false });
  });

  it("a failed ticket is said, and offers a retry", async () => {
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps({ getTicket: async () => { throw new Error("403"); } }));
    await s.mount(document.createElement("div"));
    await s.connect(CREDS);
    expect(s.getState()).toMatchObject({ phase: "error", message: "Could not start the terminal session.", canReconnect: true });
    expect(sockets).toHaveLength(0);
  });

  it("a socket that fails before opening blames the path, not the feature, and offers Reconnect", async () => {
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps());
    await s.mount(document.createElement("div"));
    await s.connect(CREDS);
    sockets[0].onerror?.();
    sockets[0].drop();
    await flush();
    // No HTTPS fallback wired in these deps: the WebSocket-only message.
    expect(s.getState()).toMatchObject({ message: SOCKET_BLOCKED_MESSAGE, messageKind: "error", canReconnect: true, transport: null });
    expect(SOCKET_BLOCKED_MESSAGE).not.toMatch(/turned on/i);
  });

  it("dispose closes the socket, disposes the terminal and wipes the credentials", async () => {
    const s = await openSession();
    expect(s.holdsCredentials).toBe(true);
    s.dispose();
    expect(sockets[0].closed).toBe(true);
    expect(term.dispose).toHaveBeenCalled();
    expect(s.holdsCredentials).toBe(false);
    await s.reconnect();
    expect(sockets).toHaveLength(1);
  });
});

describe("TerminalSession — paste protection, renderer, prefs", () => {
  it("holds a multi-line paste for confirmation; a single line goes straight through", async () => {
    const host = document.createElement("div");
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps());
    const asked: string[] = [];
    s.onPasteRequest = (text, accept) => { asked.push(text); accept(); };
    await s.mount(host);
    const paste = (text: string) => {
      const ev = new Event("paste", { bubbles: true, cancelable: true }) as Event & { clipboardData: unknown };
      ev.clipboardData = { getData: () => text };
      host.dispatchEvent(ev);
      return ev.defaultPrevented;
    };
    expect(paste("conf t\nint gi1\n")).toBe(true);
    expect(asked).toEqual(["conf t\nint gi1\n"]);
    expect(term.pasted).toEqual(["conf t\nint gi1\n"]);
    expect(paste("show clock")).toBe(false);
    expect(asked).toHaveLength(1);
  });

  it("paste protection off lets everything through", async () => {
    const host = document.createElement("div");
    const s = new TerminalSession("dev-1", { ...DEFAULT_PREFS, pasteProtection: false }, deps());
    const ask = vi.fn();
    s.onPasteRequest = ask;
    await s.mount(host);
    const ev = new Event("paste", { cancelable: true }) as Event & { clipboardData: unknown };
    ev.clipboardData = { getData: () => "a\nb" };
    host.dispatchEvent(ev);
    expect(ask).not.toHaveBeenCalled();
  });

  it("uses WebGL when it loads, and falls back to DOM when it throws or loses its context", async () => {
    let lose: () => void = () => undefined;
    const gl = { onContextLoss: (cb: () => void) => { lose = cb; }, dispose: vi.fn() };
    const base = { fit: { fit: vi.fn() }, search: { findNext: vi.fn(() => true), findPrevious: vi.fn(() => true) }, extras: [] };
    const s1 = new TerminalSession("d", DEFAULT_PREFS, deps({ addons: async () => ({ ...base, webgl: () => gl }) }));
    await s1.mount(document.createElement("div"));
    expect(s1.getState().renderer).toBe("webgl");
    lose();
    expect(s1.getState().renderer).toBe("dom");
    expect(gl.dispose).toHaveBeenCalled();

    term = fakeTerminal();
    const s2 = new TerminalSession("d", DEFAULT_PREFS, deps({ addons: async () => ({ ...base, webgl: () => { throw new Error("no webgl2"); } }) }));
    await s2.mount(document.createElement("div"));
    expect(s2.getState().renderer).toBe("dom");
  });

  it("new preferences apply to the open terminal", async () => {
    const s = await openSession();
    s.applyPrefs({ ...DEFAULT_PREFS, fontSize: 16, theme: "nord", cursorStyle: "bar" });
    expect(term.options.fontSize).toBe(16);
    expect(term.options.cursorStyle).toBe("bar");
    expect((term.options.theme as { background: string }).background).toBe(terminalOptions({ ...DEFAULT_PREFS, theme: "nord" }).theme!.background);
  });
});
