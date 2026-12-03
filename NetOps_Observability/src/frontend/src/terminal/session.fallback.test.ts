// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// session.fallback.test.ts — the automatic HTTPS-streaming fallback. What has
// to hold: a WebSocket that fails before it opens (or never opens) falls back
// with a FRESH ticket and the in-memory credentials — no retyping; the browser
// session remembers that WebSockets are blocked; keystrokes are batched and
// delivered in order with sequence numbers, retried on transient failure and
// given up cleanly; a device refusal is the device's message; only when BOTH
// transports fail does the console say so, naming what failed.

import { describe, it, expect, vi, beforeEach } from "vitest";
import { TerminalSession, WS_BLOCKED_KEY, bothTransportsFailedMessage, type FlagStore, type SessionDeps, type TerminalLike } from "./session";
import { DEFAULT_PREFS } from "./prefs";
import type { HttpResponseLike } from "./transport";

class FakeSocket {
  readyState = 0;
  binaryType = "";
  sent: unknown[] = [];
  closed = false;
  url: string;
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) { this.url = url; }
  send(d: unknown) { this.sent.push(d); }
  close() { this.closed = true; this.readyState = 3; this.onclose?.(); }
  open() { this.readyState = 1; this.onopen?.(); }
}

function fakeTerminal() {
  const data: ((d: string) => void)[] = [];
  return {
    cols: 100, rows: 30, options: {} as Record<string, unknown>,
    written: [] as (string | Uint8Array)[], lines: [] as string[],
    open: vi.fn(), focus: vi.fn(), clear: vi.fn(), dispose: vi.fn(), loadAddon: vi.fn(),
    write(d: string | Uint8Array) { this.written.push(d); },
    writeln(d: string) { this.lines.push(d); },
    paste: vi.fn(),
    getSelection: () => "", hasSelection: () => false,
    onData(cb: (d: string) => void) { data.push(cb); return { dispose: vi.fn() }; },
    onSelectionChange: () => ({ dispose: vi.fn() }),
    type(d: string) { data.forEach((cb) => cb(d)); },
    text() { return this.written.map((w) => (typeof w === "string" ? w : new TextDecoder().decode(w))).join(""); },
  };
}

const enc = new TextEncoder();

interface Call { path: string; method: string; body?: string; headers: Record<string, string> }

/** The HTTP side of the gateway, scriptable per test. */
class FakeGateway {
  calls: Call[] = [];
  createFails: "network" | null = null;
  createStatus = 201;
  createBody: unknown = { session_id: "sid-123", server_version: "SSH-2.0-Cisco-1.25", host_fingerprint: "SHA256:abc", host_first_seen: false, heartbeat_seconds: 15, max_input_bytes: 32768 };
  inputStatuses: number[] = []; // consumed per input call; 200 when empty
  streams: ReadableStreamDefaultController<Uint8Array>[] = [];

  res(status: number, body: unknown): HttpResponseLike {
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return { ok: status >= 200 && status < 300, status, body: null, text: async () => text };
  }

  fetch = async (path: string, init: { method: string; body?: string; headers?: Record<string, string>; signal?: AbortSignal }): Promise<HttpResponseLike> => {
    this.calls.push({ path, method: init.method, body: init.body, headers: init.headers ?? {} });
    if (path.endsWith("/ssh/sessions") && init.method === "POST") {
      if (this.createFails === "network") throw new TypeError("no response from Correlix");
      return this.res(this.createStatus, this.createBody);
    }
    if (path.includes("/stream?")) {
      let ctrl!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({ start(c) { ctrl = c; } });
      init.signal?.addEventListener("abort", () => { try { ctrl.error(new Error("aborted")); } catch { /* closed */ } });
      this.streams.push(ctrl);
      return { ok: true, status: 200, body, text: async () => "" };
    }
    if (path.endsWith("/input")) {
      const st = this.inputStatuses.shift() ?? 200;
      return this.res(st, st === 200 ? { seq: JSON.parse(init.body ?? "{}").seq } : { error: "busy" });
    }
    return this.res(204, "");
  };

  push(i: number, event: string, data: unknown) {
    this.streams[i].enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
  }
  of(pred: (c: Call) => boolean) { return this.calls.filter(pred); }
  inputs() {
    return this.of((c) => c.path.endsWith("/input")).map((c) => {
      const b = JSON.parse(c.body!) as { seq: number; data: string };
      return { seq: b.seq, text: atob(b.data) };
    });
  }
}

class MemStore implements FlagStore {
  m = new Map<string, string>();
  getItem(k: string) { return this.m.get(k) ?? null; }
  setItem(k: string, v: string) { this.m.set(k, v); }
  removeItem(k: string) { this.m.delete(k); }
}

let sockets: FakeSocket[];
let term: ReturnType<typeof fakeTerminal>;
let tickets: number;
let gw: FakeGateway;
let store: MemStore;

const deps = (extra: Partial<SessionDeps> = {}): SessionDeps => ({
  getTicket: async () => ({ ticket: `tk-${++tickets}` }),
  openSocket: (url) => { const s = new FakeSocket(url); sockets.push(s); return s as unknown as WebSocket; },
  createTerminal: () => term as unknown as TerminalLike,
  location: { protocol: "https:", host: "correlix.example" },
  http: { fetch: gw.fetch, pinnedHeaders: () => ({ "X-Acting-Tenant": "t_acme" }) },
  storage: store,
  wsOpenTimeoutMs: 4000,
  httpTiming: { inputBatchMs: 5, inputRetries: 3, streamRetries: 2, backoffMs: 1 },
  ...extra,
});
const CREDS = { username: " ops ", password: "s3cret", key: "", passphrase: "", port: 22 };

async function until(cond: () => boolean, what = "condition") {
  for (let i = 0; i < 400; i++) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error(`timed out waiting for ${what}`);
}

beforeEach(() => {
  delete (globalThis as { WebSocket?: unknown }).WebSocket;
  sockets = [];
  term = fakeTerminal();
  tickets = 0;
  gw = new FakeGateway();
  store = new MemStore();
});

/** A session whose WebSocket is refused before it opens → open over HTTP. */
async function fallbackSession(d = deps()) {
  const s = new TerminalSession("dev-1", DEFAULT_PREFS, d);
  await s.mount(document.createElement("div"));
  const p = s.connect(CREDS);
  await until(() => sockets.length === 1, "the socket");
  await p;
  sockets[0].onerror?.();
  await until(() => gw.streams.length === 1, "the stream");
  return s;
}

describe("TerminalSession — automatic HTTPS-streaming fallback", () => {
  it("a WebSocket refused before it opens falls back with a fresh ticket and the same credentials", async () => {
    const s = await fallbackSession();
    const create = gw.of((c) => c.method === "POST" && c.path === "/api/devices/dev-1/ssh/sessions");
    expect(create).toHaveLength(1);
    expect(JSON.parse(create[0].body!)).toEqual({
      ticket: "tk-2", username: "ops", password: "s3cret", key: "", passphrase: "", port: 22, cols: 100, rows: 30, fallback: "ws_error",
    });
    // The session id is never in a URL; it rides a header, with the pinned scope.
    expect(create[0].headers["X-SSH-Session"]).toBeUndefined();
    const stream = gw.of((c) => c.path.includes("/stream"))[0];
    expect(stream.path).toBe("/api/devices/dev-1/ssh/sessions/stream?since=0");
    expect(stream.headers).toMatchObject({ "X-SSH-Session": "sid-123", "X-Acting-Tenant": "t_acme" });
    expect(gw.calls.every((c) => !c.path.includes("sid-123"))).toBe(true);
    expect(sockets[0].closed).toBe(true);
    expect(s.getState()).toMatchObject({ phase: "open", transport: "http", serverVersion: "SSH-2.0-Cisco-1.25", hostKey: { fingerprint: "SHA256:abc", firstSeen: false } });
    expect(store.getItem(WS_BLOCKED_KEY)).toBe("1");

    gw.push(0, "output", { seq: 0, data: btoa("Router#") });
    await until(() => term.text() === "Router#", "output");
  });

  it("a WebSocket that never opens falls back after the timeout, and its late open is ignored", async () => {
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps({ wsOpenTimeoutMs: 30 }));
    await s.mount(document.createElement("div"));
    await s.connect(CREDS);
    await until(() => s.getState().phase === "open", "open over http");
    expect(JSON.parse(gw.of((c) => c.path.endsWith("/ssh/sessions"))[0].body!).fallback).toBe("ws_timeout");
    sockets[0].open(); // the old socket finally opens: nothing is sent on it
    expect(sockets[0].sent).toHaveLength(0);
    expect(s.getState().transport).toBe("http");
  });

  it("remembers for the browser session: the next terminal goes straight to HTTPS", async () => {
    await fallbackSession();
    term = fakeTerminal();
    const s2 = new TerminalSession("dev-2", DEFAULT_PREFS, deps());
    await s2.mount(document.createElement("div"));
    await s2.connect(CREDS);
    expect(sockets).toHaveLength(1); // no second WebSocket attempt
    const creates = gw.of((c) => c.path === "/api/devices/dev-2/ssh/sessions");
    expect(JSON.parse(creates[0].body!)).toMatchObject({ ticket: "tk-3", fallback: "remembered" });
    expect(s2.getState()).toMatchObject({ phase: "open", transport: "http" });
  });

  it("an open WebSocket is used as before, and nothing is remembered", async () => {
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps());
    await s.mount(document.createElement("div"));
    await s.connect(CREDS);
    sockets[0].open();
    expect(s.getState()).toMatchObject({ phase: "open", transport: "websocket" });
    expect(gw.calls).toHaveLength(0);
    expect(store.getItem(WS_BLOCKED_KEY)).toBeNull();
  });

  it("batches keystrokes and keeps them in order with sequence numbers", async () => {
    await fallbackSession();
    term.type("s"); term.type("h"); term.type(" ver\r");
    await until(() => gw.inputs().length === 1, "one batch");
    term.type("x");
    await until(() => gw.inputs().length === 2, "second batch");
    expect(gw.inputs()).toEqual([{ seq: 1, text: "sh ver\r" }, { seq: 2, text: "x" }]);
  });

  it("retries a batch on a transient failure with the SAME sequence number", async () => {
    await fallbackSession();
    gw.inputStatuses = [503, 502];
    term.type("a");
    await until(() => gw.inputs().length === 3, "retries then success");
    term.type("b");
    await until(() => gw.inputs().length === 4);
    expect(gw.inputs().map((i) => i.seq)).toEqual([1, 1, 1, 2]);
    expect(gw.inputs().map((i) => i.text).join("")).toBe("aaab");
  });

  it("gives up cleanly when keystrokes cannot be delivered", async () => {
    const s = await fallbackSession();
    gw.inputStatuses = [503, 503, 503, 503, 503, 503];
    term.type("a");
    await until(() => s.getState().phase === "error", "give up");
    expect(s.getState()).toMatchObject({ messageKind: "error", canReconnect: true });
    expect(s.getState().message).toMatch(/could not be delivered/);
    expect(gw.of((c) => c.method === "DELETE")).toHaveLength(1);
  });

  it("resumes the stream from its cursor after a drop, skipping bytes already shown", async () => {
    await fallbackSession();
    gw.push(0, "output", { seq: 0, data: btoa("abc") });
    await until(() => term.text() === "abc");
    gw.streams[0].close(); // the proxy cut the stream
    await until(() => gw.streams.length === 2, "the reconnect");
    expect(gw.of((c) => c.path.includes("/stream")).map((c) => c.path.split("?")[1])).toEqual(["since=0", "since=3"]);
    gw.push(1, "output", { seq: 1, data: btoa("bcdef") }); // overlaps "bc"
    await until(() => term.text() === "abcdef", "no duplicate bytes");
  });

  it("a closed event with a reason is said, like the WebSocket's status frame", async () => {
    const s = await fallbackSession();
    gw.push(0, "closed", { reason: "idle_timeout", message: "session idle timeout" });
    await until(() => s.getState().phase === "closed");
    expect(s.getState()).toMatchObject({ message: "session idle timeout", messageKind: "status", canReconnect: true });
  });

  it("resize and close go over HTTP", async () => {
    const s = await fallbackSession();
    term.cols = 132; term.rows = 40;
    s.fitNow();
    await until(() => gw.of((c) => c.path.endsWith("/resize")).length === 1);
    expect(JSON.parse(gw.of((c) => c.path.endsWith("/resize"))[0].body!)).toEqual({ cols: 132, rows: 40 });
    s.disconnect();
    expect(gw.of((c) => c.method === "DELETE")[0].headers["X-SSH-Session"]).toBe("sid-123");
    expect(s.getState()).toMatchObject({ phase: "closed", closedByUser: true, canReconnect: false });
  });

  it("dispose ends the HTTP session and wipes the credentials", async () => {
    const s = await fallbackSession();
    s.dispose();
    expect(s.holdsCredentials).toBe(false);
    expect(gw.of((c) => c.method === "DELETE")).toHaveLength(1);
  });

  it("a device refusal over HTTP is the device's message, and nothing is remembered", async () => {
    gw.createStatus = 502;
    gw.createBody = { error: "ssh handshake failed: unable to authenticate" };
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps());
    await s.mount(document.createElement("div"));
    await s.connect(CREDS);
    sockets[0].onerror?.();
    await until(() => s.getState().phase === "error", "the refusal");
    expect(s.getState()).toMatchObject({ phase: "error", message: "ssh handshake failed: unable to authenticate", canReconnect: true });
    expect(store.getItem(WS_BLOCKED_KEY)).toBeNull();
  });

  it("only when BOTH transports fail does it say so — and what failed", async () => {
    store.setItem(WS_BLOCKED_KEY, "1");
    gw.createFails = "network";
    const s = new TerminalSession("dev-1", DEFAULT_PREFS, deps({ wsOpenTimeoutMs: 20 }));
    await s.mount(document.createElement("div"));
    await s.connect(CREDS);
    expect(s.getState()).toMatchObject({ phase: "error", canReconnect: true, message: bothTransportsFailedMessage("skipped", "no response from Correlix") });
    // The memory is dropped so Reconnect tries the WebSocket again.
    expect(store.getItem(WS_BLOCKED_KEY)).toBeNull();

    await s.reconnect();
    expect(sockets).toHaveLength(1);
    await until(() => s.getState().phase === "error", "the second failure");
    expect(s.getState().message).toBe(bothTransportsFailedMessage("timeout", "no response from Correlix"));
    expect(s.getState().message).toMatch(/WebSocket did not open in time.*HTTPS.*failed too/);
  });
});
