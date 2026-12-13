// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// transport.ts — the two ways a terminal session reaches the Go SSH gateway.
//
//   WebSocketTransport  GET /api/devices/{id}/ssh?ticket=…   (primary; device_ssh.go)
//   HttpStreamTransport plain HTTPS                           (automatic fallback;
//                       internal/devicessh/httptransport.go)
//     POST   …/ssh/sessions          open: {ticket, credentials, cols, rows, fallback}
//     GET    …/ssh/sessions/stream   output: text/event-stream, resumable with ?since=
//     POST   …/ssh/sessions/input    keystrokes {seq, data(base64)}
//     POST   …/ssh/sessions/resize   {cols, rows}
//     DELETE …/ssh/sessions          close
//
// The fallback exists for networks whose proxy, VPN or TLS-inspecting gateway
// passes ordinary HTTPS but drops the WebSocket Upgrade (lab, 2026-12-03).
//
// SECURITY: the HTTP session id travels only in the X-SSH-Session header —
// never in a URL — and every request carries the operator's normal API
// authentication. Credentials are sent once, in the open request body, and the
// transport keeps no copy of them.

import { readSSE, type SSELimits } from "../iris/sse";

/** What a transport reports to its session. */
export interface TransportEvents {
  /** The channel to the gateway is up (WebSocket open / HTTP session created). */
  onOpen(): void;
  /** A gateway control message: {type: "error"|"status"|"hostkey"|"connected", …}. */
  onControl(msg: Record<string, unknown>): void;
  /** Device output bytes. */
  onData(bytes: Uint8Array): void;
  /** The session is over (after onOpen; never called after dispose()). */
  onClose(): void;
}

export type TransportKind = "websocket" | "http";

/** One live connection to the gateway, whatever carries it. */
export interface Transport {
  readonly kind: TransportKind;
  /** Keystrokes, in order. Ignored once closed. */
  send(bytes: Uint8Array): void;
  /** PTY window change. */
  resize(cols: number, rows: number): void;
  /** Operator close: tells the gateway, then reports onClose. */
  close(): void;
  /** Silent teardown: tells the gateway, reports nothing. */
  dispose(): void;
}

/** The connect request, sent once. */
export interface ConnectFrame {
  username: string;
  password: string;
  key: string;
  passphrase: string;
  port: number;
  cols: number;
  rows: number;
  /** Use the login typed earlier in this session instead of one in this frame. */
  use_session_login?: boolean;
}

// ── WebSocket ────────────────────────────────────────────────────────────────

/** WebSocket.OPEN, as a constant: a debounced resize can fire after the page
 *  (or a test) has torn the WebSocket global down, and reading it then throws. */
const WS_OPEN = 1;

/** How the WebSocket attempt ended before it opened. */
export type WsOutcome = "open" | "error" | "timeout";

export class WebSocketTransport implements Transport {
  readonly kind = "websocket" as const;
  private ws: WebSocket;
  private opened = false;
  private settled = false;
  private timer: ReturnType<typeof setTimeout> | null = null;
  /** Resolves once: "open", or how the socket failed BEFORE it opened. */
  readonly outcome: Promise<WsOutcome>;

  constructor(ws: WebSocket, frame: () => ConnectFrame, ev: TransportEvents, openTimeoutMs: number) {
    this.ws = ws;
    ws.binaryType = "arraybuffer";
    let settle: (o: WsOutcome) => void = () => undefined;
    this.outcome = new Promise<WsOutcome>((r) => { settle = r; });
    const finishEarly = (o: WsOutcome) => {
      if (this.settled) return;
      this.settled = true;
      if (this.timer) clearTimeout(this.timer);
      if (o !== "open") this.detach();
      settle(o);
    };
    this.timer = setTimeout(() => finishEarly("timeout"), openTimeoutMs);
    ws.onopen = () => {
      if (this.settled) return;
      this.opened = true;
      finishEarly("open");
      ws.send(JSON.stringify(frame()));
      ev.onOpen();
    };
    ws.onmessage = (m: MessageEvent) => {
      if (typeof m.data === "string") {
        let msg: Record<string, unknown>;
        try { msg = JSON.parse(m.data); } catch { return; }
        if (msg && typeof msg === "object") ev.onControl(msg);
        return;
      }
      ev.onData(new Uint8Array(m.data as ArrayBuffer));
    };
    ws.onclose = () => {
      if (!this.opened) { finishEarly("error"); return; }
      ev.onClose();
    };
    ws.onerror = () => {
      // Before open: a proxy/VPN/TLS-inspection gateway that drops the Upgrade
      // looks exactly like this. The session decides whether to fall back.
      if (!this.opened) finishEarly("error");
    };
  }

  /** Drop every handler and close: used when the socket failed before open, and
   *  on dispose. */
  private detach(): void {
    const ws = this.ws;
    ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
    try { ws.close(1000, "closed"); } catch { /* already closed */ }
  }

  send(bytes: Uint8Array): void { if (this.ws.readyState === WS_OPEN) this.ws.send(bytes); }
  resize(cols: number, rows: number): void {
    if (this.ws.readyState === WS_OPEN) this.ws.send(JSON.stringify({ type: "resize", cols, rows }));
  }
  close(): void { try { this.ws.close(1000, "closed by operator"); } catch { /* already closing */ } }
  dispose(): void {
    if (this.timer) clearTimeout(this.timer);
    this.settled = true;
    const ws = this.ws;
    ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
    try { ws.close(1000, "tab closed"); } catch { /* already closed */ }
  }
}

// ── HTTPS streaming ──────────────────────────────────────────────────────────

/** The slice of a fetch Response the transport reads. */
export interface HttpResponseLike {
  ok: boolean;
  status: number;
  body: ReadableStream<Uint8Array> | null;
  text(): Promise<string>;
}

/** An authenticated fetch (the app's bearer header, refreshed on 401). */
export interface HttpDeps {
  fetch(path: string, init: { method: string; body?: string; headers?: Record<string, string>; signal?: AbortSignal; keepalive?: boolean }): Promise<HttpResponseLike>;
  /** Headers pinned for the session's life (the active tenant scope at open),
   *  so switching scope in another view cannot orphan a live session. */
  pinnedHeaders?(): Record<string, string>;
}

/** Tunables (tests shrink them). */
export interface HttpTiming {
  /** Coalesce keystrokes for this long before sending. */
  inputBatchMs: number;
  /** Retries for one input batch (transient failures) before giving up. */
  inputRetries: number;
  /** Consecutive stream reconnects without any event before giving up. */
  streamRetries: number;
  /** First backoff step; doubles per retry with jitter, capped at 4 s. */
  backoffMs: number;
}

export const DEFAULT_HTTP_TIMING: HttpTiming = { inputBatchMs: 15, inputRetries: 6, streamRetries: 6, backoffMs: 250 };

/** How opening an HTTP session went. */
export type HttpOpenResult =
  | { ok: true }
  /** The gateway answered and refused (bad password, host key changed, caps…). */
  | { ok: false; kind: "refused"; message: string }
  /** The request never got an answer from Correlix. */
  | { ok: false; kind: "network"; message: string };

const SSE_LIMITS: SSELimits = { maxEventBytes: 1 << 20, maxEvents: Number.MAX_SAFE_INTEGER };
const SESSION_HEADER = "X-SSH-Session";

function sleep(ms: number): Promise<void> { return new Promise((r) => setTimeout(r, ms)); }

function backoff(base: number, attempt: number): number {
  const step = Math.min(4000, base * 2 ** Math.max(0, attempt - 1));
  return step / 2 + Math.random() * (step / 2);
}

export function bytesToBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function base64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function errorText(res: HttpResponseLike): Promise<string> {
  const raw = await res.text().catch(() => "");
  try {
    const j = JSON.parse(raw) as { error?: unknown };
    if (typeof j.error === "string" && j.error) return j.error;
  } catch { /* not JSON */ }
  return raw.trim().slice(0, 200) || `HTTP ${res.status}`;
}

export class HttpStreamTransport implements Transport {
  readonly kind = "http" as const;
  private base: string;
  private http: HttpDeps;
  private ev: TransportEvents;
  private t: HttpTiming;
  private pinned: Record<string, string>;
  private sid = "";
  private maxInput = 32 * 1024;
  private heartbeatMs = 15_000;
  private cursor = 0;
  private seq = 0;
  private pending: Uint8Array[] = [];
  private flushTimer: ReturnType<typeof setTimeout> | null = null;
  private inflight = false;
  private streamAbort: AbortController | null = null;
  private done = false; // closed or disposed: no more requests, no more events
  private silent = false; // disposed: no events at all

  constructor(deviceId: string, http: HttpDeps, ev: TransportEvents, timing: HttpTiming = DEFAULT_HTTP_TIMING) {
    this.base = `/api/devices/${encodeURIComponent(deviceId)}/ssh/sessions`;
    this.http = http;
    this.ev = ev;
    this.t = timing;
    this.pinned = http.pinnedHeaders?.() ?? {};
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    const h: Record<string, string> = { ...this.pinned, ...extra };
    if (this.sid) h[SESSION_HEADER] = this.sid;
    return h;
  }

  /** Open the session. The SSH handshake runs inside this request, so a
   *  refused login comes back here. */
  async open(ticket: string, frame: ConnectFrame, fallback: string): Promise<HttpOpenResult> {
    let res: HttpResponseLike;
    try {
      res = await this.http.fetch(this.base, {
        method: "POST",
        headers: this.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ ticket, ...frame, fallback }),
      });
    } catch {
      // A fetch that throws never reached Correlix; the browser's own text
      // ("Failed to fetch", "NetworkError…") says nothing more (tracker 293).
      return { ok: false, kind: "network", message: "no response from Correlix" };
    }
    if (!res.ok) {
      const message = await errorText(res);
      // A gateway in front of Correlix that cannot reach it answers 502/503/504
      // without our JSON envelope; our own refusals always carry {error}.
      return { ok: false, kind: res.status >= 500 && message.startsWith("HTTP ") ? "network" : "refused", message };
    }
    let c: { session_id?: unknown; server_version?: unknown; host_fingerprint?: unknown; host_first_seen?: unknown; heartbeat_seconds?: unknown; max_input_bytes?: unknown };
    try { c = JSON.parse(await res.text()); } catch { return { ok: false, kind: "network", message: "unreadable response" }; }
    if (typeof c.session_id !== "string" || !c.session_id) return { ok: false, kind: "network", message: "no session id" };
    if (this.done) return { ok: false, kind: "network", message: "closed" };
    this.sid = c.session_id;
    if (typeof c.heartbeat_seconds === "number" && c.heartbeat_seconds > 0) this.heartbeatMs = c.heartbeat_seconds * 1000;
    if (typeof c.max_input_bytes === "number" && c.max_input_bytes > 0) this.maxInput = c.max_input_bytes;
    if (typeof c.host_fingerprint === "string" && c.host_fingerprint) {
      this.ev.onControl({ type: "hostkey", fingerprint: c.host_fingerprint, first_seen: !!c.host_first_seen });
    }
    if (typeof c.server_version === "string") this.ev.onControl({ type: "connected", server_version: c.server_version });
    this.ev.onOpen();
    void this.streamLoop();
    return { ok: true };
  }

  /** End the session from our side, once, with an optional message. */
  private finish(control?: Record<string, unknown>): void {
    if (this.done) return;
    this.done = true;
    this.teardown();
    if (!this.silent) {
      if (control) this.ev.onControl(control);
      this.ev.onClose();
    }
  }

  private teardown(): void {
    if (this.flushTimer) clearTimeout(this.flushTimer);
    this.flushTimer = null;
    this.pending = [];
    this.streamAbort?.abort();
    this.streamAbort = null;
  }

  private tellGatewayClosed(): void {
    if (!this.sid) return;
    void this.http.fetch(this.base, { method: "DELETE", headers: this.headers(), keepalive: true }).catch(() => undefined);
  }

  // ── output ────────────────────────────────────────────────────────────────
  private async streamLoop(): Promise<void> {
    let failures = 0;
    while (!this.done) {
      const ctrl = new AbortController();
      this.streamAbort = ctrl;
      // A stream that goes quiet past three heartbeats is dead (a proxy cut it
      // without closing): drop it and resume from the cursor.
      let watchdog: ReturnType<typeof setTimeout> | null = null;
      const pet = () => {
        if (watchdog) clearTimeout(watchdog);
        watchdog = setTimeout(() => ctrl.abort(), this.heartbeatMs * 3);
      };
      let sawEvent = false;
      try {
        pet();
        const res = await this.http.fetch(`${this.base}/stream?since=${this.cursor}`, {
          method: "GET", headers: this.headers({ Accept: "text/event-stream" }), signal: ctrl.signal,
        });
        if (res.status === 404 || res.status === 410) {
          this.finish({ type: "error", message: "The terminal session is no longer available on Correlix." });
          return;
        }
        if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
        for await (const msg of readSSE(res.body, SSE_LIMITS)) {
          if (this.done) return;
          pet();
          sawEvent = true;
          let data: Record<string, unknown> = {};
          try { data = JSON.parse(msg.data) as Record<string, unknown>; } catch { continue; }
          switch (msg.event) {
            case "output": {
              const seq = typeof data.seq === "number" ? data.seq : -1;
              if (seq < 0 || typeof data.data !== "string") break;
              let bytes = base64ToBytes(data.data);
              const end = seq + bytes.length;
              if (end <= this.cursor) break; // already shown (a resumed overlap)
              if (seq < this.cursor) bytes = bytes.subarray(this.cursor - seq);
              this.cursor = end;
              this.ev.onData(bytes);
              break;
            }
            case "gap": {
              const lost = typeof data.lost === "number" ? data.lost : 0;
              if (typeof data.seq === "number") this.cursor = Math.max(this.cursor, data.seq);
              this.ev.onControl({ type: "status", message: `${lost} bytes of output were lost while the connection was re-established` });
              break;
            }
            case "hostkey":
            case "connected":
              this.ev.onControl({ ...data, type: msg.event });
              break;
            case "closed": {
              const reason = typeof data.reason === "string" ? data.reason : "";
              const message = typeof data.message === "string" ? data.message : "";
              // The operator's own close and a shell exit need no explanation;
              // every other reason is said, the way the WebSocket says it.
              this.finish(reason && reason !== "client_closed" && reason !== "shell_exit" && message ? { type: "status", message } : undefined);
              return;
            }
            case "superseded":
              this.finish({ type: "error", message: "This session was taken over by another connection." });
              return;
            default: // ping and anything newer: liveness only
          }
        }
      } catch {
        /* dropped, aborted by the watchdog, or unreadable: resume below */
      } finally {
        if (watchdog) clearTimeout(watchdog);
      }
      if (this.done) return;
      failures = sawEvent ? 0 : failures + 1;
      if (failures > this.t.streamRetries) {
        this.tellGatewayClosed();
        this.finish({ type: "error", message: "Lost the connection to Correlix (secure stream)." });
        return;
      }
      if (failures > 0) await sleep(backoff(this.t.backoffMs, failures));
    }
  }

  // ── input ─────────────────────────────────────────────────────────────────
  send(bytes: Uint8Array): void {
    if (this.done || !this.sid || bytes.length === 0) return;
    this.pending.push(bytes);
    if (!this.flushTimer && !this.inflight) this.flushTimer = setTimeout(() => { this.flushTimer = null; void this.flush(); }, this.t.inputBatchMs);
  }

  /** Send everything pending as ordered batches, one request in flight. */
  private async flush(): Promise<void> {
    if (this.inflight || this.done) return;
    this.inflight = true;
    try {
      while (!this.done && this.pending.length) {
        const batch = this.takeBatch();
        const seq = ++this.seq;
        const body = JSON.stringify({ seq, data: bytesToBase64(batch) });
        for (let attempt = 1; ; attempt++) {
          if (this.done) return;
          let status = 0;
          try {
            const res = await this.http.fetch(`${this.base}/input`, { method: "POST", headers: this.headers({ "Content-Type": "application/json" }), body });
            status = res.status;
            if (res.ok) break;
          } catch { /* network: retry below */ }
          if (status === 404 || status === 410) {
            this.finish({ type: "error", message: "The terminal session is no longer available on Correlix." });
            return;
          }
          const transient = status === 0 || status === 429 || status === 502 || status === 503 || status === 504;
          if (!transient || attempt > this.t.inputRetries) {
            this.tellGatewayClosed();
            this.finish({ type: "error", message: "Keystrokes could not be delivered to Correlix; the session was closed." });
            return;
          }
          // The same seq on retry: the gateway accepts it once.
          await sleep(backoff(this.t.backoffMs, attempt));
        }
      }
    } finally {
      this.inflight = false;
    }
  }

  private takeBatch(): Uint8Array {
    let size = 0;
    const parts: Uint8Array[] = [];
    while (this.pending.length) {
      const next = this.pending[0];
      if (size + next.length > this.maxInput) {
        if (size === 0) { // one oversize chunk: split it
          parts.push(next.subarray(0, this.maxInput));
          this.pending[0] = next.subarray(this.maxInput);
          size = this.maxInput;
        }
        break;
      }
      parts.push(next);
      size += next.length;
      this.pending.shift();
    }
    const out = new Uint8Array(size);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  resize(cols: number, rows: number): void {
    if (this.done || !this.sid) return;
    void this.http.fetch(`${this.base}/resize`, {
      method: "POST", headers: this.headers({ "Content-Type": "application/json" }), body: JSON.stringify({ cols, rows }),
    }).catch(() => undefined); // best effort: the next resize carries the size again
  }

  close(): void {
    if (this.done) return;
    this.tellGatewayClosed();
    this.finish();
  }

  dispose(): void {
    this.silent = true;
    if (this.done) return;
    this.tellGatewayClosed();
    this.done = true;
    this.teardown();
  }
}
