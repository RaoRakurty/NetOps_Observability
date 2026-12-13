// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Devices → Connect: the SSH console end to end against a faked API and a
// faked WebSocket→SSH gateway (the real wire protocol of device_ssh.go). What
// has to hold in a real browser: the console docks with the page still usable;
// the first frame is the credentials and the socket URL carries only a ticket;
// keystrokes — including Tab, for completion — reach the device; the PTY is
// resized; a multi-line paste waits for confirmation; a second Connect adds a
// tab; closing the console closes the socket.

import { test, expect, type Page, type WebSocketRoute } from "@playwright/test";

// One dev server, compiled cold: run this file's tests one after another.
test.describe.configure({ mode: "serial" });

const DEVICES = [
  { id: "dev-1", name: "cEDGE-40", address: "10.70.245.40", vendor: "cisco", model: "C8000V", status: "up", type: "router" },
  { id: "dev-2", name: "leaf1", address: "10.70.245.11", vendor: "arista", model: "cEOS", status: "up", type: "switch" },
];

type Gateway = { urls: string[]; frames: { text?: string; bytes?: string }[]; sockets: WebSocketRoute[]; closed: number };

async function boot(page: Page): Promise<Gateway> {
  const gw: Gateway = { urls: [], frames: [], sockets: [], closed: 0 };
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route) => {
    const p = new URL(route.request().url()).pathname;
    const json = (b: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") return json({ username: "ops", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/auth/permissions") return json({ permissions: { administration: 3, infrastructure: 3 } });
    if (p === "/api/features") return json({ device_ssh: true });
    if (p === "/api/devices") return json(DEVICES);
    if (p === "/api/alerts") return json([]);
    if (/\/api\/devices\/[^/]+\/ssh-ticket$/.test(p)) return json({ ticket: `tk-${gw.urls.length + 1}`, expires_in_seconds: 30 });
    return json({});
  });
  await page.routeWebSocket(/\/api\/devices\/[^/]+\/ssh\?ticket=/, (ws) => {
    gw.urls.push(ws.url());
    gw.sockets.push(ws);
    let first = true;
    ws.onMessage((m) => {
      if (typeof m === "string") {
        gw.frames.push({ text: m });
        if (first) {
          first = false;
          ws.send(JSON.stringify({ type: "hostkey", fingerprint: "SHA256:Zk3mQ9a1bXyLx0pTq", first_seen: false }));
          ws.send(JSON.stringify({ type: "connected", server_version: "SSH-2.0-Cisco-1.25" }));
          ws.send(Buffer.from("\r\n\x1b[1;32mcEDGE-40\x1b[0m uptime 3 weeks — \x1b[36mIOS XE 17.9\x1b[0m\r\ncEDGE-40#"));
        }
      } else {
        const s = Buffer.from(m).toString("utf8");
        gw.frames.push({ bytes: s });
        ws.send(Buffer.from(s === "\t" ? "show " : s)); // echo; Tab "completes"
      }
    });
    ws.onClose(() => { gw.closed += 1; });
  });
  return gw;
}

async function connect(page: Page, device = "cEDGE-40") {
  const row = page.locator('[role="row"]').filter({ hasText: device });
  // The device list first paints on a cold dev server: the repo-wide 30 s wait (#396).
  await expect(row.getByRole("button", { name: "Connect" })).toBeVisible({ timeout: 30_000 });
  await row.getByRole("button", { name: "Connect" }).click({ timeout: 30_000 });
  const ws = page.getByTestId("terminal-workspace");
  // The lazy terminal chunk compiles on first use on the cold dev server: the
  // repo-wide 30 s first-paint wait (#396).
  await expect(ws).toBeVisible({ timeout: 30_000 });
  const pane = ws.getByTestId("terminal-pane").last();
  await pane.getByLabel("Username").fill("noc");
  await pane.getByLabel("Password", { exact: true }).fill("lab-pass");
  await pane.getByRole("button", { name: "Connect" }).click();
  await expect(ws.getByTestId("terminal-status")).toContainText("Connected", { timeout: 15_000 });
  return ws;
}

test("connect, type with Tab completion, resize, paste guard, second tab, close", async ({ page }) => {
  const gw = await boot(page);
  await page.goto("/#/infrastructure/devices");
  const ws = await connect(page);

  // Wire: only a ticket in the URL; credentials are the first frame.
  expect(gw.urls[0]).toMatch(/\/api\/devices\/dev-1\/ssh\?ticket=tk-1$/);
  const firstFrame = JSON.parse(gw.frames[0].text!);
  expect(firstFrame).toMatchObject({ username: "noc", password: "lab-pass", port: 22 });
  expect(firstFrame.cols).toBeGreaterThan(20);

  // Status bar: host, protocol + server, renderer.
  const status = ws.getByTestId("terminal-status");
  await expect(status).toContainText("cEDGE-40");
  await expect(status).toContainText("SSH-2 · Cisco-1.25");
  await expect(status.getByTestId("terminal-transport")).toHaveText("WebSocket");

  // Keystrokes, including Tab, go to the device.
  await page.keyboard.type("sh");
  await page.keyboard.press("Tab");
  await expect.poll(() => gw.frames.filter((f) => f.bytes !== undefined).map((f) => f.bytes).join("")).toContain("sh\t");

  // Resizing the dock resizes the PTY.
  const before = gw.frames.filter((f) => f.text?.includes('"resize"')).length;
  await page.setViewportSize({ width: 1000, height: 700 });
  await expect.poll(() => gw.frames.filter((f) => f.text?.includes('"resize"')).length).toBeGreaterThan(before);

  // A multi-line paste waits for confirmation.
  await page.evaluate(() => {
    const host = document.querySelector(".ct-pane.active .ct-xterm") as HTMLElement;
    const dt = new DataTransfer();
    dt.setData("text/plain", "conf t\ninterface Gi1\n");
    host.querySelector("textarea")!.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
  });
  const confirm = page.getByTestId("terminal-paste-confirm");
  await expect(confirm).toContainText("Paste 2 lines?");
  const sentBefore = gw.frames.length;
  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(confirm).toBeHidden();
  expect(gw.frames.length).toBe(sentBefore);

  // The page stays usable: minimise the console, Connect on another device —
  // it comes back with a second tab.
  await page.setViewportSize({ width: 1600, height: 1000 });
  await ws.getByRole("button", { name: "Minimise console" }).click();
  await expect(ws.getByTestId("terminal-status")).toBeHidden();
  await connect(page, "leaf1");
  await expect(ws.getByTestId("terminal-tab")).toHaveCount(2);
  expect(gw.urls).toHaveLength(2);

  // Closing the console closes every socket.
  await ws.getByRole("button", { name: "Close console" }).click();
  await expect(ws).toBeHidden();
  await expect.poll(() => gw.closed).toBe(2);
});

test("a dropped session offers Reconnect, which asks for a fresh ticket", async ({ page }) => {
  const gw = await boot(page);
  await page.goto("/#/infrastructure/devices");
  const ws = await connect(page);
  await gw.sockets[0].close({ code: 1006 });
  await expect(ws.getByTestId("terminal-reconnect")).toBeVisible();
  await ws.getByTestId("terminal-reconnect").click();
  await expect(ws.getByTestId("terminal-status")).toContainText("Connected", { timeout: 15_000 });
  expect(gw.urls[1]).toMatch(/ticket=tk-2$/);
});

// ── WebSockets blocked by the network: the HTTPS-streaming fallback ─────────
//
// Lab, 2026-12-03: from a VPN pool every ssh-ticket POST answered 200 but no
// WebSocket ever reached nginx, while ordinary HTTPS streams worked. Here the
// browser's WebSocket to the gateway is refused before it opens (or never
// opens at all), and the gateway's HTTPS endpoints are faked: the console must
// still connect — without asking for the password again — type, resize and
// close over plain HTTPS, and say in the status bar that it is on the stream.

type StreamGateway = {
  tickets: number;
  creates: Record<string, unknown>[];
  streamHeaders: Record<string, string>[];
  streamPaths: string[];
  inputs: { seq: number; text: string }[];
  resizes: { cols: number; rows: number }[];
  deletes: number;
  out: string;
};

async function bootBlocked(page: Page, mode: "refused" | "silent"): Promise<StreamGateway> {
  const gw: StreamGateway = { tickets: 0, creates: [], streamHeaders: [], streamPaths: [], inputs: [], resizes: [], deletes: 0, out: "" };
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  // The network drops the Upgrade: the gateway socket errors and closes before
  // it ever opens ("refused"), or simply never opens ("silent"). Every other
  // WebSocket (the dev server's HMR) is untouched.
  await page.addInitScript((m: string) => {
    const Real = window.WebSocket;
    (window as unknown as { __sshSockets: number }).__sshSockets = 0;
    class Blocked extends EventTarget {
      readyState = 0; binaryType = "blob"; url: string; protocol = ""; extensions = ""; bufferedAmount = 0;
      onopen: ((e: Event) => void) | null = null;
      onclose: ((e: CloseEvent) => void) | null = null;
      onerror: ((e: Event) => void) | null = null;
      onmessage: ((e: MessageEvent) => void) | null = null;
      constructor(url: string) {
        super();
        this.url = url;
        (window as unknown as { __sshSockets: number }).__sshSockets += 1;
        if (m === "refused") {
          setTimeout(() => {
            this.readyState = 3;
            this.onerror?.(new Event("error"));
            this.onclose?.(new CloseEvent("close", { code: 1006 }));
          }, 50);
        }
      }
      send() { throw new Error("InvalidStateError"); }
      close() { this.readyState = 3; }
    }
    const Patched = function (this: unknown, url: string | URL, protocols?: string | string[]) {
      return /\/api\/devices\/[^/]+\/ssh\?ticket=/.test(String(url)) ? new Blocked(String(url)) : new Real(url, protocols);
    } as unknown as typeof WebSocket;
    Object.assign(Patched, { CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3 });
    window.WebSocket = Patched;
  }, mode);

  const sse = (event: string, data: unknown) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route) => {
    const req = route.request();
    const u = new URL(req.url());
    const p = u.pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") return json({ username: "ops", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/auth/permissions") return json({ permissions: { administration: 3, infrastructure: 3 } });
    if (p === "/api/features") return json({ device_ssh: true });
    if (p === "/api/devices") return json(DEVICES);
    if (p === "/api/alerts") return json([]);
    if (/\/api\/devices\/[^/]+\/ssh-ticket$/.test(p)) return json({ ticket: `tk-${++gw.tickets}`, expires_in_seconds: 30 });
    if (/\/api\/devices\/[^/]+\/ssh\/sessions$/.test(p)) {
      if (req.method() === "DELETE") { gw.deletes += 1; return route.fulfill({ status: 204, body: "" }); }
      gw.creates.push(JSON.parse(req.postData() ?? "{}"));
      gw.out = "\r\n\x1b[1;32mcEDGE-40\x1b[0m via secure stream\r\ncEDGE-40#";
      return json({ session_id: "sid-e2e-0123456789abcd", server_version: "SSH-2.0-Cisco-1.25", host_fingerprint: "SHA256:Zk3mQ9a1bXyLx0pTq", host_first_seen: false, heartbeat_seconds: 15, max_input_bytes: 32768 }, 201);
    }
    if (p.endsWith("/ssh/sessions/stream")) {
      gw.streamHeaders.push(req.headers());
      gw.streamPaths.push(u.pathname + u.search);
      // A short poll: what is new since the cursor, then the body ends and the
      // console resumes from where it got to.
      await new Promise((r) => setTimeout(r, 150));
      const since = Number(u.searchParams.get("since") ?? "0");
      let body = sse("hostkey", { fingerprint: "SHA256:Zk3mQ9a1bXyLx0pTq", first_seen: false }) + sse("connected", { server_version: "SSH-2.0-Cisco-1.25" });
      const bytes = Buffer.from(gw.out, "utf8");
      if (since < bytes.length) body += sse("output", { seq: since, data: bytes.subarray(since).toString("base64") });
      body += sse("ping", { seq: bytes.length });
      return route.fulfill({ status: 200, headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-store" }, body });
    }
    if (p.endsWith("/ssh/sessions/input")) {
      const b = JSON.parse(req.postData() ?? "{}") as { seq: number; data: string };
      const text = Buffer.from(b.data, "base64").toString("utf8");
      if (!gw.inputs.some((i) => i.seq === b.seq)) {
        gw.inputs.push({ seq: b.seq, text });
        gw.out += text === "\t" ? "show " : text.replace(/\t/g, "show "); // echo; Tab "completes"
      }
      return json({ seq: b.seq });
    }
    if (p.endsWith("/ssh/sessions/resize")) {
      gw.resizes.push(JSON.parse(req.postData() ?? "{}"));
      return route.fulfill({ status: 204, body: "" });
    }
    return json({});
  });
  return gw;
}

test("WebSocket blocked: the console falls back to the secure stream and still types, resizes and closes", async ({ page }) => {
  const gw = await bootBlocked(page, "refused");
  await page.goto("/#/infrastructure/devices");
  const ws = await connect(page);
  const status = ws.getByTestId("terminal-status");
  await expect(status.getByTestId("terminal-transport")).toHaveText("Secure stream");
  await expect(status).toContainText("SSH-2 · Cisco-1.25");

  // One open, with a FRESH ticket (the WebSocket spent the first) and the
  // credentials typed once.
  expect(gw.creates).toHaveLength(1);
  expect(gw.creates[0]).toMatchObject({ ticket: "tk-2", username: "noc", password: "lab-pass", port: 22, fallback: "ws_error" });
  // The session id rides a header, never the URL.
  expect(gw.streamHeaders[0]["x-ssh-session"]).toBe("sid-e2e-0123456789abcd");
  expect(gw.streamPaths.every((s) => !s.includes("sid-e2e"))).toBe(true);
  // Output flows: the stream resumes from an advancing byte offset.
  await expect.poll(() => gw.streamPaths.some((s) => /since=[1-9]/.test(s)), { timeout: 15_000 }).toBe(true);

  // Keystrokes, Tab included, arrive in order.
  await page.keyboard.type("sh");
  await page.keyboard.press("Tab");
  await expect.poll(() => gw.inputs.map((i) => i.text).join("")).toContain("sh\t");
  const seqs = gw.inputs.map((i) => i.seq);
  expect(seqs).toEqual(seqs.map((_, i) => i + 1));

  // Resizing the dock resizes the PTY over HTTPS.
  const before = gw.resizes.length;
  await page.setViewportSize({ width: 1000, height: 700 });
  await expect.poll(() => gw.resizes.length).toBeGreaterThan(before);

  // A second terminal goes straight to the stream: WebSockets are remembered
  // as blocked for this browser session.
  await page.setViewportSize({ width: 1600, height: 1000 });
  await ws.getByRole("button", { name: "Minimise console" }).click();
  await connect(page, "leaf1");
  await expect(ws.getByTestId("terminal-tab")).toHaveCount(2);
  expect(await page.evaluate(() => (window as unknown as { __sshSockets: number }).__sshSockets)).toBe(1);
  expect(gw.creates[1]).toMatchObject({ fallback: "remembered" });

  // Closing the console ends both sessions on the gateway.
  await ws.getByRole("button", { name: "Close console" }).click();
  await expect(ws).toBeHidden();
  await expect.poll(() => gw.deletes).toBe(2);
});

test("WebSocket that never opens: the console falls back after the open timeout", async ({ page }) => {
  const gw = await bootBlocked(page, "silent");
  await page.goto("/#/infrastructure/devices");
  const ws = await connect(page);
  await expect(ws.getByTestId("terminal-transport")).toHaveText("Secure stream");
  expect(gw.creates[0]).toMatchObject({ ticket: "tk-2", fallback: "ws_timeout" });
});

test("a login typed once is used again, and another one can be typed", async ({ page }) => {
  const gw = await boot(page);
  let kept: { once_per_session: boolean; username?: string } = { once_per_session: true, username: "noc" };
  await page.route(/\/api\/devices\/[^/]+\/device-login$/, (route) => {
    if (route.request().method() === "DELETE") kept = { once_per_session: true };
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(kept) });
  });
  await page.goto("/#/infrastructure/devices");
  const row = page.locator('[role="row"]').filter({ hasText: "cEDGE-40" });
  await row.getByRole("button", { name: "Connect" }).click({ timeout: 30_000 });
  const ws = page.getByTestId("terminal-workspace");
  await expect(ws.getByTestId("terminal-kept-login")).toContainText("Signs in as noc", { timeout: 30_000 });
  if (process.env.PW_SHOTS) await page.screenshot({ path: "e2e/_shots/terminal-kept-login.png" });
  await ws.getByRole("button", { name: "Connect" }).click();
  await expect(ws.getByTestId("terminal-status")).toContainText("Connected", { timeout: 15_000 });
  expect(JSON.parse(gw.frames[0].text!)).toMatchObject({ use_session_login: true, username: "", password: "" });

  // The device drops it: the card comes back instead of a blind retry.
  gw.sockets[0].send(JSON.stringify({ type: "error", message: "the device refused this login" }));
  await gw.sockets[0].close();
  await ws.getByTestId("terminal-sign-in").click();
  await ws.getByRole("button", { name: "Use another login" }).click();
  await ws.getByLabel("Username").fill("noc2");
  await ws.getByLabel("Password", { exact: true }).fill("other-pass");
  await ws.getByRole("button", { name: "Connect" }).click();
  await expect.poll(() => gw.frames.filter((f) => f.text?.includes("noc2")).length).toBe(1);
  expect(JSON.parse(gw.frames.find((f) => f.text?.includes("noc2"))!.text!)).not.toHaveProperty("use_session_login");
});
