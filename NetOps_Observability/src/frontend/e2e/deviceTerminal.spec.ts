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
