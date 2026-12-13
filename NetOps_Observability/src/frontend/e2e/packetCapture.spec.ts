// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Inventory → device → Interfaces → "Capture packets" → the Capture tab, end
// to end against a mocked API (owner, 2026-12-12). What has to hold in a real
// browser:
//  · the per-interface action opens the Capture tab with THAT interface chosen;
//  · the filter grammar still refuses before the wire, and the POST is the
//    contract when it passes;
//  · the live card shows the running capture, polling stops when it is done,
//    and the finished capture downloads as a .pcap file;
//  · a platform with no capture command set gets a calm, disabled action and
//    the reason — never a Start button;
//  · at 1440 px the tab sits on the same card grid as its Neighbors sibling, in
//    both themes, with no sideways scroll.
// PW_SHOTS=1 also writes screenshots to e2e/_shots/ (never committed).

import { test, expect, type Page } from "@playwright/test";

// One dev server, compiled cold: run this file's tests one after another.
test.describe.configure({ mode: "serial" });
test.setTimeout(120_000);

const SHOTS = !!process.env.PW_SHOTS;

const NOW = Date.now();
const IOSXE = { id: "dev-1", name: "cEDGE-40", address: "10.70.245.40", vendor: "cisco", model: "C8000V", status: "up", type: "router", last_seen: new Date(NOW).toISOString() };
const VEDGE = { id: "dev-2", name: "vEdge-41", address: "10.70.245.41", vendor: "cisco", model: "vedge-cloud", status: "up", type: "router", last_seen: new Date(NOW).toISOString() };

const ASA = { id: "dev-3", name: "asa-42", address: "10.70.245.42", vendor: "cisco", model: "asav", status: "up", type: "firewall", last_seen: new Date(NOW).toISOString() };

const SUPPORTED = ["Arista EOS", "Cisco IOS-XE", "Cisco NX-OS", "Cisco SD-WAN vEdge (Viptela OS)", "Fortinet FortiOS", "Juniper Junos"];
const CAPABILITY: Record<string, unknown> = {
  "dev-1": { supported: true, filter_supported: true, format: "pcap", platform: "Cisco IOS-XE", supported_platforms: SUPPORTED },
  "dev-2": { supported: true, filter_supported: true, format: "text", platform: "Cisco SD-WAN vEdge (Viptela OS)", supported_platforms: SUPPORTED },
  "dev-3": { supported: false, filter_supported: false, format: "pcap", platform: "Cisco ASA", supported_platforms: SUPPORTED },
};

const OLD = {
  capture_id: "c0ffee00c0ffee00c0ffee00c0ffee01", interface: "GigabitEthernet1",
  started_at: "2026-12-12T08:00:00Z", ended_at: "2026-12-12T08:00:15Z", expires_at: "2026-12-13T08:00:00Z",
  status: "stored", packets: 1000, bytes: 184320, filter: "host 10.0.0.1 and port 179",
};
const NEW_ID = "c0ffee00c0ffee00c0ffee00c0ffee02";

const IFACES = [
  { ifName: "GigabitEthernet1", ifAlias: "to-spine1", oper: "1", admin: "1" },
  { ifName: "GigabitEthernet2", ifAlias: "to-isp-a", oper: "1", admin: "1" },
  { ifName: "GigabitEthernet3", ifAlias: "", oper: "2", admin: "2" },
];

type Backend = { starts: Record<string, unknown>[]; polls: number; downloads: number };

async function boot(page: Page, theme = "indigo"): Promise<Backend> {
  const be: Backend = { starts: [], polls: 0, downloads: 0 };
  let running: Record<string, unknown> | null = null;
  let finished: Record<string, unknown> | null = null;
  await page.addInitScript((t) => {
    localStorage.setItem("netops_token", "e2e-fake-token");
    localStorage.setItem("netops.theme", t);
  }, theme);
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") return json({ username: "ops", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/auth/permissions") return json({ role: "operator", permissions: { infrastructure: 2 } });
    if (p === "/api/features") return json({});
    if (p === "/api/alerts") return json([]);
    if (p === "/api/devices") return json([IOSXE, VEDGE, ASA]);
    if (p === "/api/metrics/query") {
      const q = url.searchParams.get("query") || "";
      const dev = /device="([^"]+)"/.exec(q)?.[1];
      const which = q.startsWith("device_if_oper_status") ? "oper" : q.startsWith("device_if_admin_status") ? "admin" : "";
      const result = which && dev
        ? IFACES.map((i) => ({ metric: { device: dev, ifName: i.ifName, ifAlias: i.ifAlias }, value: [NOW / 1000, which === "oper" ? i.oper : i.admin] }))
        : [];
      return json({ status: "success", data: { resultType: "vector", result } });
    }
    if (p === "/api/metrics/query_range") return json({ status: "success", data: { resultType: "matrix", result: [] } });
    const m = /^\/api\/devices\/([^/]+)\/pcap(?:\/([^/]+))?(\/download)?$/.exec(p);
    if (m) {
      const [, dev, id, dl] = m;
      if (!id && req.method() === "POST") {
        be.starts.push(JSON.parse(req.postData() || "{}"));
        running = { capture_id: NEW_ID, interface: be.starts[0].interface, started_at: new Date().toISOString(), ended_at: null, expires_at: "2026-12-13T09:00:00Z", status: "running", packets: 0, bytes: 0, filter: be.starts[0].filter ?? "" };
        return json({ capture_id: NEW_ID, status: "running", expires_at: "2026-12-13T09:00:00Z" }, 202);
      }
      if (!id) {
        const items = [finished ?? running, OLD].filter(Boolean);
        return json({ items: dev === "dev-1" ? items : dev === "dev-2" ? [{ ...OLD, format: "text" }] : [], capability: CAPABILITY[dev] });
      }
      if (dl) {
        be.downloads += 1;
        return route.fulfill({ status: 200, contentType: "application/vnd.tcpdump.pcap", body: Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]) });
      }
      // Status poll: running once with packets climbing, then done.
      be.polls += 1;
      if (be.polls >= 2 && running) {
        finished = { ...running, status: "stored", ended_at: new Date().toISOString(), packets: 412, bytes: 65536 };
        return json(finished);
      }
      return json({ ...running, packets: 120, bytes: 20480 });
    }
    return json({});
  });
  return be;
}

async function openDevice(page: Page, name: string) {
  await page.goto("/#/infrastructure/devices");
  // The device list first paints on a cold dev server: the repo-wide 30 s wait (#396).
  await page.locator(".device-name", { hasText: name }).first().click({ timeout: 90_000 });
  await expect(page.getByRole("tab", { name: "Interfaces" })).toBeVisible({ timeout: 30_000 });
}

test("Inventory → device → interface → capture → running → done → download", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  const be = await boot(page);
  await openDevice(page, "cEDGE-40");

  // Interfaces tab: the device's own interface names, each with its action.
  await page.getByRole("tab", { name: "Interfaces" }).click();
  const list = page.getByTestId("device-interface-list");
  await expect(list.getByRole("rowheader", { name: "GigabitEthernet2" })).toBeVisible({ timeout: 30_000 });
  const action = list.getByRole("button", { name: "Capture packets on GigabitEthernet2" });
  await expect(action).toBeEnabled();
  if (SHOTS) await page.screenshot({ path: "e2e/_shots/pcap-after-interfaces.png" });
  await action.click();

  // The Capture tab opens with that interface chosen.
  await expect(page.getByRole("tab", { name: "Capture" })).toHaveAttribute("aria-selected", "true");
  const iface = page.locator("#pcap-iface");
  await expect(iface).toHaveValue("GigabitEthernet2");
  await expect(page.getByTestId("pcap-prefilled")).toBeVisible();

  // The filter grammar still refuses before the wire.
  const filter = page.getByLabel("Only packets matching");
  await filter.fill("host 10.0.0.1; rm -rf /");
  await expect(page.getByText(/Shell metacharacters are not allowed/).first()).toBeVisible();
  await page.getByRole("button", { name: /Start a packet capture on cEDGE-40/ }).click();
  expect(be.starts).toHaveLength(0);

  // A valid request goes out exactly as contracted — and the corrected field
  // drops the old refusal.
  await filter.fill("host 10.0.0.1 and port 179");
  await expect(page.getByText(/Shell metacharacters are not allowed/)).toHaveCount(0);
  await page.getByLabel("Max packets").fill("500");
  await expect(page.getByTestId("pcap-summary")).toContainText("GigabitEthernet2");
  await page.getByLabel("Device username").fill("jdoe");
  await page.getByLabel("Device password").fill("typed-secret");
  await page.getByRole("button", { name: /Start a packet capture on cEDGE-40/ }).click();
  await expect.poll(() => be.starts.length).toBe(1);
  expect(be.starts[0]).toEqual({ login: { username: "jdoe", password: "typed-secret" }, interface: "GigabitEthernet2", duration_s: 15, max_packets: 500, filter: "host 10.0.0.1 and port 179" });

  // The password is gone from the page once the capture runs.
  await expect(page.getByLabel("Device password")).toHaveValue("");

  // Running: the live card, the form paused.
  const live = page.getByTestId("pcap-live");
  await expect(live).toBeVisible();
  await expect(live).toContainText("GigabitEthernet2");
  await expect(live.getByRole("progressbar")).toBeVisible();
  await expect(page.getByRole("button", { name: /Start a packet capture/ })).toBeDisabled();
  if (SHOTS) await page.screenshot({ path: "e2e/_shots/pcap-after-running.png" });

  // Done: the live card goes, polling stops, the file downloads as .pcap.
  await expect(live).toBeHidden({ timeout: 15_000 });
  const pollsAtDone = be.polls;
  const history = page.getByTestId("pcap-history");
  const download = history.getByRole("button", { name: `Download GigabitEthernet2.pcap, 64.0 KB, capture ${NEW_ID}` });
  await expect(download).toBeVisible();
  // The row's buttons stay inside the card.
  const del = await history.getByRole("button", { name: /Delete capture/ }).first().boundingBox();
  const card = await history.boundingBox();
  expect(del!.x + del!.width).toBeLessThanOrEqual(card!.x + card!.width - 8);
  const [file] = await Promise.all([page.waitForEvent("download"), download.click()]);
  expect(file.suggestedFilename()).toMatch(/^cEDGE-40-GigabitEthernet2-\d{8}-\d{6}Z\.pcap$/);
  expect(be.downloads).toBe(1);
  await page.waitForTimeout(4500);
  expect(be.polls).toBe(pollsAtDone);
  if (SHOTS) await page.screenshot({ path: "e2e/_shots/pcap-after-done.png" });
});

test("a vEdge capture is a text file, and the form says so first", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  await boot(page);
  await openDevice(page, "vEdge-41");
  await page.getByRole("tab", { name: "Capture" }).click();
  await expect(page.getByTestId("pcap-text-only")).toContainText("text file (.txt)", { timeout: 30_000 });
  const download = page.getByTestId("pcap-history").getByRole("button", { name: /^Download .*\.txt,/ });
  await expect(download).toHaveText("GigabitEthernet1.txt");
  const [file] = await Promise.all([page.waitForEvent("download"), download.click()]);
  expect(file.suggestedFilename()).toBe("vEdge-41-GigabitEthernet1-20261212-080000Z.txt");
  if (SHOTS) await page.screenshot({ path: "e2e/_shots/pcap-text.png", fullPage: true });
});

test("with a saved account the form asks for no login, and the user may still use their own", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  const be = await boot(page);
  CAPABILITY["dev-1"] = { ...(CAPABILITY["dev-1"] as object), saved_login: "capture-svc" };
  try {
    await openDevice(page, "cEDGE-40");
    await page.getByRole("tab", { name: "Capture" }).click();
    await expect(page.getByTestId("pcap-saved-login")).toContainText("Signs in as capture-svc");
    await expect(page.getByLabel("Device password")).toHaveCount(0);
    if (SHOTS) await page.screenshot({ path: "e2e/_shots/pcap-saved-login.png" });
    await page.locator("#pcap-iface").selectOption("GigabitEthernet2");
    await page.getByRole("button", { name: /Start a packet capture/ }).click();
    await expect.poll(() => be.starts.length).toBe(1);
    expect(be.starts[0]).not.toHaveProperty("login");
  } finally {
    delete (CAPABILITY["dev-1"] as Record<string, unknown>).saved_login;
  }
});

test("a platform with no capture commands gets the reason, never a Start button", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  const be = await boot(page);
  await openDevice(page, "asa-42");

  await page.getByRole("tab", { name: "Interfaces" }).click();
  const list = page.getByTestId("device-interface-list");
  const action = list.getByRole("button", { name: "Capture packets on GigabitEthernet1" });
  await expect(action).toBeDisabled({ timeout: 30_000 });
  await expect(list.getByTestId("ifl-capture-reason")).toContainText(
    "Packet capture is not available for Cisco ASA yet. It is available today for Arista EOS, Cisco IOS-XE, Cisco NX-OS, Cisco SD-WAN vEdge (Viptela OS), Fortinet FortiOS and Juniper Junos.",
  );

  await page.getByRole("tab", { name: "Capture" }).click();
  await expect(page.getByTestId("pcap-unsupported")).toContainText("not available for Cisco ASA yet");
  await expect(page.getByRole("button", { name: /Start a packet capture/ })).toHaveCount(0);
  expect(be.starts).toHaveLength(0);
  if (SHOTS) await page.screenshot({ path: "e2e/_shots/pcap-after-unsupported.png" });
});

for (const theme of ["indigo", "light"]) {
  test(`1440 px: the Capture tab sits on its siblings' card grid (${theme})`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 1000 });
    await boot(page, theme);
    await openDevice(page, "cEDGE-40");

    await page.getByRole("tab", { name: "Neighbors" }).click();
    const sibling = page.locator(".ddp-body .cc-panel").first();
    await expect(sibling).toBeVisible({ timeout: 30_000 });
    const a = (await sibling.boundingBox())!;

    await page.getByRole("tab", { name: "Capture" }).click();
    const card = page.getByTestId("pcap-new");
    await expect(card).toBeVisible({ timeout: 30_000 });
    const b = (await card.boundingBox())!;
    // Same left edge and the same card width as the Neighbors sections.
    expect(Math.abs(a.x - b.x)).toBeLessThan(1);
    expect(Math.abs(a.width - b.width)).toBeLessThan(1);
    // Every card of the tab shares that grid.
    for (const id of ["pcap-new", "pcap-history"]) {
      const box = (await page.getByTestId(id).boundingBox())!;
      expect(Math.abs(box.x - a.x)).toBeLessThan(1);
      expect(Math.abs(box.width - a.width)).toBeLessThan(1);
    }
    // No sideways scroll: not the page, not the device sheet, not the tab.
    const overflow = await page.evaluate(() => {
      const ddp = document.querySelector(".ddp") as HTMLElement;
      const stack = document.querySelector(".pcap-tab") as HTMLElement;
      return {
        page: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        sheet: ddp.scrollWidth - ddp.clientWidth,
        tab: stack.scrollWidth - stack.clientWidth,
      };
    });
    expect(overflow).toEqual({ page: 0, sheet: 0, tab: 0 });
    // Body text meets the 14 px floor.
    const size = await page.locator(".pcap-step-t").first().evaluate((el) => parseFloat(getComputedStyle(el).fontSize));
    expect(size).toBeGreaterThanOrEqual(14);
    if (SHOTS) await page.screenshot({ path: `e2e/_shots/pcap-after-${theme}.png` });
  });
}
