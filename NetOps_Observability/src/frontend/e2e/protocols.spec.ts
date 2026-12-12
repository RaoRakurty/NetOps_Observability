// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Analytics › Protocol Monitoring (2026-11-22): one leaf, three tabs. Drives the
// REAL SPA with the backend mocked at the network boundary: each tab deep-links,
// the old BGP Operations address opens the BGP tab, the OSPF tab leads with what
// needs attention (device name, site, open problem), and the page meets the type
// floor in both themes.

import { test, expect, type Page, type Route } from "@playwright/test";

const ME = { username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false };
const COV = { events: true, live_series: true, lsdb: false, areas: false, spf_runs: false, timers: false };
const DEPTH = {
  lsdb: { lsp_count: null, note: "not collected" }, areas: { areas: null, note: "not collected" },
  spf_runs: { runs: null, note: "not collected" }, timers: { rows: null, note: "not collected" },
};
const adj = (o: Record<string, unknown>) => ({
  device: "r1", peer: "10.0.0.2", ifname: "Gi1", current_state: "full", state_source: "live_series", up: true,
  flaps: 0, changes: 0, up_events: 0, down_events: 0, hold_seconds: null, timeline: [], ...o,
});
const ADJ = (proto: string) => ({
  protocol: proto, device: "", window_seconds: 86400, since: "s", now: "2026-12-09T12:00:00Z", source: "both", limit: 2000, truncated: false,
  coverage: COV, notes: [], event_count: 2, ...DEPTH,
  adjacencies: [
    // Stuck in ExStart for 3 days, paired with its far end (r2 sees it as Init).
    adj({ up: false, health: "down", current_state: "exchangeStart", flaps: 2, last_change: "2026-11-22T01:00:00Z",
      below_since: "2026-12-06T12:00:00Z", device_uptime_seconds: 864000,
      peer_device: "r2", peer_name: "edge-2", peer_ifname: "GigabitEthernet0/0/0/1", link_id: "L1" }),
    adj({ device: "r2", peer: "10.0.0.1", ifname: "GigabitEthernet0/0/0/1", up: false, health: "down", current_state: "init",
      below_since: "2026-12-06T12:00:00Z", device_uptime_seconds: 3600, peer_device: "r1", peer_name: "core-1", peer_ifname: "Gi1", link_id: "L1" }),
    adj({ peer: "10.0.0.3", health: "up" }),
    // Two DROthers on a broadcast segment: 2-Way is healthy, never red.
    adj({ peer: "10.0.0.4", current_state: "twoWay", up: true, health: "two_way", full_required: false }),
    // A long, unresolved neighbour id and a long timeline: they must wrap, not scroll.
    adj({ peer: "49.0001.0100.0000.0099." + "0".repeat(96), ifname: "TenGigabitEthernet0/0/0/0.4094" + "9".repeat(40), flaps: 30,
      timeline: Array.from({ length: 40 }, (_, i) => ({ ts: "2026-12-09T10:00:00Z", signal_id: `s${i}`, device: "r1", state: i % 2 ? "up" : "down", severity: "warn", source: "syslog" })) }),
  ],
});
// The BGP tab's session table (PR 2): the two live lab cases — the peer stuck in
// Idle with the device's own reason, the peer flapping — an operator-stopped
// peer, an iBGP loopback, and a long VRF / peer / reason that must wrap.
const bgp = (o: Record<string, unknown>) => ({
  device: "r1", device_id: "r1", peer: "10.0.0.1", peer_as: null, state: "established", state_value: 6, admin: "start",
  health: "established", changes: 0, established_transitions: null, prefixes_received: null, device_uptime_seconds: 864000,
  events: [], ...o,
});
const BGP = {
  protocol: "bgp", device: "", window_seconds: 3600, since: "s", now: "2026-12-09T12:00:00Z", limit: 5000, truncated: false,
  counts: { total: 5, established: 3, down: 1, starting: 0, admin_down: 1, changing: 1 },
  coverage: { live_series: true, admin_status: true, remote_as: true, transitions: true, prefixes: false, events: true },
  notes: [],
  sessions: [
    bgp({ peer: "10.100.100.100", vrf: "1", peer_as: 65010, state: "idle", state_value: 1, health: "down",
      state_since: "2026-12-06T12:00:00Z", last_reason: "hold time expired", last_reason_code: "4/0",
      last_reason_at: "2026-12-06T12:00:00Z", last_reason_source: "syslog" }),
    bgp({ device: "r2", device_id: "r2", peer: "192.168.200.34", vrf: "1", changes: 25, established_transitions: 12,
      state_since: "2026-12-09T11:58:30Z", last_change: "2026-12-09T11:58:30Z" }),
    bgp({ device: "r2", device_id: "r2", peer: "10.0.0.9", state: "idle", state_value: 1, admin: "stop", health: "admin_down" }),
    bgp({ peer: "10.1.1.2", state_since: "2026-12-01T12:00:00Z" }),
    bgp({ peer: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", vrf: "customer-" + "x".repeat(80), state_since: "2026-12-01T12:00:00Z",
      last_reason: "administratively reset by " + "y".repeat(110) }),
  ],
};
const SUM = (proto: string) => ({ protocol: proto, window_seconds: 86400, since: "s", now: "n", coverage: COV, devices: [], notes: [], truncated: false });

async function mockApi(page: Page) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const url = new URL(route.request().url());
    const json = (b: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
    const p = url.pathname;
    if (p.includes("/api/auth/me")) return json(ME);
    if (p.includes("/api/scopes")) return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "o", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p.endsWith("/api/devices")) return json([
      { id: "r1", name: "core-1", address: "10.1.1.1", source: "snmp", last_seen: "", labels: { site: "DC East" } },
      { id: "r2", name: "edge-2", address: "10.1.1.2", source: "snmp", last_seen: "", labels: { site: "DC West" } },
    ]);
    if (p.endsWith("/api/correlations")) return json({ data: [{
      // The engine names the ADJACENCY: <device>:<ospfNbrTable index>.
      correlation_id: "5564d1aa-0000-4000-8000-000000000001", version: 1, state: "open", window_start: "", verdict_tier: "suspected",
      signal_count: 3, affected: JSON.stringify({ devices: ["r1:10.0.0.2.0"] }), top_hypothesis: "sig.ent.access.ospf-adjacency-stuck",
    }, {
      // …and the BGP session: <device>:<peer>.
      correlation_id: "6664d1aa-0000-4000-8000-000000000002", version: 1, state: "open", window_start: "", verdict_tier: "suspected",
      signal_count: 3, affected: JSON.stringify({ devices: ["r1:10.100.100.100"] }), top_hypothesis: "sig.ent.wan-edge.bgp-session-stuck",
    }] });
    if (p.endsWith("/api/protocols/bgp/sessions")) return json(BGP);
    const m = p.match(/\/api\/protocols\/(ospf|isis)\/(adjacencies|summary|health)$/);
    if (m) return json(m[2] === "adjacencies" ? ADJ(m[1]) : m[2] === "summary" ? SUM(m[1]) : {});
    if (p.includes("/api/bgp/watchlist")) return json({ watchlist: [], incidents: {} });
    if (p.includes("/api/bgp/alerts")) return json({ alerts: [], incidents: [], classes: [], status: {} });
    if (p.includes("/api/bgp/bmp/sessions")) return json({ sessions: [], count: 0, coverage: {} });
    if (p.includes("/api/metrics/query") || p.includes("/api/query")) return json({ status: "success", data: { resultType: "vector", result: [] } });
    if (p.includes("/api/bgp/")) return json({});
    return json({});
  });
}

test("each tab deep-links, and the tab is written to the address bar", async ({ page }) => {
  await mockApi(page);
  await page.goto("/#/analytics/protocols/isis");
  // First paint compiles the lazy page chunk on the cold dev server (CI): the repo-wide 30 s first-paint wait.
  await expect(page.getByTestId("protocols-page")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("protocols-tab-isis")).toHaveAttribute("aria-selected", "true");
  await page.getByTestId("protocols-tab-ospf").click();
  await expect(page).toHaveURL(/#\/analytics\/protocols\/ospf$/);
});

test("the old BGP Operations address opens the BGP tab", async ({ page }) => {
  await mockApi(page);
  await page.goto("/#/analytics/bgp-ops");
  // First paint compiles the lazy page chunk on the cold dev server (CI): the repo-wide 30 s first-paint wait.
  await expect(page.getByTestId("protocols-page")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("protocols-tab-bgp")).toHaveAttribute("aria-selected", "true");
  // No second page title inside the tab.
  await expect(page.getByRole("heading", { name: "BGP Operations" })).toHaveCount(0);
});

test("OSPF leads with what needs attention: one row per link, names, how long, uptime, and the neighbour's case", async ({ page }) => {
  await mockApi(page);
  await page.goto("/#/analytics/protocols/ospf");
  await expect(page.getByRole("heading", { name: "Needs attention" })).toBeVisible({ timeout: 30_000 });
  const panel = page.locator("table.igp-attention");
  // Both ends of the stuck link are ONE row, worst end first, routers by name.
  const link = panel.locator("tbody tr").filter({ hasText: "edge-2 sees:" });
  await expect(link).toHaveCount(1);
  await expect(link.locator("td").first()).toContainText("core-1");
  await expect(link.locator("td").nth(1)).toContainText("edge-2");
  await expect(link.getByText("DC East")).toBeVisible();
  await expect(link.getByText("Stuck in ExStart")).toBeVisible();
  await expect(link.getByText("for 3d")).toBeVisible();
  // Each end's uptime, and the far end's reboot an hour ago flagged.
  await expect(link.locator("td").nth(4)).toContainText("core-1: up 10d");
  await expect(link.locator("td").nth(4)).toContainText("edge-2: up 1h");
  await expect(link.locator('[data-recent-reboot="yes"]')).toHaveCount(1);
  // The raw neighbour id stays visible under the name.
  await expect(link.getByText("10.0.0.2", { exact: true })).toBeVisible();
  // The case links to that neighbour — and to no other row.
  await expect(link.getByRole("link")).toHaveAttribute("href", /#\/investigate\/rca\?id=5564d1aa/);
  await expect(panel.getByRole("link")).toHaveCount(1);
  // Healthy rows — a Full one and a DROther 2-Way — are not in the answer.
  await expect(panel.getByText(/10\.0\.0\.3/)).toHaveCount(0);
  await expect(panel.getByText(/10\.0\.0\.4/)).toHaveCount(0);
});

test("no sideways scroll at a 1440 px desktop, with every table open", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await mockApi(page);
  await page.goto("/#/analytics/protocols/ospf");
  await expect(page.locator("table.igp-attention")).toBeVisible({ timeout: 30_000 });
  for (const s of await page.locator(".igp-view details summary").all()) await s.click();
  await expect(page.locator("table.igp-all")).toBeVisible();
  const overflow = await page.evaluate(() => {
    // Anything that scrolls sideways — inside the page or any container that
    // holds it — and any table wider than the window.
    const out: string[] = [];
    const page = document.querySelector<HTMLElement>("[data-testid=protocols-page]")!;
    const scrollers: HTMLElement[] = [...page.querySelectorAll<HTMLElement>("*")];
    for (let el: HTMLElement | null = page; el; el = el.parentElement) scrollers.push(el);
    for (const el of scrollers) {
      if (el.scrollWidth > el.clientWidth + 1 && /auto|scroll/.test(getComputedStyle(el).overflowX)) {
        out.push(`${el.tagName.toLowerCase()}.${el.className} scrolls ${el.scrollWidth} > ${el.clientWidth}`);
      }
    }
    document.querySelectorAll<HTMLElement>(".igp-view table").forEach((t, i) => {
      const r = t.getBoundingClientRect();
      if (r.right > window.innerWidth + 1) out.push(`table ${i} ends at ${Math.round(r.right)} > ${window.innerWidth}`);
    });
    const doc = document.documentElement;
    if (doc.scrollWidth > doc.clientWidth + 1) out.push(`document ${doc.scrollWidth} > ${doc.clientWidth}`);
    return out;
  });
  expect(overflow).toEqual([]);
});

/** Every visible text run under `root` below the floor: 14px, or 12.5px for a chip. */
async function textBelowFloor(page: Page, root: string): Promise<string[]> {
  return page.locator(root).first().evaluate((el) => {
    const out: string[] = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const text = (n.textContent ?? "").trim();
      const host = n.parentElement;
      if (!text || !host || host.closest("[hidden], svg, canvas, .ask-iris, details:not([open]) > :not(summary)")) continue;
      const cs = getComputedStyle(host);
      if (cs.display === "none" || cs.visibility === "hidden") continue;
      const px = parseFloat(cs.fontSize);
      const chip = Boolean(host.closest(".badge, .chip, .chip-link, .igp-cov-chip, .igp-state"));
      if (px < (chip ? 12.5 : 14)) out.push(`${px}px "${text.slice(0, 40)}" <${host.tagName.toLowerCase()} class="${host.className}">`);
    }
    return out;
  });
}

for (const theme of ["light", "indigo"] as const) {
  test(`the OSPF tab meets the type floor in the ${theme === "light" ? "light" : "dark"} theme`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem("netops.theme", t), theme);
    await mockApi(page);
    await page.goto("/#/analytics/protocols/ospf");
    await expect(page.locator("table.igp-attention").getByText("core-1").first()).toBeVisible({ timeout: 30_000 });
    expect(await textBelowFloor(page, "[data-testid=protocols-page]")).toEqual([]);
  });
}

test("BGP leads with the routers' own sessions: the FSM state by name, the reason on the row, how long, and the case", async ({ page }) => {
  await mockApi(page);
  await page.goto("/#/analytics/protocols/bgp");
  const table = page.locator("table.bgp-sessions-table");
  await expect(table).toBeVisible({ timeout: 30_000 });
  // Full width, ABOVE the internet view.
  const box = await page.getByTestId("bgp-sessions").boundingBox();
  const verdict = await page.locator('[data-section="verdict"]').boundingBox();
  expect(box && verdict && box.y < verdict.y).toBeTruthy();
  const rows = table.locator("tbody tr");
  // The stuck Idle peer first: by name, never "Down", with its reason, how long and its case.
  const idle = rows.nth(0);
  await expect(idle.locator("td").first()).toContainText("core-1");
  await expect(idle.getByText("Idle", { exact: true })).toBeVisible();
  await expect(idle.getByText("Not established")).toBeVisible();
  await expect(idle.getByText("Hold time expired (4/0)")).toBeVisible();
  await expect(idle.getByText("down for 3d")).toBeVisible();
  await expect(idle.getByRole("link")).toHaveAttribute("href", /#\/investigate\/rca\?id=6664d1aa/);
  await expect(table.getByText("Down", { exact: true })).toHaveCount(0);
  // The flapping peer next, with its change count.
  const flap = rows.nth(1);
  await expect(flap.getByText("Flapping")).toBeVisible();
  await expect(flap.getByText("came up 12×")).toBeVisible();
  // The operator-stopped peer is not a fault.
  await expect(table.getByText("Shut down — not a fault")).toBeVisible();
  // An iBGP loopback named by its router, the address underneath.
  const ibgp = rows.filter({ hasText: "10.1.1.2" });
  await expect(ibgp.locator("td").nth(1)).toContainText("edge-2");
  // Only the stuck session carries the case.
  await expect(table.getByRole("link")).toHaveCount(1);
  // The internet view is still below it.
  await expect(page.getByRole("heading", { name: "Is BGP healthy?" })).toBeVisible();
});

test("the BGP tab has no sideways scroll at a 1440 px desktop", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await mockApi(page);
  await page.goto("/#/analytics/protocols/bgp");
  await expect(page.locator("table.bgp-sessions-table")).toBeVisible({ timeout: 30_000 });
  const overflow = await page.evaluate(() => {
    const out: string[] = [];
    const root = document.querySelector<HTMLElement>("[data-testid=bgp-sessions]")!;
    const scrollers: HTMLElement[] = [...root.querySelectorAll<HTMLElement>("*")];
    for (let el: HTMLElement | null = root; el; el = el.parentElement) scrollers.push(el);
    for (const el of scrollers) {
      if (el.scrollWidth > el.clientWidth + 1 && /auto|scroll/.test(getComputedStyle(el).overflowX)) {
        out.push(`${el.tagName.toLowerCase()}.${el.className} scrolls ${el.scrollWidth} > ${el.clientWidth}`);
      }
    }
    const r = root.querySelector("table")!.getBoundingClientRect();
    if (r.right > window.innerWidth + 1) out.push(`table ends at ${Math.round(r.right)} > ${window.innerWidth}`);
    const doc = document.documentElement;
    if (doc.scrollWidth > doc.clientWidth + 1) out.push(`document ${doc.scrollWidth} > ${doc.clientWidth}`);
    return out;
  });
  expect(overflow).toEqual([]);
});

for (const theme of ["light", "indigo"] as const) {
  test(`the BGP session table meets the type floor in the ${theme === "light" ? "light" : "dark"} theme`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem("netops.theme", t), theme);
    await mockApi(page);
    await page.goto("/#/analytics/protocols/bgp");
    await expect(page.locator("table.bgp-sessions-table").getByText("core-1").first()).toBeVisible({ timeout: 30_000 });
    expect(await textBelowFloor(page, "[data-testid=bgp-sessions]")).toEqual([]);
  });
}
