// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Security Overview (redesign, owner-approved 2026-12-03) at lab-like volume:
// four cEdges carrying ~118 advisory matches each, a full fix list, ten recent
// notifications. Pins the six sections, the deep links, the "Coming with"
// items (never a zero), the unreadable state (never a zero), vendor text as
// escaped text, and that nothing overflows the page at 1280 and 1440 wide.
//
// PW_SHOTS_DIR=<dir> also writes full-page screenshots at both widths, for a
// human to look at.

import { test, expect, type Page, type Route } from "@playwright/test";

test.describe.configure({ timeout: 90_000 });

const ME = { username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false };
const SCOPES = { scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "o", org_name: "Acme", region: "us" }], all_tenants: false };

const now = Date.now();
const iso = (minsAgo: number) => new Date(now - minsAgo * 60_000).toISOString();
const DEVICES = ["cEDGE-40", "cEDGE-41", "cEDGE-42", "cEDGE-43"];

const TOP = [
  { advisory_id: "cisco-sa-iosxe-webui-privesc-j22SaA4z", title: "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability", severity: "critical", cvss: 10, kev: true, critical: true, devices: 4, exposed: 2 },
  { advisory_id: "cisco-sa-sdwan-vman-sc-LRLfu2z", title: "Cisco Catalyst SD-WAN Manager Unauthenticated Access to the Administrative Interface Vulnerability", severity: "critical", cvss: 9.8, kev: false, critical: true, devices: 4, exposed: 0 },
  { advisory_id: "cisco-sa-snmp-dos-sdxnSUcW", title: "Cisco IOS and IOS XE Software SNMP Denial of Service Vulnerabilities", severity: "high", cvss: 7.7, kev: true, critical: false, devices: 4, exposed: 0 },
  { advisory_id: "cisco-sa-ikev2-dos-g4cmrr7C", title: "Cisco IOS XE Software IKEv2 Denial of Service Vulnerability", severity: "high", cvss: 8.6, kev: false, critical: false, devices: 4, exposed: 0 },
  { advisory_id: "cisco-sa-dhcp-dos-T3CXPO9z", title: "Cisco IOS XE Software DHCP Snooping Denial of Service Vulnerability", severity: "high", cvss: 8.6, kev: false, critical: false, devices: 3, exposed: 0 },
].map((a) => ({ source: "cisco-csaf", ...a }));

const FIXES = [
  { kind: "advisory", title: TOP[0].title, severity: "critical", kev: true, exposed: true, devices: 4, cvss: 10, fix_kind: "upgrade",
    fix: "<script>window.__pwned=1</script>Upgrade to Cisco IOS XE Software Release 17.9.4a, 17.6.6a, 17.3.8a or later; the fixed releases are listed in the advisory.",
    source: "cisco-csaf", id: TOP[0].advisory_id, rank: 0 },
  { kind: "hardening", title: "Telnet disabled on VTY lines", severity: "critical", kev: false, exposed: true, devices: 4, fix_kind: "configure", fix: "line vty 0 4", rank: 0 },
  { kind: "hardening", title: "SNMP community strings are not default (public / private)", severity: "critical", kev: false, exposed: true, devices: 3, fix_kind: "configure", fix: "no snmp-server community public", rank: 0 },
  { kind: "advisory", title: TOP[2].title, severity: "high", kev: true, exposed: false, devices: 4, cvss: 7.7, fix_kind: "workaround",
    fix: "Allow only trusted SNMP managers: apply an SNMP view that excludes the affected OIDs and an access list on every community.", source: "cisco-csaf", id: TOP[2].advisory_id, rank: 1 },
  { kind: "advisory", title: TOP[1].title, severity: "critical", kev: false, exposed: false, devices: 4, cvss: 9.8, fix_kind: "vendor", source: "cisco-csaf", id: TOP[1].advisory_id, rank: 2 },
  { kind: "hardening", title: "HTTP server disabled", severity: "high", kev: false, exposed: true, devices: 4, fix_kind: "configure", fix: "no ip http server", rank: 3 },
  { kind: "hardening", title: "SSH version 2 only", severity: "high", kev: false, exposed: true, devices: 2, fix_kind: "configure", fix: "ip ssh version 2", rank: 3 },
  { kind: "advisory", title: TOP[3].title, severity: "high", kev: false, exposed: false, devices: 4, cvss: 8.6, fix_kind: "upgrade", fix: "Upgrade to a fixed release listed in the advisory.", source: "cisco-csaf", id: TOP[3].advisory_id, rank: 3 },
  { kind: "advisory", title: TOP[4].title, severity: "high", kev: false, exposed: false, devices: 3, cvss: 8.6, fix_kind: "vendor", source: "cisco-csaf", id: TOP[4].advisory_id, rank: 3 },
  { kind: "drift", title: "Configuration drifted from golden", severity: "warning", kev: false, exposed: true, devices: 1, fix_kind: "review", rank: 4 },
];

const NOTIFS = Array.from({ length: 10 }, (_, i) => ({
  id: `ep-${i}`,
  when: iso(20 + i * 47),
  what: [
    "Critical advisory affects a configured feature: cisco-sa-iosxe-webui-privesc-j22SaA4z",
    "Telnet was enabled",
    "Critical advisory — exposure not checked yet: cisco-sa-sdwan-vman-sc-LRLfu2z",
    "Configuration drifted from golden",
    "A default or read-write SNMP community was added",
  ][i % 5],
  device: DEVICES[i % 4],
  severity: ["critical", "critical", "critical", "warning", "critical"][i % 5],
  state: i > 6 ? "resolved" : "open",
  delivered: ["sent", "sent", "sent", "digest", "digested", "shown", "held", "sent", "pending", "dropped"][i],
  ...(i % 3 === 2 ? { acked_by: "a user", acked_at: iso(10 + i * 40) } : {}),
}));

const OVERVIEW = {
  generated_at: iso(0),
  attention: [
    { key: "critical_advisories", state: "ok", count: 9, devices: 4 },
    { key: "critical_notifications", state: "ok", count: 4 },
    { key: "critical_controls", state: "ok", count: 3, devices: 4 },
    { key: "drifted_devices", state: "ok", count: 1 },
    { key: "config_regressions", state: "coming", coming_with: "change re-audit" },
    { key: "certificate_expiry", state: "coming", coming_with: "certificate monitoring" },
    { key: "telemetry_stopped", state: "coming", coming_with: "telemetry-stopped detection" },
  ],
  advisories: {
    state: "ok", critical: 9, kev: 2, affected_devices: 4, exposed_devices: 2, devices: 5,
    exposure: { exposed: 6, not_configured: 31, not_checked: 435 },
    top: TOP,
    feed: { state: "partial", last_success: iso(180), sources: 6, unreachable: ["fortinet-csaf"] },
    partial: false,
  },
  configuration: {
    drift: { state: "ok", drifted: 1, oldest_drift_since: iso(26 * 60), in_sync: 2, no_baseline: 0, unknown: 1, last_checked: iso(15),
      unknown_reasons: [{ reason: "The running configuration could not be read", devices: 1 }], partial: false },
    hardening: { state: "ok", failing_controls: 14, devices_affected: 4, critical_controls: 3, critical_devices: 4,
      last_assessed: iso(60), assessed: 4, total: 5, partial: false },
  },
  fixes: { items: FIXES, missing: [] },
  notifications: { state: "ok", open_critical_unacked: 4, items: NOTIFS },
  coverage: [
    { key: "no_config_backup", devices: 1 },
    { key: "os_version_unknown", devices: 1 },
    { key: "no_hardening_rules", devices: 1, detail: "Viptela vEdge 20.9" },
    { key: "advisory_sources_unreachable", sources: 1, detail: "fortinet-csaf" },
  ],
};

const UNREADABLE = {
  ...OVERVIEW,
  attention: OVERVIEW.attention.map((a) => (a.state === "coming" ? a : { key: a.key, state: "unavailable", source: "unavailable" })),
  advisories: { ...OVERVIEW.advisories, state: "unavailable" },
  configuration: { drift: { ...OVERVIEW.configuration.drift, state: "off" }, hardening: { ...OVERVIEW.configuration.hardening, state: "denied" } },
  fixes: { items: [], missing: ["advisory", "hardening", "drift"] },
  notifications: { state: "unavailable", open_critical_unacked: 0, items: [] },
  coverage: [{ key: "advisory_coverage_unknown", source: "unavailable" }, { key: "hardening_coverage_unknown", source: "denied" }],
};

async function mockApi(page: Page, overview: unknown) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const url = new URL(route.request().url());
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const p = url.pathname;
    if (p.includes("/api/auth/me")) return json(ME);
    if (p.includes("/api/scopes")) return json(SCOPES);
    if (p === "/api/security/overview") return json(overview);
    if (p === "/api/security/findings/facets") {
      return json({ severity: { crit: 3, high: 9, medium: 2, low: 0, info: 1 }, status: { pass: 40, warn: 2, fail: 14 },
        seam: { ISP: 3, internet: 2 }, framework: {}, evidence_class: { posture: 14, exposure: 2 } });
    }
    if (p === "/api/security/findings/trend") {
      return json({ buckets: [0, 1, 2].map((d) => ({ t: new Date(now - d * 86_400_000).toISOString().slice(0, 10), fail: 14 - d, warn: 2, pass: 40 + d })) });
    }
    if (p === "/api/seams") return json([{ id: "s1", type: "ISP", name: "ISP-A" }, { id: "s2", type: "internet", name: "Internet" }]);
    if (p.startsWith("/api/seams/groups") || p.startsWith("/api/seam-groups")) return json([]);
    if (p === "/api/auth/permissions") return json({ role: "operator", permissions: { infrastructure: 1 } });
    if (p === "/api/security/lane/status") return json({ error: "not found" }, 404);
    return json({});
  });
}

async function noOverflow(page: Page) {
  const r = await page.evaluate(() => {
    const doc = document.documentElement;
    const sec = document.querySelector(".sec-overview") as HTMLElement | null;
    const over: string[] = [];
    if (sec) {
      const box = sec.getBoundingClientRect();
      for (const el of Array.from(sec.querySelectorAll<HTMLElement>(".sec-ov-attn-item, .sec-ov-fig, .sec-ov-table, .sec-ov-cov li"))) {
        const b = el.getBoundingClientRect();
        if (b.right > box.right + 1) over.push(`${el.className}: ${Math.round(b.right)} > ${Math.round(box.right)}`);
      }
    }
    return { pageScroll: doc.scrollWidth > doc.clientWidth + 1, over };
  });
  expect(r.over, "an overview element spills past the page column").toEqual([]);
  expect(r.pageScroll, "the page scrolls sideways").toBe(false);
}

// The app shell scrolls inside its own container, so a full-page screenshot
// stops at the viewport: grow the viewport to the content first.
async function shoot(page: Page, name: string, width: number) {
  const h = await page.evaluate(() => {
    const sec = document.querySelector(".sec-overview") as HTMLElement | null;
    return sec ? Math.ceil(sec.getBoundingClientRect().top + sec.scrollHeight + 80) : 1000;
  });
  await page.setViewportSize({ width, height: Math.max(1000, h) });
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${process.env.PW_SHOTS_DIR}/${name}`, fullPage: true });
}

for (const width of [1280, 1440]) {
  test(`renders the six sections at lab volume without overflow at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 1000 });
    await mockApi(page, OVERVIEW);
    await page.goto("/#/security/overview");
    const strip = page.getByRole("region", { name: "Needs attention now" });
    await expect(strip).toBeVisible({ timeout: 60_000 });

    for (const name of ["Advisories", "Configuration", "Top fixes", "Recent security notifications", "What was not checked", "Exposure by seam", "Findings over time"]) {
      await expect(page.getByRole("region", { name })).toBeVisible();
    }
    // Counts with deep links; the coming items are words, never numbers.
    await expect(strip.locator('[data-key="critical_advisories"] a')).toHaveAttribute("href", "#/security/advisories");
    await expect(strip.locator('[data-key="critical_advisories"]')).toContainText("9");
    const coming = strip.getByRole("list", { name: "Not tracked yet" });
    await expect(coming).toContainText("Coming with certificate monitoring");
    expect(await coming.textContent()).not.toMatch(/\d/);

    await expect(page.getByRole("table", { name: "Top advisories" }).locator("tbody tr")).toHaveCount(5);
    await expect(page.getByRole("table", { name: "Top fixes" }).locator("tbody tr")).toHaveCount(10);
    await expect(page.getByRole("table", { name: "Recent security notifications" }).locator("tbody tr")).toHaveCount(10);
    // Vendor text is escaped text, never markup.
    await expect(page.getByRole("table", { name: "Top fixes" })).toContainText("<script>");
    expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
    // Nothing on the page claims compliance, security or a score.
    const text = (await page.locator(".sec-overview").textContent()) ?? "";
    expect(text).not.toMatch(/compliant|\bsecure\b|\d+\s*%/i);

    await noOverflow(page);
    if (process.env.PW_SHOTS_DIR) {
      await shoot(page, `security-overview-${width}.png`, width);
    }
  });
}

test("the unacknowledged-alerts tile scrolls to the notifications", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await mockApi(page, OVERVIEW);
  await page.goto("/#/security/overview");
  const tile = page.getByRole("region", { name: "Needs attention now" }).locator('[data-key="critical_notifications"] button');
  await expect(tile).toBeVisible({ timeout: 60_000 });
  await tile.click();
  await expect(page.getByRole("region", { name: "Recent security notifications" })).toBeInViewport();
});

test("an unreadable overview shows reasons and dashes, never zeros", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 1000 });
  await mockApi(page, UNREADABLE);
  await page.goto("/#/security/overview");
  const strip = page.getByRole("region", { name: "Needs attention now" });
  await expect(strip).toBeVisible({ timeout: 60_000 });
  for (const n of await strip.locator(".sec-ov-attn-n").allTextContents()) expect(n).toBe("—");
  await expect(page.getByRole("region", { name: "Advisories" })).toContainText("Advisories: Could not be read");
  await expect(page.getByRole("region", { name: "Configuration" })).toContainText("Configuration drift: Not enabled");
  await expect(page.getByRole("region", { name: "Configuration" })).toContainText("Hardening controls: No access");
  await expect(page.getByRole("region", { name: "Top fixes" })).toContainText("Not included, could not be read");
  await expect(page.getByRole("region", { name: "Recent security notifications" })).toContainText("Security notifications: Could not be read");
  if (process.env.PW_SHOTS_DIR) {
    await shoot(page, "security-overview-unreadable-1280.png", 1280);
  }
});
