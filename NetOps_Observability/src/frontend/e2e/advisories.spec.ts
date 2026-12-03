// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Advisories & Exposures (A2+A3, 2026-12-03): the renamed Security leaf lists
// every vendor advisory matched to a device, flags critical/KEV, opens the
// vendor's guidance as escaped text, and the old #/security/vuln link lands
// on it.

import { test, expect, type Page, type Route } from "@playwright/test";

test.describe.configure({ timeout: 90_000 });

const ME = { username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false };
const SCOPES = { scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "o", org_name: "Acme", region: "us" }], all_tenants: false };
const SUMMARY = { devices: 2, assessed: 1, unassessed: 1, version_unknown: 1, affected_devices: 1, advisories: 1,
  critical_advisories: 1, kev_advisories: 1, by_severity: { high: 1 } };
const SYNC = { enabled: true, state: "ok", last_success: new Date().toISOString(), sources: [], legacy_feed: false };

const EXPOSURE_ADVISORIES = [
  { source: "cisco-csaf", advisory_id: "cisco-sa-iosxe-webui-privesc-j22SaA4z", title: "IOS XE Web UI", url: "https://sec.cloudapps.cisco.com/w",
    severity: "critical", cvss: 10, kev: true, critical: true, cves: ["CVE-2023-20198"], affected: 2, exposed: 1, not_configured: 0, not_checked: 1,
    devices: [
      { device_id: "cedge-40", device_name: "cEDGE-40", state: "affected_exposed", matched_version: "17.03.02", first_seen: SYNC.last_success,
        exposure: { method: "config", predicate_id: "cisco-sa-iosxe-webui-privesc-j22saa4z", predicate_version: 1, confidence: "high",
          config_sha: "a1b2c3d4e5f6", config_captured_at: SYNC.last_success, evidence: [{ line: 112, text: "ip http secure-server" }] } },
      { device_id: "cedge-41", device_name: "cEDGE-41", state: "affected_exposure_not_checked", matched_version: "17.03.02", first_seen: SYNC.last_success,
        reason: "no configuration backup is available for this device, so the feature check could not run" },
    ] },
  { source: "cisco-csaf", advisory_id: "cisco-sa-getvpn-rce-g8qR68sx", title: "GET VPN", severity: "medium", cvss: 6.6, kev: true, critical: true,
    cves: ["CVE-2025-20280"], affected: 1, exposed: 0, not_configured: 1, not_checked: 0,
    devices: [{ device_id: "cedge-40", device_name: "cEDGE-40", state: "affected_feature_not_configured", matched_version: "17.03.02", first_seen: SYNC.last_success,
      exposure: { method: "show_command", command_id: "cisco.ip-http-server-status", command: "show ip http server status", evidence: [{ text: "HTTP server status: Disabled" }] },
      exposure_stale: true }] },
];

async function mockApi(page: Page, calls: string[], opts: { exposure?: boolean } = {}) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const url = new URL(route.request().url());
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const p = url.pathname;
    if (p.includes("/api/auth/me")) return json(ME);
    if (p.includes("/api/scopes")) return json(SCOPES);
    if (p === "/api/advisories") {
      calls.push(`list:${url.searchParams.get("view")}`);
      if (url.searchParams.get("view") === "device") {
        return json({ view: "device", summary: SUMMARY, sync: SYNC, page: { limit: 1000, offset: 0, total: 2, complete: true }, devices: [
          { device_id: "cedge-40", device_name: "cEDGE-40", vendor: "cisco", product: "ios_xe", version: "17.03.02", assessment: "affected", critical: 1,
            matches: [{ device_id: "cedge-40", source: "cisco-csaf", advisory_id: "cisco-sa-x", cves: ["CVE-2026-20004"], state: "affected_exposure_not_checked",
              severity: "high", cvss: 8.6, kev: true, critical: true, title: "IOS XE TLS DoS", first_seen: SYNC.last_success, last_evaluated: SYNC.last_success }] },
          { device_id: "vedge-51", device_name: "vEdge-51", vendor: "cisco", assessment: "unassessed", reason: "device software version unknown", critical: 0, matches: [] },
        ] });
      }
      if (opts.exposure) {
        return json({ view: "advisory", summary: { ...SUMMARY, exposed_devices: 1 }, sync: SYNC,
          page: { limit: 1000, offset: 0, total: 2, complete: true }, advisories: EXPOSURE_ADVISORIES });
      }
      return json({ view: "advisory", summary: SUMMARY, sync: SYNC, page: { limit: 1000, offset: 0, total: 1, complete: true }, advisories: [
        { source: "cisco-csaf", advisory_id: "cisco-sa-x", title: "IOS XE TLS DoS", url: "https://sec.cloudapps.cisco.com/x",
          severity: "high", cvss: 8.6, kev: true, critical: true, cves: ["CVE-2026-20004"], affected: 1,
          devices: [{ device_id: "cedge-40", device_name: "cEDGE-40", state: "affected_exposure_not_checked", matched_version: "17.03.02", first_seen: SYNC.last_success }] },
      ] });
    }
    if (p === "/api/advisories/detail") {
      calls.push("detail");
      return json({ source: "cisco-csaf", advisory_id: "cisco-sa-x", devices: [],
        remediations: [{ category: "workaround", text: "<script>window.__pwned=1</script>Disable the HTTP server." }] });
    }
    return json({});
  });
}

test("lists matches, opens vendor guidance as text, switches to devices", async ({ page }) => {
  const calls: string[] = [];
  await mockApi(page, calls);
  await page.goto("/#/security/advisories");
  const board = page.getByTestId("advisories-page");
  await expect(board.getByRole("heading", { name: "Advisories & Exposures" })).toBeVisible({ timeout: 60_000 });
  const row = page.locator(".dtv-row", { hasText: "IOS XE TLS DoS" });
  await expect(row).toBeVisible();
  await expect(row.locator(".kit-status", { hasText: "Critical" })).toBeVisible();
  await expect(row.locator(".kit-status", { hasText: "KEV" })).toBeVisible();
  await expect(page.getByTestId("advisory-sync")).toContainText("Synced");

  await row.click();
  const guidance = page.getByTestId("advisory-remediations");
  await expect(guidance).toContainText("Disable the HTTP server.");
  await expect(guidance).toContainText("<script>");
  await expect(guidance).toContainText("From the vendor's advisory.");
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();

  await page.getByRole("combobox", { name: "View" }).selectOption("device");
  await expect(page.locator(".dtv-row", { hasText: "vEdge-51" })).toContainText("device software version unknown");
  expect(calls).toContain("list:device");
});

test("the old Vulnerabilities link lands on Advisories & Exposures", async ({ page }) => {
  await mockApi(page, []);
  await page.goto("/#/security/vuln");
  await expect(page.getByTestId("advisories-page").getByRole("heading", { name: "Advisories & Exposures" })).toBeVisible({ timeout: 60_000 });
});

test("shows exposed / not configured / not checked with evidence and filters by state", async ({ page }) => {
  await mockApi(page, [], { exposure: true });
  await page.goto("/#/security/advisories");
  const web = page.locator(".dtv-row", { hasText: "IOS XE Web UI" });
  await expect(web).toBeVisible({ timeout: 60_000 });
  await expect(web.getByTestId("advisory-exposure-counts")).toContainText("1 exposed");
  await expect(web.getByTestId("advisory-exposure-counts")).toContainText("1 not checked");

  await web.click();
  const details = page.getByTestId("exposure-detail");
  await expect(details.first()).toContainText("Exposed — feature configured: ip http secure-server");
  await expect(details.first().getByTestId("exposure-source")).toContainText("From the configuration backup a1b2c3d4");
  await expect(details.first().getByTestId("exposure-evidence")).toContainText("112: ip http secure-server");
  await expect(details.nth(1)).toContainText("Version affected, configuration not checked");
  await expect(details.nth(1)).toContainText("no configuration backup");

  await page.getByRole("combobox", { name: "Exposure" }).selectOption("affected_feature_not_configured");
  await expect(page.locator(".dtv-row", { hasText: "IOS XE Web UI" })).toHaveCount(0);
  const gv = page.locator(".dtv-row", { hasText: "GET VPN" });
  await expect(gv).toBeVisible();
  await gv.click();
  const off = page.getByTestId("exposure-detail").first();
  await expect(off).toContainText("Version affected, feature not configured");
  await expect(off).toContainText('From the read-only command "show ip http server status"');
  await expect(off.getByTestId("exposure-stale")).toContainText("Re-check failed");
});
