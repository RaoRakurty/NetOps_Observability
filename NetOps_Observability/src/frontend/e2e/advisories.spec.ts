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

async function mockApi(page: Page, calls: string[]) {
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
