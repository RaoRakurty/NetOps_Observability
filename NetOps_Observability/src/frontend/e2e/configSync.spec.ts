// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Configuration sync independent of backup (owner 2026-12-02: "Sync should
// work independent of backup. Sync is just verifying of any config changes to
// golden config"). The inventory's Sync column is the golden comparison only —
// a device restored to its golden reads In sync, a drifted one says for how
// long — and Config Drift checks a device now and shows what drifted.

import { test, expect, type Page, type Route } from "@playwright/test";

// The Devices route is the heaviest first compile on the dev server.
test.describe.configure({ timeout: 90_000 });

const ME = { username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false };
const SCOPES = { scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "o", org_name: "Acme", region: "us" }], all_tenants: false };
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

const dev = (id: string, name: string) => ({
  id, name, address: "10.0.0.1", source: "snmp", vendor: "cisco",
  last_seen: new Date().toISOString(), monitored: true, monitor_state: "monitored", monitor_methods: ["snmp"], reachability: "up",
});
const GOLDEN = "a".repeat(64);
const OBSERVED = "b".repeat(64);

async function mockApi(page: Page, calls: string[]) {
  let restoredChecked = false;
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const url = new URL(route.request().url());
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const p = url.pathname;
    const m = route.request().method();
    if (p.includes("/api/auth/me")) return json(ME);
    if (p.includes("/api/scopes")) return json(SCOPES);
    if (p === "/api/features") return json({ config_backup: true });
    if (p === "/api/devices") return json([dev("restored", "edge-restored"), dev("drifted", "edge-drifted")]);
    if (p === "/api/alerts") return json([]);
    if (p === "/api/config/backup-login") {
      return json({ scope: "tenant", login: { configured: true, username: "ro", method: "password" }, effective: "tenant", can_edit: true, where: "x" });
    }
    if (p === "/api/config/drift") {
      return json({
        items: [
          // Restored to golden: the old badge called this "Not in sync".
          { device_id: "restored", device_name: "edge-restored", state: "in_sync", golden_sha: GOLDEN, last_sha: GOLDEN,
            last_capture_at: ago(86_400_000), last_checked_at: ago(restoredChecked ? 1_000 : 180_000), last_verified_at: ago(180_000), check_method: "check" },
          { device_id: "drifted", device_name: "edge-drifted", state: "drifted", golden_sha: GOLDEN,
            drift_since: ago(3 * 3_600_000), last_checked_at: ago(60_000), check_method: "check", diff_available: true },
        ],
        next_cursor: null, total: 2,
      });
    }
    if (p === "/api/devices/restored/config/sync" && m === "POST") {
      calls.push("sync:restored");
      restoredChecked = true;
      return json({ job_id: "j1", status: "queued" }, 202);
    }
    if (p === "/api/devices/restored/config/status") {
      return json({ device_id: "restored", state: "in_sync", checking: false, last_checked_at: ago(1_000) });
    }
    if (p === "/api/devices/drifted/config/sync/diff") {
      calls.push("diff:drifted");
      return json({ device_id: "drifted", from: GOLDEN, to: OBSERVED, added: 1, removed: 1, truncated: false,
        unified: "--- golden\n+++ running\n@@ -1,2 +1,2 @@\n hostname edge-drifted\n-logging host 10.0.0.5\n+logging host 10.9.9.9\n" });
    }
    if (p.endsWith("/config/backup")) {
      calls.push("backup");
      return json({ job_id: "nope" }, 202);
    }
    return json({});
  });
}

test("the Sync column compares with golden only", async ({ page }) => {
  await mockApi(page, []);
  await page.goto("/#/infrastructure/devices");
  const restored = page.locator(".dtv-row", { hasText: "edge-restored" });
  // The first route compile of the dev server can take a while on a busy host.
  await expect(restored.locator(".kit-status", { hasText: "In sync" })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText("Not in sync")).toHaveCount(0);
  const drifted = page.locator(".dtv-row", { hasText: "edge-drifted" });
  await expect(drifted.locator(".kit-status", { hasText: "Drifted · 3h" })).toBeVisible();
});

test("Config Drift checks a device now and shows what drifted, without taking a backup", async ({ page }) => {
  const calls: string[] = [];
  await mockApi(page, calls);
  await page.goto("/#/infrastructure/config-drift");
  const table = page.getByRole("table", { name: "Configuration drift by device" });
  await expect(table.getByText("Drifted · 3h")).toBeVisible({ timeout: 60_000 });

  await page.getByRole("button", { name: "Check edge-restored against golden now" }).click();
  await expect(page.getByText("edge-restored: In sync with the golden baseline.")).toBeVisible();

  await page.getByRole("button", { name: "Show how edge-drifted differs from golden" }).click();
  await expect(page.getByText(/edge-drifted: golden aaaaaaaaaaaa → running/)).toBeVisible();
  await expect(page.getByText("+logging host 10.9.9.9")).toBeVisible();

  expect(calls).toEqual(["sync:restored", "diff:drifted"]);
  // Not in this list, and no filter offers it: `changed` is a backup-timeline word.
  await expect(page.getByRole("button", { name: "Changed" })).toHaveCount(0);
});
