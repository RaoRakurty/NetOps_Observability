// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// After a device is replaced, its saved SSH key is removed on the device's
// Overview tab: the key is shown, the removal asks first, and the page says
// what happens on the next connection.

import { test, expect, type Route } from "@playwright/test";

// The Devices route is the heaviest first compile on the dev server.
test.describe.configure({ timeout: 150_000 });

const KEY = "SHA256:Yx3bQm0hJk2vT9sLr7PzWc1dNf5uEa8gHi4oRt6yUqM";

test("the saved SSH key is shown and can be removed after a replacement", async ({ page }) => {
  let removed = false;
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const json = (b: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
    const p = new URL(route.request().url()).pathname;
    if (p.includes("/api/auth/me")) return json({ username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false });
    if (p === "/api/auth/permissions") return json({ role: "operator", permissions: { infrastructure: 2 } });
    if (p.includes("/api/scopes")) return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "o", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/features") return json({});
    if (p === "/api/devices") {
      return json([{ id: "d1", name: "edge-1", address: "10.0.0.1", source: "snmp", vendor: "cisco", last_seen: new Date().toISOString(),
        monitored: true, monitor_state: "monitored", monitor_methods: ["snmp"], reachability: "up" }]);
    }
    if (p === "/api/alerts") return json([]);
    if (p === "/api/devices/d1/ssh-host-key") {
      if (route.request().method() === "DELETE") removed = true;
      return json({ fingerprint: removed ? "" : KEY });
    }
    return json({});
  });
  await page.goto("/#/infrastructure/devices");
  await page.locator(".device-name", { hasText: "edge-1" }).first().click({ timeout: 90_000 });
  const card = page.getByRole("region", { name: "Saved SSH key" });
  await expect(card.getByText(KEY)).toBeVisible({ timeout: 60_000 });
  await card.getByRole("button", { name: "Remove saved key…" }).click();
  expect(removed).toBe(false);
  await card.scrollIntoViewIfNeeded();
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT });
  await card.getByRole("button", { name: "Remove key" }).click();
  await expect(card.getByText(/Key removed\./)).toBeVisible();
  expect(removed).toBe(true);
});
