// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Configuration backup login (owner report 2026-11-30: "Devices → Back up now
// doesn't work. Sync says not captured"). The cause was a missing backup login
// that could only be set in .env. The inventory now says so plainly and links
// to Administration → Discovery → Device Logins, where the login is set from
// the product; the Sync column shows Unknown carrying the reason instead of
// "Not captured" (sync redesign 2026-12-02).

import { test, expect, type Page, type Route } from "@playwright/test";

// The Devices route is the heaviest first compile on the dev server.
test.describe.configure({ timeout: 90_000 });

const ME = { username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false };
const SCOPES = { scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "o", org_name: "Acme", region: "us" }], all_tenants: false };
const NO_LOGIN = "No device login is set. Set a read-only SSH login under Administration → Discovery → Device Logins. Then back up again.";

const DEVICE = {
  id: "cedge-40", name: "cEDGE-40", address: "192.168.222.107", source: "snmp", vendor: "cisco",
  last_seen: new Date().toISOString(), monitored: true, monitor_state: "monitored", monitor_methods: ["snmp"], reachability: "up",
};

async function mockApi(page: Page, saved: unknown[]) {
  let login: Record<string, unknown> = { configured: false };
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const url = new URL(route.request().url());
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const p = url.pathname;
    const m = route.request().method();
    if (p.includes("/api/auth/me")) return json(ME);
    if (p.includes("/api/scopes")) return json(SCOPES);
    if (p === "/api/features") return json({ config_backup: true });
    if (p === "/api/devices") return json([DEVICE]);
    if (p === "/api/alerts") return json([]);
    if (p === "/api/config/drift") {
      return json({ items: [{ device_id: "cedge-40", device_name: "cEDGE-40", state: "unknown", last_error: NO_LOGIN }], next_cursor: null, total: 1 });
    }
    if (p === "/api/config/backup-login") {
      if (m === "PUT") {
        const body = route.request().postDataJSON() as Record<string, unknown>;
        saved.push(body);
        login = { configured: true, username: body.username, method: "password", updated_at: new Date().toISOString(), updated_by: "alice" };
      }
      return json({ scope: "tenant", login, effective: login.configured ? "tenant" : "none", can_edit: true, where: "Administration → Discovery → Device Logins" });
    }
    if (p === "/api/devices/cedge-40/config/backup") {
      return json({ code: "backup_login_missing", error: NO_LOGIN }, 409);
    }
    return json({});
  });
}

test("the inventory says a login is needed and Device Logins sets it", async ({ page }) => {
  const saved: unknown[] = [];
  await mockApi(page, saved);
  await page.goto("/#/infrastructure/devices");

  await expect(page.getByText(/Correlix needs a read-only SSH login for your devices/)).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('.kit-status[data-tone="warn"]', { hasText: "Unknown" }).first()).toBeVisible();
  await expect(page.getByText("Not captured")).toHaveCount(0);

  // Back up now is refused at the click with the reason, linked to the fix.
  await page.getByRole("button", { name: "Back up now" }).first().click();
  await expect(page.getByText("Needs login").first()).toBeVisible();

  await page.getByRole("link", { name: "Set the device login" }).first().click();
  await expect(page).toHaveURL(/#\/admin\/discovery\/logins/);
  await expect(page.getByText("No login is set, so Correlix cannot back up or diagnose any device yet.")).toBeVisible({ timeout: 60_000 });

  await page.getByLabel("Username").fill("backup-ro");
  await page.getByLabel("Password", { exact: true }).fill("S3cret!");
  await page.getByRole("button", { name: "Save login" }).click();
  await expect(page.getByText(/Correlix logs in to devices as backup-ro/)).toBeVisible();
  expect(saved).toEqual([{ username: "backup-ro", password: "S3cret!" }]);
  // Write-only: the password is not left in the field after the save.
  await expect(page.getByLabel("Password", { exact: true })).toHaveValue("");
});

// Device Logins → how people sign in to devices (owner, 2026-12-13): captures ask
// until the workspace chose a saved account AND saved one.
for (const theme of ["indigo", "light"]) {
  test(`a workspace saves an account for packet capture (${theme})`, async ({ page }) => {
    const sent: unknown[] = [];
    await mockApi(page, []);
    await page.addInitScript((t) => localStorage.setItem("netops.theme", t), theme);
    let signin = { mode: "ask", capture_account: "capture", workspace: true, can_edit: true };
    let login: Record<string, unknown> = { configured: false };
    await page.route(/\/api\/config\/(device-signin|capture-login)$/, async (route) => {
      const put = route.request().method() === "PUT";
      const body = put ? (route.request().postDataJSON() as Record<string, string>) : {};
      if (put) sent.push(body);
      const isSignin = route.request().url().endsWith("device-signin");
      if (put && isSignin) signin = { ...signin, ...body };
      if (put && !isSignin) login = { configured: true, username: body.username, method: "password", updated_at: new Date().toISOString(), updated_by: "alice" };
      await route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(isSignin ? signin : { scope: "tenant", login, effective: login.configured ? "tenant" : "none", can_edit: true, where: "" }),
      });
    });
    await page.goto("/#/admin/discovery/logins");
    const card = page.getByTestId("device-signin");
    await expect(card.getByText("Asks each time")).toBeVisible({ timeout: 60_000 });
    await card.getByRole("radio", { name: /^Use a saved account/ }).click();
    await expect(card.getByText(/No account is saved yet, so packet capture still asks/)).toBeVisible();
    await card.getByLabel("Username").fill("capture-svc");
    await card.getByLabel("Password", { exact: true }).fill("S3cret!");
    await card.getByRole("button", { name: "Save login" }).click();
    await expect(card.getByText("Packet capture signs in as capture-svc.")).toBeVisible();
    expect(sent).toEqual([{ mode: "saved", capture_account: "capture" }, { username: "capture-svc", password: "S3cret!" }]);
    if (process.env.PW_SHOTS) {
      await card.scrollIntoViewIfNeeded();
      await page.screenshot({ path: `e2e/_shots/device-signin-${theme}.png`, fullPage: true });
    }
  });
}
