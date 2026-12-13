// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Audit Log (owner 2026-12-13): the user, their role and tenant by name, and how
// they signed in, on a page that reads like the rest of Correlix.

import { test, expect, type Page, type Route } from "@playwright/test";

test.describe.configure({ timeout: 90_000 });

const ME = { username: "alice", role: "super-admin", tenant_id: "global", platform_admin: true, accessible_tenants: ["*"], all_tenants: true };
const dana = { actor: "u_3f9a", actor_name: "Dana Lee", actor_username: "dana@acme.example", role: "operator", sign_in: "sso", tenant: "t_c8af", tenant_name: "Acme Retail", remote: "10.20.0.14" };
const alice = { actor: "u_1b2c", actor_name: "Alice Moreno", actor_username: "alice", role: "super-admin", sign_in: "password", tenant: "", tenant_name: "Provider", remote: "10.20.0.8" };
const at = (min: number) => new Date(Date.UTC(2026, 11, 13, 5, 0) - min * 60_000).toISOString();
const ROWS = [
  { ...dana, id: "1", time: at(1), kind: "change", method: "SSH_OPEN", path: "/api/devices/cedge-40/ssh", status: 0, decision: "open", resource: "cEDGE-40", client: "Mozilla/5.0 Chrome/143", session_id: "s_91" },
  { ...alice, id: "2", time: at(4), kind: "change", method: "PUT", path: "/api/users/u_77", status: 200, decision: "allow", resource: "Sam Roe", client: "Mozilla/5.0 Firefox/146",
    detail: { action: "user.updated", target_name: "Sam Roe", changes: [{ field: "role", old: "read-only", new: "operator" }, { field: "password", old: "", new: "changed, value (hidden)" }] } },
  { id: "3", time: at(9), actor: "", account: "u_3f9a", account_name: "Dana Lee", kind: "signin", method: "POST", path: "/api/auth/login", status: 401, decision: "deny", role: "operator", sign_in: "sso", tenant_name: "Acme Retail", remote: "203.0.113.9", detail: { action: "login.refused", reason: "wrong_password" } },
  { ...dana, id: "4", time: at(12), kind: "change", method: "POST", path: "/api/devices/vedge-51/pcap", status: 202, decision: "allow", resource: "vEdge-51", detail: { action: "pcap_capture_started", interface: "ge0/1", device_login: "tenant" } },
  { ...dana, id: "5", time: at(20), kind: "access", method: "DOWNLOAD", path: "/api/reports/9", status: 200, decision: "allow", resource: "devices.csv", detail: { action: "download", file: "devices.csv" } },
  { ...alice, id: "6", time: at(31), kind: "signin", method: "SESSION", path: "/session/SESSION_CREATED", status: 0, decision: "allow", detail: { event: "SESSION_CREATED" } },
  { id: "7", time: at(44), actor: "apikey:k_1", actor_name: "SIEM export", actor_username: "cx_ab12", role: "read-only", sign_in: "api_key", tenant_name: "Acme Retail", kind: "change", method: "DELETE", path: "/api/dem/targets/9f3ab2c4d5e6f7a8", status: 403, decision: "deny", remote: "10.20.0.50" },
];

async function open(page: Page, asked: string[]) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const url = new URL(route.request().url());
    const json = (b: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
    if (url.pathname.includes("/api/auth/me")) return json(ME);
    if (url.pathname.includes("/api/scopes")) return json({ scopes: [], all_tenants: true });
    if (url.pathname === "/api/features") return json({});
    if (url.pathname === "/api/users") return json([{ id: "u_3f9a", username: "fed_x", display_name: "Dana Lee", role: "operator" }]);
    if (url.pathname === "/api/audit") {
      asked.push(url.search);
      if (url.searchParams.get("format")) {
        return route.fulfill({ status: 200, contentType: "text/csv", body: "time_utc\n", headers: { "Content-Disposition": 'attachment; filename="audit-log-20261213.csv"', "X-Page-Complete": "true" } });
      }
      return json({ audit: ROWS, total: 7, returned: 7, complete: true });
    }
    return json([]);
  });
  await page.goto("/#/admin/audit");
  await expect(page.getByRole("heading", { name: "Audit Log" })).toBeVisible({ timeout: 60_000 });
}

test("shows who, in which role and tenant, and how they signed in", async ({ page }) => {
  const asked: string[] = [];
  await page.setViewportSize({ width: 1500, height: 900 });
  await open(page, asked);
  const grid = page.getByRole("grid", { name: "Audit log" });
  for (const h of ["User", "Role", "Signed in with", "Tenant", "Event", "Resource", "Result"]) {
    await expect(grid.getByRole("columnheader", { name: h, exact: false }).first()).toBeVisible();
  }
  await expect(grid).toContainText("Single sign-on (SSO)");
  await expect(grid).toContainText("Acme Retail");
  await expect(grid).not.toContainText("t_c8af");
  await page.screenshot({ path: "e2e/_shots/audit-log.png" });

  await grid.getByText("User changed").click();
  await expect(grid.getByRole("table")).toContainText("read-only");
  await page.screenshot({ path: "e2e/_shots/audit-log-open.png" });

  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "CSV" }).click();
  expect((await file).suggestedFilename()).toBe("audit-log-20261213.csv");
  expect(asked.at(-1)).toContain("kind=change%2Csignin%2Caccess");
});

test("keeps every column readable on a narrow screen", async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await open(page, []);
  for (const th of await page.getByRole("columnheader").all()) {
    expect((await th.boundingBox())?.width ?? 0).toBeGreaterThan(50);
  }
});
