// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Administration → RCA Tickets (owner 2026-10-18; redesigned 2026-11-30), end
// to end against a faked API: the status table says where tickets go; the
// setup steps unlock as destinations come in; a FAILED delivery leads (banner,
// Deliveries above Setup) even while setup is locked; a rule is created through
// the guided pop-up; the old Ticket Delivery address lands on Deliveries.

import { test, expect, type Page, type Route } from "@playwright/test";

type World = { pagerduty: boolean; policies: unknown[]; running: boolean; outbox: unknown[] };

async function boot(page: Page, w: World) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const p = new URL(route.request().url()).pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") return json({ username: "ops", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/notify/itsm") {
      return json({
        servicenow: { enabled: false, configured: false, instance_url: "", user: "" },
        jira: { enabled: false, configured: false, base_url: "", email: "" },
        pagerduty: { enabled: w.pagerduty, has_routing_key: w.pagerduty },
        slack: { enabled: false, has_webhook: false },
      });
    }
    if (p === "/api/tac/connectors") return json({ connectors: [] });
    if (p === "/api/incident-policies" && route.request().method() === "POST") {
      const body = JSON.parse(route.request().postData() || "{}");
      w.policies = [...w.policies, { ...body, id: "new-1" }];
      return json({ ...body, id: "new-1" }, 201);
    }
    if (p === "/api/incident-policies") return json({ policies: w.policies, ticketing_running: w.running });
    if (p === "/api/auth/permissions") return json({ permissions: { administration: 3, infrastructure: 3 } });
    if (p === "/api/tickets/outbox") return json({ outbox: w.outbox, total: w.outbox.length });
    if (p === "/api/tickets/audit") return json({ audit: [], total: 0 });
    if (p === "/api/tickets/links") return json({ links: [], complete: true });
    return json({});
  });
}

const step = (page: Page, id: string) => page.locator(`[data-step="${id}"]`);
const section = (page: Page, id: string) => page.locator(`[data-section="${id}"]`);

test("setup unlocks as a destination is connected; status says where tickets go", async ({ page }) => {
  const w: World = { pagerduty: false, policies: [], running: true, outbox: [] };
  await boot(page, w);
  await page.goto("/#/admin/ticketing");
  // First paint compiles the lazy page chunk on the cold dev server: the repo-wide 30 s first-paint wait (#396).
  await expect(page.getByRole("heading", { name: "RCA Tickets" })).toBeVisible({ timeout: 30_000 });
  await expect(step(page, "rules")).toContainText("Finish step 1 first.");
  await expect(page.getByTestId("status-pagerduty")).toContainText("Not connected");
  // Deliveries and Vendor cases are never gated behind setup.
  await expect(section(page, "deliveries")).not.toContainText("Finish step");

  w.pagerduty = true;
  await page.reload();
  await expect(step(page, "destinations").locator('[data-testid="dest-pagerduty"]')).toContainText("Connected", { timeout: 30_000 });
  await expect(step(page, "rules")).not.toContainText("Finish step");
  await expect(page.getByTestId("status-pagerduty")).toContainText("Add a rule to use it");
});

test("a failed delivery leads: banner, Deliveries above Setup, while setup is locked", async ({ page }) => {
  await boot(page, {
    pagerduty: false, policies: [], running: false,
    outbox: [{ id: "ob-1", corr_object_id: "11111111-1111-1111-1111-111111111111", external_system: "servicenow", action: "create", status: "dead_letter", retry_count: 5, max_retries: 5, last_error: "401 Unauthorized from the provider", created_at: new Date().toISOString(), updated_at: new Date().toISOString() }],
  });
  await page.goto("/#/admin/ticketing");
  await expect(page.getByTestId("rct-failed-banner")).toContainText("1 failed", { timeout: 30_000 });
  await expect(section(page, "deliveries")).toContainText("Gave up");
  await expect(section(page, "deliveries")).toContainText("401 Unauthorized from the provider");
  const order = await page.evaluate(() => [
    getComputedStyle(document.querySelector('[data-section="deliveries"]')!).order,
    getComputedStyle(document.querySelector('[data-section="setup"]')!).order,
  ].map(Number));
  expect(order[0]).toBeLessThan(order[1]);
  await expect(step(page, "rules")).toContainText("Finish step 1 first.");
});

test("a rule is created through the guided pop-up", async ({ page }) => {
  const w: World = { pagerduty: true, policies: [], running: true, outbox: [] };
  await boot(page, w);
  await page.goto("/#/admin/ticketing/rules");
  await page.getByTestId("rule-new").click({ timeout: 30_000 });
  const wiz = page.getByTestId("rule-wizard");
  await wiz.getByLabel("Destination").selectOption("pagerduty");
  await wiz.getByLabel("Rule name").fill("Page on-call");
  await wiz.getByRole("button", { name: "Next" }).click();
  await wiz.getByRole("button", { name: "Next" }).click();
  await wiz.getByRole("button", { name: "Create rule" }).click();
  await expect(page.getByTestId("rule-new-1")).toContainText("Page on-call");
  await expect(page.getByTestId("status-pagerduty")).toContainText("Opens tickets");
});

test("the old Ticket Delivery address lands on Deliveries", async ({ page }) => {
  await boot(page, { pagerduty: true, policies: [], running: true, outbox: [] });
  await page.goto("/#/admin/ticket-delivery");
  await expect(page).toHaveURL(/#\/admin\/ticketing\/deliveries$/, { timeout: 30_000 });
  await expect(section(page, "deliveries")).toBeVisible();
});
