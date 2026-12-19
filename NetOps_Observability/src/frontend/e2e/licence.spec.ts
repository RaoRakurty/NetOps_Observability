// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// License page E2E. The backend is mocked at the network boundary. Pins: an install
// done from the keyboard with nothing sent until it is confirmed, a tenant's
// read-only view, and at two widths in both appearances: no sideways scroll, no
// text under 14 px, and a dialog that fits.

import { test, expect, type Page } from "@playwright/test";

const ceiling = (name: string, label: string, limit: number, current: number | null, enforced = true, more = {}) =>
  ({ name, label, limit, current, enforced, over: false, ...more });
const feature = (name: string, label: string, entitled: boolean, included_in: string, more = {}) =>
  ({ name, label, entitled, included_in, add_on: false, available: true, ...more });

const CEILINGS = [
  ceiling("devices", "monitored devices", 250, 214, true, { soft: true }),
  ceiling("watched_prefixes", "watched prefixes", 100, 40),
  ceiling("tenants", "tenants", 5, 1, false),
  ceiling("orgs", "organizations", 1, null, false, { current_reason: "not counted" }),
];
const FEATURES = [
  feature("security_findings", "security findings", true, "team"),
  feature("saml", "SAML single sign-on", false, "enterprise"),
  feature("scim", "SCIM provisioning", true, "enterprise", { available: false }),
  feature("iris_model", "Iris AI (model answers and AI investigations)", false, "enterprise", { add_on: true }),
];
const STATE = {
  source: "file", tier: "team", licensed_tier: "team", phase: "valid", in_grace: false, degraded: false, ceilings: {},
  expires_at: "2027-06-01T00:00:00Z", grace_days: 30, grace_ends_at: "2027-07-01T00:00:00Z",
};
const PROVIDER = {
  scope: "platform", managed_by: "provider", managed_by_detail: "", ceilings: CEILINGS, features: FEATURES, overages: [],
  state: { ...STATE, customer: "Example Networks", licence_id: "lic-e2e-1", issued_at: "2026-06-01T00:00:00Z", support: { level: "business hours", contact: "help@example.com" } },
  keys: [{ id: "k-e2e", role: "current", base64: "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=" }],
  path: "/data/api/licence.json", verify_hint: "", expiry_semantics: "", days_to_expiry: 169, grace_days_left: null,
};
const TENANT = { ...PROVIDER, scope: "tenant", tenant: "t_acme", state: STATE, keys: undefined, path: undefined };
const USAGE = {
  scope: "platform", from: "2026-11-15", to: "2026-12-14", days: [], notes: [], snapshot_note: "", report_hint: "",
  meter_definitions: [{ name: "monitored_devices_unique", label: "Monitored devices (unique)", unit: "monitored_devices", kind: "entitlement", aggregation: "unique", scope: "any", doc: "" }],
  totals: { from: "", to: "", days: 30, meters: [{ meter: "monitored_devices_unique", value: 214, unit: "monitored_devices", source: "configuration", samples: 720 }] },
  tenants: [{ tenant_id: "", label: "the installation", days: 30, meters: [{ meter: "monitored_devices_unique", value: 214, unit: "", source: "configuration", samples: 1 }] }],
  licence: { tier: "team", device_ceiling: 250 }, last_snapshot: new Date().toISOString(), key: { id: "u1", base64: "QQ==", created_at: "", note: "" },
};

async function boot(page: Page, view: object, theme = "dark"): Promise<string[]> {
  const sent: string[] = [];
  await page.addInitScript((t) => {
    localStorage.setItem("netops_token", "e2e-fake-token");
    localStorage.setItem("netops.theme", t);
  }, theme);
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const json = (body: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    if (path === "/api/auth/me") return json({ username: "root", role: "admin", tenant_id: "t_acme", platform_admin: view !== TENANT, accessible_tenants: ["t_acme"], all_tenants: view !== TENANT });
    if (path === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", region: "us" }], all_tenants: view !== TENANT });
    if (path === "/api/system/licence/usage") return json(USAGE);
    if (path === "/api/system/licence") {
      if (req.method() !== "PUT") return json(view);
      sent.push(req.postData() ?? "");
      return json({ ...PROVIDER, state: { ...PROVIDER.state, tier: "enterprise", licensed_tier: "enterprise", expires_at: "2028-01-01T00:00:00Z" } });
    }
    return json({});
  });
  await page.goto("about:blank");
  await page.goto("/#/admin/licence");
  await expect(page.getByRole("region", { name: "Limits" })).toBeVisible({ timeout: 30_000 });
  return sent;
}

/** Text smaller than 14 px inside `root`, as "size text". */
const small = (page: Page, root: string) => page.evaluate((sel) => {
  const out: string[] = [];
  document.querySelectorAll(`${sel} *`).forEach((el) => {
    const own = [...el.childNodes].some((n) => n.nodeType === 3 && (n.textContent ?? "").trim());
    const px = parseFloat(getComputedStyle(el).fontSize);
    if (own && px < 14 && (el as HTMLElement).offsetParent) out.push(`${px} ${el.textContent?.trim().slice(0, 40)}`);
  });
  return out;
}, root);

test("replacing a license from the keyboard sends nothing until it is confirmed", async ({ page }) => {
  const sent = await boot(page, PROVIDER);
  await page.getByRole("button", { name: "Replace license" }).focus();
  await page.keyboard.press("Enter");
  const dlg = page.getByRole("dialog", { name: "Replace license" });
  const text = JSON.stringify({ tier: "enterprise", customer: "Other Networks", expires_at: "2028-01-01T00:00:00Z" });
  await dlg.getByLabel("Choose file").setInputFiles({ name: "new.json", mimeType: "application/json", buffer: Buffer.from(text) });
  await expect(dlg.getByText("Not verified yet: Enterprise · Other Networks · expires Jan 01, 2028")).toBeVisible();
  await expect(dlg.getByText("Issued to a different customer.")).toBeVisible();
  expect(sent).toEqual([]);
  await dlg.getByRole("button", { name: "Install license" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText("License installed: Enterprise, expires Jan 01, 2028.")).toBeVisible();
  expect(sent).toEqual([text]);
  await expect(page.getByRole("button", { name: "Replace license" })).toBeFocused();
});

test("a tenant administrator reads the page and has nothing to press that would be refused", async ({ page }) => {
  await boot(page, TENANT);
  await expect(page.getByText("Read-only. Your platform administrator manages this license.")).toBeVisible();
  await expect(page.getByText("Counts your tenant only. Limits are shared.")).toBeVisible();
  await expect(page.getByRole("button", { name: /Install|Replace/ })).toHaveCount(0);
  await expect(page.getByText("Licensed to")).toHaveCount(0);
});

for (const theme of ["dark", "light"]) {
  for (const width of [375, 1366]) {
    test(`fits and stays readable at ${width} px, ${theme}`, async ({ page }, info) => {
      await page.setViewportSize({ width, height: 900 });
      await boot(page, PROVIDER, theme);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
      expect(await small(page, ".lic-page")).toEqual([]);
      await page.screenshot({ path: info.outputPath(`page-${width}-${theme}.png`), fullPage: true });
      for (const name of ["License details", "Usage report", "Replace license"]) {
        await page.getByRole("button", { name }).click();
        const dlg = page.getByRole("dialog", { name });
        await expect(dlg).toBeVisible();
        if (name === "Usage report") await expect(dlg.getByText("Whole installation")).toBeVisible();
        const box = await dlg.boundingBox();
        expect(box && box.x >= 0 && box.x + box.width <= width).toBeTruthy();
        expect(await small(page, ".ds-modal")).toEqual([]);
        await page.screenshot({ path: info.outputPath(`${name.replace(/ /g, "-")}-${width}-${theme}.png`) });
        await page.keyboard.press("Escape");
        await expect(dlg).toHaveCount(0);
      }
    });
  }
}
