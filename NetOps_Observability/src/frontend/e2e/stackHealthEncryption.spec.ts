// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The "Encryption and certificates" card on Stack Health, with the backend mocked
// at the network boundary: the old Transport Security address opens it, and at
// two widths in both appearances nothing is under 14 px or wider than the page.

import { test, expect, type Page } from "@playwright/test";

const at = new Date(Date.now() - 180_000).toISOString();
const cert = (name: string, label: string, state: string, not_after?: string) => ({ name, label, state, not_after, checked_at: at });
const HEALTH = {
  overall: "healthy", up: 1, degraded: 0, down: 0, subsystems: {},
  components: [{ name: "Search (OpenSearch)", category: "search", status: "up", latency_ms: 4 }],
  encryption: {
    enabled: true,
    endpoints: [
      cert("dashboard:443", "Dashboard (HTTPS)", "expiring", "2026-12-28T00:00:00Z"),
      cert("postgres:5432", "Database (PostgreSQL)", "valid", "2026-12-20T00:00:00Z"),
      cert("kafka:9093", "Event bus (Kafka), controller", "unreachable"),
      cert("vmauth:8427", "Metrics store (VictoriaMetrics)", "no_certificate"),
    ],
    findings: [{ rule: "STORE-005", control: "cache/evidence store authenticates", severity: "fatal" }],
  },
};

async function boot(page: Page, theme: string): Promise<void> {
  await page.addInitScript((t) => {
    localStorage.setItem("netops_token", "e2e-fake-token");
    localStorage.setItem("netops.theme", t);
  }, theme);
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route) => {
    const path = new URL(route.request().url()).pathname;
    const json = (body: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    if (path === "/api/auth/me") return json({ username: "root", role: "admin", tenant_id: "t_acme", platform_admin: true, accessible_tenants: ["t_acme"], all_tenants: true });
    if (path === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", region: "us" }], all_tenants: true });
    if (path === "/api/stack/health") return json(HEALTH);
    if (path === "/api/system/storage/measured") return json({ readings: [], unmeasured_stores: [], total_measured_bytes: 0, measurement_note: "", generated_at: at });
    return json({});
  });
}

for (const theme of ["dark", "light"]) {
  for (const width of [375, 1366]) {
    test(`the old address opens the card, readable at ${width} px (${theme})`, async ({ page }, info) => {
      await page.setViewportSize({ width, height: 900 });
      await boot(page, theme);
      await page.goto("/#/admin/transport");
      await expect(page).toHaveURL(/#\/platform\/health/);
      const card = page.getByRole("region", { name: "Encryption and certificates" });
      await expect(card.getByRole("listitem").first()).toContainText("Metrics store (VictoriaMetrics)No certificate");
      await expect(card).toContainText("The cache accepts connections without a password.");
      const { wide, small } = await card.evaluate((el) => ({
        wide: document.documentElement.scrollWidth > document.documentElement.clientWidth || el.scrollWidth > el.clientWidth,
        small: [...el.querySelectorAll("*")].filter((n) =>
          [...n.childNodes].some((c) => c.nodeType === 3 && c.textContent?.trim()) && parseFloat(getComputedStyle(n).fontSize) < 14)
          .map((n) => `${n.className}: ${n.textContent}`),
      }));
      expect(wide).toBe(false);
      expect(small).toEqual([]);
      await card.screenshot({ path: info.outputPath(`card-${width}-${theme}.png`) });
    });
  }
}
