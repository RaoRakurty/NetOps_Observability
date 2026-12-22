// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Incidents, Problems and Active Alerts open in the same panel as a log event (owner,
// 2026-12-14). The backend is mocked at the network boundary. Pins, for each of the
// three: the panel opens from its row with the shared header, tabs and cards, shows no
// account id, and neither scrolls the page sideways nor goes under the 13px floor.

import { test, expect, type Page } from "@playwright/test";

const at = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const EPISODE = {
  id: "ep-1", resource: "dev-1", signal: "HighCPU", state: "critical", summary: "CPU 97% for 10 minutes", status: "active",
  first_seen: at(90), last_seen: at(1), count: 7, flapping: true, flip_count: 6, acknowledged_by: "usr-77", acknowledged_at: at(60),
  notes: [{ at: at(30), by: "usr-77", text: "Checking the route processor." }],
};
const INCIDENT = {
  id: "11111111-aaaa-0000-0000-000000000001", tenant_id: "t_acme", title: "WAN loss at DFW", description: "Packet loss above 5% on the Dallas circuit.",
  severity: "high", status: "acknowledged", source_type: "alert", source_id: "WanLoss", device_id: "dev-1", occurrences: 3, sync_status: "synced",
  external_system: "servicenow", external_ticket_id: "INC0010007", external_url: "https://example.service-now.com/x", notified_via: ["slack"],
  created_at: at(95), updated_at: at(5), first_seen_at: at(95), last_seen_at: at(5),
};
const TIMELINE = [
  { kind: "lifecycle", id: "1", at: at(95), event_type: "created", actor: "alert-engine", payload: { source_type: "alert" } },
  { kind: "sync", id: "2", at: at(94), provider: "servicenow", direction: "outbound", type: "create", external_id: "INC0010007", status: "applied", correlation_id: "trace-1" },
  { kind: "lifecycle", id: "3", at: at(80), event_type: "status_change", actor: "usr-77", payload: { from: "open", to: "acknowledged" } },
  { kind: "lifecycle", id: "4", at: at(70), event_type: "note", actor: "usr-77", payload: { note: "Carrier ticket opened." } },
];
const PROBLEM = {
  correlation_id: "aaaaaa11-0000-0000-0000-000000000001", version: 3, state: "open", window_start: at(20), window_end: at(1),
  top_hypothesis: "sig.ent.wan.dia-egress-degraded", top_confidence: 0.91, verdict_tier: "confirmed", fault: "confirmed", hypotheses: "{}", evidence_missing: "[\"no path probe\"]",
  affected: JSON.stringify({ devices: ["dev-1"], sites: ["Dallas"] }), signal_count: 4, node_count: 3, owner: "isp",
  engine_version: "3.11.0", catalog_version: "c1", created_at: at(20),
};

async function boot(page: Page, hash: string) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route) => {
    const p = new URL(route.request().url()).pathname;
    const json = (body: unknown) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    if (p === "/api/auth/me") return json({ username: "alice", role: "operator", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false });
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/devices") return json([{ id: "dev-1", name: "edge-dfw", address: "10.9.0.1", labels: { site: "Dallas" } }]);
    if (p === "/api/alerts/episodes") return json({ episodes: [EPISODE], total: 1, truncated: false, people: { "usr-77": "Ann Lee" } });
    if (p === "/api/alerts") return json([]);
    if (p.endsWith("/timeline")) return json({ incident: INCIDENT, timeline: TIMELINE, people: { "usr-77": "Ann Lee" } });
    if (p === "/api/incidents") return json({ incidents: [INCIDENT], total: 1, offset: 0, complete: true });
    if (p === "/api/permissions") return json({ permissions: { infrastructure: 2 } });
    if (p.includes("path-view") || p.includes("pathview") || p.includes("/path")) {
      return json({ title: "Egress loss", summary: "Loss begins at the provider hop and both edge links agree.", path: { nodes: [], edges: [{ label: "WAN edge" }] }, annotations: [], missing_evidence_summary: [] });
    }
    if (p.startsWith("/api/correlations") && !p.includes("ticket")) return json({ data: [PROBLEM], meta: [] });
    return json({});
  });
  await page.goto("about:blank");
  await page.goto(`/#/${hash}`);
}

const RECORDS = [
  { name: "alert", hash: "operations/alerts", grid: "Alert episodes", cards: ["What happened", "Device", "Timing", "Handling", "Triage", "Timeline"], technical: ["Identity"] },
  { name: "incident", hash: "operations/incidents", grid: "Incidents", cards: ["What happened", "Where", "Timing", "Handling", "Update", "Timeline"], technical: ["Identity"] },
  { name: "problem", hash: "operations/queue", grid: "Problems — correlated cases that need action", cards: ["Next action", "Impacted entities", "Timing", "Assessment", "Evidence"], technical: ["Reference", "For Correlix support"] },
];

for (const r of RECORDS) {
  for (const [size, width, height] of [["desktop", 1440, 900], ["phone", 390, 844]] as const) {
    test(`${r.name}: the shared panel at ${size}`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await boot(page, r.hash);
      const grid = page.getByRole("grid", { name: r.grid });
      await expect(grid).toBeVisible({ timeout: 30_000 });
      await grid.locator(".dtv-row").first().click();
      const panel = page.getByTestId(`${r.name}-panel`);
      await expect(panel.getByRole("tab", { name: "Overview" })).toBeVisible();
      for (const card of r.cards) await expect(panel.getByRole("region", { name: card, exact: true })).toBeVisible();
      await expect(panel).not.toContainText("usr-77");
      await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== "running"));
      if (process.env.PW_SHOTS) await page.screenshot({ path: `${process.env.PW_SHOTS}/${r.name}-${size}.png` });
      const audit = await panel.evaluate((root) => {
        const small: string[] = [];
        for (const el of root.querySelectorAll<HTMLElement>("*")) {
          const own = [...el.childNodes].some((n) => n.nodeType === Node.TEXT_NODE && (n.textContent ?? "").trim());
          if (own && parseFloat(getComputedStyle(el).fontSize) < 13) small.push(`${el.className} "${(el.textContent ?? "").slice(0, 30)}"`);
        }
        return { small, page: document.documentElement.scrollWidth - document.documentElement.clientWidth, panel: root.scrollWidth - root.clientWidth };
      });
      expect(audit).toEqual({ small: [], page: 0, panel: 0 });
      await panel.getByRole("tab", { name: "Technical Details" }).click();
      for (const card of r.technical) await expect(panel.getByRole("region", { name: card, exact: true })).toBeVisible();
      // The problem panel leads with the NOC handle (P-XXXXXX), not the UUID.
      if (r.name === "problem") await expect(panel.getByRole("region", { name: "Reference" }).getByText(/^P-[0-9A-F]{6}$/)).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(panel).toHaveCount(0);
    });
  }
}
