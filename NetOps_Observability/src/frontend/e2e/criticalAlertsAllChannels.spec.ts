// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// A5 — critical alerts on every channel the workspace configures, end to end
// against a faked API: a workspace administrator adds an email and an SMS alert
// contact on Administration → Notifications and sends a test; Security →
// Notifications then shows critical reaching email and SMS, and an episode is
// acknowledged with a note. The request bodies never carry a tenant.

import { test, expect, type Page, type Route } from "@playwright/test";

type Contact = { tenant_id: string; id: string; kind: string; address: string; label?: string; enabled: boolean; created_at: string; updated_at: string; last_test?: string };
type Srv = { contacts: Contact[]; creates: Record<string, unknown>[]; tests: string[]; acks: { id: string; note: string }[] };

const EP = {
  tenant_id: "t_acme", id: "sn-00000000000000000000000000000001", type: "psirt_advisory_exposed", subject: "cisco|cisco-sa-webui|edge-1",
  device_id: "edge-1", device_name: "edge-1", severity: "critical", delivery: "immediate",
  summary: "Critical advisory affects your devices: cisco-sa-webui affects 1 device", state: "open",
  opened_at: "2026-12-03T10:00:00Z", last_seen_at: "2026-12-03T10:00:00Z", notified: "sent",
};

async function boot(page: Page, srv: Srv) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") {
      return json({ username: "ops", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    }
    if (p === "/api/scopes") return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    if (p === "/api/notify/alert-contacts") {
      if (req.method() === "POST") {
        const b = req.postDataJSON() as { kind: string; address: string; label?: string };
        srv.creates.push(b as Record<string, unknown>);
        const c: Contact = { tenant_id: "t_acme", id: `ac-${String(srv.contacts.length + 1).padStart(24, "0")}`, kind: b.kind, address: b.address, label: b.label, enabled: true, created_at: "", updated_at: "" };
        srv.contacts.push(c);
        return json(c, 201);
      }
      return json({ contacts: srv.contacts, providers: { email: true, sms: "twilio" }, limits: { email: 25, sms: 10 } });
    }
    const t = p.match(/^\/api\/notify\/alert-contacts\/([^/]+)\/test$/);
    if (t) {
      srv.tests.push(t[1]);
      const c = srv.contacts.find((x) => x.id === t[1]);
      if (c) c.last_test = "sent";
      return json({ status: "sent" });
    }
    if (p === "/api/security/notifications/policy") {
      const lanes = ["chat"];
      if (srv.contacts.some((c) => c.kind === "email")) lanes.push("email");
      if (srv.contacts.some((c) => c.kind === "sms")) lanes.push("sms");
      return json({
        types: [{ id: "psirt_advisory_exposed", category: "advisory", title: "Critical advisory affects your devices", severity: "critical", delivery: "immediate", source: "register" }],
        matrix: {},
        routes: [
          { key: "critical", lanes: ["chat", "paging", "email", "sms"], when: "" },
          { key: "warning", lanes: ["chat", "email"], when: "" },
          { key: "digest", lanes: ["chat", "email"], when: "" },
        ],
        configured_lanes: lanes, notes: [],
      });
    }
    if (p === "/api/security/notifications/episodes") return json({ episodes: [EP] });
    const a = p.match(/^\/api\/security\/notifications\/episodes\/([^/]+)\/ack$/);
    if (a) {
      const b = req.postDataJSON() as { note: string };
      srv.acks.push({ id: a[1], note: b.note });
      return json({ ...EP, acked_by: "ops", acked_at: "2026-12-03T11:00:00Z", ack_note: b.note });
    }
    return json([]);
  });
}

test("a workspace administrator adds email + SMS contacts, tests one, and sees critical reach both", async ({ page }) => {
  const srv: Srv = { contacts: [], creates: [], tests: [], acks: [] };
  await boot(page, srv);
  await page.goto("/#/admin/notifications");
  const card = page.getByTestId("alert-contacts");
  await expect(card.getByRole("heading", { name: "Alert contacts" })).toBeVisible();
  await expect(card.getByText("SMS ready (Twilio)")).toBeVisible();

  await card.getByLabel("Email address").fill("noc@acme.example");
  await card.getByLabel("Label").fill("NOC");
  await card.getByRole("button", { name: "Add contact" }).click();
  await expect(card.getByText("NOC (noc@acme.example)")).toBeVisible();

  await card.getByLabel("Contact kind").selectOption("sms");
  await card.getByLabel("Phone number").fill("+14155550123");
  await card.getByRole("button", { name: "Add contact" }).click();
  await expect(card.getByText("+14155550123")).toBeVisible();
  for (const b of srv.creates) expect(Object.keys(b).sort()).not.toContain("tenant_id");

  await card.getByRole("row", { name: /\+14155550123/ }).getByRole("button", { name: "Send test" }).click();
  await expect(card.getByText("Test sent to +14155550123.")).toBeVisible();
  expect(srv.tests).toHaveLength(1);

  await page.goto("/#/security/notifications");
  const routes = page.getByRole("table", { name: "Delivery routes" });
  await expect(routes).toBeVisible();
  const critical = routes.getByRole("row", { name: /^Critical/ });
  await expect(critical.getByText("Sent")).toHaveCount(3); // chat + email + SMS
  await expect(critical.getByText("Not set up")).toHaveCount(1); // PagerDuty

  await page.getByRole("button", { name: "Acknowledge" }).click();
  await page.getByLabel("Acknowledgement note").fill("patching tonight");
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("ops — patching tonight")).toBeVisible();
  expect(srv.acks).toEqual([{ id: EP.id, note: "patching tonight" }]);
});
