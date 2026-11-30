// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Output views (Iris AI design §5.3, "capture, then shape"), end to end against
// a faked API that keeps the server's rules: an administrator writes a view on
// Administration → Iris → Knowledge, tries it on pasted output (the table and
// the hidden text come back), is told by name which check refused a bad hide
// pattern, saves the view and sees it listed, edits it in place and deletes it.
// The page never sends a tenant.

import { test, expect, type Page, type Route } from "@playwright/test";

type View = {
  id: string; name: string; dialect?: string; command: string; version: number;
  extract?: { pattern: string; fields?: { group: string; label?: string }[] };
  redact?: { pattern: string; label?: string }[];
};

const LIMITS = {
  views: 100, redactions: 16, fields: 12, pattern_bytes: 256, name_bytes: 80,
  command_bytes: 200, label_bytes: 40, sample_bytes: 65536, rows: 500,
};

function newServer() {
  return { views: [] as View[], bodies: [] as Record<string, unknown>[], next: 1 };
}

// The faked server mirrors the real one's verdicts closely enough to drive the
// page: a hide pattern that can match an empty string is a COMPLEXITY refusal.
function refusal(body: Record<string, unknown>) {
  const redact = (body.redact as { pattern: string }[] | undefined) ?? [];
  const i = redact.findIndex((r) => /^(\w|\.)\*$/.test(r.pattern));
  if (i < 0) return null;
  return {
    error: `redact[${i}].pattern: can match an empty string`,
    validation: { ok: false, problems: [{ check: "complexity", field: `redact[${i}].pattern`, reason: "can match an empty string, so it would match at every position" }] },
  };
}

async function boot(page: Page, srv: ReturnType<typeof newServer>) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const body = () => (req.postDataJSON() ?? {}) as Record<string, unknown>;

    if (p === "/api/auth/me") {
      return json({ username: "alice", role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    }
    if (p === "/api/scopes") {
      return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    }
    if (p === "/api/tac/output-views" && req.method() === "GET") {
      return json({ views: srv.views, count: srv.views.length, note: "A view never changes what was collected: the TAC bundle always carries the output exactly as collected.", mask: "[HIDDEN]", dialects: [{ dialect: "arista-eos", display: "Arista EOS" }], limits: LIMITS });
    }
    if (p === "/api/tac/output-views" && req.method() === "POST") {
      const b = body();
      srv.bodies.push(b);
      const bad = refusal(b);
      if (bad) return json(bad, 400);
      const v = { ...(b as unknown as View), id: `ov-${String(srv.next++).padStart(24, "0")}`, version: 1 };
      srv.views.push(v);
      return json({ view: v, validation: { ok: true, problems: [] } }, 201);
    }
    if (p === "/api/tac/output-views/preview") {
      const b = body() as { view: Record<string, unknown>; sample: string };
      srv.bodies.push(b);
      const bad = refusal(b.view);
      if (bad) return json(bad, 400);
      const text = b.sample.replace(/SN[0-9A-Z]{8}/g, "[HIDDEN]");
      const rows = [...text.matchAll(/^(\S+) is (\w+)/gm)].map((m) => [m[1], m[2]]);
      return json({ validation: { ok: true, problems: [] }, applies: true, result: { applied: [{ id: "preview", name: "x", version: 0, fields: true, hides: true }], text, hidden: (b.sample.match(/SN[0-9A-Z]{8}/g) ?? []).length, columns: ["Port", "State"], rows } });
    }
    const m = p.match(/^\/api\/tac\/output-views\/(ov-[0-9a-f]{24})$/);
    if (m) {
      const i = srv.views.findIndex((v) => v.id === m[1]);
      if (i < 0) return json({ error: "not found" }, 404);
      if (req.method() === "PUT") {
        const b = body();
        srv.bodies.push(b);
        srv.views[i] = { ...(b as unknown as View), id: m[1], version: srv.views[i].version + 1 };
        return json({ view: srv.views[i], validation: { ok: true, problems: [] } });
      }
      if (req.method() === "DELETE") {
        srv.views.splice(i, 1);
        return json({ deleted: m[1] });
      }
    }
    return json({});
  });
  await page.goto("/#/admin/iris/knowledge");
}

const card = (p: Page) => p.locator(".ovw");

test.use({ timezoneId: "UTC", locale: "en-US" });

test("write a view, try it, see a refusal by name, save, edit and delete it", async ({ page }) => {
  const srv = newServer();
  await boot(page, srv);
  const c = card(page);
  await expect(c.getByRole("heading", { name: "Output views" })).toBeVisible();
  await expect(c.getByText("No views yet. Output shows exactly as collected.")).toBeVisible();

  await c.getByLabel("Name", { exact: true }).fill("Port states");
  await c.getByLabel("Platform").selectOption("arista-eos");
  await c.getByLabel("Command (leave empty to hide text in every command)").fill("show interfaces");
  await c.getByLabel("Field pattern").fill("^(?P<port>\\S+) is (?P<state>\\w+)");
  await c.getByLabel("Call “port”").fill("Port");
  await c.getByLabel("Call “state”").fill("State");

  // A hide pattern that matches an empty string is refused, by check name.
  await c.getByRole("button", { name: "Add a hide pattern" }).click();
  await c.getByLabel("Hide pattern 1").fill("a*");
  await c.getByLabel("Paste some output").fill("Ethernet1 is up\n  serial SN4KX99ZQ1\nEthernet2 is down");
  await c.getByRole("button", { name: "Try it" }).click();
  await expect(c.getByTestId("ovw-problems")).toContainText("Too complex — redact[0].pattern");

  // Fix it and try again: the table and the hidden text come back.
  await c.getByLabel("Hide pattern 1").fill("SN[0-9A-Z]{8}");
  await c.getByLabel("What it hides").fill("serial numbers");
  await c.getByRole("button", { name: "Try it" }).click();
  await expect(c.getByTestId("ovw-preview-table")).toContainText("Ethernet2");
  await expect(c.getByTestId("ovw-preview-text")).toContainText("serial [HIDDEN]");
  await expect(c.getByTestId("ovw-preview-text")).not.toContainText("SN4KX99ZQ1");

  await c.getByRole("button", { name: "Create view" }).click();
  await expect(c.getByText("View created.")).toBeVisible();
  const row = c.getByTestId("ovw-list").getByRole("row", { name: /Port states/ });
  await expect(row).toContainText("Arista EOS");
  await expect(row).toContainText("Picks out 2 fields · Hides 1 pattern");

  // Nothing the page sent named a tenant.
  for (const b of srv.bodies) expect(JSON.stringify(b)).not.toContain("tenant");

  // Edit in place: the PUT goes to the view's own id and bumps its version.
  await row.getByRole("button", { name: "Edit" }).click();
  await c.getByLabel("Name", { exact: true }).fill("Ports");
  await c.getByRole("button", { name: "Save view" }).click();
  await expect(c.getByText("View saved.")).toBeVisible();
  expect(srv.views[0].name).toBe("Ports");
  expect(srv.views[0].version).toBe(2);

  await c.getByTestId("ovw-list").getByRole("button", { name: "Delete" }).click();
  await expect(c.getByText("Deleted “Ports”.")).toBeVisible();
  await expect(c.getByText("No views yet. Output shows exactly as collected.")).toBeVisible();
  expect(srv.views).toHaveLength(0);
});
