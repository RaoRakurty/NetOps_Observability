// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Output views (Iris AI design §5.3, "capture, then shape"), end to end against
// a faked API that keeps the server's rules: on Administration → Iris →
// Knowledge, the Output views row's guided "Add view" dialog writes a view,
// tries it on pasted output (the table and the hidden text come back), names
// the check that refused a bad hide pattern, saves it, and the row lists it;
// Edit changes it in place and Remove deletes it.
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

const row = (p: Page) => p.getByTestId("iris-row-output-views");
const dlg = (p: Page) => p.getByTestId("ovw-wizard");
const label = (p: Page, name: string) => dlg(p).getByLabel(new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));

test.use({ timezoneId: "UTC", locale: "en-US" });

test("add a view in the guided dialog, try it, see a refusal by name, save, edit and remove it", async ({ page }) => {
  const srv = newServer();
  await boot(page, srv);
  const r = row(page);
  await expect(r.getByRole("heading", { name: /Output views/ })).toBeVisible();
  await expect(r.getByText("No views yet. Output shows as collected.")).toBeVisible();

  await r.getByRole("button", { name: "Add view" }).click();
  await label(page, "Name").fill("Port states");
  await label(page, "Platform").selectOption("arista-eos");
  await label(page, "Command").fill("show interfaces");
  await dlg(page).getByRole("button", { name: "Next" }).click();
  await label(page, "Field pattern").fill("^(?P<port>\\S+) is (?P<state>\\w+)");
  await label(page, "Call “port”").fill("Port");
  await label(page, "Call “state”").fill("State");
  await dlg(page).getByRole("button", { name: "Next" }).click();

  // A hide pattern that matches an empty string is refused, by check name.
  await dlg(page).getByRole("button", { name: "Add a hide pattern" }).click();
  await label(page, "Hide pattern 1").fill("a*");
  await dlg(page).getByRole("button", { name: "Next" }).click();
  await label(page, "Paste some output").fill("Ethernet1 is up\n  serial SN4KX99ZQ1\nEthernet2 is down");
  await dlg(page).getByRole("button", { name: "Try it" }).click();
  await expect(dlg(page).getByTestId("ovw-problems")).toContainText("Too complex — redact[0].pattern");

  // Fix it and try again: the table and the hidden text come back.
  await dlg(page).getByRole("button", { name: "Back" }).click();
  await label(page, "Hide pattern 1").fill("SN[0-9A-Z]{8}");
  await label(page, "What it hides").fill("serial numbers");
  await dlg(page).getByRole("button", { name: "Next" }).click();
  await label(page, "Paste some output").fill("Ethernet1 is up\n  serial SN4KX99ZQ1\nEthernet2 is down");
  await dlg(page).getByRole("button", { name: "Try it" }).click();
  await expect(dlg(page).getByTestId("ovw-preview-table")).toContainText("Ethernet2");
  await expect(dlg(page).getByTestId("ovw-preview-text")).toContainText("serial [HIDDEN]");
  await expect(dlg(page).getByTestId("ovw-preview-text")).not.toContainText("SN4KX99ZQ1");

  await dlg(page).getByRole("button", { name: "Create view" }).click();
  await expect(r.getByText("View created.")).toBeVisible();
  const line = r.getByTestId("ovw-list").getByRole("row", { name: /Port states/ });
  await expect(line).toContainText("Arista EOS");
  await expect(line).toContainText("Picks out 2 fields · Hides 1 pattern");

  // Nothing the page sent named a tenant.
  for (const b of srv.bodies) expect(JSON.stringify(b)).not.toContain("tenant");

  // Edit in place: the PUT goes to the view's own id and bumps its version.
  await line.getByRole("button", { name: "Edit Port states" }).click();
  await label(page, "Name").fill("Ports");
  for (let i = 0; i < 3; i++) await dlg(page).getByRole("button", { name: "Next" }).click();
  await dlg(page).getByRole("button", { name: "Save view" }).click();
  await expect(r.getByText("View saved.")).toBeVisible();
  expect(srv.views[0].name).toBe("Ports");
  expect(srv.views[0].version).toBe(2);

  await r.getByRole("button", { name: "Remove Ports" }).click();
  await expect(r.getByText("Removed “Ports”.")).toBeVisible();
  await expect(r.getByText("No views yet. Output shows as collected.")).toBeVisible();
  expect(srv.views).toHaveLength(0);
});
