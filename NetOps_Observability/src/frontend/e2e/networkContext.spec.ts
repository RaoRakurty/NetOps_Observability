// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Knowledge → Facts (tracker 337 N-F1), end to end against a faked API that
// keeps the server's two-person rule: one administrator adds a fact through the
// guided "Add fact" dialog and sends it for review, is NOT offered an Approve
// button, a second administrator opens it from "Needs you" and approves exactly
// the reviewed text, and "What Iris reads" then shows it. The author then edits
// the approved fact (a new version, D5). Hostile fact text renders as text.

import { test, expect, type Page, type Route } from "@playwright/test";

type Version = { version: number; body: string; body_sha256: string; state: string; author: string; approver?: string; created_at: string };
type Fact = { id: string; scope: string; kind: string; key: string; created_by: string; created_at: string; updated_at: string; versions: Version[] };

const KINDS = [
  { kind: "topology_note", label: "Network layout note" },
  { kind: "terminology", label: "Our terminology" },
];

// One store shared by both administrators (the same workspace).
function newServer() {
  const facts: Fact[] = [];
  const approvals: { by: string; sha: string }[] = [];
  return { facts, approvals, order: null as string[] | null };
}

async function bootAs(page: Page, user: string, srv: ReturnType<typeof newServer>) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const p = url.pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const body = () => (req.postDataJSON() ?? {}) as Record<string, unknown>;
    const now = new Date().toISOString();

    if (p === "/api/auth/me") {
      return json({ username: user, role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    }
    if (p === "/api/auth/permissions") return json({ role: "admin", permissions: { administration: 3 } });
    if (p === "/api/ai/runbooks") return json({ runbooks: [], you: user, limits: { runbooks: 30, versions: 50, cases: 40, links: 20 } });
    if (p === "/api/scopes") {
      return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    }
    if (p === "/api/ai/source-authority") {
      const CLASSES: Record<string, string> = {
        controller: "the controller", discovered: "the device itself (SNMP)",
        declared: "the imported source of truth (NetBox)", manual: "a manual entry",
      };
      const dflt = ["controller", "discovered", "declared", "manual"];
      if (req.method() === "PUT") srv.order = (body() as { order: string[] }).order;
      if (req.method() === "DELETE") srv.order = null;
      const toInfo = (o: string[]) => o.map((c) => ({ class: c, label: CLASSES[c] }));
      return json({ order: toInfo(srv.order ?? dflt), default: toInfo(dflt), customized: srv.order !== null, editable: true, updated_by: srv.order ? user : undefined });
    }
    if (p === "/api/ai/context" && req.method() === "GET") {
      return json({ facts: srv.facts, kinds: KINDS, you: user, limits: { body_bytes: 2000, key_bytes: 80, facts: 50 } });
    }
    if (p === "/api/ai/context/preview") {
      const active = srv.facts.flatMap((f) => f.versions.filter((v) => v.state === "active").map((v) => `\n- Network layout note (whole network) — ${f.key}: ${v.body}`));
      return json({ block: active.length ? "CUSTOMER-DECLARED CONTEXT — …" + active.join("") : "", facts: active.length, omitted: 0 });
    }
    if (p === "/api/ai/context" && req.method() === "POST") {
      const b = body();
      const f: Fact = {
        id: `f${srv.facts.length + 1}`, scope: String(b.scope), kind: String(b.kind), key: String(b.key), created_by: user, created_at: now, updated_at: now,
        versions: [{ version: 1, body: String(b.body), body_sha256: `sha-${srv.facts.length + 1}`, state: "draft", author: user, created_at: now }],
      };
      srv.facts.push(f);
      return json(f, 201);
    }
    const m = p.match(/^\/api\/ai\/context\/([^/]+)\/(\w+)$/);
    if (m) {
      const f = srv.facts.find((x) => x.id === m[1]);
      if (!f) return json({ error: "no such fact" }, 404);
      const v = f.versions[f.versions.length - 1];
      const b = body();
      switch (m[2]) {
        case "draft": {
          // A draft on a fact with no open version is a NEW version (D5).
          const open = f.versions.find((x) => x.state === "draft" || x.state === "pending");
          if (open) { open.body = String(b.body); return json(f); }
          f.versions.push({ version: v.version + 1, body: String(b.body), body_sha256: `sha-${f.id}-${v.version + 1}`, state: "draft", author: user, created_at: now });
          return json(f);
        }
        case "submit": {
          const d = f.versions.find((x) => x.state === "draft");
          if (!d || d.author !== user) return json({ error: "only the person who wrote this draft can change it" }, 403);
          d.state = "pending";
          return json(f);
        }
        case "approve":
          if (v.author === user) return json({ error: "you wrote this version, so another administrator has to approve it" }, 403);
          if (b.body_sha256 !== v.body_sha256 || b.version !== v.version) return json({ error: "the text changed since you reviewed it" }, 409);
          for (const o of f.versions) if (o.state === "active") o.state = "superseded";
          v.state = "active";
          v.approver = user;
          srv.approvals.push({ by: user, sha: String(b.body_sha256) });
          return json(f);
      }
    }
    return json({});
  });
  // The old address still works: it opens Administration → Iris → Knowledge
  // (owner 2026-11-19, "consolidate").
  await page.goto("/#/admin/network-context");
  await expect(page).toHaveURL(/#\/admin\/iris\/knowledge$/);
}

test.use({ timezoneId: "UTC", locale: "en-US" });

const facts = (p: Page) => p.getByTestId("iris-row-facts");
const dialog = (p: Page) => p.getByRole("dialog");

test("one administrator adds a fact, a second approves it from Needs you, Iris reads it, and the author edits it", async ({ page, browser }) => {
  test.slow(); // several dialogs over a cold dev server
  const srv = newServer();
  await bootAs(page, "alice", srv);
  await facts(page).getByRole("button", { name: "Add fact" }).click();
  await dialog(page).getByRole("radio", { name: /Network layout note/ }).click();
  await dialog(page).getByRole("button", { name: "Next" }).click();
  await dialog(page).getByRole("button", { name: "Next" }).click(); // whole network
  await dialog(page).getByRole("textbox", { name: "Short name" }).fill("DR site");
  await dialog(page).getByRole("textbox", { name: "The fact" }).fill("core-02 is the DR site");
  await dialog(page).getByRole("button", { name: "Send for review" }).click();
  // The new fact opens: waiting for someone else, and no Approve for its author.
  await expect(dialog(page).getByText("Waiting for another administrator to review it.")).toBeVisible();
  await expect(dialog(page).getByRole("button", { name: "Approve" })).toHaveCount(0);
  expect(srv.facts[0].versions[0].state).toBe("pending");

  const bobPage = await browser.newPage();
  await bootAs(bobPage, "bob", srv);
  await bobPage.getByTestId("iris-needs-you").getByRole("button", { name: "Review" }).click();
  await expect(dialog(bobPage).getByText("Proposed")).toBeVisible();
  await dialog(bobPage).getByRole("button", { name: "Approve" }).click();
  await expect(dialog(bobPage).getByRole("status")).toHaveText("Approved. Iris reads it from now on.");
  await expect(bobPage.getByTestId("nctx-preview")).toContainText("core-02 is the DR site");
  expect(srv.approvals).toEqual([{ by: "bob", sha: "sha-1" }]);
  await bobPage.close();

  // D5: the approved fact is edited — a new version that goes to review again.
  await page.reload();
  await facts(page).getByText("DR site").click();
  await dialog(page).getByRole("button", { name: "Edit" }).click();
  await dialog(page).getByLabel("Edit DR site").fill("core-02 and core-03 are the DR site");
  await dialog(page).getByRole("button", { name: "Send for review" }).click();
  await expect(dialog(page).getByText("Waiting for another administrator to review it.")).toBeVisible();
  expect(srv.facts[0].versions.map((v) => v.state)).toEqual(["active", "pending"]);
});

test("fact text is shown as text, never as markup", async ({ page }) => {
  const srv = newServer();
  const now = new Date().toISOString();
  srv.facts.push({
    id: "f1", scope: "tenant", kind: "topology_note", key: "x", created_by: "carol", created_at: now, updated_at: now,
    versions: [{ version: 1, body: '<img src=x onerror="window.__nctx=1">', body_sha256: "s", state: "pending", author: "carol", created_at: now }],
  });
  await bootAs(page, "alice", srv);
  await page.getByTestId("iris-needs-you").getByRole("button", { name: "Review" }).click();
  await expect(dialog(page).getByText("Proposed")).toBeVisible();
  await expect(page.locator(".ia img, [role=dialog] img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { __nctx?: number }).__nctx)).toBeUndefined();
});

test("an administrator reorders which source Iris believes, and goes back to the default", async ({ page }) => {
  const srv = newServer();
  await bootAs(page, "alice", srv);
  await page.getByText("Details", { exact: true }).click();
  const panel = page.getByTestId("source-authority");
  await expect(panel.getByText("This workspace uses the platform default order.")).toBeVisible();
  await panel.getByRole("button", { name: "Move the device itself (SNMP) up" }).click();
  expect(srv.order).toBeNull(); // nothing is stored until it is saved
  await panel.getByRole("button", { name: "Save order" }).click();
  await expect(panel.getByText("This workspace uses its own order, last set by alice.")).toBeVisible();
  expect(srv.order).toEqual(["discovered", "controller", "declared", "manual"]);
  await panel.getByRole("button", { name: "Use the platform default" }).click();
  await expect(panel.getByText("This workspace uses the platform default order.")).toBeVisible();
  expect(srv.order).toBeNull();
});
