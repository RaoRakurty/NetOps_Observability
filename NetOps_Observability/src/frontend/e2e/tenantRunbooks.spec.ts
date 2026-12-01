// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Knowledge → Runbooks (tracker 337 N-F2), end to end against a faked API that
// keeps the server's rules: one administrator adds a runbook through the guided
// "Add runbook" dialog — it opens with the starter method AND cases (D6), the
// cases run against a saved draft with a result per case — sends it for review,
// is NOT offered Approve; a second administrator approves exactly the reviewed
// text from "Needs you", and the table then says it runs in Iris. Failing cases
// show their problems and nothing is sent; hostile text renders as text.

import { test, expect, type Page, type Route } from "@playwright/test";

type Version = {
  version: number; skill_md: string; cases_yaml: string; body_sha256: string; state: string;
  author: string; approver?: string; harness_passed: boolean; created_at: string;
};
type Runbook = {
  id: string; name: string; kind: string; when_to_use: string; created_by: string; created_at: string; updated_at: string;
  versions: Version[]; runs_in_iris: boolean; needs_recheck: boolean;
};

// The starter the server sends (internal/tenantrunbook/starter.go), shortened.
const STARTER = {
  investigative: {
    name: "my-wan-check",
    skill_md: "---\nname: my-wan-check\nlayer: path_seam\nversion: 1\nwhen_to_use: our carrier brownout\n---\nFirst read the carrier portal.\n",
    cases_yaml: "case: logs that name the carrier hand off to the log method\nexpect_chain:\n  - my-wan-check entry\n---\ncase: with the log search unavailable the method says what was missing\nexpect_chain:\n  - my-wan-check entry\n",
  },
  mop: { name: "my-change-procedure", skill_md: "---\nname: my-change-procedure\nkind: mop\n---\nA procedure.\n", cases_yaml: "" },
};

function newServer() {
  const runbooks: Runbook[] = [];
  const approvals: { by: string; sha: string }[] = [];
  return { runbooks, approvals, failCases: false };
}

async function bootAs(page: Page, user: string, srv: ReturnType<typeof newServer>) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    const body = () => (req.postDataJSON() ?? {}) as Record<string, unknown>;
    const now = new Date().toISOString();

    if (p === "/api/auth/me") {
      return json({ username: user, role: "admin", tenant_id: "t_acme", platform_admin: false, accessible_tenants: ["t_acme"], all_tenants: false, org_id: "org-acme" });
    }
    if (p === "/api/scopes") {
      return json({ scopes: [{ tenant_id: "t_acme", tenant_name: "Acme", org_id: "org-acme", org_name: "Acme", region: "us" }], all_tenants: false });
    }
    if (p === "/api/auth/permissions") return json({ role: "admin", permissions: { administration: 3 } });
    if (p === "/api/ai/context") return json({ facts: [], kinds: [], you: user, limits: { body_bytes: 2000, key_bytes: 80, facts: 50 } });
    if (p === "/api/ai/context/preview") return json({ block: "", facts: 0, omitted: 0 });
    if (p === "/api/ai/runbooks" && req.method() === "GET") {
      return json({ runbooks: srv.runbooks, you: user, limits: { runbooks: 30, versions: 50, cases: 40, links: 20 }, starter: STARTER });
    }
    if (p === "/api/ai/runbooks" && req.method() === "POST") {
      const b = body();
      const r: Runbook = {
        id: `r${srv.runbooks.length + 1}`, name: String(b.name), kind: String(b.kind), when_to_use: "", created_by: user,
        created_at: now, updated_at: now, runs_in_iris: false, needs_recheck: false,
        versions: [{ version: 1, skill_md: String(b.skill_md), cases_yaml: String(b.cases_yaml), body_sha256: `sha-${srv.runbooks.length + 1}`,
          state: "draft", author: user, harness_passed: false, created_at: now }],
      };
      srv.runbooks.push(r);
      return json(r, 201);
    }
    const links = p.match(/^\/api\/ai\/runbooks\/([^/]+)\/links$/);
    if (links) return json({ links: [] });
    const m = p.match(/^\/api\/ai\/runbooks\/([^/]+)\/(\w+)$/);
    if (m) {
      const r = srv.runbooks.find((x) => x.id === m[1]);
      if (!r) return json({ error: "no such runbook" }, 404);
      const v = r.versions[r.versions.length - 1];
      const b = body();
      const failing = { error: "the runbook's cases did not pass", problems: [{ case: "logs that name the carrier hand off to the log method", message: "the verdict did not hold" }] };
      switch (m[2]) {
        case "draft":
          v.skill_md = String(b.skill_md);
          v.cases_yaml = String(b.cases_yaml);
          return json(r);
        case "check":
          return srv.failCases ? json(failing, 422) : json({ passed: true, cases: 2, fingerprint: "fp" });
        case "submit":
          if (v.author !== user) return json({ error: "only the person who wrote this draft can change it" }, 403);
          if (srv.failCases) return json(failing, 422);
          v.state = "pending";
          v.harness_passed = true;
          return json(r);
        case "approve":
          if (v.author === user) return json({ error: "you wrote this version, so another administrator has to approve it" }, 403);
          if (b.body_sha256 !== v.body_sha256 || b.version !== v.version) return json({ error: "the text changed since you reviewed it" }, 409);
          v.state = "active";
          v.approver = user;
          r.runs_in_iris = true;
          srv.approvals.push({ by: user, sha: String(b.body_sha256) });
          return json(r);
      }
    }
    return json({});
  });
  // Runbooks are on Administration → Iris → Knowledge (owner 2026-11-19).
  await page.goto("/#/admin/iris/knowledge");
}

test.use({ timezoneId: "UTC", locale: "en-US" });

const row = (p: Page) => p.getByTestId("iris-row-runbooks");
const dialog = (p: Page) => p.getByRole("dialog");

async function startRunbook(page: Page) {
  await row(page).getByRole("button", { name: "Add runbook" }).click();
  await dialog(page).getByRole("radio", { name: /Iris runs it/ }).click();
  await dialog(page).getByRole("button", { name: "Next" }).click();
  await dialog(page).getByRole("textbox", { name: "Name", exact: true }).fill("acme-wan-check");
  await dialog(page).getByRole("textbox", { name: "When to use" }).fill("acme carrier brownout");
  await dialog(page).getByRole("button", { name: "Next" }).click();
  // D6: the method is the starter, filled in with the name and "when to use".
  await expect(dialog(page).getByRole("textbox", { name: "Method text" })).toHaveValue(/name: acme-wan-check\n[\s\S]*when_to_use: acme carrier brownout/);
  await dialog(page).getByRole("button", { name: "Next" }).click();
  await expect(dialog(page).getByRole("textbox", { name: "Test cases" })).toHaveValue(/acme-wan-check entry/);
}

test("one administrator adds and proves a runbook, a second approves, and Iris runs it", async ({ page, browser }) => {
  test.slow(); // several dialogs over a cold dev server
  const srv = newServer();
  await bootAs(page, "alice", srv);
  await startRunbook(page);
  await dialog(page).getByRole("button", { name: "Run cases" }).click();
  const results = dialog(page).getByTestId("rbk-problems");
  await expect(results.locator("li")).toHaveCount(2);
  await expect(results).not.toContainText("Failed");
  await dialog(page).getByRole("button", { name: "Send for review" }).click();
  await expect(dialog(page).getByText("Its cases passed. Waiting for another administrator to review it.")).toBeVisible();
  await expect(dialog(page).getByRole("button", { name: "Approve" })).toHaveCount(0);
  expect(srv.runbooks).toHaveLength(1); // the draft the cases ran against is the one sent

  const bobPage = await browser.newPage();
  await bootAs(bobPage, "bob", srv);
  await bobPage.getByTestId("iris-needs-you").getByRole("button", { name: "Review" }).click();
  await expect(dialog(bobPage).getByText("Proposed")).toBeVisible();
  await dialog(bobPage).getByRole("button", { name: "Approve" }).click();
  await expect(dialog(bobPage).getByRole("status")).toHaveText("Approved. Iris can run it from now on.");
  await dialog(bobPage).getByRole("button", { name: "Close" }).click();
  await expect(row(bobPage).getByTestId("rbk-status")).toContainText("Runs in Iris");
  expect(srv.approvals).toEqual([{ by: "bob", sha: "sha-1" }]);
  await bobPage.close();
});

test("failing cases show their problems per case and nothing is sent", async ({ page }) => {
  const srv = newServer();
  srv.failCases = true;
  await bootAs(page, "alice", srv);
  await startRunbook(page);
  await dialog(page).getByRole("button", { name: "Run cases" }).click();
  const results = dialog(page).getByTestId("rbk-problems");
  await expect(results.locator("li").first()).toContainText("Failed");
  await expect(results).toContainText("the verdict did not hold");
  await dialog(page).getByRole("button", { name: "Send for review" }).click();
  await expect(dialog(page).getByRole("alert")).toContainText("It is saved as a draft.");
  expect(srv.runbooks[0].versions[0].state).toBe("draft");
});

test("runbook text is shown as text, never as markup", async ({ page }) => {
  const srv = newServer();
  const now = new Date().toISOString();
  srv.runbooks.push({
    id: "r1", name: "hostile", kind: "investigative", when_to_use: "", created_by: "carol", created_at: now, updated_at: now,
    runs_in_iris: false, needs_recheck: false,
    versions: [{ version: 1, skill_md: '<img src=x onerror="window.__rbk=1">', cases_yaml: "", body_sha256: "s", state: "pending",
      author: "carol", harness_passed: true, created_at: now }],
  });
  await bootAs(page, "alice", srv);
  await page.getByTestId("iris-needs-you").getByRole("button", { name: "Review" }).click();
  await expect(dialog(page).getByText("Proposed")).toBeVisible();
  await expect(page.locator("[role=dialog] img, .ia img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { __rbk?: number }).__rbk)).toBeUndefined();
});
