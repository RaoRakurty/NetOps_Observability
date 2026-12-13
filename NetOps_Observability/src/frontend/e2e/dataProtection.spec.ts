// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Platform → Security → Data Protection, rebuilt 2026-12-09 as a readable
// status page (owner: "Page has lots of drill failed and red text. Not sure how
// to read. It looks so raw."). End to end against a faked API:
//
//   · the lab's real shape — appliance backup off BY CHOICE, search copies
//     healthy, a scheduled test restore that could not run three times — reads
//     "Off by choice" with who and why, "Couldn't run" (never "failed"), and
//     ONE activity entry for the three attempts;
//   · a fresh install reads "Not protected" with three numbered steps;
//   · every text on the page is at least 14 px and nothing scrolls sideways.
//
// Screenshots go to DP_SHOTS_DIR when it is set. Nothing is written otherwise.

import { test, expect, type Page, type Route } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";

test.describe.configure({ timeout: 90_000 });

const SHOTS = process.env.DP_SHOTS_DIR ?? "";
const H = (h: number) => new Date(Date.now() - h * 3600_000).toISOString();
const BUNDLE = ["system_bundle", "postgres", "clickhouse", "victoriametrics", "secrets_tls"];

function engine(id: string, over: Record<string, unknown> = {}) {
  return {
    id, name: id, covered: "yes", covered_reason: "",
    schedule: { enabled: true, cron: "30 1 * * *", governed_by_gui: true, detail: "" },
    last_attempt: { at: H(9), result: "success" }, last_success_at: H(9),
    last_verified: { at: H(7), result: "pass" },
    size_bytes: null, size_detail: "", retention: { max_count: 3, max_age_days: null, detail: "" },
    target: { kind: "local", immutable: false, immutable_detail: "", encrypted: false, encrypted_detail: "" },
    rpo_hours: 9, rpo_detail: "", rpo_target_hours: 24, rpo_objective_hours: 24,
    copy_state: "ok", verify_state: "pass", verify_at: H(7), schedule_state: "on", where: "this_host",
    ...over,
  };
}

/** The lab on 2026-12-09: bundle off by the owner's decision, search copies running. */
function labCoverage() {
  const off = {
    schedule_state: "off_by_choice", schedule_off_by: "rao", schedule_off_at: "2026-09-04T10:00:00Z",
    schedule_off_reason: "development lab — scheduled off-host backups not required",
    schedule: { enabled: false, governed_by_gui: true, detail: "" },
    copy_state: "never", last_success_at: undefined, last_attempt: null, rpo_hours: null,
    verify_state: "never", last_verified: null, verify_at: undefined, where: "none",
  };
  return {
    generated_at: new Date().toISOString(), external: [],
    engines: [
      engine("system_bundle", { ...off, components: [
        { id: "postgres", state: "never" }, { id: "clickhouse", state: "never" },
        { id: "victoriametrics", state: "never" }, { id: "secrets_tls", state: "never" },
      ] }),
      ...BUNDLE.slice(1).map((id) => engine(id, off)),
      engine("opensearch", { verify_state: "could_not_run", verify_at: H(1), last_verified: null }),
      engine("device_configs", { verify_state: "not_applicable", copy_state: "partial", devices: 7, devices_failing: 5, rpo_hours: 3, last_success_at: H(3) }),
    ],
  };
}

/** A fresh install: nothing set up. */
function freshCoverage() {
  const c = labCoverage();
  c.engines = c.engines.map((e) => (BUNDLE.includes(e.id as string)
    ? { ...e, schedule_state: "off", schedule_off_by: undefined, schedule_off_at: undefined, schedule_off_reason: undefined }
    : e));
  return c;
}

const probe = (id: string, h: number) => ({
  id, kind: "snapshot_verify", state: "failed", actor: "system:snapshot-probe",
  started_at: H(h), ended_at: H(h), target: { snapshot: "netops-daily-2026-12-09" },
  error: "opensearch 502 Bad Gateway on /_snapshot/netops-fs/_all",
});

async function boot(page: Page, coverage: unknown, cfg: Record<string, unknown>) {
  await page.addInitScript(() => localStorage.setItem("netops_token", "e2e-fake-token"));
  await page.route(/^https?:\/\/[^/]+\/api\//, async (route: Route) => {
    const p = new URL(route.request().url()).pathname;
    const json = (b: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(b) });
    if (p === "/api/auth/me") {
      return json({ username: "rao", role: "admin", tenant_id: "", platform_admin: true, all_tenants: true, accessible_tenants: [], org_id: "global" });
    }
    if (p === "/api/scopes") return json({ scopes: [], all_tenants: true });
    if (p === "/api/system/backup/coverage") return json(coverage);
    if (p === "/api/system/backup") return json({ config: cfg, status: {} });
    if (p === "/api/system/backup/snapshots") {
      return json({
        enabled: true, schedule_cron: "30 1 * * *", retention_max_count: 3, retention_max_age_days: 0,
        next_run: new Date(Date.now() + 13 * 3600_000).toISOString(), managed_by: "gui",
        repository: { name: "netops-fs", registered: true, verified: null, verified_detail: "" },
      });
    }
    if (p === "/api/system/backup/snapshots/list") {
      return json({
        repository: { name: "netops-fs", registered: true, verified: null, verified_detail: "" },
        total: 2,
        snapshots: [
          { name: "netops-daily-2026-12-09", state: "SUCCESS", indices: ["netops-syslog-default-2026.12.08"], index_count: 1,
            started_at: H(10), ended_at: H(10), duration_seconds: 120, shards: { total: 2, successful: 2, failed: 0 },
            failures: [], failures_trimmed: 0, size_bytes: null, size_detail: "", restorable_verified: null,
            restorable_detail: "", restorable_outcome: "could_not_run" },
          { name: "netops-daily-2026-12-08", state: "SUCCESS", indices: ["netops-syslog-default-2026.12.07"], index_count: 1,
            started_at: H(34), ended_at: H(34), duration_seconds: 118, shards: { total: 2, successful: 2, failed: 0 },
            failures: [], failures_trimmed: 0, size_bytes: null, size_detail: "", restorable_verified: true,
            restorable_verified_at: H(30), restorable_detail: "", restorable_outcome: "pass" },
        ],
      });
    }
    if (p === "/api/system/backup/operations") {
      return json({ capacity: 500, operations: [probe("op-0000000000000003", 1), probe("op-0000000000000002", 1.2), probe("op-0000000000000001", 1.4)] });
    }
    return json({});
  });
}

async function shot(page: Page, name: string) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true });
}

async function typeAudit(page: Page) {
  return page.evaluate(() => {
    const tooSmall: string[] = [];
    for (const root of document.querySelectorAll(".dp-page")) {
      for (const el of [root, ...root.querySelectorAll("*")]) {
        const hasText = [...el.childNodes].some((n) => n.nodeType === Node.TEXT_NODE && (n.textContent ?? "").trim());
        if (!hasText) continue;
        const r = (el as HTMLElement).getBoundingClientRect();
        if (r.width === 0 && r.height === 0) continue;
        const fs = parseFloat(getComputedStyle(el).fontSize);
        if (fs < 14) tooSmall.push(`${el.tagName}.${(el as HTMLElement).className} ${fs}px "${(el.textContent ?? "").trim().slice(0, 30)}"`);
      }
    }
    return { tooSmall, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
  });
}

test("the lab reads cleanly: off by choice, couldn't run (never failed), one activity entry", async ({ page }) => {
  // Tall enough that the whole page is on one screen for the review shot.
  await page.setViewportSize({ width: 1440, height: 1500 });
  await boot(page, labCoverage(), { remote_url: "", schedule_enabled: false });
  await page.goto("/#/platform/data-protection");

  const head = page.getByRole("region", { name: "Protection status" });
  await expect(head.locator(".dp-answer-v")).toHaveText("Off by choice", { timeout: 60_000 });
  await expect(head).toContainText("turned off by rao");
  await expect(head).toContainText("development lab");

  const table = page.getByRole("table", { name: "What is protected" });
  await expect(table.getByRole("rowheader")).toHaveCount(3);
  await expect(table).toContainText("Couldn't run");
  await expect(table).toContainText("5 of 7 devices failing");
  for (const chip of ["Settings", "Flows", "Metrics", "Secrets"]) await expect(table).toContainText(chip);
  // The word that made the old page unreadable is gone from it.
  await expect(page.getByText(/drill failed/i)).toHaveCount(0);
  await expect(page.locator(".dp-page").getByText(/^Failed$/)).toHaveCount(0);

  await shot(page, "data-protection-lab");
  await page.getByText(/^Activity · 1$/).click();
  await expect(page.getByText("3 attempts")).toBeVisible();

  // Storage lives on Stack Health now; the tenant banner is gone.
  await expect(page.getByRole("region", { name: "Storage" })).toHaveCount(0);
  await expect(page.getByText(/read-only for you/)).toHaveCount(0);

  const audit = await typeAudit(page);
  expect(audit.tooSmall, audit.tooSmall.join("\n")).toEqual([]);
  expect(audit.overflow).toBeLessThanOrEqual(0);
  await shot(page, "data-protection-lab-activity");
});

test("a fresh install reads Not protected with three numbered steps", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  await boot(page, freshCoverage(), { remote_url: "", schedule_enabled: false });
  await page.goto("/#/platform/data-protection");

  const head = page.getByRole("region", { name: "Protection status" });
  await expect(head.locator(".dp-answer-v")).toHaveText("Not protected", { timeout: 60_000 });
  const steps = page.getByRole("region", { name: "Set up backups" });
  await expect(steps.getByRole("listitem")).toHaveCount(3);
  await expect(steps).toContainText("Set the off-host destination");
  await expect(steps).toContainText("Turn on the daily backup");
  await expect(steps).toContainText("Run a test restore");
  await shot(page, "data-protection-fresh");
  await head.getByRole("button", { name: "Set the off-host destination" }).click();
  await expect(page.getByRole("dialog", { name: "Appliance backup" })).toBeVisible();
  await shot(page, "data-protection-fresh-form");
});

test("at phone width the page still fits without sideways scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await boot(page, labCoverage(), { remote_url: "", schedule_enabled: false });
  await page.goto("/#/platform/data-protection");
  await expect(page.getByRole("region", { name: "Protection status" }).locator(".dp-answer-v")).toHaveText("Off by choice", { timeout: 60_000 });
  const audit = await typeAudit(page);
  expect(audit.overflow).toBeLessThanOrEqual(0);
  await shot(page, "data-protection-phone");
});
