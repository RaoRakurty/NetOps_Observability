// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The empty Iris panel (owner 2026-12-12: "just add two questions and give a
// path to show what type of questions can be asked"). In a real browser with
// the API faked at the network boundary (./irisBackend.ts): exactly two
// starters, the "See what you can ask" path to the catalogue of question
// types, asking from it, and a device-slot question landing in the box with
// the slot selected. The panel still opens docked by default.
//
// Screenshots go to IRIS_SHOTS_DIR when it is set (never committed).

import { test, expect, type Page } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { bootIris, openIris, irisPanel, irisLauncher, topCpuAnswer, TENANT_CONFIG } from "./irisBackend";

test.use({ timezoneId: "UTC", locale: "en-US", viewport: { width: 1440, height: 900 } });
test.describe.configure({ timeout: 90_000 });

const SHOTS = process.env.IRIS_SHOTS_DIR ?? "";

async function shot(page: Page, name: string) {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await irisPanel(page).screenshot({ path: join(SHOTS, `${name}.png`) });
}

async function boot(page: Page, features?: Record<string, unknown>) {
  const fake = await bootIris(page, { answer: () => topCpuAnswer(), tenantConfig: TENANT_CONFIG, features });
  await page.goto("/#/overview/home");
  await expect(irisLauncher(page)).toBeVisible();
  await openIris(page);
  return fake;
}

test("two starters, and the BGP one asks the grounded engine verbatim", async ({ page }) => {
  const fake = await boot(page);
  const panel = irisPanel(page);
  const starters = panel.getByTestId("iris-starters").getByRole("button");
  await expect(starters).toHaveCount(2);
  await expect(starters.nth(0)).toHaveText("What's going on right now?");
  await expect(starters.nth(1)).toHaveText("Which BGP sessions are down right now?");
  await expect(panel.getByRole("button", { name: /See what you can ask/ })).toBeVisible();
  // Docked by default is unchanged.
  await expect(panel.getByRole("button", { name: "Undock", exact: true })).toBeVisible();
  await shot(page, "iris-starters");

  await starters.nth(1).click();
  await expect.poll(() => fake.asks.map((a) => a.question)).toContain("Which BGP sessions are down right now?");
});

test("See what you can ask opens the catalogue of question types and asks from it", async ({ page }) => {
  const fake = await boot(page);
  const panel = irisPanel(page);
  await panel.getByRole("button", { name: /See what you can ask/ }).click();

  const cat = panel.getByTestId("iris-question-catalogue");
  await expect(cat.getByRole("heading", { level: 2, name: "What you can ask Iris" })).toBeFocused();
  await expect(cat.getByRole("heading", { level: 3 })).toHaveText([
    "Problems & cases", "Devices & interfaces", "Routing (BGP, OSPF)",
    "Traffic & flows", "Changes & config", "Correlix setup & integrations",
  ]);
  // NOC-admin standard: no text under 14 px in the catalogue.
  const smallest = await cat.evaluate((root) => Math.min(...Array.from(root.querySelectorAll("*"))
    .filter((el) => (el.textContent ?? "").trim() && el.children.length === 0)
    .map((el) => parseFloat(getComputedStyle(el).fontSize))));
  expect(smallest).toBeGreaterThanOrEqual(14);
  await shot(page, "iris-catalogue");

  await cat.getByRole("button", { name: "Ask: What changed in the last hour?" }).click();
  await expect(cat).toHaveCount(0);
  await expect.poll(() => fake.asks.map((a) => a.question)).toContain("What changed in the last hour?");
});

test("a device-slot question goes into the box with the slot selected", async ({ page }) => {
  const fake = await boot(page);
  const panel = irisPanel(page);
  await panel.getByRole("button", { name: /See what you can ask/ }).click();
  await panel.getByRole("button", { name: /Why is OSPF down on device\? — put in the question box/ }).click();

  const box = page.getByPlaceholder(/Ask Iris AI/);
  await expect(box).toBeFocused();
  await expect(box).toHaveValue("Why is OSPF down on <device>?");
  // Typing replaces the slot.
  await page.keyboard.type("edge-1");
  await expect(box).toHaveValue("Why is OSPF down on edge-1?");
  expect(fake.asks).toHaveLength(0);
});

test("without data questions the second starter is the top incident and data types are not listed", async ({ page }) => {
  await boot(page, { copilot: true, ai_entitlements: ["ai.chat"] });
  const panel = irisPanel(page);
  await expect(panel.getByTestId("iris-starters").getByRole("button").nth(1)).toHaveText("Explain the top incident");
  await panel.getByRole("button", { name: /See what you can ask/ }).click();
  const cat = panel.getByTestId("iris-question-catalogue");
  await expect(cat.getByText("Which BGP sessions are down right now?")).toHaveCount(0);
  await expect(cat.getByText(/natural-language questions feature in your licence/)).toBeVisible();
});
