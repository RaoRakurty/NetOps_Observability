// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Iris residues E2E — the real SPA in Chromium over the faked Iris API
// (./irisBackend.ts):
//   · tracker 337 N-E4: a conversation keeps the device it was asked about
//     after the operator leaves the device page (ids only, sent again with
//     every follow-up for the server to re-check), says so on the context
//     chip, and stops on Clear or when the server reports it unused;
//   · tracker 386: the "Iris noticed something" dot on the closed ✦ Iris
//     control, driven only by an open RCA object on the device on screen, in
//     words (name + tooltip), and one click asks Iris about that device;
//   · tracker 336: an RCA answer lists the evidence against its cause, as text.

import { test, expect, type Page } from "@playwright/test";
import { bootIris, irisPanel, askIris, XSS_IMG, TENANT_CONFIG, type Json } from "./irisBackend";

test.use({ timezoneId: "UTC", locale: "en-US", viewport: { width: 1600, height: 900 } });

const DEVICE = { id: "dev-e1", name: "edge-1", address: "192.0.2.10", source: "snmp", last_seen: "2026-09-27T09:59:00Z", vendor: "Cisco" };
const CORR_ID = "3e0400bc-aa22-543b-95e4-1b6afa9cf75e";
const OPEN_ON_EDGE1 = {
  correlation_id: CORR_ID, version: 1, state: "open", window_start: "", window_end: "",
  top_hypothesis: "bgp_session_down", top_confidence: 0.7, verdict_tier: "suspected", evidence_missing: "[]",
  affected: JSON.stringify({ devices: ["edge-1"] }), signal_count: 3, node_count: 1,
  engine_version: "x", catalog_version: "x", created_at: "2026-09-27T09:50:00Z",
};

/** A plain grounded answer (ai.Answer), optionally with view_unused. */
function plainAnswer(text: string, extra: Json = {}): Json {
  return { mode: "model_answer", intent: "network", modules: [], text, citations: [], disclaimers: [], ...extra };
}

// The ✦ Iris control by id: while it has noticed something its accessible
// name says what, so the name-based helper in irisBackend.ts does not apply.
const launcher = (page: Page) => page.locator("#iris-launcher");
const chip = (page: Page) => irisPanel(page).getByTestId("iris-view-chip");

async function openDevicePage(page: Page) {
  await page.goto("/#/infrastructure/devices");
  await page.getByTitle("Open edge-1 (id dev-e1)").click();
  await expect(page.locator(".ddp")).toBeVisible();
}

async function openIrisPanel(page: Page) {
  await launcher(page).click();
  await page.getByPlaceholder(/Ask Iris AI/).waitFor();
}

test("a conversation keeps the device after leaving its page, says so, and Clear stops it", async ({ page }) => {
  const fake = await bootIris(page, {
    tenantConfig: TENANT_CONFIG, devices: [DEVICE],
    answer: (q) => plainAnswer(`answered: ${q}`),
  });
  await openDevicePage(page);
  await openIrisPanel(page);
  await expect(chip(page)).toHaveText("Device · edge-1");

  await askIris(page, "is it healthy?");
  await expect(irisPanel(page).getByText("answered: is it healthy?")).toBeVisible();
  expect(fake.asks.at(-1)?.context?.device_id).toBe("dev-e1");

  // Leave the device page: the conversation still means edge-1, and says so.
  await page.locator(".ddp-x").click();
  await expect(page.locator(".ddp")).toHaveCount(0);
  await expect(chip(page)).toContainText("Device · edge-1");
  await expect(chip(page)).toContainText("carried over");
  await askIris(page, "and its bgp?");
  await expect(irisPanel(page).getByText("answered: and its bgp?")).toBeVisible();
  const carried = fake.asks.at(-1)?.context ?? {};
  expect(carried.device_id).toBe("dev-e1");
  expect(JSON.stringify(carried)).not.toContain("edge-1"); // the id travels, never the label

  // Clear: the next question is about nothing in particular.
  await irisPanel(page).getByRole("button", { name: "Clear Device · edge-1 — stop asking about it" }).click();
  await expect(chip(page)).toHaveCount(0);
  await askIris(page, "what is going on?");
  await expect(irisPanel(page).getByText("answered: what is going on?")).toBeVisible();
  expect(fake.asks.at(-1)?.context?.device_id).toBeUndefined();
});

test("a carried device the server reports unused is dropped, with the server's disclosure", async ({ page }) => {
  const NOT_USED = "The device on your screen isn't in your workspace's inventory, so this answer does not use it.";
  const fake = await bootIris(page, {
    tenantConfig: TENANT_CONFIG, devices: [DEVICE],
    answer: (q) => (q === "still there?"
      ? plainAnswer("answered without it", { view_unused: ["device"], disclaimers: [NOT_USED] })
      : plainAnswer(`answered: ${q}`)),
  });
  await openDevicePage(page);
  await openIrisPanel(page);
  await askIris(page, "is it healthy?");
  await expect(irisPanel(page).getByText("answered: is it healthy?")).toBeVisible();
  await page.locator(".ddp-x").click();
  await askIris(page, "still there?");
  await expect(irisPanel(page).getByText("answered without it")).toBeVisible();
  await expect(irisPanel(page).getByText(NOT_USED)).toBeVisible();
  expect(fake.asks.at(-1)?.context?.device_id).toBe("dev-e1"); // it was sent once more…
  await expect(chip(page)).toHaveCount(0); // …and is no longer carried
  await askIris(page, "next");
  await expect(irisPanel(page).getByText("answered: next")).toBeVisible();
  expect(fake.asks.at(-1)?.context?.device_id).toBeUndefined();
});

test("✦ Iris shows a dot, in words, when the device on screen has an open problem; one click asks about it", async ({ page }) => {
  const fake = await bootIris(page, {
    tenantConfig: TENANT_CONFIG, devices: [DEVICE], openCorrelations: [OPEN_ON_EDGE1],
    answer: (q) => plainAnswer(`answered: ${q}`),
  });
  // Nothing on screen yet: no read, no dot.
  await page.goto("/#/overview/home");
  await expect(launcher(page)).toBeVisible();
  await expect(page.getByTestId("iris-notice-dot")).toHaveCount(0);
  expect(fake.corrReads.filter((q) => q.includes("limit=200"))).toEqual([]);

  await openDevicePage(page);
  const noticed = "Iris noticed an open problem on edge-1. Open Iris to ask about it.";
  await expect(launcher(page)).toHaveAttribute("aria-label", noticed);
  await expect(launcher(page)).toHaveAttribute("title", noticed);
  await expect(page.getByTestId("iris-notice-dot")).toBeVisible();
  const reads = fake.corrReads.filter((q) => q.includes("limit=200"));
  expect(reads).toHaveLength(1);
  expect(reads[0]).toContain("state=open");

  // One click: Iris opens on edge-1 and the question is asked.
  await launcher(page).click();
  await expect(irisPanel(page)).toBeVisible();
  await expect(irisPanel(page).getByText("answered: Is this device healthy right now, and is anything wrong with it?")).toBeVisible();
  expect(fake.asks.at(-1)?.context?.device_id).toBe("dev-e1");
  await expect(page.getByTestId("iris-notice-dot")).toHaveCount(0);

  // Closed again with the same open problem: already asked, so no dot.
  await launcher(page).click(); // the open control closes Iris
  await expect(launcher(page)).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByTestId("iris-notice-dot")).toHaveCount(0);
});

test("no open problem on the device: no dot, and the control reads plainly", async ({ page }) => {
  await bootIris(page, {
    tenantConfig: TENANT_CONFIG, devices: [DEVICE],
    openCorrelations: [{ ...OPEN_ON_EDGE1, affected: JSON.stringify({ devices: ["core-9"] }) }],
  });
  await openDevicePage(page);
  await expect(launcher(page)).toHaveAttribute("title", "Open Iris");
  await expect(page.getByTestId("iris-notice-dot")).toHaveCount(0);
});

test("an RCA answer lists the evidence against its cause, as text", async ({ page }) => {
  await bootIris(page, {
    tenantConfig: TENANT_CONFIG,
    answer: () => ({
      mode: "problem_explanation", intent: "problem_explanation", modules: ["correlations_rca"],
      text: "BGP to the provider is the suspected cause.", citations: [], disclaimers: [],
      problem: {
        problem_id: CORR_ID, title: "BGP peer down on edge-1", verdict: "suspected", confidence: "62%",
        summary: "", root_cause_hypothesis: "", timeline: [], supporting_evidence: ["peer idle"],
        contradicting_evidence: ["contradicting evidence present: the second uplink stayed up", XSS_IMG],
        missing_evidence: [], recommended_owner: "",
      },
    }),
  });
  await page.goto("/#/overview/home");
  await openIrisPanel(page);
  await askIris(page, "explain P-3e0400bc");
  const sec = irisPanel(page).getByTestId("iris-evidence-against");
  await expect(sec).toBeVisible();
  await expect(sec).toContainText("Evidence against this cause");
  await expect(sec.locator("li")).toHaveCount(2);
  await expect(sec.locator("li").nth(1)).toHaveText(XSS_IMG);
  await expect(sec.locator("img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { __irisXss?: number }).__irisXss)).toBeUndefined();
});
