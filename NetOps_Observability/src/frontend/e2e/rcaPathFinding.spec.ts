// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The case page's first view and measured path, in a real browser, against the
// report slices the Go tests generate (path_samples.golden.json).
// RCA_SHOT_DIR (optional): a directory to save screenshots into.

import { test, expect, type Page } from "@playwright/test";
import samples from "../../backend/internal/rca/testdata/path_samples.golden.json" with { type: "json" };

test.describe.configure({ timeout: 90_000 });

const ID = "a4249340-0000-4000-8000-0000000000aa";
const T = "2026-07-12 18:0";
const sig = (i: number, over: object = {}) => ({
  signal_id: `s-${i}`, ts: `${T}${i}:00`, ingest_ts: `${T}${i}:00`, source: "probe", kind: "probe_loss",
  observer_type: "vantage_agent", observer_id: "prober-dal", collection_path: "direct", modality_class: "active_probe", clock_quality: "ntp",
  entity_type: "path", entity_id: "prober-dal->10.60.10.10", severity: "crit", value: 100, metric_name: "",
  attrs: JSON.stringify({ probe_kind: "tcp", target: "10.60.10.10:443" }), onset_uncertainty_s: 0, phase: "anomalous", clear_ts: "",
  attached: true, is_trigger: i === 0, evidence: null, link_status: "attached", link_role: "supporting", ...over,
});
const OBJ = {
  correlation_id: ID, version: 3, state: "open", window_start: `${T}0:00`, window_end: `${T}5:00`, trigger_signal: "s-0",
  top_hypothesis: "undetermined", top_confidence: 0, verdict_tier: "suspected", hypotheses: "{}", evidence_missing: "[]", affected: "{}",
  signal_count: 2, node_count: 1, engine_version: "v1", catalog_version: "c1", created_at: `${T}0:00`, app_impact: "{}",
};
const TIMELINE = {
  ...OBJ, signals: [sig(0), sig(5)], evidence: [], edges: [],
  counts: { total: 2, attached: 2, unattached: 0, recovery: 0, unlinked: 0, attached_observers: 1, by_modality: {}, attached_by_modality: {}, by_role: {}, by_grounding: {}, by_status: {} },
};
type Name = keyof typeof samples;
// The timeline carries the same signals the Go sample was built from.
const deny = sig(0, { signal_id: "s-deny", ts: "2026-07-12 17:59:59", source: "syslog", kind: "firewall_deny", observer_type: "device", observer_id: "fw-dc-02",
  modality_class: "device_telemetry", entity_type: "device", entity_id: "fw-dc-02", severity: "high", value: null,
  attrs: JSON.stringify({ action: "DENY", srcaddr: "10.1.1.5", dstaddr: "10.60.10.10", dstport: "443", protocol: "tcp", rule: "block-crm" }) });
const bfd = sig(0, { source: "snmp", kind: "bfd_down", observer_type: "device", observer_id: "cedge-60", modality_class: "control_plane",
  entity_type: "tunnel", entity_id: "cedge-60:Tu1", severity: "high", value: null, attrs: "{}" });
const timelineOf = (name: Name | null) => {
  const signals = name?.startsWith("1") ? [sig(0), sig(5), deny] : name?.startsWith("3") ? [bfd] : [sig(0), sig(5)];
  const n = signals.length;
  return { ...TIMELINE, signals, signal_count: n, counts: { ...TIMELINE.counts, total: n, attached: n, attached_observers: new Set(signals.map((s) => s.observer_id)).size } };
};

async function open(page: Page, name: Name | null) {
  const report = name ? samples[name] : {};
  await page.setViewportSize({ width: 1400, height: 1000 });
  await page.addInitScript((fx) => { (window as unknown as { __RCA_PREVIEW__: unknown }).__RCA_PREVIEW__ = fx; },
    { object: OBJ, timeline: timelineOf(name), report, routes: {} });
  await page.route(/^https?:\/\/[^/]+\/api\//, (route) => route.fulfill({ status: 200, contentType: "application/json", body: "{}" }));
  await page.goto("/rca-preview.html");
  await expect(page.locator(".rw-doc-title").first()).toBeVisible({ timeout: 60_000 });
  const ws = page.locator(".rca-ws", { has: page.locator(".rw-doc-title") }).first();
  const dir = process.env.RCA_SHOT_DIR;
  if (dir) {
    await page.screenshot({ path: `${dir}/${name ?? "no-report"}-first.png` });
    if (name) await ws.getByTestId("rca-path-finding").screenshot({ path: `${dir}/${name}-path.png` });
  }
  return ws;
}

for (const name of Object.keys(samples) as Name[]) {
  test(`${name}: the page prints the report's words and draws only what was measured`, async ({ page }) => {
    const ws = await open(page, name);
    const { brief, path_finding: f } = samples[name];
    const first = ws.locator(".rw-case");
    for (const s of [brief.headline.text, brief.finding.text, brief.now.text, brief.impact.text, brief.next.check, brief.ticket.text]) await expect(first).toContainText(s);
    // The side panel repeats the report's facts, never its own count, time or team.
    const { times, brief: { incident } } = samples[name];
    await expect(first).toContainText(`${incident.observations} collected`);
    await expect(first).toContainText(times.first_observed);
    if (f.state === "block_verified") await expect(first).toContainText(`Possible owner${brief.next.owner}`);
    // The first view is on the first screen, before any scrolling.
    const box = await ws.getByTestId("rca-brief").boundingBox();
    expect(box && box.y + box.height).toBeLessThan(1000);

    const path = ws.getByTestId("rca-path-finding");
    await expect(path).toContainText(f.headline);
    await expect(path).toContainText(f.next.check);
    await expect(path.locator(".rpf-node.denied")).toHaveCount(f.state === "block_verified" ? 1 : 0);
    await expect(path.getByLabel("Measured path")).toHaveCount("path" in f ? 1 : 0);
    // No text smaller than 14 px in the new parts.
    const small = await page.evaluate(() => [...document.querySelectorAll(".rpf *, .rw-brief *")]
      .filter((e) => e.childNodes.length && parseFloat(getComputedStyle(e).fontSize) < 13.9).map((e) => e.className || e.tagName));
    expect(small).toEqual([]);
  });
}

test("a silent run of hops can be picked and filtered", async ({ page }) => {
  const ws = await open(page, "2-location-unknown");
  const path = ws.getByTestId("rca-path-finding");
  await path.getByRole("button", { name: /TTL 4–6/ }).click();
  await expect(path.locator("tr.picked")).toHaveCount(3);
  await path.getByRole("button", { name: "Replied", exact: true }).click();
  await expect(path.locator("tr.picked")).toHaveCount(0);
});

test("without the report the page claims nothing", async ({ page }) => {
  const ws = await open(page, null);
  await expect(ws.getByTestId("rca-brief-missing")).toBeVisible();
  await expect(ws.getByTestId("rca-path-finding")).toHaveCount(0);
  await expect(ws.getByTestId("rca-phrase")).not.toContainText(/^Confirmed/);
});
