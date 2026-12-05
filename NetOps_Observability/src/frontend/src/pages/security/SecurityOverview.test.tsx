// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SecurityOverview.test.tsx — the page around the six overview sections (each
// section's own states are in OverviewPanels.test.tsx). What is pinned here:
// the page reads ONE aggregate for the six sections, keeps the two panels that
// still add information (exposure by seam, findings over time), dropped the
// three it duplicated, never shows a number for a section it could not load,
// and (owner decisions 2026-12-03) shows no exposure story and no CTEM funnel.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, within } from "@testing-library/react";

const securityOverview = vi.fn();
const securityFindingFacets = vi.fn();
const securityFindingTrend = vi.fn();
const seams = vi.fn();
const securityLaneStatus = vi.fn();
const securityScan = vi.fn();
const seamGroups = vi.fn();
const permissions = vi.fn();
const securityPosture = vi.fn();
const securityFindings = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityOverview: (...a: unknown[]) => securityOverview(...a),
    securityFindingFacets: (...a: unknown[]) => securityFindingFacets(...a),
    securityFindingTrend: (...a: unknown[]) => securityFindingTrend(...a),
    seams: (...a: unknown[]) => seams(...a),
    securityLaneStatus: (...a: unknown[]) => securityLaneStatus(...a),
    securityScan: (...a: unknown[]) => securityScan(...a),
    seamGroups: (...a: unknown[]) => seamGroups(...a),
    permissions: (...a: unknown[]) => permissions(...a),
    securityPosture: (...a: unknown[]) => securityPosture(...a),
    securityFindings: (...a: unknown[]) => securityFindings(...a),
  },
}));

// Rendered times depend on the host time zone and the current year; the page's
// structure is what these tests pin, so every timestamp renders as one token.
vi.mock("../../lib/time", async (orig) => ({
  ...(await orig<typeof import("../../lib/time")>()),
  fmtDateTime: (v: unknown) => (v ? "<time>" : "—"),
}));

import SecurityOverview from "./SecurityOverview";
import { FACETS, OVERVIEW, OVERVIEW_UNREADABLE, SEAMS, TREND } from "./fixtures";

afterEach(cleanup);

beforeEach(() => {
  for (const m of [securityOverview, securityFindingFacets, securityFindingTrend, seams,
    securityLaneStatus, securityScan, seamGroups, permissions, securityPosture, securityFindings]) m.mockReset();
  seamGroups.mockResolvedValue([]);
  permissions.mockResolvedValue({ role: "viewer", permissions: { infrastructure: 1 } });
  securityLaneStatus.mockRejectedValue(new Error("404 Not Found: "));
  securityOverview.mockResolvedValue(OVERVIEW);
  securityFindingFacets.mockResolvedValue(FACETS);
  securityFindingTrend.mockResolvedValue(TREND);
  seams.mockResolvedValue(SEAMS);
});

const SECTIONS = [
  "Needs attention now", "Advisories", "Configuration", "Top fixes",
  "Recent security notifications", "What was not checked", "Exposure by seam", "Findings over time",
];

describe("Security Overview — layout", () => {
  it("renders the six overview sections, then exposure by seam and findings over time, in order", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    const headings = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
    expect(headings).toEqual(SECTIONS);
  });

  it("reads the six sections from ONE aggregate call, not the per-source APIs", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    expect(securityOverview).toHaveBeenCalledTimes(1);
    expect(securityPosture).not.toHaveBeenCalled();
    expect(securityFindings).not.toHaveBeenCalled();
    // The seam strip and the trend still read current verdicts only.
    expect(securityFindingFacets).toHaveBeenCalledWith(expect.objectContaining({ current: true }));
  });

  it("dropped the panels the redesign duplicates", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    for (const gone of [/assessment coverage/i, /findings by lane/i, /standards coverage/i, /hardening & posture/i]) {
      expect(screen.queryByRole("region", { name: gone })).toBeNull();
      expect(screen.queryByText(gone)).toBeNull();
    }
  });

  it("states when the overview was computed", async () => {
    render(<SecurityOverview />);
    expect(await screen.findByText(/^As of /)).toBeTruthy();
  });
});

describe("Security Overview — honesty", () => {
  it("a failed overview read is an alert and no section shows a number", async () => {
    securityOverview.mockRejectedValue(new Error("500 Internal Server Error: boom"));
    render(<SecurityOverview />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Needs attention now" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Top fixes" })).toBeNull();
    // The panels with their own sources still render.
    expect(screen.getByRole("region", { name: "Exposure by seam" })).toBeTruthy();
  });

  it("with every source unreadable, no section shows a count, and coming items stay coming", async () => {
    securityOverview.mockResolvedValue(OVERVIEW_UNREADABLE);
    const { container } = render(<SecurityOverview />);
    const strip = await screen.findByRole("region", { name: "Needs attention now" });
    for (const n of Array.from(strip.querySelectorAll(".sec-ov-attn-n"))) expect(n.textContent).toBe("—");
    expect(within(strip).getByRole("list", { name: "Not tracked yet" }).textContent).toMatch(/Coming with change re-audit/);
    expect(container.querySelector(".sec-ov-figs")).toBeNull();
  });

  it("never claims compliance, security or a percentage", async () => {
    const { container } = render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    const text = Array.from(container.querySelectorAll(".sec-ov")).slice(0, 6).map((s) => s.textContent).join(" ");
    expect(text).not.toMatch(/compliant|\bsecure\b|%/i);
  });

  it("renders no CTEM funnel and no exposure story (owner decisions 2026-12-03)", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    for (const word of [/Validate/, /Mobilize/, /exposure story/i, /flagship/i, /causality chain/i]) {
      expect(screen.queryByText(word)).toBeNull();
    }
  });

  it("an unscored seam renders an em dash and the word unassessed, never a zero", async () => {
    render(<SecurityOverview />);
    const saas = (await screen.findByText("SaaS")).closest(".sec-seam")!;
    expect(within(saas).getByText("—")).toBeTruthy();
    expect(within(saas).getByText("unassessed")).toBeTruthy();
  });

  it("says why the trend is empty rather than drawing a reassuring blank table", async () => {
    securityFindingTrend.mockResolvedValue({ buckets: [] });
    render(<SecurityOverview />);
    expect(await screen.findByText(/No assessment history in range/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about the findings trend/i })).toBeTruthy();
  });

  it("shows each trend day as a UTC date, never a raw timestamp", async () => {
    securityFindingTrend.mockResolvedValue({ buckets: [
      { t: "2026-12-03T00:00:00Z", fail: 3, warn: 1, pass: 9 },
      { t: "2026-12-04T00:00:00.000Z", fail: 2, warn: 1, pass: 9 },
    ] });
    render(<SecurityOverview />);
    const table = await screen.findByRole("table", { name: /findings by day/i });
    expect(within(table).getByRole("columnheader", { name: "Day (UTC)" })).toBeTruthy();
    const days = within(table).getAllByRole("rowheader").map((h) => h.textContent);
    expect(days).toEqual(["Dec 03, 2026", "Dec 04, 2026"]);
    expect(table.textContent).not.toMatch(/T\d\d:\d\d|Z\b/);
  });

  it("reuses no app-shell class name anywhere in the section", async () => {
    const { container } = render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    expect(container.querySelectorAll(".rail, .main").length).toBe(0);
  });
});

describe("Security Overview — snapshot", () => {
  it("matches the rendered page for the fixture set", async () => {
    const { container } = render(<SecurityOverview />);
    await screen.findByRole("region", { name: "Needs attention now" });
    await screen.findByText(/security lane is not enabled/i);
    // The ages are relative to the wall clock; the structure is what the
    // snapshot pins.
    for (const el of Array.from(container.querySelectorAll('[data-testid="sec-ov-feed"], [data-testid="sec-ov-drift-line"], [data-testid="sec-ov-hardening-line"]'))) el.textContent = "";
    expect(container.firstChild).toMatchSnapshot();
  });
});
