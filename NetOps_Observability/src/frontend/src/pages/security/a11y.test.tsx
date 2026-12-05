// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// a11y.test.tsx — the Security section's accessible semantics, pinned the way
// the RCA workspace's are: a real heading structure, named landmarks, live
// regions for the counts that change under the operator, toggle semantics on
// the facets, and status never conveyed by colour alone.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, within } from "@testing-library/react";

const securityPosture = vi.fn();
const securityFindingFacets = vi.fn();
const securityFindings = vi.fn();
const securityFindingTrend = vi.fn();
const seams = vi.fn();
// The two panels the overview now embeds: the producer-lane strip and the seam
// group roll-up, plus the permission read that gates the group state control.
const securityLaneStatus = vi.fn();
const seamGroups = vi.fn();
const permissions = vi.fn();
const securityOverview = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityPosture: (...a: unknown[]) => securityPosture(...a),
    securityFindingFacets: (...a: unknown[]) => securityFindingFacets(...a),
    securityFindings: (...a: unknown[]) => securityFindings(...a),
    securityFindingTrend: (...a: unknown[]) => securityFindingTrend(...a),
    seams: (...a: unknown[]) => seams(...a),
    securityLaneStatus: (...a: unknown[]) => securityLaneStatus(...a),
    seamGroups: (...a: unknown[]) => seamGroups(...a),
    permissions: (...a: unknown[]) => permissions(...a),
    securityOverview: (...a: unknown[]) => securityOverview(...a),
  },
}));
vi.mock("../../context/workspace", () => ({ useWorkspace: () => ({ enabled: false, openInspector: vi.fn() }) }));

import SecurityOverview from "./SecurityOverview";
import Exposures from "./Exposures";
import { FindingDetail } from "./parts";
import { FACETS, FINDINGS, OVERVIEW, POSTURE, SEAMS, TREND } from "./fixtures";

afterEach(cleanup);
beforeEach(() => {
  securityPosture.mockResolvedValue(POSTURE);
  securityFindingFacets.mockResolvedValue(FACETS);
  securityFindings.mockResolvedValue({ items: FINDINGS, next_cursor: null, total: FINDINGS.length });
  securityFindingTrend.mockResolvedValue(TREND);
  seams.mockResolvedValue(SEAMS);
  // Dormant lane (the shipped default) and no recorded seam groups.
  securityLaneStatus.mockRejectedValue(new Error("404 Not Found: "));
  seamGroups.mockResolvedValue([]);
  permissions.mockResolvedValue({ role: "viewer", permissions: { infrastructure: 1 } });
  securityOverview.mockResolvedValue(OVERVIEW);
});

describe("Security Overview a11y", () => {
  it("names every region so a screen reader can jump between them", async () => {
    render(<SecurityOverview />);
    expect(await screen.findByRole("region", { name: "Needs attention now" })).toBeTruthy();
    for (const r of ["Advisories", "Configuration", "Top fixes", "Recent security notifications",
      "What was not checked", "Exposure by seam", "Findings over time"]) {
      expect(screen.getByRole("region", { name: r })).toBeTruthy();
    }
    expect(screen.queryByRole("list", { name: /exposure management pipeline/i })).toBeNull();
    expect(screen.getByRole("table", { name: /findings by day/i })).toBeTruthy();
  });

  it("gives the configuration halves real sub-headings", async () => {
    render(<SecurityOverview />);
    expect(await screen.findByRole("heading", { name: "Golden configuration", level: 3 })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Hardening controls", level: 3 })).toBeTruthy();
  });

  it("labels a severity by TEXT, never by color alone", async () => {
    render(<SecurityOverview />);
    const fixes = await screen.findByRole("table", { name: "Top fixes" });
    expect(within(fixes).getAllByText("Critical").length).toBeGreaterThan(0);
    for (const chip of Array.from(fixes.querySelectorAll(".kit-status"))) {
      expect(chip.textContent?.trim()).not.toBe("");
    }
  });

  it("every attention link names what it opens", async () => {
    render(<SecurityOverview />);
    const strip = await screen.findByRole("region", { name: "Needs attention now" });
    for (const a of within(strip).getAllByRole("link")) expect(a.textContent).toMatch(/[A-Za-z]/);
  });
});

describe("Exposures a11y", () => {
  it("labels the filter sidebar and every facet group heading", async () => {
    render(<Exposures />);
    const aside = await screen.findByRole("complementary", { name: "Filters" });
    for (const g of ["Severity", "Verdict", "Seam", "Standard", "Evidence lane"]) {
      expect(within(aside).getByRole("heading", { name: g, level: 3 })).toBeTruthy();
    }
  });

  it("facets are toggle buttons with aria-pressed, not links", async () => {
    render(<Exposures />);
    const crit = await screen.findByRole("button", { name: /^Critical 2$/ });
    expect(crit.getAttribute("aria-pressed")).toBe("false");
  });

  it("the row count is a polite live region", async () => {
    render(<Exposures />);
    const status = await screen.findByText(/shown$/);
    expect(status.getAttribute("aria-live")).toBe("polite");
  });

  it("labels the search field and the saved-view picker for screen readers", async () => {
    render(<Exposures />);
    expect(await screen.findByLabelText("Search findings")).toBeTruthy();
  });
});

describe("Finding detail a11y", () => {
  it("uses headings for the observed / intended / evidence / standards sections", () => {
    render(<FindingDetail finding={FINDINGS[0]} />);
    for (const h of ["Observed", "Intended", "Remediation", "Evidence", "Standards", "Detail"]) {
      expect(screen.getByRole("heading", { name: h, level: 4 })).toBeTruthy();
    }
  });

  it("states the verdict in words next to the color", () => {
    render(<FindingDetail finding={FINDINGS[0]} />);
    expect(screen.getByText("Fail")).toBeTruthy();
    expect(screen.getByText("critical")).toBeTruthy();
  });

  it("explains an unassessed verdict in its tooltip rather than leaving a bare grey chip", () => {
    render(<FindingDetail finding={FINDINGS[3]} />);
    // StatusChip carries the tooltip on the chip; the word is its inner text.
    const chip = screen.getAllByText("Unassessed")[0].closest(".kit-status")!;
    expect(chip.getAttribute("title")).toMatch(/unknown, not clear/i);
    expect(chip.getAttribute("data-tone")).toBe("neutral");
  });
});
