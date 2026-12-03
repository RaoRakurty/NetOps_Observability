// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SecurityOverview.test.tsx — the Security Overview. The assertions that
// matter are the honesty ones: an unassessed estate must never render as clear,
// an unscored seam must never render as a zero, and (owner decisions
// 2026-12-03) the page shows no exposure story and no CTEM funnel — security is
// self-contained, and the funnel's "Validate" stage was a constant 0.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, within } from "@testing-library/react";

const securityPosture = vi.fn();
const securityFindingFacets = vi.fn();
const securityFindings = vi.fn();
const securityFindingTrend = vi.fn();
const seams = vi.fn();
// The producer-lane strip the page now embeds (LaneHealth) — mocked here so the
// overview's own assertions are not measuring the lane panel.
const securityLaneStatus = vi.fn();
const securityScan = vi.fn();
// The seam-group roll-up embedded under "Exposure by seam", and the permission
// read that decides whether its state control is offered at all.
const seamGroups = vi.fn();
const permissions = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityPosture: (...a: unknown[]) => securityPosture(...a),
    securityFindingFacets: (...a: unknown[]) => securityFindingFacets(...a),
    securityFindings: (...a: unknown[]) => securityFindings(...a),
    securityFindingTrend: (...a: unknown[]) => securityFindingTrend(...a),
    seams: (...a: unknown[]) => seams(...a),
    securityLaneStatus: (...a: unknown[]) => securityLaneStatus(...a),
    securityScan: (...a: unknown[]) => securityScan(...a),
    seamGroups: (...a: unknown[]) => seamGroups(...a),
    permissions: (...a: unknown[]) => permissions(...a),
  },
}));

import SecurityOverview from "./SecurityOverview";
import { FACETS, FINDINGS, POSTURE, POSTURE_UNASSESSED, SEAMS, TREND } from "./fixtures";

afterEach(cleanup);

beforeEach(() => {
  for (const m of [securityPosture, securityFindingFacets, securityFindings,
    securityFindingTrend, seams,
    securityLaneStatus, securityScan, seamGroups, permissions]) m.mockReset();
  seamGroups.mockResolvedValue([]);
  permissions.mockResolvedValue({ role: "viewer", permissions: { infrastructure: 1 } });
  // Dormant lane by default: 404 is what a deployment with FEATURE_SECURITY_LANE
  // off actually answers, and it is the state most installs are in.
  securityLaneStatus.mockRejectedValue(new Error("404 Not Found: "));
  securityPosture.mockResolvedValue(POSTURE);
  securityFindingFacets.mockResolvedValue(FACETS);
  securityFindings.mockResolvedValue({ items: FINDINGS, next_cursor: null, total: FINDINGS.length });
  securityFindingTrend.mockResolvedValue(TREND);
  seams.mockResolvedValue(SEAMS);
});

// Review findings 3.3-10 and 3.3-11.
describe("Security Overview — what the counts actually count", () => {
  it('"N scored seams" counts SEAMS, not the findings they hold', async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });
    // FACETS.seam is { ISP: 2, internet: 1 }: two seams holding three findings.
    const line = screen.getByText(/scored seams\./).closest("p")!;
    expect(line.textContent).toMatch(/across\s*2\s*scored seams/);
    expect(line.textContent).not.toMatch(/across\s*3\s*scored seams/);
  });

  it("a lane with a server-side count does not claim it has no verdicts", async () => {
    // The badge comes from the server-side facet; the rows are filtered out of
    // the first page of findings. A page that does not happen to contain a
    // seam-exposure row must not make the card say there are none.
    securityFindings.mockResolvedValue({
      items: FINDINGS.filter((f) => f.evidence_class !== "exposure"),
      next_cursor: null,
      total: 40,
    });
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });

    const card = screen.getByRole("region", { name: "Seam exposure" });
    expect(within(card).getByText(/1 current/)).toBeTruthy();
    expect(within(card).queryByText("No verdicts yet.")).toBeNull();
    expect(within(card).getByText(/None in the newest findings/)).toBeTruthy();
  });
});

describe("Security Overview — no funnel, no story (owner decisions 2026-12-03)", () => {
  it("renders no CTEM funnel: no Validate or Mobilize stage, no pipeline list", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });
    expect(screen.queryByRole("list", { name: /exposure management pipeline/i })).toBeNull();
    for (const word of ["Validate", "Mobilize", "Prioritize", "live-confirmed", "owner assigned"]) {
      expect(screen.queryByText(new RegExp(word, "i"))).toBeNull();
    }
  });

  it("renders no exposure story, flagship or causality chain, and asks for none", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });
    for (const text of [/exposure story/i, /flagship/i, /causality chain/i, /No story grounded/i]) {
      expect(screen.queryByText(text)).toBeNull();
    }
    expect(screen.queryByRole("list", { name: /causality chain/i })).toBeNull();
  });

  it("asks the API for CURRENT verdicts only", async () => {
    render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });
    expect(securityFindingFacets).toHaveBeenCalledWith(expect.objectContaining({ current: true }));
    expect(securityFindings).toHaveBeenCalledWith(expect.objectContaining({ current: true }));
  });

  it("reuses no app-shell class name anywhere in the section", async () => {
    // styles.css owns `.rail` (grid-area: sidebar) and `.main` (grid-area:
    // main). Either inside `.sec` paints out of its cell over its siblings.
    const { container } = render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });
    expect(container.querySelectorAll(".rail, .main").length).toBe(0);
    expect(container.querySelectorAll(".sec-row .sec-main").length).toBeGreaterThan(0);
  });
});

describe("Security Overview — honesty", () => {
  it("leads with coverage and names the unassessed gap in words", async () => {
    render(<SecurityOverview />);
    expect(await screen.findByText(/1900 of 2547 assets assessed/)).toBeTruthy();
    expect(screen.getByText(/647 unassessed \(unknown, not clear\)/)).toBeTruthy();
    expect(screen.getByText(/never assessed/i)).toBeTruthy();
  });

  it("a wholly unassessed estate says posture is UNKNOWN, and shows no coverage bar", async () => {
    securityPosture.mockResolvedValue(POSTURE_UNASSESSED);
    render(<SecurityOverview />);
    expect(await screen.findByText(/posture is unknown, not clear/i)).toBeTruthy();
    expect(screen.getByText(/No assessment has run yet/i)).toBeTruthy();
  });

  it("an unscored seam renders an em dash and the word unassessed, never a zero", async () => {
    render(<SecurityOverview />);
    const saas = (await screen.findByText("SaaS")).closest(".sec-seam")!;
    expect(within(saas).getByText("—")).toBeTruthy();
    expect(within(saas).getByText("unassessed")).toBeTruthy();
    const isp = screen.getAllByText("ISP")[0].closest(".sec-seam")!;
    expect(within(isp).getByText("2")).toBeTruthy();
  });

  // The 2026-09-06 word sweep moved "counts of tagged hardening findings, not a
  // framework compliance verdict" into ai/skills/explain/sec.standards-untagged.md.
  // The lane must still NOT claim compliance, and the `(i)` must still be there
  // to say what the count is — both are pinned here.
  it("labels standards counts as tagged hardening findings, never framework compliance", async () => {
    render(<SecurityOverview />);
    expect(await screen.findByRole("button", { name: /Ask Iris about Standards coverage/i })).toBeTruthy();
    expect(screen.queryByText(/framework compliance score/i)).toBeNull();
  });

  it("says why the trend is empty rather than drawing a reassuring blank chart", async () => {
    securityFindingTrend.mockResolvedValue({ buckets: [] });
    render(<SecurityOverview />);
    expect(await screen.findByText(/No assessment history in range/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about the verdict trend/i })).toBeTruthy();
  });
});

describe("Security Overview — snapshot", () => {
  it("matches the rendered posture page for the fixture set", async () => {
    const { container } = render(<SecurityOverview />);
    await screen.findByRole("region", { name: /assessment coverage/i });
    // Wait for the embedded lane strip to SETTLE too (the mocked 404 = "not
    // enabled") before snapshotting: snapshotting while it still read "Reading
    // the lane status…" raced the rejected promise and failed on CI runners
    // that resolved it first (main @ 5d3f0ce79, 2026-12-03).
    await screen.findByText(/security lane is not enabled/i);
    expect(container.firstChild).toMatchSnapshot();
  });
});
