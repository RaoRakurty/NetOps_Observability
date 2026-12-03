// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SecurityCompliance.test.tsx — the Frameworks view. The vocabulary is the
// point: this page reports which frameworks THIS TENANT is assessed against and
// the control evidence behind each, and it must never claim certified
// compliance, never show a framework percentage "score" at all (owner decision
// 2026-12-03: counts only), and never list a CIS device benchmark as a
// framework. Its four tabs deep-link from the nav sub-items.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, within } from "@testing-library/react";

const securityFrameworks = vi.fn();
const securityFrameworksUpdate = vi.fn();
const securityCompliance = vi.fn();
const securityFindings = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityFrameworks: (...a: unknown[]) => securityFrameworks(...a),
    securityFrameworksUpdate: (...a: unknown[]) => securityFrameworksUpdate(...a),
    securityCompliance: (...a: unknown[]) => securityCompliance(...a),
    securityFindings: (...a: unknown[]) => securityFindings(...a),
  },
}));
vi.mock("../ComplianceMonitoring", () => ({ default: () => <div>drift board</div> }));
vi.mock("./Exposures", () => ({ default: ({ embedded }: { embedded?: boolean }) => <div>findings workbench{embedded ? " (embedded)" : ""}</div> }));
vi.mock("./SecurityRules", () => ({ default: ({ embedded }: { embedded?: boolean }) => <div>rule inventory{embedded ? " (embedded)" : ""}</div> }));

import SecurityCompliance, { subViewFromHash } from "./SecurityCompliance";
import { COMPLIANCE, FRAMEWORK_CATALOG, UNASSESSED_PAGE } from "./fixtures";

afterEach(() => { cleanup(); window.location.hash = ""; });
beforeEach(() => {
  securityFrameworks.mockReset();
  securityFrameworksUpdate.mockReset();
  securityCompliance.mockReset();
  securityFindings.mockReset();
  securityFrameworks.mockResolvedValue(FRAMEWORK_CATALOG);
  securityFrameworksUpdate.mockResolvedValue({ ...FRAMEWORK_CATALOG, configured: true });
  securityCompliance.mockResolvedValue(COMPLIANCE);
  securityFindings.mockResolvedValue(UNASSESSED_PAGE);
});

describe("Compliance — framework selection", () => {
  it("lists only the frameworks this tenant runs, and says the default set is a default", async () => {
    render(<SecurityCompliance />);
    const inUse = await screen.findByRole("list", { name: /frameworks in use/i });
    expect(within(inUse).getByText("NIST SP 800-53 Rev5")).toBeTruthy();
    expect(within(inUse).getByText("CIS Controls v8.1")).toBeTruthy();
    // The regulatory frameworks are NOT run until somebody adds them.
    expect(within(inUse).queryByText("HIPAA Security Rule")).toBeNull();
    expect(within(inUse).queryByText("PCI DSS v4.0.1")).toBeNull();
    expect(screen.queryByRole("list", { name: /frameworks available to add/i })).toBeNull();
    // The 2026-09-06 word sweep cut the per-customer scoping paragraph to the
    // fact plus an `(i)` (ai/skills/explain/compliance.framework-scope.md).
    expect(screen.getByText(/Shipped default set/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about framework selection/i })).toBeTruthy();
  });

  it("offers the opt-in frameworks behind 'Add framework' and saves only what changed", async () => {
    render(<SecurityCompliance />);
    fireEvent.click(await screen.findByRole("button", { name: /add framework/i }));
    fireEvent.click(screen.getByRole("checkbox", { name: /HIPAA Security Rule enabled/i }));
    fireEvent.click(screen.getByRole("button", { name: /save selection/i }));
    await screen.findByText(/1 framework updated/i);
    expect(securityFrameworksUpdate).toHaveBeenCalledWith([
      { framework_id: "hipaa-security-rule", enabled: true },
    ]);
  });

  it("a framework with nothing assessed says Not checked — never a percentage", async () => {
    render(<SecurityCompliance />);
    const card = await screen.findByRole("button", { name: /CIS Controls v8\.1/i });
    expect(within(card).getByText(/^Not checked$/i)).toBeTruthy();
    expect(card.textContent).not.toMatch(/%/);
  });

  it("states the base framework as passing / failing / not-checked counts, never a score", async () => {
    render(<SecurityCompliance />);
    const card = await screen.findByRole("button", { name: /NIST SP 800-53 Rev5/i });
    expect(within(card).getByText("1 failing")).toBeTruthy();
    expect(within(card).getByText(/^1 passing$/)).toBeTruthy();
    expect(within(card).getByText(/not checked$/)).toBeTruthy();
    expect(card.textContent).not.toMatch(/\d+%/);
    expect(screen.queryByText(/score by framework/i)).toBeNull();
    // The claim itself is server-authored ("Evidence, not certification.") and
    // the reasoning is ai/skills/explain/compliance.not-certified.md.
    expect(screen.getByText(/not certification/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about framework counts/i })).toBeTruthy();
  });

  it("shows a benchmark section as a citation INSIDE the control row, never as a framework", async () => {
    render(<SecurityCompliance />);
    const table = await screen.findByRole("table", { name: /NIST SP 800-53 Rev5 controls/i });
    const row = within(table).getAllByText("AC-17")[0].closest("tr")!;
    expect(within(row).getByText(/CIS Cisco IOS XE 17\.x Benchmark v2\.2\.1 §1\.2 Access Rules/)).toBeTruthy();
    // …and it is not offered as something to enable.
    expect(screen.queryByRole("checkbox", { name: /Benchmark enabled/i })).toBeNull();
  });

  it("a control this platform cannot evidence is named, not silently passed", async () => {
    render(<SecurityCompliance />);
    const table = await screen.findByRole("table", { name: /NIST SP 800-53 Rev5 controls/i });
    const row = within(table).getByText("SI-7").closest("tr")!;
    expect(within(row).getByText(/^No check$/i)).toBeTruthy();
    expect(within(row).getByRole("button", { name: /Ask Iris about a control with no check/i })).toBeTruthy();
    expect(within(row).getByText("Unassessed")).toBeTruthy();
  });

  it("keeps the existing drift board as a sub-view rather than replacing it", async () => {
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /frameworks in use/i });
    fireEvent.click(screen.getByRole("button", { name: "Drift & baselines" }));
    expect(screen.getByText("drift board")).toBeTruthy();
  });
});

// ── §5g: the compliance reader is told WHY a control has no verdict ─────────
//
// A passing share says nothing about the controls that reached no conclusion,
// and on the lab stack (2026-09-03) that was ALL of them. This panel names the
// reasons in the producer's own words so "unassessed" is actionable rather than
// a grey nothing.

describe("Compliance — unassessed controls and why", () => {
  it("groups the unassessed current verdicts by the reason the provider gave", async () => {
    render(<SecurityCompliance />);
    const list = await screen.findByRole("list", { name: /unassessed controls by reason/i });
    const rows = within(list).getAllByRole("listitem");
    // Commonest reason first, with its count.
    expect(rows[0].textContent).toContain("running-config unavailable — control not assessed (fail-closed)");
    expect(rows[0].textContent).toContain("2 controls");
    expect(list.textContent).toContain("SR Linux has no telnet server in its model");
    expect(list.textContent).toContain("unassessed: platform unresolved");
    expect(rows.some((r) => /1 control$/.test(r.textContent ?? ""))).toBe(true);
  });

  it("names a missing reason as missing rather than dropping the finding", async () => {
    render(<SecurityCompliance />);
    const list = await screen.findByRole("list", { name: /unassessed controls by reason/i });
    expect(within(list).getByText(/No reason recorded/i)).toBeTruthy();
  });

  it("says the unassessed are counted as not checked — unknown, not compliant", async () => {
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /unassessed controls by reason/i });
    expect(screen.getByText(/Counted as not checked/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about an unassessed control/i })).toBeTruthy();
  });

  it("asks the server for the unassessed statuses only, over current verdicts", async () => {
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /unassessed controls by reason/i });
    const q = securityFindings.mock.calls[0][0];
    expect(q.current).toBe(true);
    expect(q.status).toBe("unknown,not_applicable,error");
  });

  // Review finding 3.3-04.
  it("asks for a whole page of unassessed controls, and declares the shortfall when there is one", async () => {
    securityFindings.mockResolvedValue({ ...UNASSESSED_PAGE, total: 1400 });
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /unassessed controls by reason/i });

    // Without an explicit limit the server answers its DEFAULT 100, so a
    // 1,400-control outage rendered as at most 100 with nothing saying so.
    const q = securityFindings.mock.calls[0][0];
    expect(q.limit).toBeGreaterThan(100);

    // And the shortfall is stated rather than implied by a suspiciously round
    // number: the grouped reasons are a sample of 1,400, and say so.
    expect(await screen.findByText(/1,400 unassessed controls/)).toBeTruthy();
    expect(screen.getByText(/a sample, not the whole estate/)).toBeTruthy();
  });

  it("says nothing about a shortfall when the page holds the whole set", async () => {
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /unassessed controls by reason/i });
    expect(screen.queryByText(/a sample, not the whole estate/)).toBeNull();
  });

  it("a failure to load the reasons is stated, never rendered as 'none unassessed'", async () => {
    // A developer-shaped failure: operatorError substitutes the caller's own
    // description rather than showing the wrap chain.
    securityFindings.mockRejectedValue(new Error("500 Internal Server Error: {\"error\":\"opensearch: dial tcp 10.0.0.9:9200: connect: connection refused\"}"));
    render(<SecurityCompliance />);
    await screen.findByRole("table", { name: /NIST SP 800-53 Rev5 controls/i });
    // operatorError turns the wrap chain into an operator sentence; what this
    // test pins is that the panel raises an ALERT and never falls back to the
    // "nothing was unassessed" empty state, which would be a false clear.
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/did not answer|could not be loaded/i);
    expect(screen.queryByText(/Every control reached a verdict/i)).toBeNull();
    expect(screen.queryByRole("list", { name: /unassessed controls by reason/i })).toBeNull();
    // …and the scores are unaffected: the two loads are independent.
    expect(screen.getByRole("table", { name: /NIST SP 800-53 Rev5 controls/i })).toBeTruthy();
  });

  it("an estate with nothing unassessed says exactly that", async () => {
    securityFindings.mockResolvedValue({ items: [], next_cursor: null, total: 0 });
    render(<SecurityCompliance />);
    expect(await screen.findByText(/Every control reached a verdict/i)).toBeTruthy();
  });
});

// ── deep links: the nav sub-items open their tab (2026-12-03) ───────────────
// Before it the tab lived only in local state, so "Drift & baselines" in the
// flyout opened the default tab.
describe("Compliance — sub-items deep-link to their tab", () => {
  it("reads the tab from the route suffix", () => {
    expect(subViewFromHash("#/security/compliance")).toBe("controls");
    expect(subViewFromHash("#/security/compliance/controls")).toBe("controls");
    expect(subViewFromHash("#/security/compliance/drift")).toBe("drift");
    expect(subViewFromHash("#/security/compliance/exposures?x=1")).toBe("exposures");
    expect(subViewFromHash("#/security/compliance/rules")).toBe("rules");
    expect(subViewFromHash("#/security/compliance/bogus")).toBe("controls");
    // The moved leaves' old addresses, before the app canonicalises them.
    expect(subViewFromHash("#/security/exposures")).toBe("exposures");
    expect(subViewFromHash("#/security/rules")).toBe("rules");
  });

  it.each([
    ["drift", "drift board"],
    ["exposures", "findings workbench (embedded)"],
    ["rules", "rule inventory (embedded)"],
  ])("#/security/compliance/%s opens that tab", async (sub, text) => {
    window.location.hash = `#/security/compliance/${sub}`;
    render(<SecurityCompliance />);
    expect(await screen.findByText(text)).toBeTruthy();
  });

  it("follows a later address change (a flyout click while the page is open)", async () => {
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /frameworks in use/i });
    window.location.hash = "#/security/compliance/drift";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByText("drift board")).toBeTruthy();
  });

  it("a tab click keeps the address in step", async () => {
    render(<SecurityCompliance />);
    await screen.findByRole("list", { name: /frameworks in use/i });
    fireEvent.click(screen.getByRole("button", { name: "Rules" }));
    expect(screen.getByText("rule inventory (embedded)")).toBeTruthy();
    expect(window.location.hash).toBe("#/security/compliance/rules");
  });
});
