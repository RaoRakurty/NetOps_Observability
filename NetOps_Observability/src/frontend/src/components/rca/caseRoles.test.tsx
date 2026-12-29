// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// What failed, how many, along which path, and whether it is an incident at all: every page answers
// as the report does. The cases are written by the server (case_roles_test.go), which checks the
// exported document. Each case holds more devices than failed: the manager that reported the
// failure, the far ends of its sessions, devices with an event of their own, and one device only
// the topology knows.

import { readFileSync } from "node:fs";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, waitFor } from "@testing-library/react";
import { ShellContext, type ShellState } from "../../context/shell";
import { api, type CorrObject, type CorrTimeline } from "../../services/api";
import { resetDeviceNamesForTest } from "../../lib/deviceNames";
import { corrObject } from "../../test/factories";
import { RcaPathPanel } from "../../pages/overview/rcaPanels";
import InvestigationPage from "../../pages/troubleshoot/InvestigationPage";
import { CorrelationDetail } from "../../tabs/Correlations";
import { buildRcaCase, caseExtrasFromReport } from "./rcaCase";
import { exportRcaPdf } from "./rcaExport";

type Case = { report: { brief: { headline: { text: string } } }; signals: unknown[]; affected: string[] | null };
const cases = JSON.parse(readFileSync("../backend/internal/rca/testdata/case_roles.golden.json", "utf8")) as Record<string, Case>;
const id = "corr-abc1234567890";
const shell = { range: { label: "Last 1 hour", minutes: 60 }, setRange: vi.fn(), query: "", setQuery: vi.fn(), copilotOpen: false, setCopilotOpen: vi.fn(),
  helpOpen: false, setHelpOpen: vi.fn(), helpPath: "", openHelp: vi.fn(), navigate: vi.fn() } as unknown as ShellState;
const show = (ui: React.ReactElement) => render(<ShellContext.Provider value={shell}>{ui}</ShellContext.Provider>);

function read(name: string) {
  const c = cases[name];
  const obj = corrObject({ correlation_id: id, verdict_tier: "suspected", affected: JSON.stringify({ devices: c.affected ?? [] }) }) as CorrObject;
  const tl = { correlation_id: id, verdict_tier: "suspected", top_hypothesis: "undetermined", window_start: "2026-07-12 18:10:00", window_end: "2026-07-12 18:30:00", edges: [], signals: c.signals } as unknown as CorrTimeline;
  vi.spyOn(api, "devices").mockResolvedValue([]);
  vi.spyOn(api, "correlations").mockResolvedValue({ data: [obj] } as never);
  vi.spyOn(api, "listIncidents").mockResolvedValue([] as never);
  vi.spyOn(api, "correlationDetail").mockResolvedValue({ object: obj } as never);
  vi.spyOn(api, "correlationTimeline").mockResolvedValue(tl);
  vi.spyOn(api, "rcaReportJson").mockResolvedValue(c.report as never);
  return { obj, headline: c.report.brief.headline.text, view: buildRcaCase(tl, obj, {}, "", [], undefined, caseExtrasFromReport(c.report as never)) };
}
const printed = (view: ReturnType<typeof read>["view"]) => {
  let html = "";
  vi.spyOn(window, "open").mockReturnValue({ document: { open: vi.fn(), write: (s: string) => { html = s; }, close: vi.fn(), getElementById: () => null }, addEventListener: vi.fn(), focus: vi.fn() } as never);
  exportRcaPdf(view, id);
  return html;
};
const page = () => document.body.textContent ?? "";

beforeEach(() => {
  resetDeviceNamesForTest();
  for (const k of Object.keys(api) as (keyof typeof api)[]) {
    if (typeof api[k] === "function") vi.spyOn(api as never, k as never).mockRejectedValue(new Error("not part of this test") as never);
  }
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe("one edge failed; four other devices are in the case and one more in the topology", () => {
  const noOther = /vmanage|vedge-20|vedge-100|cedge-80|sw-9|core-r1/i;

  it("the page counts the edge, and the others apart", () => {
    const { view } = read("roles");
    expect(cases.roles.affected).toHaveLength(6);
    expect(view.affectedSummary).toBe("1 device");
    expect(view.impact.find((r) => r.k === "Affected devices")?.v).toBe("1 device");
    expect(view.impact.find((r) => r.k === "Other devices with events")?.v).toBe("4"); // a session of a device is no device
    expect(JSON.stringify([view.title, view.impact, view.aside])).not.toMatch(noOther);
  });

  it("troubleshooting names and counts only the edge", async () => {
    const { headline } = read("roles");
    show(<InvestigationPage initialCaseId={id} />);
    await screen.findByTestId("rpc-place");
    const answer = screen.getByTestId("ts-answer");
    expect(answer).toHaveTextContent(headline);
    expect(answer).toHaveTextContent("Affects: 1 device");
    expect(page()).not.toMatch(/[2-9] (affected )?devices? (is |are )?affected|Affects: [2-9]/i);
  });

  it("the case page draws the others as devices of the case, never as affected", async () => {
    read("roles");
    show(<CorrelationDetail id={id} />);
    await screen.findByTestId("topo-context");
    expect(page()).toContain("vedge-51");
    expect(page()).not.toMatch(/[2-9] affected devices|[2-9] devices affected|(?:observed|suspected|located) at (?!vedge-51)[a-z]+-\d/i);
  });

  it("the printed document says the same", () => {
    const { view, headline } = read("roles");
    const html = printed(view);
    expect(html).toContain(headline);
    expect(html).not.toMatch(/[2-9] affected devices|[2-9] devices affected/i);
  });
});

describe("a path is what a check measured", () => {
  it("a trace of the failed check is drawn as the measured path", async () => {
    read("measured");
    show(<CorrelationDetail id={id} />);
    expect(await screen.findByLabelText("Measured path")).toHaveTextContent("wan-pe-07");
    expect(page()).not.toMatch(/failed hop|break here|locali[sz]es to/i); // the last reply is no failure
  });

  // "foreign": the object holds a trace, but the report says none belongs to this case.
  for (const name of ["inferred", "foreign"]) {
    it(`${name}: known links are context, and no measured path is claimed`, async () => {
      read(name);
      show(<CorrelationDetail id={id} />);
      expect(await screen.findByTestId("topo-state")).toHaveTextContent("known topology, no measured path");
      expect(screen.getByTestId("rca-path-finding")).toHaveAttribute("data-state", "topology_only");
      expect(screen.queryByLabelText("Measured path")).toBeNull();
      expect(page()).not.toMatch(/a measured path is attached|topology with measured path/i);
    });
  }

  it("without a trace and without known links no path and no link is drawn", async () => {
    read("absent");
    show(<CorrelationDetail id={id} />);
    expect(await screen.findByTestId("rca-path-finding")).toHaveAttribute("data-state", "none");
    expect(screen.queryByLabelText("Measured path")).toBeNull();
    expect(screen.queryByTestId("topo-ego")).toBeNull();
    expect(page()).toContain("No trace is attached");
    expect(page()).not.toMatch(/a measured path is attached/i);
  });
});

describe("a count of low-severity records is no incident", () => {
  it("has no affected device, although it lists three", () => {
    const { view, headline } = read("count");
    expect(cases.count.affected).toHaveLength(3);
    expect(view.affectedSummary).toBe("No incident");
    expect(view.impact.some((r) => /^Affected device/.test(r.k))).toBe(false);
    const html = printed(view);
    expect(html).toContain(headline);
    expect(html).not.toMatch(/\d affected devices|\d devices affected/i);
  });

  it("is told as a count on the overview, in troubleshooting and on the case page", async () => {
    const { obj, headline } = read("count");
    show(<RcaPathPanel top={obj} err={false} />);
    await waitFor(() => expect(page()).toContain(headline));
    expect(page()).not.toMatch(/break here|locali[sz]es|\d devices affected/i);
    cleanup();
    show(<InvestigationPage initialCaseId={id} />);
    await waitFor(() => expect(screen.getByTestId("ts-answer")).toHaveTextContent(headline));
    expect(screen.getByTestId("ts-answer")).not.toHaveTextContent(/Affects: \d/);
    cleanup();
    show(<CorrelationDetail id={id} />);
    await screen.findByTestId("topo-context");
    expect(page()).toContain(headline);
    expect(page()).not.toMatch(/\d affected devices|\d devices affected|failure location: /i);
  });
});
