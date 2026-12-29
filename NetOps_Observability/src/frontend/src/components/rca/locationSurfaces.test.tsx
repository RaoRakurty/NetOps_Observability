// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// One case, every surface: the failure and its place are the report's, on each of them.
//
// The case is written by the server (TestOneLocationOnEverySurface, which also checks the
// exported document): an SD-WAN edge lost its controller and BFD sessions while another router
// had had a BGP session down since before. The path drawing once took the first routing signal
// of a case for the failure and said the issue "localizes to" that router.

import { readFileSync } from "node:fs";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { ShellContext, type ShellState } from "../../context/shell";
import { api, type CorrObject, type CorrTimeline } from "../../services/api";
import { resetDeviceNamesForTest } from "../../lib/deviceNames";
import { corrObject } from "../../test/factories";
import { RcaPathPanel, TopIssueSpotlight } from "../../pages/overview/rcaPanels";
import InvestigationPage from "../../pages/troubleshoot/InvestigationPage";
import { CorrelationDetail } from "../../tabs/Correlations";
import { buildRcaCase, caseExtrasFromReport } from "./rcaCase";
import { exportRcaPdf } from "./rcaExport";

const golden = JSON.parse(readFileSync("../backend/internal/rca/testdata/location_surfaces.golden.json", "utf8"));
const id = "corr-abc1234567890";
const { headline, location } = golden.report.brief as { headline: { text: string }; location: { text: string } };
const obj = corrObject({ correlation_id: id, verdict_tier: "suspected", affected: JSON.stringify({ devices: ["cedge-80", "vedge-51"] }) }) as CorrObject;
const tl = { correlation_id: id, verdict_tier: "suspected", top_hypothesis: "undetermined", window_start: "2026-07-12 18:10:00", window_end: "2026-07-12 18:30:00", edges: [], signals: golden.signals } as unknown as CorrTimeline;

const shell = { range: { label: "Last 1 hour", minutes: 60 }, setRange: vi.fn(), query: "", setQuery: vi.fn(), copilotOpen: false, setCopilotOpen: vi.fn(),
  helpOpen: false, setHelpOpen: vi.fn(), helpPath: "", openHelp: vi.fn(), navigate: vi.fn() } as unknown as ShellState;
const show = (ui: React.ReactElement) => render(<ShellContext.Provider value={shell}>{ui}</ShellContext.Provider>);

beforeEach(() => {
  resetDeviceNamesForTest();
  // Every read of these pages answers "nothing", except the case itself and its report.
  for (const k of Object.keys(api) as (keyof typeof api)[]) {
    if (typeof api[k] === "function") vi.spyOn(api as never, k as never).mockRejectedValue(new Error("not part of this test") as never);
  }
  vi.spyOn(api, "devices").mockResolvedValue([]);
  vi.spyOn(api, "correlations").mockResolvedValue({ data: [obj] } as never);
  vi.spyOn(api, "listIncidents").mockResolvedValue([] as never);
  vi.spyOn(api, "correlationDetail").mockResolvedValue({ object: obj } as never);
  vi.spyOn(api, "correlationTimeline").mockResolvedValue(tl);
  vi.spyOn(api, "rcaReportJson").mockResolvedValue(golden.report);
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const claimsNoOtherPlace = (text: string) => {
  expect(text).toContain(location.text);
  expect(text).not.toMatch(/locali[sz]es to|locali[sz]ed to|break here|broke at|broken at/i);
  for (const other of [...text.matchAll(/(?:observed|suspected|located) at ([\w-]+)/gi)]) expect(other[1]).toBe("vedge-51");
};

describe("the place of a failure is the report's own on every surface", () => {
  it("the case itself: the failure of the edge leads, and its origin is not verified", () => {
    expect(headline.text).toContain("vedge-51");
    expect(location.text).toBe("Observed at vedge-51. The origin of the failure is not verified.");
  });

  it("the overview panel", async () => {
    show(<RcaPathPanel top={obj} err={false} />);
    await screen.findByTestId("rpc-place");
    await waitFor(() => expect(api.devices).toHaveBeenCalled());
    expect(document.body.textContent).toContain(headline.text);
    claimsNoOtherPlace(document.body.textContent ?? "");
  });

  it("the top sentence of the overview", async () => {
    show(<TopIssueSpotlight top={obj} />);
    expect(await screen.findByText(headline.text, { exact: false })).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/cedge-80|BGP/);
  });

  it("the overview panel without a readable report claims no place", async () => {
    vi.spyOn(api, "rcaReportJson").mockRejectedValue(new Error("500"));
    show(<RcaPathPanel top={obj} err={false} />);
    await screen.findByText(/Path not fully discovered/);
    expect(document.body.textContent).not.toMatch(/locali[sz]es|break here|cedge-80/i);
  });

  it("the troubleshooting answer and its path", async () => {
    show(<InvestigationPage initialCaseId={id} />);
    fireEvent.click(await screen.findByRole("button", { name: "Show the evidence" }));
    await screen.findByTestId("rpc-place");
    expect(screen.getByTestId("ts-answer")).toHaveTextContent(headline.text);
    expect(screen.getByTestId("ts-answer")).toHaveTextContent(`Location: ${location.text}`);
    claimsNoOtherPlace(document.body.textContent ?? "");
    expect(document.body.textContent).not.toContain("Layer with a problem now");
  });

  it("the troubleshooting answer names the owner and counts the devices as the case page does", async () => {
    const c = buildRcaCase(tl, obj, {}, "", [], undefined, caseExtrasFromReport(golden.report));
    const [owner, affected] = ["Possible owner", "Affected"].map((k) => c.aside.find((r) => r.k === k)?.v ?? "missing");
    show(<InvestigationPage initialCaseId={id} />);
    await screen.findByTestId("rpc-place");
    expect(screen.getByTestId("ts-answer")).toHaveTextContent(`Possible owner: ${owner}`);
    expect(screen.getByTestId("ts-answer")).toHaveTextContent(`Affects: ${affected}`);
    expect(document.body.textContent).not.toMatch(/To engage|Possibly because/);
  });

  it("the affected device is the one that failed, not the router whose session was down before", () => {
    const c = buildRcaCase(tl, { ...obj, affected: JSON.stringify({ devices: ["cedge-80", "cedge-80:192.0.2.100", "vedge-51"] }) } as CorrObject, {}, "", [], undefined, caseExtrasFromReport(golden.report));
    expect(c.affectedSummary).toBe("1 device");
    expect(c.impact.filter((r) => /device|peer|Scope/.test(r.k))).toEqual([
      { k: "Affected devices", v: "1 device" }, { k: "Other devices with events", v: "1" }, { k: "Scope type", v: "Device area" }]);
    expect(JSON.stringify([c.impact, c.aside, c.title])).not.toMatch(/cedge-80|192\.0\.2\.100/i);
  });

  it("the case page with its side panel", async () => {
    show(<CorrelationDetail id={id} />);
    await screen.findByTestId("rpc-place");
    claimsNoOtherPlace(document.body.textContent ?? "");
  });

  it("the document the browser prints when the server cannot", () => {
    let html = "";
    vi.spyOn(window, "open").mockReturnValue({ document: { open: vi.fn(), write: (s: string) => { html = s; }, close: vi.fn(), getElementById: () => null }, addEventListener: vi.fn(), focus: vi.fn() } as never);
    exportRcaPdf(buildRcaCase(tl, obj, {}, "", [], undefined, caseExtrasFromReport(golden.report)), id);
    expect(html).toContain(headline.text);
    claimsNoOtherPlace(html);
  });
});
