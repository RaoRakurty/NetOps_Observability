// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { pathChain, readCaseBrief, readPathFinding } from "./caseBrief";
import { BriefMissing, BriefRows } from "./RcaBriefCard";
import RcaPathFinding from "./RcaPathFinding";

afterEach(cleanup);

const hop = (ttl: number, address?: string, extra: object = {}) => ({ ttl, address, replied: !!address, min_rtt_ms: ttl, loss_pct: 0, ...extra });
const finding = (over: object = {}, path: object | null = {}) => ({
  path_finding: {
    state: "location_unknown", badge: "Location unknown", headline: "The last reply came from hop 3",
    statement: "There is no evidence that wan-pe-07 caused the failure.", why_title: "What remains unknown?",
    why: [{ label: "Last verified point", text: "wan-pe-07 answered at hop 3." }],
    next: { owner: "NOC", check: "Trace 10.60.10.10 from a second location", outcomes: [{ if: "Traffic arrives there", then: "Check the target" }] },
    ...(path === null ? {} : { path: {
      vantage_id: "prober-dal", destination: "10.60.10.10", observed_at: "2026-07-12T18:05:30Z", relation: "during", reached: false,
      hops: [hop(1, "10.1.0.1"), hop(2, "10.2.0.1"), hop(3, "10.9.0.7", { name: "wan-pe-07", role: "last_reply" }), hop(4), hop(5), hop(6)], ...path,
    } }),
    ...over,
  },
});
const read = (over?: object, path?: object | null) => readPathFinding(finding(over, path))!;

describe("the measured path on the page", () => {
  it("draws silent hops as one unknown gap and marks no failed hop", () => {
    const f = read();
    render(<RcaPathFinding finding={f} />);
    expect(pathChain(f).map((m) => m.tone)).toEqual(["source", "ok", "ok", "ok", "unknown", "off"]);
    expect(screen.getByText("TTL 4–6")).toBeTruthy();
    expect(screen.getByText("3 probe positions")).toBeTruthy();
    expect(document.querySelector(".denied")).toBeNull();
    expect(screen.queryByText("Deny")).toBeNull();
    // silence has no reading: never 0 ms, never 0 %
    expect(f.path!.hops[4]).toMatchObject({ replied: false, rtt: undefined, loss: undefined });
  });

  it("draws the other path of the same check, and names what each trace sent", () => {
    const f = read({ state: "related_trace" }, { flow: "TCP port 443", other: { observed_at: "2026-07-12T17:59:00Z", reached: true,
      hops: [hop(1, "10.1.0.1"), hop(2, "10.9.0.8", { role: "denied" }), hop(3, "10.60.10.10")] } });
    render(<RcaPathFinding finding={f} />);
    expect(screen.getByText(/TCP port 443 trace, measured/)).toBeTruthy();
    const other = screen.getByLabelText("Other path of this check");
    expect(within(other).getByText("10.9.0.8")).toBeTruthy();
    expect(within(other).getByText("Reached")).toBeTruthy();
    expect(document.querySelector(".denied")).toBeNull(); // no record supports the mark
    expect(within(screen.getByLabelText("Measured path")).queryByText("10.9.0.8")).toBeNull();
  });

  it("filters hops and highlights the picked gap", () => {
    render(<RcaPathFinding finding={read()} />);
    const table = screen.getByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "No reply" }));
    expect(within(table).queryByText("wan-pe-07")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /TTL 4–6/ }));
    expect(table.querySelectorAll("tr.picked")).toHaveLength(3);
  });

  it("shows a verified block only with the device's own record", () => {
    const over = { state: "block_verified", badge: "Block verified", headline: "fw-dc-02 denied the connection" };
    expect(readPathFinding(finding(over))).toBeNull();
    const f = read({ ...over, denial: { device: "fw-dc-02" } });
    render(<RcaPathFinding finding={f} />);
    expect(screen.getByText("Deny")).toBeTruthy();
    expect(screen.getByText("From its own log")).toBeTruthy(); // not on the trace, and said so
  });

  it("ignores a denied mark that no record supports", () => {
    const f = read({}, { hops: [hop(1, "10.1.0.1", { role: "denied" })] });
    expect(f.path!.hops[0].role).toBeUndefined();
  });

  it("draws no path when none was measured", () => {
    const f = read({ state: "topology_only", badge: "Topology only", membership: [{ name: "cedge-60", relation: "Overlay tunnel to", peer: "cedge-20" }] }, null);
    render(<RcaPathFinding finding={f} />);
    expect(pathChain(f)).toEqual([]);
    expect(screen.queryByLabelText("Measured path")).toBeNull();
    expect(screen.getByText("cedge-60")).toBeTruthy();
  });

  it("rejects malformed payloads", () => {
    for (const bad of [null, {}, { path_finding: [] }, { path_finding: { state: "broken" } }]) expect(readPathFinding(bad)).toBeNull();
  });
});

describe("the first view", () => {
  const brief = { headline: { text: "Web check of crm-portal failed" }, finding: { text: "prober-fra failed the check." }, now: { text: "Now." },
    incident: { established: "Fault suspected, not confirmed.", state: "open", confirming_sources: 0, rows: [{ key: "fault", label: "Fault", value: "Not confirmed" }, { label: "", value: "x" }, 7] }, impact: { text: "Seen from one location." },
    next: { owner: "NOC", check: "Rerun the check", outcomes: [{ if: "Both pass", then: "Watch" }] }, ticket: { text: "Held by policy." } };
  it("prints the report's sentences", () => {
    const b = readCaseBrief({ brief })!;
    expect(b.headline).toBe("Web check of crm-portal failed");
    render(<BriefRows brief={b} />);
    expect(b.established).toEqual([{ label: "Fault", value: "Not confirmed" }]);
    for (const s of ["prober-fra failed the check.", "Fault suspected, not confirmed.", "Now.", "Seen from one location.", "Held by policy."]) expect(screen.getByText(s)).toBeTruthy();
  });
  it("says why a closed case closed, apart from why it has no ticket", () => {
    const why = "Closed at 07:15 UTC: nothing new was reported for 15 minutes. That does not show that the fault ended.";
    render(<BriefRows brief={readCaseBrief({ brief: { ...brief, case: { text: why } } })!} />);
    expect(screen.getByText("Case").nextElementSibling?.textContent).toBe(why);
    expect(screen.getByText("Ticket").nextElementSibling?.textContent).toBe("Held by policy.");
  });
  it("has no such row while the case is open", () => {
    render(<BriefRows brief={readCaseBrief({ brief })!} />);
    expect(screen.queryByText("Case")).toBeNull();
  });
  it("says the report is not loaded instead of writing its own", () => {
    render(<BriefMissing />);
    expect(screen.getByText("The incident report is not loaded")).toBeTruthy();
    expect(readCaseBrief({ brief: { headline: {} } })).toBeNull();
  });
});
