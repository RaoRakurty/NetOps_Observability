// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TacOutputRow.test.tsx — reading one collected command (Iris AI §5.3).
//
// What has to hold: nothing is fetched until the row opens; a view opens on
// "Your view" with its table and the hidden text, and "Raw" is one press away
// and is the collected text; a withheld view shows the reason and the raw text,
// never a partial view; a long output says the bundle has the rest; a read that
// fails says so.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, act } from "@testing-library/react";

const tacOutput = vi.fn();
vi.mock("../../services/api", () => ({ api: { tacOutput: (...a: unknown[]) => tacOutput(...a) } }));

import TacOutputRow, { humanSize } from "./TacOutputRow";

const RAW = "Ethernet1 is up\n  Description: core SN4KX99ZQ1\nEthernet2 is down";

function base(extra: Record<string, unknown> = {}) {
  return {
    output: { index: 2, command: "show interfaces", dialect: "arista-eos", bytes: RAW.length, truncated: false },
    raw: RAW,
    note: "Raw is the output exactly as collected.",
    ...extra,
  };
}

const SHAPED = {
  applied: [{ id: "ov-1", name: "Port states", version: 3, fields: true, hides: true }],
  text: "Ethernet1 is up\n  Description: core [HIDDEN]\nEthernet2 is down",
  hidden: 1,
  columns: ["Port", "State"],
  rows: [["Ethernet1", "up"], ["Ethernet2", "down"]],
};

async function openRow() {
  render(<TacOutputRow incidentId="INC-1" index={2} command="show interfaces" bytes={RAW.length} />);
  const row = screen.getByTestId("tac-out-2") as HTMLDetailsElement;
  expect(tacOutput).not.toHaveBeenCalled();
  await act(async () => {
    row.open = true;
    fireEvent(row, new Event("toggle"));
  });
  await act(async () => { await Promise.resolve(); });
  expect(tacOutput).toHaveBeenCalledWith("INC-1", 2);
}

beforeEach(() => vi.clearAllMocks());
afterEach(cleanup);

describe("TacOutputRow", () => {
  it("opens on the workspace's view, with its table, and Raw is the collected text", async () => {
    tacOutput.mockResolvedValue(base({ view: SHAPED }));
    await openRow();
    expect(screen.getByTestId("tac-out-form-2")).toHaveTextContent("Your view (Port states) · 1 hidden");
    const table = screen.getByTestId("tac-out-table-2");
    expect(table).toHaveTextContent("Port");
    expect(table).toHaveTextContent("Ethernet2");
    expect(screen.getByTestId("tac-out-text-2").textContent).not.toContain("SN4KX99ZQ1");

    fireEvent.click(screen.getByRole("button", { name: "Raw" }));
    expect(screen.getByRole("button", { name: "Raw" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("tac-out-text-2").textContent).toBe(RAW);
    expect(screen.queryByTestId("tac-out-table-2")).toBeNull();
    expect(screen.getByTestId("tac-out-form-2")).toHaveTextContent("The TAC bundle carries this");
  });

  it("shows only the raw form, with no toggle, when no view applies", async () => {
    tacOutput.mockResolvedValue(base({ view_note: "No output view applies to this command." }));
    await openRow();
    expect(screen.queryByRole("group", { name: "Output form" })).toBeNull();
    expect(screen.getByTestId("tac-out-text-2").textContent).toBe(RAW);
  });

  it("says a withheld view was withheld and shows the raw text, never a partial view", async () => {
    tacOutput.mockResolvedValue(base({ view_withheld: "The view could not be applied in full, so nothing shaped is shown." }));
    await openRow();
    expect(screen.getByTestId("tac-out-withheld-2")).toHaveTextContent("could not be applied in full");
    expect(screen.getByTestId("tac-out-text-2").textContent).toBe(RAW);
    expect(screen.queryByTestId("tac-out-table-2")).toBeNull();
  });

  it("says when no line matched the picked-out fields", async () => {
    tacOutput.mockResolvedValue(base({ view: { ...SHAPED, rows: [] } }));
    await openRow();
    expect(screen.getByText("No line matched the fields this view picks out.")).toBeTruthy();
  });

  it("says a long output continues in the bundle", async () => {
    tacOutput.mockResolvedValue(base({ output: { ...base().output, bytes: 3 * 1024 * 1024, truncated: true } }));
    await openRow();
    expect(screen.getByText(/The full output is in the TAC bundle/)).toBeTruthy();
  });

  it("reports a read that failed", async () => {
    tacOutput.mockRejectedValue(new Error("boom"));
    await openRow();
    expect(screen.getByRole("alert")).toHaveTextContent(/could not be read|boom/i);
  });

  it("formats sizes for people", () => {
    expect(humanSize(40)).toBe("40 B");
    expect(humanSize(2048)).toBe("2.0 KB");
    expect(humanSize(3 * 1024 * 1024)).toBe("3.0 MB");
  });
});
