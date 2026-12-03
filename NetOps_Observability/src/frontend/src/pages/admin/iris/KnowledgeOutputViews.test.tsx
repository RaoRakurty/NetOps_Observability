// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// KnowledgeOutputViews.test.tsx — Administration → Iris → Knowledge → Output
// views (Iris AI design §5.3), through the Knowledge tab.
//
// What has to hold: the row reads the list and never shows a refused read as
// "No views yet"; "Add view" is a guided dialog whose body is exactly what the
// administrator wrote, with no tenant; the fields offered for naming are the
// pattern's own named groups; "Try it" shows the server's table and hidden text,
// and the server's refusal with each check named; "Edit" PUTs to the view's own
// id; "Remove" calls the server; text renders as text.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, act, within } from "@testing-library/react";

const outputViews = vi.fn();
const outputViewCreate = vi.fn();
const outputViewUpdate = vi.fn();
const outputViewDelete = vi.fn();
const outputViewPreview = vi.fn();

vi.mock("../../../services/api", () => ({
  api: {
    outputViews: (...a: unknown[]) => outputViews(...a),
    outputViewCreate: (...a: unknown[]) => outputViewCreate(...a),
    outputViewUpdate: (...a: unknown[]) => outputViewUpdate(...a),
    outputViewDelete: (...a: unknown[]) => outputViewDelete(...a),
    outputViewPreview: (...a: unknown[]) => outputViewPreview(...a),
    permissions: () => Promise.resolve({ role: "admin", permissions: { administration: 3, infrastructure: 2 } }),
    runbooks: () => Promise.resolve({ runbooks: [], you: "alice", limits: { runbooks: 30, versions: 50, cases: 40, links: 20 } }),
    orgContext: () => Promise.resolve({ facts: [], kinds: [], you: "alice", limits: { body_bytes: 2000, key_bytes: 80, facts: 50 } }),
    orgContextPreview: () => Promise.resolve({ block: "", facts: 0, omitted: 0 }),
    sourceAuthority: () => Promise.resolve({ order: [], default: [], customized: false, editable: false }),
  },
}));

import KnowledgeTab from "./KnowledgeTab";
import { patternFields, writeOf, viewSummary } from "./OutputViewsSection";

const LIMITS = {
  views: 100, redactions: 16, fields: 12, pattern_bytes: 256, name_bytes: 80,
  command_bytes: 200, label_bytes: 40, sample_bytes: 65536, rows: 500,
};

function serve(views: unknown[] = []) {
  outputViews.mockResolvedValue({
    views, count: views.length, note: "A view never changes what was collected.", mask: "[HIDDEN]",
    dialects: [{ dialect: "arista-eos", display: "Arista EOS" }], limits: LIMITS,
  });
}

const STORED = {
  id: "ov-000000000000000000000001", name: "Port states", dialect: "arista-eos", command: "show interfaces",
  extract: { pattern: "^(?P<port>\\S+) is (?P<state>\\w+)", fields: [{ group: "port", label: "Port" }, { group: "state" }] },
  redact: [{ pattern: "SN[0-9A-Z]{8}", label: "serials" }], version: 2,
};

const row = () => screen.getByTestId("iris-row-output-views");
const dialog = () => screen.getByTestId("ovw-wizard");
// A label may carry a hint after its name ("Command  Leave empty to …").
const field = (name: string) =>
  within(dialog()).getByLabelText(new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`)) as HTMLInputElement;
const next = async () => { await act(async () => { fireEvent.click(within(dialog()).getByRole("button", { name: "Next" })); }); };

async function openTab() {
  render(<KnowledgeTab workspaceTools={false} workspaceNote="" />);
  await waitFor(() => expect(outputViews).toHaveBeenCalled());
  await act(async () => { await Promise.resolve(); });
}

beforeEach(() => {
  vi.clearAllMocks();
  outputViewCreate.mockResolvedValue({ view: STORED, validation: { ok: true, problems: [] } });
  outputViewUpdate.mockResolvedValue({ view: STORED, validation: { ok: true, problems: [] } });
  outputViewDelete.mockResolvedValue({ deleted: STORED.id });
});
afterEach(cleanup);

describe("helpers", () => {
  it("reads the named fields in order, once each, in both spellings", () => {
    expect(patternFields("^(?P<port>\\S+) (?<state>\\w+) (?P<port>x)")).toEqual(["port", "state"]);
    expect(patternFields("(\\S+) no names")).toEqual([]);
  });

  it("sends no tenant, drops empty hide rows and labels only what was named", () => {
    const body = writeOf({
      name: "Ports", dialect: "", command: "show interfaces", pattern: "(?P<port>\\S+) (?P<state>\\w+)",
      labels: { port: " Port ", gone: "x" }, hides: [{ pattern: "SN\\w+", label: "" }, { pattern: "", label: "x" }],
    });
    expect(body).toEqual({
      name: "Ports", dialect: "", command: "show interfaces",
      extract: { pattern: "(?P<port>\\S+) (?P<state>\\w+)", fields: [{ group: "port", label: "Port" }, { group: "state" }] },
      redact: [{ pattern: "SN\\w+" }],
    });
    expect(Object.keys(body)).not.toContain("tenant_id");
  });

  it("says what a view does", () => {
    expect(viewSummary(STORED as never)).toBe("Picks out 2 fields · Hides 1 pattern");
  });
});

describe("Output views row", () => {
  it("creates a view through the guided dialog from what the administrator wrote", async () => {
    serve();
    await openTab();
    expect(within(row()).getByText("No views yet. Output shows as collected.")).toBeTruthy();
    fireEvent.click(within(row()).getByRole("button", { name: "Add view" }));
    fireEvent.change(field("Name"), { target: { value: "Port states" } });
    fireEvent.change(field("Platform"), { target: { value: "arista-eos" } });
    fireEvent.change(field("Command"), { target: { value: "show interfaces" } });
    await next();
    fireEvent.change(field("Field pattern (optional)"), { target: { value: "^(?P<port>\\S+) is (?P<state>\\w+)" } });
    fireEvent.change(field("Call “port”"), { target: { value: "Port" } });
    expect(field("Call “state”")).toBeTruthy();
    await next();
    fireEvent.click(within(dialog()).getByRole("button", { name: "Add a hide pattern" }));
    fireEvent.change(field("Hide pattern 1"), { target: { value: "SN[0-9A-Z]{8}" } });
    await next();
    await act(async () => { fireEvent.click(within(dialog()).getByRole("button", { name: "Create view" })); });
    expect(outputViewCreate).toHaveBeenCalledWith({
      name: "Port states", dialect: "arista-eos", command: "show interfaces",
      extract: { pattern: "^(?P<port>\\S+) is (?P<state>\\w+)", fields: [{ group: "port", label: "Port" }, { group: "state" }] },
      redact: [{ pattern: "SN[0-9A-Z]{8}" }],
    });
    expect(await within(row()).findByText("View created.")).toBeTruthy();
  });

  it("will not leave the Hide step until the view does something", async () => {
    serve();
    await openTab();
    fireEvent.click(within(row()).getByRole("button", { name: "Add view" }));
    fireEvent.change(field("Name"), { target: { value: "x" } });
    await next();
    await next();
    expect(within(dialog()).getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("shows the server's table and hidden text, and each refused check by name", async () => {
    serve();
    await openTab();
    fireEvent.click(within(row()).getByRole("button", { name: "Add view" }));
    fireEvent.change(field("Name"), { target: { value: "x" } });
    fireEvent.change(field("Command"), { target: { value: "show interfaces" } });
    await next();
    fireEvent.change(field("Field pattern (optional)"), { target: { value: "(?P<port>\\S+) is (?P<state>\\w+)" } });
    await next();
    await next();
    fireEvent.change(field("Paste some output"), { target: { value: "Ethernet1 is up SN4KX99ZQ1" } });

    outputViewPreview.mockRejectedValueOnce(new Error(`400 Bad Request: ${JSON.stringify({
      error: "redact[0].pattern: can match an empty string",
      validation: { ok: false, problems: [
        { check: "complexity", field: "redact[0].pattern", reason: "can match an empty string" },
        { check: "scope", field: "command", reason: "a view can only shape the output of a read-only show command" },
      ] },
    })}`));
    await act(async () => { fireEvent.click(within(dialog()).getByRole("button", { name: "Try it" })); });
    const box = within(dialog()).getByTestId("ovw-problems");
    expect(box).toHaveTextContent("Needs fixing");
    expect(box).toHaveTextContent("Too complex — redact[0].pattern: can match an empty string");
    expect(box).toHaveTextContent("Not allowed — command");

    outputViewPreview.mockResolvedValueOnce({
      validation: { ok: true, problems: [] }, applies: true,
      result: { applied: [], text: "Ethernet1 is up [HIDDEN]", hidden: 1, columns: ["Port", "State"], rows: [["Ethernet1", "up"]] },
    });
    await act(async () => { fireEvent.click(within(dialog()).getByRole("button", { name: "Try it" })); });
    expect(outputViewPreview).toHaveBeenLastCalledWith(expect.objectContaining({ command: "show interfaces" }), "Ethernet1 is up SN4KX99ZQ1");
    expect(within(dialog()).getByTestId("ovw-preview-table")).toHaveTextContent("Ethernet1");
    expect(within(dialog()).getByTestId("ovw-preview-text").textContent).toBe("Ethernet1 is up [HIDDEN]");
    expect(within(dialog()).getByText("Applies · 1 hidden")).toBeTruthy();
  });

  it("edits a stored view in place and removes one", async () => {
    serve([STORED]);
    await openTab();
    const r = within(row()).getByTestId(`ovw-row-${STORED.id}`);
    expect(r).toHaveTextContent("Arista EOS");
    expect(r).toHaveTextContent("Picks out 2 fields · Hides 1 pattern");
    fireEvent.click(within(r).getByRole("button", { name: "Edit Port states" }));
    expect(field("Name").value).toBe("Port states");
    fireEvent.change(field("Name"), { target: { value: "Ports" } });
    await next();
    expect(field("Call “port”").value).toBe("Port");
    await next();
    await next();
    await act(async () => { fireEvent.click(within(dialog()).getByRole("button", { name: "Save view" })); });
    expect(outputViewUpdate.mock.calls[0][0]).toBe(STORED.id);
    expect(outputViewUpdate.mock.calls[0][1]).toMatchObject({ name: "Ports", dialect: "arista-eos" });

    await act(async () => { fireEvent.click(within(row()).getByRole("button", { name: "Remove Port states" })); });
    await waitFor(() => expect(outputViewDelete).toHaveBeenCalledWith(STORED.id));
  });

  it("renders hostile view text as text", async () => {
    serve([{ ...STORED, name: "<img src=x onerror=alert(1)>" }]);
    await openTab();
    expect(within(row()).getByText("<img src=x onerror=alert(1)>")).toBeTruthy();
    expect(row().querySelector("img")).toBeNull();
  });

  it("never shows a refused read as an empty list", async () => {
    outputViews.mockRejectedValue(new Error("403 Forbidden: forbidden"));
    await openTab();
    expect(within(row()).getByRole("alert")).toBeTruthy();
    expect(within(row()).queryByText(/No views yet/)).toBeNull();
  });
});
