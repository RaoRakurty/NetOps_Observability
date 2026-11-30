// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// OutputViews.test.tsx — Administration → Iris → Knowledge, Output views
// (Iris AI design §5.3).
//
// What has to hold: the page sends exactly what the operator wrote and never a
// tenant; the fields offered for naming are the pattern's own named groups;
// "Try it" shows the server's table and hidden text, and the server's refusal
// with each check named; an edit PUTs to the view's own id; delete calls the
// server; text renders as text.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, act } from "@testing-library/react";

const outputViews = vi.fn();
const outputViewCreate = vi.fn();
const outputViewUpdate = vi.fn();
const outputViewDelete = vi.fn();
const outputViewPreview = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    outputViews: (...a: unknown[]) => outputViews(...a),
    outputViewCreate: (...a: unknown[]) => outputViewCreate(...a),
    outputViewUpdate: (...a: unknown[]) => outputViewUpdate(...a),
    outputViewDelete: (...a: unknown[]) => outputViewDelete(...a),
    outputViewPreview: (...a: unknown[]) => outputViewPreview(...a),
  },
}));

import OutputViews, { patternFields, writeOf } from "./OutputViews";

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

const field = (name: string) => screen.getByLabelText(name) as HTMLInputElement;

beforeEach(() => {
  vi.clearAllMocks();
  outputViewCreate.mockResolvedValue({ view: STORED, validation: { ok: true, problems: [] } });
  outputViewUpdate.mockResolvedValue({ view: STORED, validation: { ok: true, problems: [] } });
  outputViewDelete.mockResolvedValue({ deleted: STORED.id });
});
afterEach(cleanup);

describe("patternFields / writeOf", () => {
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
});

describe("OutputViews", () => {
  it("creates a view from what the operator wrote", async () => {
    serve();
    render(<OutputViews />);
    await screen.findByText("No views yet. Output shows exactly as collected.");
    fireEvent.change(field("Name"), { target: { value: "Port states" } });
    fireEvent.change(screen.getByLabelText("Platform"), { target: { value: "arista-eos" } });
    fireEvent.change(field("Command (leave empty to hide text in every command)"), { target: { value: "show interfaces" } });
    fireEvent.change(field("Field pattern"), { target: { value: "^(?P<port>\\S+) is (?P<state>\\w+)" } });
    // The pattern's own fields are offered for naming.
    fireEvent.change(field("Call “port”"), { target: { value: "Port" } });
    expect(screen.getByLabelText("Call “state”")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Add a hide pattern" }));
    fireEvent.change(field("Hide pattern 1"), { target: { value: "SN[0-9A-Z]{8}" } });
    fireEvent.click(screen.getByRole("button", { name: "Create view" }));
    await waitFor(() => expect(outputViewCreate).toHaveBeenCalled());
    expect(outputViewCreate).toHaveBeenCalledWith({
      name: "Port states", dialect: "arista-eos", command: "show interfaces",
      extract: { pattern: "^(?P<port>\\S+) is (?P<state>\\w+)", fields: [{ group: "port", label: "Port" }, { group: "state" }] },
      redact: [{ pattern: "SN[0-9A-Z]{8}" }],
    });
    expect(await screen.findByText("View created.")).toBeTruthy();
  });

  it("shows the server's table and hidden text when trying a view", async () => {
    serve();
    outputViewPreview.mockResolvedValue({
      validation: { ok: true, problems: [] }, applies: true,
      result: {
        applied: [{ id: "preview", name: "x", version: 0, fields: true, hides: true }],
        text: "Ethernet1 is up [HIDDEN]", hidden: 1, columns: ["Port", "State"], rows: [["Ethernet1", "up"]],
      },
    });
    render(<OutputViews />);
    await screen.findByText(/No views yet/);
    fireEvent.change(field("Name"), { target: { value: "x" } });
    fireEvent.change(field("Command (leave empty to hide text in every command)"), { target: { value: "show interfaces" } });
    fireEvent.change(field("Field pattern"), { target: { value: "(?P<port>\\S+) is (?P<state>\\w+)" } });
    fireEvent.change(screen.getByLabelText("Paste some output"), { target: { value: "Ethernet1 is up SN4KX99ZQ1" } });
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Try it" })); });
    expect(outputViewPreview).toHaveBeenCalledWith(expect.objectContaining({ command: "show interfaces" }), "Ethernet1 is up SN4KX99ZQ1");
    expect(screen.getByTestId("ovw-preview-table")).toHaveTextContent("Ethernet1");
    expect(screen.getByTestId("ovw-preview-text").textContent).toBe("Ethernet1 is up [HIDDEN]");
    expect(screen.getByText("Applies · 1 hidden")).toBeTruthy();
  });

  it("names each refused check in plain words", async () => {
    serve();
    outputViewPreview.mockRejectedValue(new Error(`400 Bad Request: ${JSON.stringify({
      error: "redact[0].pattern: can match an empty string",
      validation: { ok: false, problems: [
        { check: "complexity", field: "redact[0].pattern", reason: "can match an empty string" },
        { check: "scope", field: "command", reason: "a view can only shape the output of a read-only show command" },
      ] },
    })}`));
    render(<OutputViews />);
    await screen.findByText(/No views yet/);
    fireEvent.change(field("Name"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Add a hide pattern" }));
    fireEvent.change(field("Hide pattern 1"), { target: { value: "a*" } });
    fireEvent.change(screen.getByLabelText("Paste some output"), { target: { value: "aaa" } });
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Try it" })); });
    const box = screen.getByTestId("ovw-problems");
    expect(box).toHaveTextContent("Needs fixing");
    expect(box).toHaveTextContent("Too complex — redact[0].pattern: can match an empty string");
    expect(box).toHaveTextContent("Not allowed — command");
  });

  it("edits a stored view in place and deletes one", async () => {
    serve([STORED]);
    render(<OutputViews />);
    const row = await screen.findByTestId(`ovw-row-${STORED.id}`);
    expect(row).toHaveTextContent("Arista EOS");
    expect(row).toHaveTextContent("Picks out 2 fields · Hides 1 pattern");
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(field("Name").value).toBe("Port states");
    expect(field("Call “port”").value).toBe("Port");
    fireEvent.change(field("Name"), { target: { value: "Ports" } });
    fireEvent.click(screen.getByRole("button", { name: "Save view" }));
    await waitFor(() => expect(outputViewUpdate).toHaveBeenCalled());
    expect(outputViewUpdate.mock.calls[0][0]).toBe(STORED.id);
    expect(outputViewUpdate.mock.calls[0][1]).toMatchObject({ name: "Ports", dialect: "arista-eos" });

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(outputViewDelete).toHaveBeenCalledWith(STORED.id));
  });

  it("renders hostile view text as text", async () => {
    serve([{ ...STORED, name: "<img src=x onerror=alert(1)>" }]);
    const { container } = render(<OutputViews />);
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(container.querySelector("img")).toBeNull();
  });

  it("says when the views cannot be loaded", async () => {
    outputViews.mockRejectedValue(new Error("403 Forbidden: forbidden"));
    render(<OutputViews />);
    expect(await screen.findByRole("alert")).toBeTruthy();
  });
});
