// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// NamesSection.test.tsx — Knowledge → Names: what your team calls things.
// Moved here with the feature from IrisVocabulary.test.tsx ("1 · names your
// team uses", "2 · check a name"); the rules are unchanged:
//   · a name is never guessed — an ambiguous or unconfirmed match is offered as
//     a choice, and an explicit id is saved as typed (the server checks it);
//   · the preview (was "Check a name") says how Iris reads the name today and
//     how sure it is; an AI-model suggestion is disclosed and only fills the
//     form — saving stays the administrator's click;
//   · a refused read is not "No names yet" (D7); outside a workspace the row
//     says why instead of showing a form.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within, act } from "@testing-library/react";

const irisAliases = vi.fn();
const putIrisAlias = vi.fn();
const deleteIrisAlias = vi.fn();
const resolveIrisEntity = vi.fn();
const approveIrisAlias = vi.fn();
const declineIrisAlias = vi.fn();
vi.mock("../../../services/api", () => ({
  api: {
    approveIrisAlias: (...a: unknown[]) => approveIrisAlias(...a),
    declineIrisAlias: (...a: unknown[]) => declineIrisAlias(...a),
    irisAliases: (...a: unknown[]) => irisAliases(...a),
    putIrisAlias: (...a: unknown[]) => putIrisAlias(...a),
    deleteIrisAlias: (...a: unknown[]) => deleteIrisAlias(...a),
    resolveIrisEntity: (...a: unknown[]) => resolveIrisEntity(...a),
  },
}));

import { useState } from "react";
import { NamesRow } from "./NamesSection";

function Harness({ enabled = true }: { enabled?: boolean }) {
  const [adding, setAdding] = useState(false);
  return <ul><NamesRow enabled={enabled} note="These are per workspace. Open a workspace to see them." adding={adding} setAdding={setAdding} /></ul>;
}

const ref = (id: string, over = {}) => ({
  input_text: "hq fw", entity_id: id, entity_type: "device", confidence: 0.9, resolution_method: "inventory_name", ...over,
});

async function mount(enabled = true) {
  const u = render(<Harness enabled={enabled} />);
  await act(async () => { for (let i = 0; i < 4; i++) await Promise.resolve(); });
  return u;
}
async function openAdd() {
  fireEvent.click(screen.getByRole("button", { name: "Add name" }));
  return screen.getByTestId("add-name-modal");
}
const type = (root: HTMLElement, label: string, value: string) => fireEvent.change(within(root).getByLabelText(label), { target: { value } });

beforeEach(() => {
  vi.clearAllMocks();
  irisAliases.mockResolvedValue({ aliases: [{ entity_type: "device", entity_id: "device:fw-hq-01", alias: "HQ firewall" }], max: 2000 });
  resolveIrisEntity.mockResolvedValue({ refs: [], ambiguous: false });
});
afterEach(cleanup);

describe("Names — the list", () => {
  it("lists the workspace's names and how many remain", async () => {
    await mount();
    const list = screen.getByTestId("iris-alias-list");
    expect(list.textContent).toContain("HQ firewall");
    expect(list.textContent).toContain("device:fw-hq-01");
    expect(screen.getByText("1 of 2000")).toBeTruthy();
    expect(screen.getByRole("heading", { name: /Names/ }).textContent).toContain("what your team calls things");
  });

  it("removes a name", async () => {
    deleteIrisAlias.mockResolvedValue(undefined);
    await mount();
    fireEvent.click(screen.getByRole("button", { name: "Remove HQ firewall" }));
    await waitFor(() => expect(deleteIrisAlias).toHaveBeenCalledWith("device", "HQ firewall"));
  });

  it("D7: a refused read is not an empty list", async () => {
    irisAliases.mockRejectedValue(new Error("403 Forbidden"));
    await mount();
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.queryByText("No names yet.")).toBeNull();
  });

  it("outside a workspace it says why and offers no form", async () => {
    await mount(false);
    expect(screen.getByText("These are per workspace. Open a workspace to see them.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add name" })).toBeNull();
    expect(irisAliases).not.toHaveBeenCalled();
  });
});

describe("Names — Add name", () => {
  it("saves an explicit id without resolving it (the server checks visibility)", async () => {
    putIrisAlias.mockResolvedValue({});
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "core");
    type(m, "What it refers to", "device:core-1");
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(putIrisAlias).toHaveBeenCalledWith({ entity_type: "device", entity_id: "device:core-1", alias: "core" });
    expect(resolveIrisEntity).not.toHaveBeenCalledWith("device:core-1", ["device"]);
  });

  it("saves a single confident match, but offers an ambiguous one as a choice", async () => {
    putIrisAlias.mockResolvedValue({});
    resolveIrisEntity.mockResolvedValueOnce({ refs: [ref("device:fw-1"), ref("device:fw-2")], ambiguous: true });
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "edge");
    type(m, "What it refers to", "fw");
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(within(m).getByTestId("iris-alias-candidates").textContent).toContain("device:fw-2");
    expect(putIrisAlias).not.toHaveBeenCalled();
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "device:fw-2" })); });
    expect(putIrisAlias).toHaveBeenCalledWith({ entity_type: "device", entity_id: "device:fw-2", alias: "edge" });
  });

  it("a partial match that needs confirmation is never saved silently", async () => {
    resolveIrisEntity.mockResolvedValueOnce({ refs: [ref("device:fw-1", { needs_confirmation: true, resolution_method: "partial_name" })], ambiguous: false });
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "edge");
    type(m, "What it refers to", "f");
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(within(m).getByTestId("iris-alias-candidates")).toBeTruthy();
    expect(putIrisAlias).not.toHaveBeenCalled();
  });

  it("says plainly when nothing visible matches", async () => {
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "edge");
    type(m, "What it refers to", "nope");
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(within(m).getByRole("alert").textContent).toContain('No device called "nope" is visible to you');
  });
});

describe("Names — the preview (how Iris reads the name today)", () => {
  it("shows how the name resolves and how sure Iris is", async () => {
    resolveIrisEntity.mockResolvedValueOnce({ refs: [ref("device:fw-1", { resolution_method: "tenant_alias", confidence: 1 })], ambiguous: false });
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "hq fw");
    await act(async () => { fireEvent.blur(within(m).getByLabelText("Name your team uses")); });
    expect(within(m).getByTestId("iris-check").textContent).toContain("your team's name, 100% sure");
  });

  it("an unknown name is reported as unknown, and a topology set says all are used", async () => {
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "zzz");
    await act(async () => { fireEvent.blur(within(m).getByLabelText("Name your team uses")); });
    expect(within(m).getByTestId("iris-check-none").textContent).toBe("Iris does not recognize it yet.");
    resolveIrisEntity.mockResolvedValueOnce({
      refs: [ref("device:edge-1", { resolution_method: "topology_neighbor" }), ref("device:edge-2", { resolution_method: "topology_neighbor" })],
      ambiguous: false, set: true,
    });
    type(m, "Name your team uses", "routers next to core-1");
    await act(async () => { fireEvent.blur(within(m).getByLabelText("Name your team uses")); });
    const check = within(m).getByTestId("iris-check");
    expect(check.textContent).toContain("connected to the device you named");
    expect(check.textContent).toContain("Iris will use all of these.");
    expect(within(m).queryByText("Ask the AI model what it means")).toBeNull();
  });

  it("a model suggestion is disclosed, and only ever fills in the form — saving stays the administrator's click", async () => {
    resolveIrisEntity.mockResolvedValueOnce({ refs: [], ambiguous: false });
    resolveIrisEntity.mockResolvedValueOnce({
      refs: [ref("site:dfw-hq", {
        input_text: "dalas", entity_type: "site", confidence: 0.5, resolution_method: "model_suggestion",
        needs_confirmation: true, model_suggested_text: "Dallas",
      })],
      ambiguous: false,
      disclosure: "Suggested by the AI model, not found by Iris's own name lookup — confirm it before it is used.",
    });
    putIrisAlias.mockResolvedValue({});
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "dalas");
    await act(async () => { fireEvent.blur(within(m).getByLabelText("Name your team uses")); });
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Ask the AI model what it means" })); });
    expect(resolveIrisEntity).toHaveBeenLastCalledWith("dalas", [], true);
    const check = within(m).getByTestId("iris-check");
    expect(check.textContent).toContain("suggested by the AI model — confirm");
    expect(check.textContent).toContain('the model read it as "Dallas"');
    expect(check.textContent).toContain("Needs confirmation");
    expect(within(m).getByTestId("iris-model-disclosure").textContent).toContain("Suggested by the AI model");
    fireEvent.click(within(m).getByRole("button", { name: "Use site:dfw-hq for dalas" }));
    expect((within(m).getByLabelText("What it refers to") as HTMLInputElement).value).toBe("site:dfw-hq");
    expect((within(m).getByLabelText("Kind") as HTMLSelectElement).value).toBe("site");
    expect(putIrisAlias).not.toHaveBeenCalled();
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(putIrisAlias).toHaveBeenCalledWith({ entity_type: "site", entity_id: "site:dfw-hq", alias: "dalas" });
  });

  it("says when the AI model could not be asked, and offers no guess", async () => {
    resolveIrisEntity.mockResolvedValueOnce({ refs: [], ambiguous: false });
    resolveIrisEntity.mockResolvedValueOnce({ refs: [], ambiguous: false, suggestion_error: "model_unavailable" });
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "dalas");
    await act(async () => { fireEvent.blur(within(m).getByLabelText("Name your team uses")); });
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Ask the AI model what it means" })); });
    expect(within(m).getByText("The AI model could not be asked right now.")).toBeTruthy();
    expect(within(m).queryByRole("button", { name: "Ask the AI model what it means" })).toBeNull();
  });
});

// Owner O12: a typed name waits for a second administrator, like a learned name.
describe("Names — one approval rule", () => {
  const waiting = { entity_type: "device", entity_id: "device:core-1", alias: "core", created_by: "ua" };
  const listWith = (over: Record<string, unknown>) => ({
    aliases: [], max: 2000, pending: [waiting], max_pending: 200, you: "ub", can_approve: true, ...over,
  });

  it("an administrator who did not propose it can approve it, and Iris uses it at once", async () => {
    irisAliases.mockResolvedValueOnce(listWith({})).mockResolvedValue(listWith({ pending: [], aliases: [{ ...waiting, approved_by: "ub" }] }));
    approveIrisAlias.mockResolvedValue({ state: "active", alias: waiting });
    await mount();
    const row = screen.getByTestId("iris-alias-pending-row");
    expect(row.textContent).toContain("core");
    expect(row.textContent).toContain("ua");
    expect(screen.getByText("0 of 2000 · 1 waiting for approval")).toBeTruthy();
    await act(async () => { fireEvent.click(within(row).getByRole("button", { name: "Approve core" })); });
    expect(approveIrisAlias).toHaveBeenCalledWith("device", "core");
    expect(screen.getByRole("status").textContent).toContain('"core" is approved. Iris uses it now.');
    expect(screen.queryByTestId("iris-alias-pending")).toBeNull();
    expect(screen.getByTestId("iris-alias-list").textContent).toContain("core");
  });

  it("an administrator can decline it", async () => {
    irisAliases.mockResolvedValueOnce(listWith({})).mockResolvedValue(listWith({ pending: [] }));
    declineIrisAlias.mockResolvedValue(undefined);
    await mount();
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Decline core" })); });
    expect(declineIrisAlias).toHaveBeenCalledWith("device", "core");
    expect(approveIrisAlias).not.toHaveBeenCalled();
  });

  it("the proposer sees it waiting for a second administrator and can only withdraw it", async () => {
    irisAliases.mockResolvedValue(listWith({ you: "ua" }));
    declineIrisAlias.mockResolvedValue(undefined);
    await mount();
    const row = screen.getByTestId("iris-alias-pending-row");
    expect(row.textContent).toContain("Waiting for a second administrator");
    expect(row.textContent).toContain("You");
    expect(within(row).queryByRole("button", { name: "Approve core" })).toBeNull();
    await act(async () => { fireEvent.click(within(row).getByRole("button", { name: "Withdraw core" })); });
    expect(declineIrisAlias).toHaveBeenCalledWith("device", "core");
  });

  it("someone who cannot approve sees it waiting, with no buttons", async () => {
    irisAliases.mockResolvedValue(listWith({ can_approve: false }));
    await mount();
    const row = screen.getByTestId("iris-alias-pending-row");
    expect(row.textContent).toContain("Waiting for an administrator");
    expect(within(row).queryAllByRole("button")).toHaveLength(0);
  });

  it("a refused approval is said, and the name stays waiting", async () => {
    irisAliases.mockResolvedValue(listWith({}));
    approveIrisAlias.mockRejectedValue(new Error("403 a second administrator must approve: you proposed this name"));
    await mount();
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Approve core" })); });
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.getByTestId("iris-alias-pending-row")).toBeTruthy();
  });

  it("adding a name says it waits for a second administrator", async () => {
    putIrisAlias.mockResolvedValue({ state: "waiting_for_second_administrator", alias: waiting });
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "core");
    type(m, "What it refers to", "device:core-1");
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(screen.queryByTestId("add-name-modal")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("Saved. Iris uses the name once a second administrator approves it.");
  });

  it("adding a name that already means this says there is nothing to approve", async () => {
    putIrisAlias.mockResolvedValue({ state: "active", alias: waiting });
    await mount();
    const m = await openAdd();
    type(m, "Name your team uses", "core");
    type(m, "What it refers to", "device:core-1");
    await act(async () => { fireEvent.click(within(m).getByRole("button", { name: "Add" })); });
    expect(screen.getByRole("status").textContent).toContain("Nothing to approve");
  });
});
