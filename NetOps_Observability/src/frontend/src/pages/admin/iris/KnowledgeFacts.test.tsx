// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// KnowledgeFacts.test.tsx — Administration → Iris → Knowledge → Facts (N-F1),
// through the Knowledge tab that reads the lists. Ported from the old
// NetworkContext.test.tsx (the page became a row, a guided "Add fact" dialog and
// a fact dialog) and extended with the defects the redesign fixed:
//   · the author is never offered Approve; a reviewer approves exactly the
//     version and hash on screen; declining needs a note;
//   · D8 — Approve / Decline / Restore / Stop only with administration:admin;
//   · D5 — an approved fact can be edited (a new version, then review);
//   · D7 — a refused read is never shown as "No facts yet";
//   · the byte counter and the inline rules block a bad fact before it is sent;
//   · fact text renders as text; "What Iris reads" is exactly the server's block.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within, act } from "@testing-library/react";

const orgContext = vi.fn();
const orgContextPreview = vi.fn();
const orgContextCreate = vi.fn();
const orgContextDraft = vi.fn();
const orgContextDiscard = vi.fn();
const orgContextAct = vi.fn();
const runbooks = vi.fn();
const permissions = vi.fn();

vi.mock("../../../services/api", () => ({
  api: {
    orgContext: (...a: unknown[]) => orgContext(...a),
    orgContextPreview: (...a: unknown[]) => orgContextPreview(...a),
    orgContextCreate: (...a: unknown[]) => orgContextCreate(...a),
    orgContextDraft: (...a: unknown[]) => orgContextDraft(...a),
    orgContextDiscard: (...a: unknown[]) => orgContextDiscard(...a),
    orgContextAct: (...a: unknown[]) => orgContextAct(...a),
    runbooks: (...a: unknown[]) => runbooks(...a),
    permissions: (...a: unknown[]) => permissions(...a),
    sites: () => Promise.resolve({ sites: [{ slug: "dfw-hq", name: "Dallas HQ" }] }),
    sourceAuthority: () => Promise.resolve({ order: [], default: [], customized: false, editable: false }),
    irisAliases: () => Promise.resolve({ aliases: [], max: 200 }),
  },
}));

import KnowledgeTab from "./KnowledgeTab";

const KINDS = [
  { kind: "topology_note", label: "Network layout note" },
  { kind: "terminology", label: "Our terminology" },
];

function fact(id: string, author: string, state: string, body: string, extra: Record<string, unknown> = {}) {
  return {
    id, scope: "tenant", kind: "topology_note", key: `key-${id}`, created_by: author,
    created_at: "2026-10-12T09:00:00Z", updated_at: "2026-10-12T09:00:00Z",
    versions: [{ version: 1, body, body_sha256: `sha-${id}`, state, author, created_at: "2026-10-12T09:00:00Z", ...extra }],
  };
}

function serve(facts: unknown[], you = "alice", block = "", admin = 3) {
  orgContext.mockResolvedValue({ facts, kinds: KINDS, you, limits: { body_bytes: 2000, key_bytes: 80, facts: 50 } });
  orgContextPreview.mockResolvedValue({ block, facts: block ? 1 : 0, omitted: 0 });
  runbooks.mockResolvedValue({ runbooks: [], you, limits: { runbooks: 30, versions: 50, cases: 40, links: 20 } });
  permissions.mockResolvedValue({ role: "admin", permissions: { administration: admin } });
}

async function mount(workspaceTools = false) {
  const u = render(<KnowledgeTab workspaceTools={workspaceTools} workspaceNote="Open a workspace to see them." />);
  await act(async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); });
  return u;
}

const factsRow = () => screen.getByTestId("iris-row-facts");
const dialog = () => screen.getByRole("dialog");
const openFact = async (key: string) => {
  fireEvent.click(await within(factsRow()).findByText(key));
  return dialog();
};

beforeEach(() => {
  vi.clearAllMocks();
  orgContextAct.mockResolvedValue({});
  orgContextCreate.mockResolvedValue({ id: "new-1" });
  orgContextDraft.mockResolvedValue({});
});
afterEach(cleanup);

describe("Knowledge → Facts — two people", () => {
  it("never offers the author an Approve button on their own text", async () => {
    serve([fact("f1", "alice", "pending", "core-02 is the DR site")]);
    await mount();
    expect(screen.queryByTestId("iris-needs-you")).toBeNull(); // nothing waits for alice
    const d = await openFact("key-f1");
    expect(within(d).getByText("Waiting for another administrator to review it.")).toBeTruthy();
    expect(within(d).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("the Needs-you strip opens the review, which approves exactly the version and text on screen", async () => {
    serve([fact("f1", "alice", "pending", "core-02 is the DR site")], "bob");
    await mount();
    const strip = screen.getByTestId("iris-needs-you");
    expect(strip.textContent).toContain("Fact · key-f1");
    fireEvent.click(within(strip).getByRole("button", { name: "Review" }));
    const d = dialog();
    expect(within(d).getByText("Proposed")).toBeTruthy();
    expect(within(d).getByText("Nothing (new).")).toBeTruthy();
    fireEvent.click(within(d).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(orgContextAct).toHaveBeenCalledWith("f1", "approve", { version: 1, body_sha256: "sha-f1", reason: "" }));
  });

  it("declining needs a note", async () => {
    serve([fact("f1", "alice", "pending", "x")], "bob");
    await mount();
    const d = await openFact("key-f1");
    const decline = within(d).getByRole("button", { name: "Decline" }) as HTMLButtonElement;
    expect(decline.disabled).toBe(true);
    fireEvent.change(within(d).getByLabelText("Note"), { target: { value: "too vague" } });
    expect(decline.disabled).toBe(false);
    fireEvent.click(decline);
    await waitFor(() => expect(orgContextAct).toHaveBeenCalledWith("f1", "reject", { version: 1, reason: "too vague" }));
  });

  it("D8: a write-level administrator is not offered Approve, Restore or Stop (the server needs administration:admin)", async () => {
    const f = fact("f1", "alice", "pending", "proposed", {});
    f.versions.unshift({ version: 0, body: "old", body_sha256: "s0", state: "active", author: "carol", approver: "dave", created_at: "2026-10-12T09:00:00Z" } as never);
    serve([f], "bob", "", 2);
    await mount();
    expect(screen.queryByTestId("iris-needs-you")).toBeNull();
    const d = await openFact("key-f1");
    expect(within(d).queryByRole("button", { name: "Approve" })).toBeNull();
    expect(within(d).queryByRole("button", { name: "Stop using this fact" })).toBeNull();
    expect(within(d).queryByLabelText("Reason")).toBeNull();
  });
});

describe("Knowledge → Facts — Add fact (guided)", () => {
  async function toText(kindName = "Network layout note") {
    fireEvent.click(within(factsRow()).getByRole("button", { name: "Add fact" }));
    const d = dialog();
    fireEvent.click(within(d).getByRole("radio", { name: new RegExp(kindName) }));
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    return d;
  }

  it("creates a site-scoped fact and sends it for review", async () => {
    serve([]);
    await mount();
    const d = await toText();
    fireEvent.click(within(d).getByRole("radio", { name: "One site" }));
    fireEvent.change(within(d).getByRole("combobox", { name: "Site" }), { target: { value: "dfw-hq" } });
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    fireEvent.change(within(d).getByRole("textbox", { name: "Short name" }), { target: { value: "window" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "The fact" }), { target: { value: "Sundays 02:00 UTC" } });
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Send for review" })); });
    expect(orgContextCreate).toHaveBeenCalledWith({ scope: "site:dfw-hq", kind: "topology_note", key: "window", body: "Sundays 02:00 UTC" });
    expect(orgContextAct).toHaveBeenCalledWith("new-1", "submit");
  });

  it("can save a draft instead of sending it", async () => {
    serve([]);
    await mount();
    const d = await toText();
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    fireEvent.change(within(d).getByRole("textbox", { name: "Short name" }), { target: { value: "DR site" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "The fact" }), { target: { value: "core-02 is the DR site" } });
    fireEvent.click(within(d).getByRole("checkbox", { name: "Send it for review now" }));
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save draft" })); });
    expect(orgContextCreate).toHaveBeenCalledWith({ scope: "tenant", kind: "topology_note", key: "DR site", body: "core-02 is the DR site" });
    expect(orgContextAct).not.toHaveBeenCalled();
  });

  it("a site id the server would refuse blocks Next", async () => {
    serve([]);
    await mount();
    const d = await toText();
    fireEvent.click(within(d).getByRole("radio", { name: "One site" }));
    fireEvent.change(within(d).getByRole("combobox", { name: "Site" }), { target: { value: "Dallas HQ!" } });
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);
    expect(within(d).getByText(/Use the site's id/)).toBeTruthy();
  });

  it("counts bytes, not characters, and blocks a fact over the limit", async () => {
    serve([]);
    await mount();
    const d = await toText();
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    fireEvent.change(within(d).getByRole("textbox", { name: "Short name" }), { target: { value: "k" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "The fact" }), { target: { value: "é".repeat(1000) } });
    expect(within(d).getByText("2000 / 2000 bytes")).toBeTruthy();
    const send = within(d).getByRole("button", { name: "Send for review" }) as HTMLButtonElement;
    expect(send.disabled).toBe(false);
    fireEvent.change(within(d).getByRole("textbox", { name: "The fact" }), { target: { value: "é".repeat(1000) + "a" } });
    expect(send.disabled).toBe(true);
  });

  it("says why a fact would be refused while it is typed (a link)", async () => {
    serve([]);
    await mount();
    const d = await toText();
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    fireEvent.change(within(d).getByRole("textbox", { name: "Short name" }), { target: { value: "portal" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "The fact" }), { target: { value: "see https://portal.example" } });
    expect(within(d).getByRole("alert").textContent).toBe("links are not allowed; describe the place instead");
    expect((within(d).getByRole("button", { name: "Send for review" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("steers one thing's other name to Names", async () => {
    serve([]);
    await mount(true);
    fireEvent.click(within(factsRow()).getByRole("button", { name: "Add fact" }));
    fireEvent.click(within(dialog()).getByRole("radio", { name: /Our terminology/ }));
    expect(screen.getByTestId("fact-or-name").textContent).toContain("That is a Name.");
    fireEvent.click(within(dialog()).getByRole("button", { name: "Add a name instead" }));
    expect(await screen.findByTestId("add-name-modal")).toBeTruthy();
  });
});

describe("Knowledge → Facts — one fact", () => {
  it("D5: an approved fact can be edited; the edit is a new version sent for review", async () => {
    serve([fact("f1", "alice", "active", "core-02 is the DR site", { approver: "bob" })]);
    await mount();
    const d = await openFact("key-f1");
    expect(within(d).getByTestId("fact-current").textContent).toBe("core-02 is the DR site");
    fireEvent.click(within(d).getByRole("button", { name: "Edit" }));
    fireEvent.change(within(d).getByLabelText("Edit key-f1"), { target: { value: "core-02 and core-03 are the DR site" } });
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Send for review" })); });
    expect(orgContextDraft).toHaveBeenCalledWith("f1", "core-02 and core-03 are the DR site");
    expect(orgContextAct).toHaveBeenCalledWith("f1", "submit");
  });

  it("the author's draft can be saved, sent and discarded", async () => {
    serve([fact("f1", "alice", "draft", "draft text")]);
    await mount();
    expect(screen.getByTestId("iris-needs-you").textContent).toContain("Your draft · key-f1");
    const d = await openFact("key-f1");
    fireEvent.change(within(d).getByLabelText("Edit key-f1"), { target: { value: "better text" } });
    expect((within(d).getByRole("button", { name: "Send for review" }) as HTMLButtonElement).disabled).toBe(true); // save first
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save changes" })); });
    expect(orgContextDraft).toHaveBeenCalledWith("f1", "better text");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Discard draft" })); });
    expect(orgContextDiscard).toHaveBeenCalledWith("f1");
  });

  it("restore and stop need a reason and call the right verb", async () => {
    const f = fact("f1", "alice", "superseded", "old text", { approver: "bob" });
    f.versions.push({ version: 2, body: "new text", body_sha256: "s2", state: "active", author: "carol", created_at: "2026-10-12T09:00:00Z", approver: "alice" } as never);
    serve([f], "alice");
    await mount();
    const d = await openFact("key-f1");
    const restore = within(d).getByRole("button", { name: "Restore" }) as HTMLButtonElement;
    expect(restore.disabled).toBe(true);
    fireEvent.change(within(d).getByLabelText("Reason"), { target: { value: "v2 wrong" } });
    await act(async () => { fireEvent.click(restore); });
    expect(orgContextAct).toHaveBeenCalledWith("f1", "rollback", { to_version: 1, reason: "v2 wrong" });
    fireEvent.change(within(d).getByLabelText("Reason"), { target: { value: "not true now" } });
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Stop using this fact" })); });
    expect(orgContextAct).toHaveBeenCalledWith("f1", "retire", { reason: "not true now" });
  });

  it("a refused action is shown in the dialog, where the administrator is looking", async () => {
    serve([fact("f1", "alice", "pending", "x")], "bob");
    orgContextAct.mockRejectedValue(new Error('409 Conflict: {"error":"the text changed since you reviewed it — review it again"}'));
    await mount();
    const d = await openFact("key-f1");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Approve" })); });
    expect(within(d).getByRole("alert").textContent).toMatch(/text changed since you reviewed it/i);
  });

  it("renders fact text as text, never as markup", async () => {
    serve([fact("f1", "alice", "pending", '<img src=x onerror="window.__nctx=1">')], "bob");
    const { container } = await mount();
    await openFact("key-f1");
    expect(screen.getAllByText('<img src=x onerror="window.__nctx=1">').length).toBeGreaterThan(0);
    expect(container.ownerDocument.querySelector("img")).toBeNull();
  });
});

describe("Knowledge → Facts — what the page says", () => {
  it("shows exactly what Iris reads under Details", async () => {
    serve([fact("f1", "alice", "active", "core-02 is DR", { approver: "bob" })], "alice", "CUSTOMER-DECLARED CONTEXT …\n- Network layout note (whole network) — dr: core-02 is DR");
    await mount();
    expect(screen.getByTestId("nctx-preview").textContent).toContain("core-02 is DR");
    expect(within(factsRow()).getByText("1 in use of 50")).toBeTruthy();
  });

  it("D7: a refused read says so and offers to try again — never \"No facts yet\"", async () => {
    serve([]);
    orgContext.mockRejectedValue(new Error("503 Service Unavailable: network context needs the Postgres platform store"));
    await mount();
    expect(within(factsRow()).getByRole("alert")).toBeTruthy();
    expect(within(factsRow()).queryByText("No facts yet.")).toBeNull();
    expect(within(factsRow()).queryByRole("button", { name: "Add fact" })).toBeNull();
    orgContext.mockResolvedValue({ facts: [], kinds: KINDS, you: "alice", limits: { body_bytes: 2000, key_bytes: 80, facts: 50 } });
    await act(async () => { fireEvent.click(within(factsRow()).getByRole("button", { name: "Try again" })); });
    expect(within(factsRow()).getByText("No facts yet.")).toBeTruthy();
  });
});
