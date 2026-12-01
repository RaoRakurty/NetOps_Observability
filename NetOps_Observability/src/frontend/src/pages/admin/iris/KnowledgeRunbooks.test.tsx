// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// KnowledgeRunbooks.test.tsx — Administration → Iris → Knowledge → Runbooks
// (N-F2), through the Knowledge tab. Ported from the old TenantRunbooks.test.tsx
// (the page became a row, a guided "Add runbook" dialog and a runbook dialog)
// and extended with the defects the redesign fixed:
//   · D6 — the wizard opens with the server's starter method AND cases, filled
//     with the chosen name and "when to use"; the cases run against a saved
//     draft and each case shows its own result;
//   · D5 — an approved runbook can be edited (a new draft version);
//   · D7 — a refused read is never "No runbooks yet";
//   · D8 — Approve only with administration:admin;
//   · the author is never offered Approve; approval carries version + hash;
//     failing cases are shown in plain words and nothing changes; text is text.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within, act } from "@testing-library/react";

const runbooks = vi.fn();
const runbookCreate = vi.fn();
const runbookDraft = vi.fn();
const runbookDiscard = vi.fn();
const runbookCheck = vi.fn();
const runbookRecheck = vi.fn();
const runbookAct = vi.fn();
const runbookLinks = vi.fn();
const runbookLink = vi.fn();
const runbookTemplates = vi.fn();
const runbookAdopt = vi.fn();
const permissions = vi.fn();

vi.mock("../../../services/api", () => ({
  api: {
    runbooks: (...a: unknown[]) => runbooks(...a),
    runbookCreate: (...a: unknown[]) => runbookCreate(...a),
    runbookDraft: (...a: unknown[]) => runbookDraft(...a),
    runbookDiscard: (...a: unknown[]) => runbookDiscard(...a),
    runbookCheck: (...a: unknown[]) => runbookCheck(...a),
    runbookRecheck: (...a: unknown[]) => runbookRecheck(...a),
    runbookAct: (...a: unknown[]) => runbookAct(...a),
    runbookLinks: (...a: unknown[]) => runbookLinks(...a),
    runbookLink: (...a: unknown[]) => runbookLink(...a),
    runbookTemplates: (...a: unknown[]) => runbookTemplates(...a),
    runbookAdopt: (...a: unknown[]) => runbookAdopt(...a),
    permissions: (...a: unknown[]) => permissions(...a),
    orgContext: () => Promise.resolve({ facts: [], kinds: [], you: "alice", limits: { body_bytes: 2000, key_bytes: 80, facts: 50 } }),
    orgContextPreview: () => Promise.resolve({ block: "", facts: 0, omitted: 0 }),
    sourceAuthority: () => Promise.resolve({ order: [], default: [], customized: false, editable: false }),
  },
}));

import KnowledgeTab from "./KnowledgeTab";

// The starter shape the server sends (internal/tenantrunbook/starter.go).
const STARTER = {
  investigative: {
    name: "my-wan-check",
    skill_md: "---\nname: my-wan-check\nlayer: path_seam\nwhen_to_use: our carrier brownout\n---\nRead the carrier portal.\n",
    cases_yaml: "case: logs that name the carrier\nexpect_chain:\n  - my-wan-check entry\n---\ncase: with the log search unavailable\nexpect_chain:\n  - my-wan-check entry\n",
  },
  mop: { name: "my-change-procedure", skill_md: "---\nname: my-change-procedure\nkind: mop\n---\nA procedure.\n", cases_yaml: "" },
};

function rb(id: string, author: string, state: string, extra: Record<string, unknown> = {}, rbExtra: Record<string, unknown> = {}) {
  return {
    id, name: `rb-${id}`, kind: "investigative", when_to_use: "acme carrier fault", created_by: author,
    created_at: "2026-11-13T09:00:00Z", updated_at: "2026-11-13T09:00:00Z", runs_in_iris: false, needs_recheck: false,
    versions: [{
      version: 1, skill_md: `---\nname: rb-${id}\n---\nbody of ${id}`, cases_yaml: "case: one", body_sha256: `sha-${id}`,
      state, author, harness_passed: state !== "draft", created_at: "2026-11-13T09:00:00Z", ...extra,
    }],
    ...rbExtra,
  };
}

function serve(list: unknown[], you = "alice", admin = 3) {
  runbooks.mockResolvedValue({ runbooks: list, you, limits: { runbooks: 30, versions: 50, cases: 40, links: 20 }, starter: STARTER });
  permissions.mockResolvedValue({ role: "admin", permissions: { administration: admin } });
}

async function mount() {
  const u = render(<KnowledgeTab workspaceTools={false} workspaceNote="Open a workspace to see them." />);
  await act(async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); });
  return u;
}
const row = () => screen.getByTestId("iris-row-runbooks");
const dialog = () => screen.getByRole("dialog");
const openRb = async (name: string) => {
  fireEvent.click(await within(row()).findByText(name));
  return dialog();
};

beforeEach(() => {
  vi.clearAllMocks();
  runbookAct.mockResolvedValue({});
  runbookCreate.mockResolvedValue({ id: "new-1" });
  runbookDraft.mockResolvedValue({ id: "new-1" });
  runbookLinks.mockResolvedValue({ links: [] });
  runbookTemplates.mockResolvedValue({ templates: [] });
  runbookAdopt.mockResolvedValue({ id: "adopted-1" });
});
afterEach(cleanup);

describe("Knowledge → Runbooks — two people", () => {
  it("never offers the author an approval of their own runbook", async () => {
    serve([rb("a", "alice", "pending")]);
    await mount();
    const d = await openRb("rb-a");
    expect(within(d).getByText(/Waiting for another administrator/)).toBeTruthy();
    expect(within(d).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("approves exactly the version and hash on screen, from the Needs-you strip", async () => {
    serve([rb("b", "bob", "pending")]);
    await mount();
    fireEvent.click(within(screen.getByTestId("iris-needs-you")).getByRole("button", { name: "Review" }));
    const d = dialog();
    expect(within(d).getByText("Cases passed")).toBeTruthy();
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Approve" })); });
    expect(runbookAct).toHaveBeenCalledWith("b", "approve", { version: 1, body_sha256: "sha-b", reason: "" });
  });

  it("D8: without administration:admin there is no Approve", async () => {
    serve([rb("b", "bob", "pending")], "alice", 2);
    await mount();
    expect(screen.queryByTestId("iris-needs-you")).toBeNull();
    const d = await openRb("rb-b");
    expect(within(d).queryByRole("button", { name: "Approve" })).toBeNull();
    expect(within(d).getByText("Approving needs administrator rights.")).toBeTruthy();
  });

  it("shows failing cases in plain language and changes nothing", async () => {
    serve([rb("c", "alice", "draft")]);
    runbookAct.mockRejectedValue(
      new Error('422 Unprocessable Entity: {"error":"the runbook\'s cases did not pass","problems":[{"case":"logs naming the carrier","message":"the verdict did not hold"}]}'),
    );
    await mount();
    const d = await openRb("rb-c");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Send for review" })); });
    const list = within(d).getByTestId("rbk-problems");
    expect(list.textContent).toContain("logs naming the carrier");
    expect(list.textContent).toContain("the verdict did not hold");
    expect(within(d).getByRole("alert").textContent).toMatch(/nothing was changed/i);
  });

  it("renders runbook text as text, never markup", async () => {
    serve([rb("d", "bob", "pending", { skill_md: "<img src=x onerror=alert(1)>" })]);
    await mount();
    await openRb("rb-d");
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("Knowledge → Runbooks — the table and one runbook", () => {
  it("says which runbooks run in Iris and offers a re-check only for one the platform outgrew", async () => {
    serve([
      rb("e", "alice", "active", { approver: "bob" }, { runs_in_iris: true }),
      rb("f", "alice", "active", { approver: "bob" }, { needs_recheck: true }),
    ]);
    runbookRecheck.mockResolvedValue({ version: 1, passed: true, already_current: false, cases: 2, problems: [] });
    await mount();
    const table = within(row()).getByTestId("rbk-status");
    expect(table.textContent).toContain("Runs in Iris");
    expect(table.textContent).toContain("Needs re-check");
    expect(within(row()).getByText(/1 running in Iris · 1 need a re-check/)).toBeTruthy();
    let d = await openRb("rb-e");
    expect(within(d).queryByRole("button", { name: "Re-run its cases" })).toBeNull();
    fireEvent.click(within(d).getByRole("button", { name: "Close" }));
    d = await openRb("rb-f");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Re-run its cases" })); });
    expect(runbookRecheck).toHaveBeenCalledWith("f");
  });

  it("D5: an approved runbook can be edited as a new draft version", async () => {
    serve([rb("g", "alice", "active", { approver: "bob" }, { runs_in_iris: true })]);
    await mount();
    const d = await openRb("rb-g");
    fireEvent.click(within(d).getByRole("button", { name: "Edit" }));
    fireEvent.change(within(d).getByLabelText("rb-g method text"), { target: { value: "---\nname: rb-g\n---\nnew body" } });
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save as draft" })); });
    expect(runbookDraft).toHaveBeenCalledWith("g", { skill_md: "---\nname: rb-g\n---\nnew body", cases_yaml: "case: one" });
  });

  it("D7: a refused read says so — never \"No runbooks yet\"", async () => {
    serve([]);
    runbooks.mockRejectedValue(new Error("503 Service Unavailable: runbooks need the Postgres platform store"));
    await mount();
    expect(within(row()).getByRole("alert")).toBeTruthy();
    expect(within(row()).queryByText("No runbooks yet.")).toBeNull();
    expect(within(row()).getByRole("button", { name: "Try again" })).toBeTruthy();
  });
});

describe("Knowledge → Runbooks — Add runbook (guided)", () => {
  async function start(kind: RegExp) {
    fireEvent.click(within(row()).getByRole("button", { name: "Add runbook" }));
    const d = dialog();
    fireEvent.click(within(d).getByRole("radio", { name: kind }));
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    return d;
  }

  it("D6: opens with the starter method and cases, filled in, and runs the cases against a saved draft", async () => {
    serve([]);
    runbookCheck.mockResolvedValue({ passed: true, cases: 2, fingerprint: "f" });
    await mount();
    const d = await start(/Iris runs it/);
    fireEvent.change(within(d).getByRole("textbox", { name: "Name" }), { target: { value: "acme-wan-check" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "When to use" }), { target: { value: "acme carrier brownout" } });
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    const md = (within(d).getByRole("textbox", { name: "Method text" }) as HTMLTextAreaElement).value;
    expect(md).toContain("name: acme-wan-check\n");
    expect(md).toContain("when_to_use: acme carrier brownout\n");
    expect(md).not.toContain("my-wan-check");
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    const cases = (within(d).getByRole("textbox", { name: "Test cases" }) as HTMLTextAreaElement).value;
    expect(cases).toContain("acme-wan-check entry");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Run cases" })); });
    expect(runbookCreate).toHaveBeenCalledWith({ name: "acme-wan-check", kind: "investigative", skill_md: md, cases_yaml: cases });
    expect(runbookCheck).toHaveBeenCalledWith("new-1");
    const results = within(d).getByTestId("rbk-problems");
    expect(results.querySelectorAll("li")).toHaveLength(2);
    expect(results.textContent).toContain("logs that name the carrier");
    expect(results.textContent).not.toContain("Failed");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Send for review" })); });
    expect(runbookCreate).toHaveBeenCalledTimes(1); // the saved draft is not created again
    expect(runbookAct).toHaveBeenCalledWith("new-1", "submit");
  });

  it("each failing case shows its own result", async () => {
    serve([]);
    runbookCheck.mockRejectedValue(new Error('422 Unprocessable Entity: {"problems":[{"case":"with the log search unavailable","message":"no note was given"}]}'));
    await mount();
    const d = await start(/Iris runs it/);
    fireEvent.change(within(d).getByRole("textbox", { name: "Name" }), { target: { value: "acme-wan-check" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "When to use" }), { target: { value: "acme" } });
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Run cases" })); });
    const items = within(d).getByTestId("rbk-problems").querySelectorAll("li");
    expect(items[0].textContent).toContain("Passed");
    expect(items[1].textContent).toContain("Failed");
    expect(items[1].textContent).toContain("no note was given");
  });

  it("refuses a name the server would refuse before sending anything", async () => {
    serve([]);
    await mount();
    const d = await start(/Iris runs it/);
    fireEvent.change(within(d).getByRole("textbox", { name: "Name" }), { target: { value: "Bad Name" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "When to use" }), { target: { value: "x" } });
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);
    expect(runbookCreate).not.toHaveBeenCalled();
  });

  it("a procedure for a person needs no cases", async () => {
    serve([]);
    await mount();
    const d = await start(/A person follows it/);
    fireEvent.change(within(d).getByRole("textbox", { name: "Name" }), { target: { value: "core-upgrade" } });
    fireEvent.change(within(d).getByRole("textbox", { name: "When to use" }), { target: { value: "core router upgrade" } });
    fireEvent.click(within(d).getByRole("button", { name: "Next" }));
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Send for review" })); });
    expect(runbookCreate).toHaveBeenCalledWith(expect.objectContaining({ name: "core-upgrade", kind: "mop", cases_yaml: "" }));
    expect(runbookAct).toHaveBeenCalledWith("new-1", "submit");
  });

  it("adopts a vendor procedure as a draft and shows its steps and source as text", async () => {
    serve([]);
    runbookTemplates.mockResolvedValue({
      templates: [{
        name: "upgrade-arista-eos", vendor: "Arista", family: "EOS", title: "Arista EOS software upgrade", applies_to: "Arista switches running EOS",
        source: { title: "EOS manual", url: "https://www.arista.com/en/um-eos/x", version: "4.37.0F", read: "2026-11-18" },
        steps: ["Performed by the engineer: <b>save</b> the configuration. Iris can confirm it read-only with: show version"],
        checks: ["show version"],
      }],
    });
    await mount();
    const d = await start(/Vendor procedure/);
    fireEvent.click(await within(d).findByRole("radio", { name: /Arista EOS software upgrade/ }));
    expect(within(d).getByTestId("rbk-template-source").textContent).toContain("https://www.arista.com/en/um-eos/x");
    expect(d.querySelector("a")).toBeNull();
    expect(within(d).getByTestId("rbk-template-steps-upgrade-arista-eos").textContent).toContain("<b>save</b>");
    expect(d.querySelector("b")).toBeNull();
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Adopt as draft" })); });
    expect(runbookAdopt).toHaveBeenCalledWith("upgrade-arista-eos", undefined);
    expect(runbookAct).not.toHaveBeenCalled(); // adopting never approves
  });
});
