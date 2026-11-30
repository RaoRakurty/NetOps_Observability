// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// IrisVocabulary.test.tsx — trying a question, and the honesty rules it carries:
// a question Iris did not fully understand is never runnable, and a result
// value is rendered as text, never markup. (The names steps moved to
// pages/admin/iris/NamesSection.test.tsx.)

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";

const irisAliases = vi.fn();
const putIrisAlias = vi.fn();
const deleteIrisAlias = vi.fn();
const resolveIrisEntity = vi.fn();
const compileIrisQuery = vi.fn();
const executeIrisQuery = vi.fn();
const startIrisConversation = vi.fn();
const askIrisConversation = vi.fn();
const irisQueries = vi.fn();
const aiDecisions = vi.fn();
const correctIrisQuery = vi.fn();
const editIrisChip = vi.fn();
// Step 6 (the miss-triage panel, #241) loads on mount; without this mock it
// throws and its own error alert is what findByRole("alert") finds first.
const irisTriage = vi.fn();
// Step 4's sharing choice (N-H3) loads on mount too.
const irisEvalConsent = vi.fn();
vi.mock("../services/api", () => ({
  api: {
    irisAliases: (...a: unknown[]) => irisAliases(...a),
    putIrisAlias: (...a: unknown[]) => putIrisAlias(...a),
    deleteIrisAlias: (...a: unknown[]) => deleteIrisAlias(...a),
    resolveIrisEntity: (...a: unknown[]) => resolveIrisEntity(...a),
    compileIrisQuery: (...a: unknown[]) => compileIrisQuery(...a),
    executeIrisQuery: (...a: unknown[]) => executeIrisQuery(...a),
    startIrisConversation: (...a: unknown[]) => startIrisConversation(...a),
    askIrisConversation: (...a: unknown[]) => askIrisConversation(...a),
    irisQueries: (...a: unknown[]) => irisQueries(...a),
    aiDecisions: (...a: unknown[]) => aiDecisions(...a),
    correctIrisQuery: (...a: unknown[]) => correctIrisQuery(...a),
    editIrisChip: (...a: unknown[]) => editIrisChip(...a),
    irisTriage: (...a: unknown[]) => irisTriage(...a),
    irisEvalConsent: (...a: unknown[]) => irisEvalConsent(...a),
  },
}));

import IrisVocabulary, { cell } from "./IrisVocabulary";

const ref = (id: string, over = {}) => ({
  input_text: "hq fw", entity_id: id, entity_type: "device", confidence: 0.9, resolution_method: "inventory_name", ...over,
});

beforeEach(() => {
  for (const f of [irisAliases, putIrisAlias, deleteIrisAlias, resolveIrisEntity, compileIrisQuery, executeIrisQuery,
    startIrisConversation, askIrisConversation, irisQueries, correctIrisQuery, editIrisChip]) f.mockReset();
  irisQueries.mockResolvedValue({ queries: [], scope: "mine", retention_days: 30, kinds: [] });
  aiDecisions.mockReset();
  irisTriage.mockReset();
  irisTriage.mockResolvedValue({ scope: "tenant", window: "the last 30 days", classes: [] });
  irisEvalConsent.mockReset();
  irisEvalConsent.mockResolvedValue({ consented: false });
  aiDecisions.mockResolvedValue({ decisions: [], scope: "tenant", event_types: [] });
  irisAliases.mockResolvedValue({ aliases: [{ entity_type: "device", entity_id: "device:fw-hq-01", alias: "HQ firewall" }], max: 2000 });
});
afterEach(() => cleanup());

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

// "1 · names your team uses" and "2 · check a name" moved with the feature to
// pages/admin/iris/NamesSection.test.tsx (Knowledge → Names, 2026-11-30).

describe("3 · try a question", () => {
  it("a question Iris did not fully understand lists the words and is not runnable", async () => {
    compileIrisQuery.mockResolvedValueOnce({ unparsed: true, not_understood: ["purple"], intent: "metric_query", ast: { type: "metric" }, validation: { valid: true } });
    render(<IrisVocabulary />);
    type("Question", "purple latency");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    expect(await screen.findByTestId("iris-understood")).toHaveTextContent("it could not place: purple");
    expect(screen.queryByText("Run it")).toBeNull();
  });

  it("an invalid query shows why and is not runnable", async () => {
    compileIrisQuery.mockResolvedValueOnce({ intent: "metric_query", ast: { type: "metric" },
      validation: { valid: false, errors: [{ path: "metric", code: "unknown_metric", message: "unknown metric", suggestions: ["latency"] }] } });
    render(<IrisVocabulary />);
    type("Question", "latncy");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    expect(await screen.findByTestId("iris-validation-errors")).toHaveTextContent("unknown metric — did you mean latency?");
    expect(screen.queryByText("Run it")).toBeNull();
  });

  it("a valid query runs the exact validated query and shows the rows", async () => {
    const ast = { version: 1, type: "list" };
    compileIrisQuery.mockResolvedValueOnce({ intent: "list_changes", ast, validation: { valid: true } });
    executeIrisQuery.mockResolvedValueOnce({ result: { query_id: "q", query_type: "list", window: { from: "", to: "" }, truncated: true,
      rows: [{ id: "c1", actor: "<b>x</b>" }], provenance: { source: "change_ledger", executed_at: "", duration_ms: 7 } } });
    render(<IrisVocabulary />);
    type("Question", "what changed today");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    fireEvent.click(await screen.findByText("Run it"));
    await waitFor(() => expect(executeIrisQuery).toHaveBeenCalledWith(ast));
    const res = await screen.findByTestId("iris-result");
    expect(res).toHaveTextContent("1 row (more exist — showing the first page) · from change_ledger in 7 ms");
    expect(res).toHaveTextContent("<b>x</b>"); // text, not markup
    expect(res.querySelector("b")).toBeNull();
    // Headers and cells carry the 14 px body size themselves: the global th/td
    // rule is 12 px, so inheriting from the table was not enough (found by the
    // N-E5 browser spec).
    for (const el of Array.from(res.querySelectorAll("th, td"))) {
      expect((el as HTMLElement).style.fontSize).toBe("14px");
    }
  });

  it("a declined request says so and offers nothing to run", async () => {
    compileIrisQuery.mockResolvedValueOnce({ decline: "Iris is read-only; it never changes devices." });
    render(<IrisVocabulary />);
    type("Question", "shut the interface");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    expect(await screen.findByTestId("iris-understood")).toHaveTextContent("Iris will not do this: Iris is read-only");
    expect(screen.queryByText("Run it")).toBeNull();
  });
});

describe("3 · that's not what I meant (N-C8)", () => {
  it("offers a correction on a recorded answer, tied to its record id", async () => {
    const id = "11111111-2222-4333-8444-555555555555";
    compileIrisQuery.mockResolvedValueOnce({ intent: "list_changes", ast: { v: 1 }, validation: { valid: true }, query_log_id: id });
    correctIrisQuery.mockResolvedValue({});
    render(<IrisVocabulary />);
    type("Question", "what changed today");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    fireEvent.click(await screen.findByText("That's not what I meant"));
    fireEvent.change(screen.getByLabelText("Note (optional)"), { target: { value: "only WAN" } });
    fireEvent.click(screen.getByText("Send"));
    await waitFor(() => expect(correctIrisQuery).toHaveBeenCalledWith(id, { kind: "wrong_entity", note: "only WAN" }));
  });

  it("offers no correction when the server recorded nothing", async () => {
    compileIrisQuery.mockResolvedValueOnce({ intent: "list_changes", ast: { v: 1 }, validation: { valid: true } });
    render(<IrisVocabulary />);
    type("Question", "what changed today");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    await screen.findByTestId("iris-understood");
    expect(screen.queryByText("That's not what I meant")).toBeNull();
  });

  it("re-reads recent questions after each question", async () => {
    compileIrisQuery.mockResolvedValueOnce({ intent: "list_changes", ast: { v: 1 }, validation: { valid: true } });
    render(<IrisVocabulary />);
    await waitFor(() => expect(irisQueries).toHaveBeenCalledTimes(1));
    type("Question", "what changed today");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    await waitFor(() => expect(irisQueries).toHaveBeenCalledTimes(2));
  });
});

describe("3 · follow-ups in a conversation", () => {
  const answer = (q: string, over = {}) => ({
    conversation_id: "c1", intent: "query_metric", ast: { v: 1 }, validation: { valid: true },
    turn: { at: "", question: q, outcome: "answered", rows: 1 },
    result: { query_id: "q", query_type: "metric_series", window: { from: "", to: "" }, truncated: false,
      rows: [{ device: "edge-1", value: 12 }], provenance: { source: "victoriametrics", executed_at: "", duration_ms: 3 } },
    ...over,
  });

  it("starts ONE conversation and asks every follow-up in it — only the question is sent", async () => {
    startIrisConversation.mockResolvedValue({ id: "c1", created_at: "", updated_at: "", turns: [] });
    askIrisConversation.mockImplementation((_id: string, q: string) => Promise.resolve(answer(q)));
    render(<IrisVocabulary />);
    type("Question", "cpu on edge-1");
    fireEvent.click(screen.getByText("Ask"));
    expect(await screen.findByTestId("iris-result")).toHaveTextContent("1 row");
    type("Question", "memory on that device");
    fireEvent.click(screen.getByText("Ask"));
    await waitFor(() => expect(screen.getByTestId("iris-history")).toHaveTextContent("memory on that device — answered"));
    expect(startIrisConversation).toHaveBeenCalledTimes(1);
    expect(askIrisConversation.mock.calls.map((c) => c.slice(0, 2))).toEqual([["c1", "cpu on edge-1"], ["c1", "memory on that device"]]);
    expect(screen.queryByText("Run it")).toBeNull(); // an asked answer already ran
  });

  it("a conversation that has ended is replaced once, and the restart is said", async () => {
    startIrisConversation.mockResolvedValueOnce({ id: "old", turns: [] }).mockResolvedValueOnce({ id: "new", turns: [] });
    askIrisConversation.mockRejectedValueOnce(new Error("404 Not Found: {\"error\":\"not found\"}"))
      .mockImplementation((_id: string, q: string) => Promise.resolve(answer(q)));
    render(<IrisVocabulary />);
    type("Question", "cpu on edge-1");
    fireEvent.click(screen.getByText("Ask"));
    expect(await screen.findByRole("alert")).toHaveTextContent("That conversation had ended — started a new one.");
    expect(askIrisConversation.mock.calls.map((c) => c[0])).toEqual(["old", "new"]);
  });

  it("a reference with nothing to point at is shown as not understood", async () => {
    startIrisConversation.mockResolvedValue({ id: "c1", turns: [] });
    askIrisConversation.mockResolvedValue(answer("cpu on that device", {
      ast: undefined, validation: undefined, result: undefined, unparsed: true, not_understood: ["that device"],
      turn: { at: "", question: "cpu on that device", outcome: "unparsed", rows: 0 },
    }));
    render(<IrisVocabulary />);
    type("Question", "cpu on that device");
    fireEvent.click(screen.getByText("Ask"));
    expect(await screen.findByTestId("iris-understood")).toHaveTextContent("it could not place: that device");
    expect(screen.getByTestId("iris-history")).toHaveTextContent("cpu on that device — not understood");
    expect(screen.queryByTestId("iris-result")).toBeNull();
  });

  it("New conversation forgets the follow-up context", async () => {
    startIrisConversation.mockResolvedValueOnce({ id: "c1", turns: [] }).mockResolvedValueOnce({ id: "c2", turns: [] });
    askIrisConversation.mockImplementation((_id: string, q: string) => Promise.resolve(answer(q)));
    render(<IrisVocabulary />);
    type("Question", "cpu on edge-1");
    fireEvent.click(screen.getByText("Ask"));
    fireEvent.click(await screen.findByText("New conversation"));
    expect(screen.queryByTestId("iris-history")).toBeNull();
    type("Question", "memory on edge-1");
    fireEvent.click(screen.getByText("Ask"));
    await waitFor(() => expect(askIrisConversation.mock.calls.map((c) => c[0])).toEqual(["c1", "c2"]));
  });
});

describe("3 · editable filter chips (N-C7)", () => {
  const BASE = "a".repeat(64);
  const deviceChip = {
    id: "ref:0", field: "device", label: "Device", value: "device:dev-a", valueLabel: "edge-a", removable: true,
    options: [{ value: "device:dev-a", label: "edge-a" }, { value: "device:dev-a2", label: "edge-a2" }],
  };
  const windowChip = { id: "window", field: "window", label: "Time", value: "1h", valueLabel: "Last hour", removable: false,
    options: [{ value: "1h", label: "Last hour" }, { value: "24h", label: "Last 24 hours" }] };
  const answered = (q: string, over = {}) => ({
    conversation_id: "c1", intent: "query_metric", ast: { v: 1 }, validation: { valid: true },
    turn: { at: "", question: q, outcome: "answered", rows: 1 },
    result: { query_id: "q", query_type: "metric_series", window: { from: "", to: "" }, truncated: false,
      rows: [{ device: "edge-1", value: 12 }], provenance: { source: "victoriametrics", executed_at: "", duration_ms: 3 } },
    chips: [windowChip, deviceChip], chips_for: BASE, query_log_id: "11111111-2222-4333-8444-555555555555",
    ...over,
  });
  const askFirst = async () => {
    startIrisConversation.mockResolvedValue({ id: "c1", turns: [] });
    askIrisConversation.mockResolvedValue(answered("cpu on edge-a"));
    render(<IrisVocabulary />);
    type("Question", "cpu on edge-a");
    fireEvent.click(screen.getByText("Ask"));
    return screen.findByTestId("iris-chips");
  };

  it("shows the answer's chips at ≥14px and sends ONLY the chip, the op, an offered value and the answer's hash", async () => {
    editIrisChip.mockResolvedValue(answered("Changed Device from edge-a to edge-a2", {
      turn: { at: "", question: "Changed Device from edge-a to edge-a2", outcome: "answered", rows: 1, edited: true },
      chips_for: "b".repeat(64), correction: "recorded",
    }));
    const bar = await askFirst();
    const hint = bar.firstElementChild as HTMLElement;
    expect(parseInt(hint.style.fontSize, 10)).toBeGreaterThanOrEqual(14);
    fireEvent.click(screen.getByRole("button", { name: /Device: edge-a\. Change/ }));
    fireEvent.change(screen.getByLabelText("Change Device"), { target: { value: "device:dev-a2" } });
    await waitFor(() => expect(editIrisChip).toHaveBeenCalledTimes(1));
    expect(editIrisChip).toHaveBeenCalledWith("c1", { base: BASE, chip: "ref:0", op: "set", value: "device:dev-a2" });
    const sent = JSON.stringify(editIrisChip.mock.calls[0][1]);
    expect(sent).not.toMatch(/"ast"|"query"|tenant|state/);
    // The edit is the next turn of the same conversation, and it was filed.
    await waitFor(() => expect(screen.getByTestId("iris-history")).toHaveTextContent("Filter changed: Changed Device from edge-a to edge-a2 — answered"));
    const note = screen.getByTestId("iris-edit-note");
    expect(note).toHaveTextContent("Saved as a correction of the earlier answer");
    expect(parseInt(note.style.fontSize, 10)).toBeGreaterThanOrEqual(14);
    // The next edit carries the NEW answer's hash.
    fireEvent.click(screen.getByRole("button", { name: "Remove Device filter" }));
    await waitFor(() => expect(editIrisChip).toHaveBeenCalledTimes(2));
    expect(editIrisChip.mock.calls[1][1]).toEqual({ base: "b".repeat(64), chip: "ref:0", op: "remove" });
  });

  it("a required chip (time) cannot be removed", async () => {
    await askFirst();
    expect(screen.queryByRole("button", { name: "Remove Time filter" })).toBeNull();
    expect(screen.getByRole("button", { name: "Remove Device filter" })).toBeInTheDocument();
  });

  it("a refused edit is explained in the operator's words, never raw", async () => {
    editIrisChip.mockRejectedValue(new Error('400 Bad Request: {"error":"that value is not one of the choices for this filter"}'));
    await askFirst();
    fireEvent.click(screen.getByRole("button", { name: "Remove Device filter" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("That value is not one of the choices for this filter.");
    expect(alert.textContent).not.toMatch(/400|Bad Request|\{/);
    expect(parseInt((alert as HTMLElement).style.fontSize, 10)).toBeGreaterThanOrEqual(14);
  });

  it("an edit whose rebuilt query cannot run says so and shows no chips for it", async () => {
    editIrisChip.mockResolvedValue(answered("Removed Device: edge-a", {
      turn: { at: "", question: "Removed Device: edge-a", outcome: "invalid", rows: 0, edited: true },
      result: undefined, chips: undefined, chips_for: undefined, validation: { valid: false, errors: [{ code: "too_broad", message: "too broad" }] },
    }));
    await askFirst();
    fireEvent.click(screen.getByRole("button", { name: "Remove Device filter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Iris cannot run the query with that filter");
    expect(screen.queryByTestId("iris-chips")).toBeNull();
    expect(screen.queryByTestId("iris-result")).toBeNull();
  });

  it("an ended conversation is said, and its chips go away", async () => {
    editIrisChip.mockRejectedValue(new Error('404 Not Found: {"error":"not found"}'));
    await askFirst();
    fireEvent.click(screen.getByRole("button", { name: "Remove Device filter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That conversation had ended — ask the question again.");
    expect(screen.queryByTestId("iris-chips")).toBeNull();
  });

  it("a preview (only how Iris reads it) has no chips — there is no answer to edit", async () => {
    compileIrisQuery.mockResolvedValue({ intent: "query_metric", ast: { v: 1 }, validation: { valid: true } });
    render(<IrisVocabulary />);
    type("Question", "cpu on edge-a");
    fireEvent.click(screen.getByText("Only show how Iris reads it"));
    await screen.findByTestId("iris-understood");
    expect(screen.queryByTestId("iris-chips")).toBeNull();
  });
});

describe("cell", () => {
  it("renders values as text", () => {
    expect(cell(null)).toBe("—");
    expect(cell(3)).toBe("3");
    expect(cell({ a: 1 })).toBe('{"a":1}');
  });
});
