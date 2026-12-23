// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Iris.starters.test.tsx — the empty Iris panel (owner 2026-12-12: "just add
// two questions and give a path to show what type of questions can be
// asked"). Mock setup copied from Iris.routing.test.tsx; that file's header
// follows for context.
//
// Iris.routing.test.tsx — the routing invariant behind Iris's central claim
// (tracker 330). Before this test, a configured provider key sent freely typed
// questions to the PLAIN chat proxy, skipping classification, skills, the policy
// engine, TAC, the quality layer and citations — while the panel still told the
// operator the answers were grounded, tenant-scoped and cited.
//
// The contract asserted here:
//   1. free text reaches /api/ai/ask (api.aiAsk) EVEN WHEN a provider key is
//      configured — the grounded engine is the default route, not the fallback;
//   2. the "grounded · cited" claim is rendered per-answer and only beside an
//      answer that actually carries citations;
//   3. the one surviving ungrounded path (the general-model retry for a question
//      the engine could not place) is labelled from the SERVER's own
//      `is_grounded:false` flag, never silently.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup, waitFor, act, within } from "@testing-library/react";
import Iris from "./Iris";
import { ShellContext, TIME_RANGES, type ShellState } from "../context/shell";
import type { AiAnswer } from "../services/api";

const aiAsk = vi.fn();
const copilotChat = vi.fn();
const copilotConfig = vi.fn();
const aiTenantConfig = vi.fn();
const aiTenants = vi.fn();
const aiCommands = vi.fn();
const features = vi.fn();
const startIrisConversation = vi.fn();
const correctIrisQuery = vi.fn();
const testCopilotConfig = vi.fn();
const setAITenantAccess = vi.fn();
// A test can take over the streamed ask (N-E2) to drive progress events.
type StreamFn = (q: string, ctx: unknown, conv: unknown, onEvent: (e: { type: string; tool?: string; outcome?: string }) => void) => Promise<AiAnswer>;
const streamOverride: { fn?: StreamFn } = {};

vi.mock("../services/api", () => ({
  // The streamed ask (N-E2) is the JSON ask as far as these tests go: a server
  // that answers JSON resolves aiAskStream with the same answer.
  StreamBrokenError: class StreamBrokenError extends Error {},
  api: {
    aiAsk: (...a: unknown[]) => aiAsk(...a),
    aiAskStream: (q: string, ctx?: unknown, conv?: unknown, onEvent?: (e: { type: string }) => void) =>
      streamOverride.fn && onEvent
        ? streamOverride.fn(q, ctx, conv, onEvent)
        : aiAsk(...([q, ctx, conv].slice(0, conv !== undefined ? 3 : ctx !== undefined ? 2 : 1))),
    copilotChat: (...a: unknown[]) => copilotChat(...a),
    copilotConfig: (...a: unknown[]) => copilotConfig(...a),
    aiTenantConfig: (...a: unknown[]) => aiTenantConfig(...a),
    aiTenants: (...a: unknown[]) => aiTenants(...a),
    aiCommands: (...a: unknown[]) => aiCommands(...a),
    features: (...a: unknown[]) => features(...a),
    aiFeedback: () => Promise.resolve(),
    startIrisConversation: (...a: unknown[]) => startIrisConversation(...a),
    correctIrisQuery: (...a: unknown[]) => correctIrisQuery(...a),
    testCopilotConfig: (...a: unknown[]) => testCopilotConfig(...a),
    setAITenantAccess: (...a: unknown[]) => setAITenantAccess(...a),
  },
}));

// happy-dom has no canvas: charts render as a placeholder (the chart itself is
// covered by src/iris/charts.test.tsx).
vi.mock("../components/EChart", () => ({ default: () => <div data-testid="chart" /> }));

const shell: ShellState = {
  range: TIME_RANGES[1], setRange: () => {},
  query: "", setQuery: () => {},
  copilotOpen: true, setCopilotOpen: () => {},
  helpOpen: false, setHelpOpen: () => {}, helpPath: "", openHelp: () => {},
  navigate: () => {},
};

/** A grounded, cited answer as /api/ai/ask returns it. */
function citedAnswer(over: Partial<AiAnswer> = {}): AiAnswer {
  return {
    mode: "current_state_summary",
    intent: "current_state",
    modules: ["command_center"],
    text: "Three suspected incidents; start with the DIA egress seam.",
    citations: [{ id: "problem:abc", kind: "finding", label: "dia-egress", href: "#/monitoring/correlations?id=abc" }],
    disclaimers: [],
    provider: "anthropic",
    ...over,
  } as AiAnswer;
}

/** Render and let every mount fetch settle, so no state update escapes act(). */
async function renderOpsis() {
  const utils = render(
    <ShellContext.Provider value={shell}><Iris /></ShellContext.Provider>,
  );
  await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  return utils;
}

beforeEach(() => {
  streamOverride.fn = undefined;
  [aiAsk, copilotChat, copilotConfig, aiTenantConfig, aiTenants, aiCommands, features, startIrisConversation, testCopilotConfig].forEach((m) => m.mockReset());
  try { sessionStorage.clear(); } catch { /* no storage in this environment */ }
  startIrisConversation.mockRejectedValue(new Error("503")); // conversations off unless a test turns them on
  features.mockResolvedValue({ copilot: true });
  aiCommands.mockResolvedValue({ commands: [] });
  aiTenants.mockResolvedValue({ tenants: [] });
  aiTenantConfig.mockRejectedValue(new Error("403"));
  copilotConfig.mockRejectedValue(new Error("403"));
});
afterEach(() => cleanup());


const starterButtons = () => Array.from(screen.getByTestId("iris-starters").querySelectorAll("button"));

describe("the empty Iris panel offers exactly two starter questions", () => {
  it("with data questions: what's going on now, and which BGP sessions are down", async () => {
    await renderOpsis();
    await screen.findByText(/How can I help/);
    expect(starterButtons().map((b) => b.textContent?.trim())).toEqual([
      "What's going on right now?",
      "Which BGP sessions are down right now?",
    ]);
    // The old list is gone.
    for (const old of [/dropping BGP sessions/, /Okta SSO/, /most recent critical alerts/, /Any metric anomalies/]) {
      expect(screen.queryByText(old)).toBeNull();
    }
  });

  it("without ai.nlquery the second starter is the top incident, not a question Iris cannot answer", async () => {
    features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat"] });
    await renderOpsis();
    await screen.findByText(/How can I help/);
    await waitFor(() => expect(starterButtons()[1].textContent?.trim()).toBe("Explain the top incident"));
    expect(starterButtons()).toHaveLength(2);
  });

  it("the BGP starter is sent verbatim through the grounded ask", async () => {
    aiAsk.mockResolvedValue(citedAnswer());
    await renderOpsis();
    await screen.findByText(/How can I help/);
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: /Which BGP sessions are down right now\?/ })); });
    await waitFor(() => expect(aiAsk).toHaveBeenCalled());
    expect(aiAsk.mock.calls[0][0]).toBe("Which BGP sessions are down right now?");
    expect(copilotChat).not.toHaveBeenCalled();
  });

  it("the now starter asks the grounded current-state question", async () => {
    aiAsk.mockResolvedValue(citedAnswer());
    await renderOpsis();
    await screen.findByText(/How can I help/);
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: /What's going on right now\?/ })); });
    await waitFor(() => expect(aiAsk).toHaveBeenCalled());
    expect(aiAsk.mock.calls[0][0]).toMatch(/what is going on right now/i);
  });
});

describe("See what you can ask", () => {
  async function openCatalogue() {
    await renderOpsis();
    await screen.findByText(/How can I help/);
    fireEvent.click(screen.getByRole("button", { name: /See what you can ask/ }));
    return screen.findByTestId("iris-question-catalogue");
  }

  it("opens the catalogue of question types in place of the welcome, heading focused", async () => {
    const cat = await openCatalogue();
    expect(within(cat).getByRole("heading", { level: 2, name: "What you can ask" })).toBe(document.activeElement);
    const groups = within(cat).getAllByRole("heading", { level: 3 }).map((h) => h.textContent?.trim());
    expect(groups).toEqual([
      "Problems & cases", "Devices & interfaces", "Routing (BGP, OSPF)",
      "Traffic & flows", "Changes & config", "Correlix setup & integrations",
    ]);
    expect(screen.queryByText(/How can I help/)).toBeNull();
  });

  it("asks a complete question on click and returns to the conversation", async () => {
    aiAsk.mockResolvedValue(citedAnswer());
    const cat = await openCatalogue();
    await act(async () => { fireEvent.click(within(cat).getByRole("button", { name: "Ask: Show BGP flaps in the last 24 hours." })); });
    await waitFor(() => expect(aiAsk).toHaveBeenCalled());
    expect(aiAsk.mock.calls[0][0]).toBe("Show BGP flaps in the last 24 hours.");
    expect(screen.queryByTestId("iris-question-catalogue")).toBeNull();
  });

  it("puts a question with a device slot in the box with the slot selected — never sends it", async () => {
    const cat = await openCatalogue();
    fireEvent.click(within(cat).getByRole("button", { name: /Why is BGP down on device\? — put in the question box/ }));
    const ta = (await screen.findByPlaceholderText(/Ask Iris AI/)) as HTMLTextAreaElement;
    expect(ta.value).toBe("Why is BGP down on <device>?");
    await waitFor(() => expect(document.activeElement).toBe(ta));
    expect(ta.value.slice(ta.selectionStart, ta.selectionEnd)).toBe("<device>");
    expect(aiAsk).not.toHaveBeenCalled();
  });

  it("hides data questions from a caller without ai.nlquery and says why", async () => {
    features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat"] });
    await renderOpsis();
    await screen.findByText(/How can I help/);
    await waitFor(() => expect(starterButtons()[1].textContent?.trim()).toBe("Explain the top incident"));
    fireEvent.click(screen.getByRole("button", { name: /See what you can ask/ }));
    const cat = await screen.findByTestId("iris-question-catalogue");
    expect(within(cat).queryByText("Which BGP sessions are down right now?")).toBeNull();
    expect(within(cat).queryByText("What changed in the last hour?")).toBeNull();
    expect(within(cat).getByText(/natural-language questions in your licence/)).toBeTruthy();
  });

  it("Back to chat and Escape both close it", async () => {
    let cat = await openCatalogue();
    fireEvent.click(within(cat).getByRole("button", { name: /Back to chat/ }));
    expect(screen.queryByTestId("iris-question-catalogue")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /See what you can ask/ }));
    cat = await screen.findByTestId("iris-question-catalogue");
    fireEvent.keyDown(within(cat).getByRole("heading", { level: 2 }), { key: "Escape" });
    expect(screen.queryByTestId("iris-question-catalogue")).toBeNull();
  });

  it("is also reachable from Help", async () => {
    await renderOpsis();
    await screen.findByText(/How can I help/);
    fireEvent.click(screen.getByRole("button", { name: "Help" }));
    const links = screen.getAllByRole("button", { name: /See what you can ask/ });
    fireEvent.click(links[0]);
    expect(await screen.findByTestId("iris-question-catalogue")).toBeTruthy();
  });
});

// RCA claims C4-4c-2: the live-state card counts FAULTS, never the verdict tier.
describe("the live-state card words cases by their Fault claim", () => {
  const state = (over: Record<string, unknown>) => ({
    summary: "", active_incidents: [], confirmed: 3, suspected: 1, undetermined: 2,
    impacted_entities: [], recommended_focus: ["P-1 — BGP peer down"], confidence_notes: [], missing_data: [], ...over,
  }) as unknown as AiAnswer["current_state"];
  const ask = async (cs: AiAnswer["current_state"]) => {
    aiAsk.mockResolvedValue(citedAnswer({ current_state: cs }));
    const { container } = await renderOpsis();
    await screen.findByText(/How can I help/);
    await act(async () => { fireEvent.click(starterButtons()[0]); });
    await waitFor(() => expect(container.querySelector(".op-facts")).not.toBeNull());
    return container;
  };
  const facts = (c: HTMLElement) => Array.from(c.querySelectorAll(".op-facts .op-fact")).map((f) => f.textContent);

  it("shows the fault counts and the focus status in the dashboards' words", async () => {
    const c = await ask(state({ confirmed_fault: 1, suspected_fault: 3, observed_fault: 2, focus_status: "Confirmed fault" }));
    expect(facts(c)).toEqual(["1 confirmed fault", "3 suspected", "2 not confirmed"]);
    const badge = screen.getByText("Recommended focus status: Confirmed fault");
    expect(badge.className).toContain("tone-crit");
  });

  it("an older saved answer with tier counts only never claims a confirmed fault", async () => {
    const c = await ask(state({}));
    expect(facts(c)).toEqual(["0 confirmed faults", "4 suspected", "2 not confirmed"]);
  });
});
