// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// IrisLauncher.test.tsx — tracker 386: the "Iris noticed something" dot on the
// closed `✦ Iris` control. Real signals only (an open RCA object on the subject
// on screen), words in the name and tooltip (never colour alone), and one click
// opens Iris on that subject with the question asked.

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { ShellContext, TIME_RANGES, type ShellState } from "../context/shell";

const correlations = vi.fn();
const features = vi.fn();
vi.mock("../services/api", () => ({
  api: { correlations: (...a: unknown[]) => correlations(...a), features: (...a: unknown[]) => features(...a) },
}));

import IrisLauncher from "./IrisLauncher";
import { IRIS_ASK_EVENT, type IrisAskDetail } from "./AskIris";
import { resetIrisViewForTest, setIrisView } from "../iris/viewContext";
import { resetNoticesForTest } from "../iris/notice";

const OPEN = {
  correlation_id: "3e0400bc-aa22-543b-95e4-1b6afa9cf75e", version: 1, state: "open", window_start: "", window_end: "",
  top_hypothesis: "bgp_session_down", top_confidence: 0.7, verdict_tier: "suspected", evidence_missing: "[]",
  affected: JSON.stringify({ devices: ["edge-1"] }), signal_count: 3, node_count: 1, engine_version: "x", catalog_version: "x", created_at: "",
};

function renderLauncher(open = false, setOpen = vi.fn()) {
  const shell: ShellState = {
    range: TIME_RANGES[1], setRange: () => {}, query: "", setQuery: () => {},
    copilotOpen: open, setCopilotOpen: setOpen,
    helpOpen: false, setHelpOpen: () => {}, helpPath: "", openHelp: () => {}, navigate: () => {},
  };
  return render(<ShellContext.Provider value={shell}><IrisLauncher /></ShellContext.Provider>);
}

// The entitlements answer, then the read: a few turns of the microtask queue.
async function settle() {
  for (let i = 0; i < 4; i++) {
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  }
}

beforeEach(() => {
  resetIrisViewForTest();
  resetNoticesForTest();
  correlations.mockReset();
  features.mockReset();
  features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat"] });
});
afterEach(() => cleanup());

describe("✦ Iris — the noticed dot", () => {
  it("is quiet with nothing on screen: no dot, plain name, no read", async () => {
    renderLauncher();
    await settle();
    expect(screen.queryByTestId("iris-notice-dot")).toBeNull();
    expect(screen.getByRole("button", { name: "Iris" })).toBeTruthy();
    expect(correlations).not.toHaveBeenCalled();
  });

  it("shows the dot with words when the device on screen has an open problem", async () => {
    correlations.mockResolvedValue({ data: [OPEN] });
    act(() => setIrisView({ kind: "device", id: "dev-1", label: "edge-1" }));
    renderLauncher();
    await settle();
    const btn = screen.getByRole("button", { name: "Iris noticed an open problem on edge-1. Open Iris to ask about it." });
    expect(btn.getAttribute("title")).toBe("Iris noticed an open problem on edge-1. Open Iris to ask about it.");
    expect(btn.hasAttribute("data-noticed")).toBe(true);
    expect(screen.getByTestId("iris-notice-dot").getAttribute("aria-hidden")).toBe("true");
  });

  it("no open problem on the device: no dot", async () => {
    correlations.mockResolvedValue({ data: [{ ...OPEN, affected: JSON.stringify({ devices: ["core-9"] }) }] });
    act(() => setIrisView({ kind: "device", id: "dev-1", label: "edge-1" }));
    renderLauncher();
    await settle();
    expect(screen.queryByTestId("iris-notice-dot")).toBeNull();
  });

  it("one click asks Iris about the subject (bound by the page) and the dot goes", async () => {
    correlations.mockResolvedValue({ data: [OPEN] });
    act(() => setIrisView({ kind: "device", id: "dev-1", label: "edge-1" }));
    const setOpen = vi.fn();
    const asks: IrisAskDetail[] = [];
    const onAsk = (e: Event) => asks.push((e as CustomEvent<IrisAskDetail>).detail);
    window.addEventListener(IRIS_ASK_EVENT, onAsk);
    try {
      const { rerender } = renderLauncher(false, setOpen);
      await settle();
      fireEvent.click(screen.getByTestId("iris-notice-dot").closest("button")!);
      expect(asks).toEqual([{ topic: "", question: "Is this device healthy right now, and is anything wrong with it?" }]);
      expect(setOpen).not.toHaveBeenCalled(); // the ask opens the panel (IrisPanel listens)
      // Closed again with the same signal: the dot stays away.
      const shellClosed: ShellState = {
        range: TIME_RANGES[1], setRange: () => {}, query: "", setQuery: () => {}, copilotOpen: false, setCopilotOpen: setOpen,
        helpOpen: false, setHelpOpen: () => {}, helpPath: "", openHelp: () => {}, navigate: () => {},
      };
      rerender(<ShellContext.Provider value={{ ...shellClosed, copilotOpen: true }}><IrisLauncher /></ShellContext.Provider>);
      rerender(<ShellContext.Provider value={shellClosed}><IrisLauncher /></ShellContext.Provider>);
      await settle();
      expect(screen.queryByTestId("iris-notice-dot")).toBeNull();
    } finally {
      window.removeEventListener(IRIS_ASK_EVENT, onAsk);
    }
  });

  it("a caller who cannot ask Iris gets no dot and no read", async () => {
    features.mockResolvedValue({ copilot: true, ai_entitlements: [] });
    correlations.mockResolvedValue({ data: [OPEN] });
    act(() => setIrisView({ kind: "device", id: "dev-1", label: "edge-1" }));
    renderLauncher();
    await settle();
    expect(screen.queryByTestId("iris-notice-dot")).toBeNull();
    expect(correlations).not.toHaveBeenCalled();
  });

  it("an open panel shows no dot and the click closes as before", async () => {
    correlations.mockResolvedValue({ data: [OPEN] });
    act(() => setIrisView({ kind: "device", id: "dev-1", label: "edge-1" }));
    const setOpen = vi.fn();
    renderLauncher(true, setOpen);
    await settle();
    expect(screen.queryByTestId("iris-notice-dot")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Iris" }));
    expect(setOpen).toHaveBeenCalledWith(false);
  });
});
