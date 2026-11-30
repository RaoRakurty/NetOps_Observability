// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// connectModelTiers.test.tsx — the connection test shows each tier model's
// verdict and latency, and saving a model that failed its test warns (never
// blocks) — owner 2026-11-12, after the lab's default model timed out while
// its quick-answer model answered.

import { describe, it, expect, afterEach } from "vitest";
import { render, cleanup } from "@testing-library/react";
import { resolvedTierModels, saveWarnings, tierTestLines } from "./connectModel";
import { ModelTestResults } from "../pages/admin/iris/ConnectModelWizard";
import type { ProviderTestResult } from "../services/api";

afterEach(cleanup);

const rec = { gemini: { default: "gemini-2.5-flash", fast: "gemini-flash-lite-latest", strong: "gemini-2.5-flash" } };
const lab: ProviderTestResult = {
  ok: true, provider: "gemini", model: "gemini-flash-lite-latest", latency_ms: 670,
  tiers: [
    { tier: "default", model: "gemini-flash-latest", ok: false, latency_ms: 10000, error_class: "timeout" },
    { tier: "fast", model: "gemini-flash-lite-latest", ok: true, latency_ms: 670 },
    { tier: "strong", model: "gemini-2.5-flash", ok: true, latency_ms: 590 },
  ],
};

describe("tier connection test", () => {
  it("one line per tier with its model and latency", () => {
    const lines = tierTestLines(lab);
    expect(lines.map((l) => l.ok)).toEqual([false, true, true]);
    expect(lines[1].text).toBe("Model for quick answers: gemini-flash-lite-latest, 0.7 s.");
    expect(lines[2].text).toBe("Model for deep investigations: gemini-2.5-flash, 0.6 s.");
    expect(lines[0].text).toMatch(/^Default model: gemini-flash-latest failed\. It did not answer in time, but another model answered/);
    expect(lines[0].text).not.toMatch(/internet/);
    expect(tierTestLines(null)).toEqual([]);
  });

  it("a timeout is only an internet question when no model answered (lab 2026-11-12)", () => {
    const allSlow = { tiers: [
      { tier: "default" as const, model: "gemini-flash-latest", ok: false, latency_ms: 10001, error_class: "timeout" },
      { tier: "fast" as const, model: "gemini-flash-lite-latest", ok: false, latency_ms: 10001, error_class: "timeout" },
    ] };
    for (const l of tierTestLines(allSlow)) expect(l.text).toMatch(/did not answer in time\. The model may be busy, or this server may not reach the internet/);
  });

  it("an overloaded model says so (503 / Anthropic 529)", () => {
    const busy = { tiers: [
      { tier: "default" as const, model: "gemini-flash-latest", ok: false, latency_ms: 6966, error_class: "server_error", http_status: 503 },
      { tier: "strong" as const, model: "gemini-2.5-flash", ok: true, latency_ms: 511 },
    ] };
    expect(tierTestLines(busy)[0].text).toBe("Default model: gemini-flash-latest failed. The provider says this model is overloaded right now. Try again in a few minutes, or pick the recommended model.");
    expect(tierTestLines({ tiers: [{ ...busy.tiers[0], http_status: 500 }] })[0].text).toMatch(/temporary problem/);
  });

  it("a blank tier field is its recommended model", () => {
    expect(resolvedTierModels({ provider: "gemini", model: "gemini-flash-latest", model_fast: "", model_strong: " " }, rec))
      .toEqual({ default: "gemini-flash-latest", fast: "gemini-flash-lite-latest", strong: "gemini-2.5-flash" });
  });

  it("warns before saving a model that failed its test, only while it is still the model being saved", () => {
    const draft = { provider: "gemini", model: "gemini-flash-latest", model_fast: "", model_strong: "" };
    expect(saveWarnings(lab, draft, rec)).toEqual(["Default model gemini-flash-latest failed its last test."]);
    // The operator picked another default: nothing to warn about.
    expect(saveWarnings(lab, { ...draft, model: "gemini-2.5-flash" }, rec)).toEqual([]);
    // A test of another provider says nothing about this one.
    expect(saveWarnings(lab, { ...draft, provider: "openai" }, rec)).toEqual([]);
    expect(saveWarnings(null, draft, rec)).toEqual([]);
  });

  it("the Connect wizard shows every tier's verdict and latency", () => {
    const { getByTestId } = render(<ModelTestResults result={lab} />);
    const items = getByTestId("connection-test").querySelectorAll("li");
    expect(items).toHaveLength(3);
    expect(items[1].textContent).toContain("0.7 s");
    // The failed tier carries a state chip with its word, never colour alone.
    expect(items[0].querySelector(".kit-status")?.getAttribute("data-kind")).toBe("failed");
    expect(items[0].textContent).toContain("Failed");
    // An older server (no tiers) keeps the single verdict.
    cleanup();
    const old = render(<ModelTestResults result={{ ok: true, provider: "gemini", model: "m", latency_ms: 840 }} />);
    expect(old.getByTestId("connection-test").textContent).toContain("Connected to m in 0.8 s.");
  });
});
