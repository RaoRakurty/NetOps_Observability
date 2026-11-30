// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// notice.test.ts — tracker 386: the "Iris noticed something" signal is the
// engine's own open RCA objects for the subject on screen, read at most once a
// minute while that subject is in view and Iris is closed.

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";
import type { CorrObject } from "../services/api";

const correlations = vi.fn();
const features = vi.fn();
vi.mock("../services/api", () => ({
  api: { correlations: (...a: unknown[]) => correlations(...a), features: (...a: unknown[]) => features(...a) },
}));

import { NOTICE_POLL_MS, markNoticeSeen, noticeFor, openProblemsFor, resetNoticesForTest, useIrisNotice } from "./notice";
import { resetIrisViewForTest, setIrisView } from "./viewContext";

const CORR = "3e0400bc-aa22-543b-95e4-1b6afa9cf75e";
const OTHER = "9a9a9a9a-1111-4222-8333-444444444444";

function corr(over: Partial<CorrObject> = {}): CorrObject {
  return {
    correlation_id: CORR, version: 1, state: "open", window_start: "", window_end: "",
    top_hypothesis: "bgp_session_down", top_confidence: 0.7, verdict_tier: "suspected",
    evidence_missing: "[]", affected: JSON.stringify({ devices: ["edge-1"] }), signal_count: 3, node_count: 1,
    engine_version: "x", catalog_version: "x", created_at: "",
    ...over,
  } as CorrObject;
}

beforeEach(() => {
  resetIrisViewForTest();
  resetNoticesForTest();
  correlations.mockReset();
  features.mockReset();
  features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat"] });
});
afterEach(() => vi.useRealTimers());

describe("noticeFor — real signals only", () => {
  it("notices an incident in view that is still open", () => {
    const n = noticeFor({ kind: "incident", id: CORR, label: "P-3e04" }, [corr()]);
    expect(n?.label).toMatch(/^Iris noticed: incident P-.+ is still open\./);
    expect(n?.question).toMatch(/Explain this incident/);
  });
  it("is silent for an incident that is not among the open ones", () => {
    expect(noticeFor({ kind: "incident", id: CORR, label: "x" }, [corr({ correlation_id: OTHER })])).toBeNull();
    expect(noticeFor({ kind: "incident", id: CORR, label: "x" }, [corr({ state: "closed" })])).toBeNull();
  });
  it("notices a device an open problem names — by id, by name, or by an interface or path end", () => {
    const rows = [
      corr({ correlation_id: CORR, affected: JSON.stringify({ devices: ["dev-7"] }) }),
      corr({ correlation_id: OTHER, affected: JSON.stringify({ interfaces: ["Edge-1:Gi0/1"] }) }),
      corr({ correlation_id: "11111111-2222-4333-8444-555555555555", affected: JSON.stringify({ paths: ["core-1->edge-1"] }) }),
    ];
    expect(openProblemsFor({ kind: "device", id: "dev-7", label: "edge-1" }, rows)).toHaveLength(3);
    const n = noticeFor({ kind: "device", id: "dev-7", label: "edge-1" }, rows);
    expect(n?.label).toBe("Iris noticed 3 open problems on edge-1. Open Iris to ask about them.");
    expect(noticeFor({ kind: "device", id: "dev-7", label: "edge-1" }, rows.slice(0, 1))?.label)
      .toBe("Iris noticed an open problem on edge-1. Open Iris to ask about it.");
  });
  it("ignores what the engine itself does not treat as actionable, and junk", () => {
    const lone = corr({ verdict_tier: "undetermined", signal_count: 1 });
    expect(noticeFor({ kind: "device", id: "edge-1", label: "edge-1" }, [lone])).toBeNull();
    expect(noticeFor({ kind: "device", id: "edge-1", label: "edge-1" }, [corr({ affected: "not json" })])).toBeNull();
    expect(noticeFor(null, [corr()])).toBeNull();
    expect(noticeFor({ kind: "incident", id: "not-a-uuid", label: "x" }, [corr()])).toBeNull();
  });
  it("keys the signal by its subject and problems, so a new problem is a new notice", () => {
    const a = noticeFor({ kind: "device", id: "edge-1", label: "edge-1" }, [corr()]);
    const b = noticeFor({ kind: "device", id: "edge-1", label: "edge-1" }, [corr(), corr({ correlation_id: OTHER })]);
    expect(a?.key).not.toBe(b?.key);
  });
});

// The entitlement answer, then the read: a few turns of the microtask queue.
async function flush() {
  for (let i = 0; i < 4; i++) {
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  }
}

describe("useIrisNotice — cheap and only while it can matter", () => {
  it("reads nothing with no subject in view — not even the entitlements", async () => {
    const { result } = renderHook(() => useIrisNotice(false));
    await flush();
    expect(correlations).not.toHaveBeenCalled();
    expect(features).not.toHaveBeenCalled();
    expect(result.current).toBeNull();
  });

  it("a caller who cannot ask Iris gets no dot and no RCA read, and is asked once", async () => {
    vi.useFakeTimers();
    features.mockResolvedValue({ copilot: true, ai_entitlements: [] });
    correlations.mockResolvedValue({ data: [corr()] });
    setIrisView({ kind: "device", id: "edge-1", label: "edge-1" });
    const { result } = renderHook(() => useIrisNotice(false));
    await flush();
    await act(async () => { vi.advanceTimersByTime(NOTICE_POLL_MS * 2); });
    await flush();
    expect(result.current).toBeNull();
    expect(correlations).not.toHaveBeenCalled();
    expect(features).toHaveBeenCalledTimes(1);
  });

  it("reads once when a device comes into view, then at most once a minute", async () => {
    vi.useFakeTimers();
    correlations.mockResolvedValue({ data: [corr()] });
    setIrisView({ kind: "device", id: "edge-1", label: "edge-1" });
    const { result } = renderHook(() => useIrisNotice(false));
    await flush();
    expect(correlations).toHaveBeenCalledTimes(1);
    expect(correlations).toHaveBeenCalledWith(200, 2592000, "open");
    expect(result.current?.label).toMatch(/open problem on edge-1/);
    await act(async () => { vi.advanceTimersByTime(NOTICE_POLL_MS - 1); });
    expect(correlations).toHaveBeenCalledTimes(1);
    await act(async () => { vi.advanceTimersByTime(1); });
    await flush();
    expect(correlations).toHaveBeenCalledTimes(2);
  });

  it("stops reading while Iris is open, and shows no dot then", async () => {
    vi.useFakeTimers();
    correlations.mockResolvedValue({ data: [corr()] });
    setIrisView({ kind: "device", id: "edge-1", label: "edge-1" });
    const { result, rerender } = renderHook(({ open }) => useIrisNotice(open), { initialProps: { open: false } });
    await flush();
    rerender({ open: true });
    expect(result.current).toBeNull();
    await act(async () => { vi.advanceTimersByTime(NOTICE_POLL_MS * 3); });
    expect(correlations).toHaveBeenCalledTimes(1);
  });

  it("a refusal stops the reads; any failure shows no dot", async () => {
    vi.useFakeTimers();
    correlations.mockRejectedValue(new Error("403 Forbidden: missing permission infrastructure:read"));
    setIrisView({ kind: "device", id: "edge-1", label: "edge-1" });
    const { result } = renderHook(() => useIrisNotice(false));
    await flush();
    expect(result.current).toBeNull();
    await act(async () => { vi.advanceTimersByTime(NOTICE_POLL_MS * 3); });
    expect(correlations).toHaveBeenCalledTimes(1);
  });

  it("a hidden tab reads nothing until it is visible again", async () => {
    vi.useFakeTimers();
    const vis = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    try {
      correlations.mockResolvedValue({ data: [corr()] });
      setIrisView({ kind: "device", id: "edge-1", label: "edge-1" });
      renderHook(() => useIrisNotice(false));
      await flush();
      expect(correlations).not.toHaveBeenCalled();
      vis.mockReturnValue("visible");
      await act(async () => { vi.advanceTimersByTime(NOTICE_POLL_MS); });
      await flush();
      expect(correlations).toHaveBeenCalledTimes(1);
    } finally {
      vis.mockRestore();
    }
  });

  it("a notice the operator opened Iris on stays away until the signal changes", async () => {
    correlations.mockResolvedValue({ data: [corr()] });
    setIrisView({ kind: "device", id: "edge-1", label: "edge-1" });
    const { result, rerender } = renderHook(({ open }) => useIrisNotice(open), { initialProps: { open: false } });
    await flush();
    markNoticeSeen(result.current);
    rerender({ open: true });
    rerender({ open: false });
    await flush();
    expect(result.current).toBeNull();
  });
});
