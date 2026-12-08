// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// ConnectModelWizard.test.tsx — "Connect a model" as one guided dialog
// (Provider → Key → Test → Save). Carries over what the old guided step and the
// old form proved (tracker 337 C2–C6, owner D5/D6), plus D4:
//   · Gemini is pre-selected with the free-tier warning; picking a provider
//     fills its recommended models;
//   · the test sends the draft key and EVERY tier model (the guided step used to
//     test one), each with its own verdict, never the provider's own text;
//   · a model that failed is saved only after "Save anyway" is ticked;
//   · a blank key keeps the saved one — for the provider it belongs to only;
//   · D4: the closing sentence says what Iris will really do (licence, switch,
//     workspace on/off) — never "Iris now uses this model" while it cannot;
//   · a workspace's own model goes to the workspace endpoints, with the
//     platform-fallback choice;
//   · closing an unconnected platform wizard stops the first-login landing.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, within, act } from "@testing-library/react";

const testCopilotConfig = vi.fn();
const setCopilotConfig = vi.fn();
const testAITenantConfig = vi.fn();
const setAITenantConfig = vi.fn();
vi.mock("../../../services/api", () => ({
  api: {
    testCopilotConfig: (...a: unknown[]) => testCopilotConfig(...a),
    setCopilotConfig: (...a: unknown[]) => setCopilotConfig(...a),
    testAITenantConfig: (...a: unknown[]) => testAITenantConfig(...a),
    setAITenantConfig: (...a: unknown[]) => setAITenantConfig(...a),
  },
}));

import ConnectModelWizard, { type ModelStart } from "./ConnectModelWizard";
import type { AIModelsState } from "../../../services/api";

const recommended = {
  gemini: { default: "gemini-flash-latest", fast: "gemini-flash-lite-latest", strong: "gemini-2.5-pro" },
  anthropic: { default: "claude-sonnet-4-6", fast: "claude-haiku-4-5", strong: "claude-opus-4-8" },
  openai: { default: "gpt-4o-mini", fast: "gpt-4o-mini", strong: "gpt-4.1" },
};
const keyless: ModelStart = { provider: "gemini", model: "", key_present: false, key_source: "none", providers: ["gemini", "anthropic", "openai"], recommended };
const keyed: ModelStart = { provider: "anthropic", model: "claude-sonnet-4-6", model_fast: "claude-haiku-4-5", model_strong: "claude-opus-4-8", key_present: true, key_source: "stored", providers: ["gemini", "anthropic", "openai"], recommended };
const ON: AIModelsState = { state: "on", licensed: true, models_on: true, investigations_on: true };
const OFF: AIModelsState = { state: "off", licensed: true, models_on: false, investigations_on: false };
const UNLICENSED: AIModelsState = { state: "unlicensed", licensed: false, models_on: false, investigations_on: false };

const allPass = {
  ok: true, provider: "gemini", model: "gemini-flash-latest", latency_ms: 600,
  tiers: [
    { tier: "default", model: "gemini-flash-latest", ok: true, latency_ms: 600 },
    { tier: "fast", model: "gemini-flash-lite-latest", ok: true, latency_ms: 400 },
    { tier: "strong", model: "gemini-2.5-pro", ok: true, latency_ms: 1900 },
  ],
};
const strongFails = {
  ...allPass, ok: false,
  tiers: [allPass.tiers[0], allPass.tiers[1], { tier: "strong", model: "gemini-2.5-pro", ok: false, latency_ms: 0, error_class: "rate_limited" }],
};

function mount(over: Partial<Parameters<typeof ConnectModelWizard>[0]> = {}) {
  const onSaved = vi.fn();
  const onClose = vi.fn();
  render(<ConnectModelWizard scope="platform" start={keyless} aiModels={ON} onSaved={onSaved} onClose={onClose} {...over} />);
  return { onSaved, onClose, d: screen.getByRole("dialog") };
}
const next = (d: HTMLElement) => fireEvent.click(within(d).getByRole("button", { name: "Next" }));

async function toTest(d: HTMLElement, key = "AIza-draft") {
  next(d);
  if (key) fireEvent.change(within(d).getByLabelText("API key"), { target: { value: key } });
  next(d);
}

beforeEach(() => {
  vi.clearAllMocks();
  try { localStorage.clear(); } catch { /* none */ }
  testCopilotConfig.mockResolvedValue(allPass);
  setCopilotConfig.mockResolvedValue({ ...keyless, key_present: true });
  testAITenantConfig.mockResolvedValue(allPass);
  setAITenantConfig.mockResolvedValue({});
});
afterEach(cleanup);

describe("ConnectModelWizard — platform model", () => {
  it("pre-selects Gemini with the free-tier warning, and a provider fills its recommended models", async () => {
    const { d } = mount();
    expect(within(d).getByRole("radio", { name: /Google/ }).getAttribute("aria-checked")).toBe("true");
    expect(within(d).getByRole("note").textContent).toMatch(/Google may use what is sent/);
    fireEvent.click(within(d).getByRole("radio", { name: /Anthropic/ }));
    expect(within(d).queryByRole("note")).toBeNull();
    await toTest(d);
    fireEvent.click(within(d).getByText("Advanced: model names"));
    expect((within(d).getByLabelText("Deep investigations model") as HTMLInputElement).value).toBe("claude-opus-4-8");
  });

  it("will not go past Key without a key, and never shows the key back", async () => {
    const { d } = mount();
    next(d);
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(d).getByLabelText("API key"), { target: { value: "AIza-secret" } });
    expect((within(d).getByLabelText("API key") as HTMLInputElement).type).toBe("password");
    expect(d.textContent).not.toContain("AIza-secret");
  });

  it("tests all three models with the draft key and shows each verdict (the old step tested one)", async () => {
    const { d } = mount();
    await toTest(d);
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true); // test first
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    expect(testCopilotConfig).toHaveBeenCalledWith({
      provider: "gemini", key: "AIza-draft", model: "gemini-flash-latest", model_fast: "gemini-flash-lite-latest", model_strong: "gemini-2.5-pro",
    });
    const items = within(d).getByTestId("connection-test").querySelectorAll("li");
    expect(items).toHaveLength(3);
    expect(items[2].textContent).toContain("Model for deep investigations: gemini-2.5-pro, 1.9 s.");
  });

  it("a model that failed is saved only after Save anyway is ticked", async () => {
    testCopilotConfig.mockResolvedValue(strongFails);
    const { d, onSaved } = mount();
    await toTest(d);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    expect(within(d).getByTestId("connection-test").textContent).toContain("over its quota or rate limit");
    next(d);
    expect(within(d).getByTestId("iris-save-warn").textContent).toContain("Model for deep investigations gemini-2.5-pro failed its last test.");
    const save = within(d).getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.click(within(d).getByRole("checkbox", { name: /Save anyway/ }));
    await act(async () => { fireEvent.click(save); });
    expect(setCopilotConfig).toHaveBeenCalledWith({
      provider: "gemini", model: "gemini-flash-latest", model_fast: "gemini-flash-lite-latest", model_strong: "gemini-2.5-pro", key: "AIza-draft",
    });
    expect(onSaved).toHaveBeenCalledWith("Saved. Iris now answers with this model.");
  });

  it.each([
    [ON, "Saved. Iris now answers with this model."],
    [OFF, "Saved. Iris will use it once Iris AI models is turned on under Features."],
    [UNLICENSED, "Saved. Iris will use it once the Iris AI add-on is on your licence."],
  ])("D4: the closing sentence follows the licence and switch (%o)", async (m, sentence) => {
    const { d, onSaved } = mount({ aiModels: m });
    await toTest(d);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    next(d);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(onSaved).toHaveBeenCalledWith(sentence);
  });

  it("a blank key keeps the saved one — only for the provider it belongs to", async () => {
    const { d } = mount({ start: keyed });
    next(d);
    expect((within(d).getByLabelText("API key") as HTMLInputElement).placeholder).toBe("Saved — leave blank to keep");
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(within(d).getByRole("button", { name: "Back" }));
    fireEvent.click(within(d).getByRole("radio", { name: /OpenAI/ }));
    next(d);
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("a key in use that was not saved here is optional, never locks the field, and a pasted key replaces it", async () => {
    // Owner rule 2026-12-07: the key saved in this dialog wins over a support
    // break-glass key, so the field must stay editable.
    testCopilotConfig.mockResolvedValue({
      ok: true, provider: "anthropic", model: "claude-haiku-4-5", latency_ms: 500,
      tiers: [
        { tier: "default", model: "claude-sonnet-4-6", ok: true, latency_ms: 500 },
        { tier: "fast", model: "claude-haiku-4-5", ok: true, latency_ms: 300 },
        { tier: "strong", model: "claude-opus-4-8", ok: true, latency_ms: 900 },
      ],
    });
    const { d } = mount({ start: { ...keyed, key_source: "env" } });
    next(d);
    const input = within(d).getByLabelText("API key") as HTMLInputElement;
    expect(input.disabled).toBe(false);
    expect(input.placeholder).toBe("A key is in use — paste one to replace it");
    expect((within(d).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(false);
    next(d);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    expect(testCopilotConfig).toHaveBeenCalledWith(expect.objectContaining({ provider: "anthropic", key: undefined }));
    next(d);
    expect(within(d).getByText("Key already in use")).toBeTruthy();
    // Back to Key, paste one: that key is tested and saved.
    fireEvent.click(within(d).getByRole("button", { name: "Back" }));
    fireEvent.click(within(d).getByRole("button", { name: "Back" }));
    fireEvent.change(within(d).getByLabelText("API key"), { target: { value: "draft-replacement" } });
    next(d);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    expect(testCopilotConfig).toHaveBeenLastCalledWith(expect.objectContaining({ provider: "anthropic", key: "draft-replacement" }));
    next(d);
    expect(within(d).getByText("New key")).toBeTruthy();
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(setCopilotConfig).toHaveBeenCalledWith(expect.objectContaining({ provider: "anthropic", key: "draft-replacement" }));
  });

  it("closing an unconnected platform wizard stops the first-login landing (was \"Not now\")", () => {
    const { d, onClose } = mount();
    fireEvent.click(within(d).getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
    expect(localStorage.getItem("correlix.connectModel.dismissed")).toBe("1");
  });
});

describe("ConnectModelWizard — this workspace's model", () => {
  const ws: ModelStart = { provider: "", model: "", key_present: false, providers: ["gemini", "anthropic", "openai"], recommended, platform_key_available: true, no_platform_key: false };

  it("tests and saves on the workspace endpoints, with the platform-fallback choice", async () => {
    const { d, onSaved } = mount({ scope: "workspace", start: ws });
    await toTest(d, "AIza-ws");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    expect(testAITenantConfig).toHaveBeenCalledWith(expect.objectContaining({ provider: "gemini", key: "AIza-ws" }));
    expect(testCopilotConfig).not.toHaveBeenCalled();
    next(d);
    fireEvent.click(within(d).getByRole("checkbox", { name: "Use the platform model when this workspace has no key" }));
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(setAITenantConfig).toHaveBeenCalledWith({
      provider: "gemini", model: "gemini-flash-latest", model_fast: "gemini-flash-lite-latest", model_strong: "gemini-2.5-pro",
      no_platform_key: true, key: "AIza-ws",
    });
    expect(setCopilotConfig).not.toHaveBeenCalled();
    expect(onSaved).toHaveBeenCalledWith("Saved. Iris now answers with this model.");
  });

  it("D4: with Iris off for the workspace, the closing sentence says the model is not used yet", async () => {
    const { d, onSaved } = mount({ scope: "workspace", start: ws, assistantOn: false });
    await toTest(d, "AIza-ws");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Test all three models" })); });
    next(d);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(onSaved).toHaveBeenCalledWith("Saved. Iris is turned off for this workspace, so the model is not used yet.");
  });
});
