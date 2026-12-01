// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// IrisAdmin.test.tsx — Administration → Iris, ONE page with four tabs (owner
// decision 2026-11-19, "consolidate"; redesigned 2026-11-30 as checklists).
// Asserted here:
//   · tab routing: #/admin/iris/<tab> opens that tab, a click writes the hash,
//     a hash change switches the tab, an unknown tab is the first one; every tab
//     carries its icon (visual language);
//   · AI models is a checklist with the same calls under the same gates: an
//     operator gets an honest note, the platform owner the platform model and
//     the workspace table, a workspace administrator its own model; the platform
//     owner inside a workspace sees BOTH, titled; D1 "Remove key" keeps the
//     models; D2 the probe switch sends only the probe change;
//   · the workspace-scoped Iris tools keep the drawer's condition (workspace
//     administrator, assistant on, query tools licensed) and say why otherwise.
// The dialogs and the Knowledge tab have their own tests (pages/admin/iris/*).
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup, act, within } from "@testing-library/react";
import IrisAdmin, { irisAdminTab, irisAdminHref } from "./IrisAdmin";

const copilotConfig = vi.fn();
const aiTenants = vi.fn();
const aiTenantConfig = vi.fn();
const features = vi.fn();
const testCopilotConfig = vi.fn();
const setCopilotConfig = vi.fn();
const setAITenantAccess = vi.fn();
const setAITenantConfig = vi.fn();
const testAITenantConfig = vi.fn();
const chatConnections = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    copilotConfig: (...a: unknown[]) => copilotConfig(...a),
    aiTenants: (...a: unknown[]) => aiTenants(...a),
    aiTenantConfig: (...a: unknown[]) => aiTenantConfig(...a),
    features: (...a: unknown[]) => features(...a),
    testCopilotConfig: (...a: unknown[]) => testCopilotConfig(...a),
    setCopilotConfig: (...a: unknown[]) => setCopilotConfig(...a),
    setAITenantAccess: (...a: unknown[]) => setAITenantAccess(...a),
    setAITenantConfig: (...a: unknown[]) => setAITenantConfig(...a),
    testAITenantConfig: (...a: unknown[]) => testAITenantConfig(...a),
    chatConnections: (...a: unknown[]) => chatConnections(...a),
  },
}));
vi.mock("./iris/KnowledgeTab", () => ({
  default: ({ workspaceTools, workspaceNote }: { workspaceTools: boolean; workspaceNote: string }) => (
    <div data-testid="stub-knowledge" data-tools={String(workspaceTools)}>{workspaceTools ? "" : workspaceNote}</div>
  ),
}));
vi.mock("./IrisLearning", () => ({ default: () => <div data-testid="stub-learning" /> }));
vi.mock("../../components/IrisVocabulary", () => ({
  default: ({ part }: { part?: string }) => <div data-testid={`stub-vocab-${part ?? "all"}`} />,
}));
vi.mock("../../components/admin/AdminPageHeader", () => ({
  default: ({ title }: { title: string }) => <h1>{title}</h1>,
}));

const recommended = {
  gemini: { default: "gemini-flash-latest", fast: "gemini-flash-lite-latest", strong: "gemini-flash-latest" },
  anthropic: { default: "claude-sonnet-4-6", fast: "claude-haiku-4-5", strong: "claude-opus-4-8" },
  openai: { default: "gpt-4o-mini", fast: "gpt-4o-mini", strong: "gpt-4.1" },
};
const row = {
  tenant_id: "t-a", name: "Acme", assistant_enabled: true, investigations_enabled: true,
  mcp_enabled: false, probes_enabled: false, key_present: false, no_platform_key: false, max_calls: 0, daily_tokens: 0,
};
const PLATFORM_CFG = { provider: "anthropic", model: "claude-sonnet-4-6", feature_enabled: true, key_present: true,
  key_source: "stored", providers: ["gemini", "anthropic", "openai"], recommended };
const WS_CFG = { assistant_enabled: true, investigations_enabled: true, probes_available: true, probes_enabled: false,
  provider: "anthropic", model: "claude-sonnet-4-6", model_fast: "claude-haiku-4-5", model_strong: "claude-opus-4-8",
  key_present: true, platform_key_available: true, no_platform_key: false, providers: ["gemini", "anthropic", "openai"], recommended };

function operator() {
  copilotConfig.mockRejectedValue(new Error("403"));
  aiTenants.mockRejectedValue(new Error("403"));
  aiTenantConfig.mockRejectedValue(new Error("403"));
}
function keyedOwner(tenants = [row], extra: Record<string, unknown> = {}) {
  copilotConfig.mockResolvedValue(PLATFORM_CFG);
  aiTenants.mockResolvedValue({ tenants, tools_feature: true, mcp_feature: false, probes_feature: false, defaults: { max_calls: 4, daily_tokens: 250000 }, ...extra });
  aiTenantConfig.mockRejectedValue(new Error("400 platform owners configure the assistant in platform settings"));
}
function keylessOwner() {
  copilotConfig.mockResolvedValue({ provider: "gemini", model: "", feature_enabled: true, key_present: false, key_source: "none",
    providers: ["gemini", "anthropic", "openai"], recommended, budget: { daily_tokens_default: 1000000, workspaces_exhausted: 0 } });
  aiTenants.mockResolvedValue({ tenants: [] });
  aiTenantConfig.mockRejectedValue(new Error("400"));
}
function workspaceAdmin(assistant = true, over: Record<string, unknown> = {}) {
  copilotConfig.mockRejectedValue(new Error("403"));
  aiTenants.mockRejectedValue(new Error("403"));
  aiTenantConfig.mockResolvedValue({ ...WS_CFG, assistant_enabled: assistant, ...over });
}

async function renderAt(hash: string) {
  window.location.hash = hash;
  render(<IrisAdmin />);
  await act(async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); });
}

beforeEach(() => {
  for (const f of [copilotConfig, aiTenants, aiTenantConfig, features, testCopilotConfig, setCopilotConfig,
    setAITenantAccess, setAITenantConfig, testAITenantConfig, chatConnections]) f.mockReset();
  features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat", "ai.nlquery"], ai_models: { state: "on", licensed: true, models_on: true, investigations_on: true } });
  setAITenantAccess.mockResolvedValue({});
  chatConnections.mockResolvedValue({ switch_on: true, connections: [] });
});
afterEach(() => { cleanup(); window.location.hash = ""; });

describe("Administration → Iris — tab routing (#/admin/iris/<tab>)", () => {
  it.each([
    ["#/admin/iris", "ai-models"],
    ["#/admin/iris/ai-models", "ai-models"],
    ["#/admin/iris/knowledge", "knowledge"],
    ["#/admin/iris/review?x=1", "review"],
    ["#/admin/iris/investigations", "investigations"],
    ["#/admin/iris/no-such-tab", "ai-models"],
  ])("%s opens %s", (hash, tab) => {
    expect(irisAdminTab(hash)).toBe(tab);
  });

  it("has the four tabs, in order, as an ARIA tab list", async () => {
    operator();
    await renderAt("#/admin/iris");
    const tabs = within(screen.getByRole("tablist")).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual(["AI models", "Knowledge", "Learning & review", "Investigations"]);
    expect(tabs[0].getAttribute("aria-selected")).toBe("true");
    for (const t of tabs) expect(t.querySelector("svg")).not.toBeNull(); // every tab has its icon
    expect(screen.getByRole("tabpanel").getAttribute("data-tab")).toBe("ai-models");
  });

  it("a deep link opens its tab, a click writes the hash, a hash change switches the tab", async () => {
    operator();
    await renderAt("#/admin/iris/knowledge");
    expect(screen.getByTestId("stub-knowledge")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Learning & review" }));
    expect(window.location.hash).toBe(irisAdminHref("review"));
    expect(screen.getByTestId("stub-learning")).toBeTruthy();
    expect(screen.queryByTestId("stub-knowledge")).toBeNull();

    await act(async () => {
      window.location.hash = "#/admin/iris/investigations";
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    expect(screen.getByRole("tab", { name: "Investigations" }).getAttribute("aria-selected")).toBe("true");
  });
});

describe("Administration → Iris — who sees what", () => {
  it("an operator gets an honest note on every tab, never a form", async () => {
    operator();
    await renderAt("#/admin/iris/ai-models");
    expect(screen.getByTestId("iris-models-none").textContent).toMatch(/Only an administrator/);
    expect(screen.queryByRole("button", { name: /Connect|Change/ })).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "Investigations" }));
    expect(screen.queryByTestId("stub-vocab-investigations")).toBeNull();
    expect(screen.getByText("These are per workspace. Open a workspace to see them.")).toBeTruthy();
  });

  it("the platform owner gets the licence row, the platform model and the workspace table", async () => {
    keyedOwner();
    await renderAt("#/admin/iris/ai-models");
    expect(within(screen.getByTestId("iris-row-licence")).getByText("On")).toBeTruthy();
    const model = screen.getByTestId("iris-row-platform-model");
    expect(within(model).getByRole("heading").textContent).toContain("Model connection");
    expect(within(model).getByText("Connected")).toBeTruthy();
    expect(within(screen.getByTestId("iris-workspace-table")).getByText("Acme")).toBeTruthy();
    expect(screen.queryByTestId("iris-row-workspace-model")).toBeNull();
    // Slack and Teams is per workspace: the platform view says why.
    expect(within(screen.getByTestId("iris-row-chat")).getByText("These are per workspace. Open a workspace to see them.")).toBeTruthy();
  });

  it("the platform owner inside a workspace sees both models, titled", async () => {
    copilotConfig.mockResolvedValue(PLATFORM_CFG);
    aiTenants.mockResolvedValue({ tenants: [row], tools_feature: true });
    aiTenantConfig.mockResolvedValue(WS_CFG);
    await renderAt("#/admin/iris/ai-models");
    expect(within(screen.getByTestId("iris-row-platform-model")).getByRole("heading").textContent).toContain("Platform model");
    expect(within(screen.getByTestId("iris-row-workspace-model")).getByRole("heading").textContent).toContain("This workspace's model");
  });

  it("a workspace administrator with the assistant on gets its own model and every workspace tool", async () => {
    workspaceAdmin(true);
    await renderAt("#/admin/iris/ai-models");
    expect(within(screen.getByTestId("iris-row-workspace-model")).getByText("Own key")).toBeTruthy();
    fireEvent.click(within(screen.getByTestId("iris-row-chat")).getByRole("button", { name: "Connect" }));
    expect(screen.getByTestId("stub-vocab-chat")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click(screen.getByRole("tab", { name: "Knowledge" }));
    expect(screen.getByTestId("stub-knowledge").getAttribute("data-tools")).toBe("true");
    fireEvent.click(screen.getByRole("tab", { name: "Learning & review" }));
    expect(screen.getByTestId("stub-vocab-review")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Investigations" }));
    expect(screen.getByTestId("stub-vocab-investigations")).toBeTruthy();
  });

  it("with the assistant off, the workspace tools say so instead of disappearing", async () => {
    workspaceAdmin(false);
    await renderAt("#/admin/iris/knowledge");
    expect(screen.getByTestId("stub-knowledge").getAttribute("data-tools")).toBe("false");
    expect(screen.getByText("Iris is turned off for this workspace.")).toBeTruthy();
  });

  it("without the query-tools licence, the workspace tools say so", async () => {
    workspaceAdmin(true);
    features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat"] });
    await renderAt("#/admin/iris/review");
    expect(screen.queryByTestId("stub-vocab-review")).toBeNull();
    expect(screen.getByText("Iris's query tools are not in this licence.")).toBeTruthy();
  });
});

describe("Administration → Iris → AI models — the dialogs open from their rows", () => {
  it("with no key, the platform row offers Connect, which opens the guided dialog", async () => {
    keylessOwner();
    await renderAt("#/admin/iris/ai-models");
    const model = screen.getByTestId("iris-row-platform-model");
    expect(within(model).getByText("Not connected")).toBeTruthy();
    fireEvent.click(within(model).getByRole("button", { name: "Connect" }));
    expect(screen.getByTestId("connect-model-wizard")).toBeTruthy();
    expect(screen.getByRole("dialog").textContent).toContain("Connect a model");
  });

  it("a workspace row's Edit opens its access dialog; nothing is written on open", async () => {
    keyedOwner([row]);
    await renderAt("#/admin/iris/ai-models");
    fireEvent.click(screen.getByRole("button", { name: "Edit Acme" }));
    expect(screen.getByTestId("workspace-access-modal")).toBeTruthy();
    expect(setAITenantAccess).not.toHaveBeenCalled();
  });

  it("D1: Remove key sends the saved provider and models with clear_key, so they are kept", async () => {
    workspaceAdmin(true);
    setAITenantConfig.mockResolvedValue({ ...WS_CFG, key_present: false });
    await renderAt("#/admin/iris/ai-models");
    fireEvent.click(within(screen.getByTestId("iris-row-workspace-model")).getByRole("button", { name: "Remove key" }));
    await act(async () => { fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Remove key" })); });
    expect(setAITenantConfig).toHaveBeenCalledWith({
      provider: "anthropic", model: "claude-sonnet-4-6", model_fast: "claude-haiku-4-5", model_strong: "claude-opus-4-8",
      no_platform_key: false, clear_key: true,
    });
    expect(screen.getByText("Key removed.")).toBeTruthy();
  });

  it("D2: the workspace's probe switch states the risk, needs the acknowledgement and sends ONLY the probe change", async () => {
    workspaceAdmin(true);
    setAITenantConfig.mockResolvedValue({ ...WS_CFG, probes_enabled: true });
    await renderAt("#/admin/iris/ai-models");
    fireEvent.click(within(screen.getByTestId("iris-tenant-probes")).getByRole("button", { name: "Turn on" }));
    const d = screen.getByRole("dialog");
    expect(d.textContent).toMatch(/3 pings, one traceroute/);
    const on = within(d).getByRole("button", { name: "Turn on" }) as HTMLButtonElement;
    expect(on.disabled).toBe(true);
    fireEvent.click(within(d).getByTestId("iris-probes-ack"));
    await act(async () => { fireEvent.click(on); });
    expect(setAITenantConfig).toHaveBeenCalledWith({ probes_enabled: true, probes_acknowledged: true });
    expect(screen.getByText("Active probes are on.")).toBeTruthy();
  });

  it("the probe row is not offered until the installation offers active probes", async () => {
    workspaceAdmin(true, { probes_available: false });
    await renderAt("#/admin/iris/ai-models");
    const probes = screen.getByTestId("iris-tenant-probes");
    expect(within(probes).getByText("Not available")).toBeTruthy();
    expect(within(probes).queryByRole("button", { name: /Turn/ })).toBeNull();
  });

  it("the licence row says when the add-on is missing and links the licence page", async () => {
    keyedOwner();
    features.mockResolvedValue({ copilot: true, ai_entitlements: ["ai.chat", "ai.nlquery"], ai_models: { state: "unlicensed", licensed: false, models_on: false, investigations_on: false } });
    await renderAt("#/admin/iris/ai-models");
    const lic = screen.getByTestId("iris-row-licence");
    expect(within(lic).getByText("Not licensed")).toBeTruthy();
    fireEvent.click(within(lic).getByRole("button", { name: "Licence" }));
    expect(window.location.hash).toBe("#/admin/licence");
  });
});
