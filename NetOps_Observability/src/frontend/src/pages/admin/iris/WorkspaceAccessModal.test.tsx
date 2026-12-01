// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// WorkspaceAccessModal.test.tsx — one workspace's Iris access with ONE Save.
//   · D3: nothing is written while switches and limits change; one Save writes once;
//   · MCP and active probes are sent only when this edit changed them (a row from
//     an older server never switches either off by omission — moved from the old
//     IrisAdmin MCP tests);
//   · turning active probes on states the risk and needs the acknowledgement box
//     (it replaced window.confirm), and sends probes_acknowledged;
//   · a switch that depends on another is off when that one is; limits are checked;
//   · Cancel writes nothing; a refusal is shown, never hidden.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, within, act } from "@testing-library/react";

const setAITenantAccess = vi.fn();
vi.mock("../../../services/api", () => ({
  api: { setAITenantAccess: (...a: unknown[]) => setAITenantAccess(...a) },
}));

import WorkspaceAccessModal from "./WorkspaceAccessModal";
import type { AITenantRow } from "../../../services/api";

const row: AITenantRow = {
  tenant_id: "t-a", name: "Acme", assistant_enabled: true, investigations_enabled: true,
  mcp_enabled: false, probes_enabled: false, key_present: false, no_platform_key: false, max_calls: 0, daily_tokens: 0,
};

function mount(over: Partial<Parameters<typeof WorkspaceAccessModal>[0]> = {}) {
  const onSaved = vi.fn();
  const onClose = vi.fn();
  render(<WorkspaceAccessModal row={row} mcpFeature probesFeature aiModels={{ state: "on", licensed: true, models_on: true, investigations_on: true }}
    defaults={{ max_calls: 4, daily_tokens: 250000 }} onSaved={onSaved} onClose={onClose} {...over} />);
  return { onSaved, onClose, d: screen.getByRole("dialog") };
}

beforeEach(() => {
  vi.clearAllMocks();
  setAITenantAccess.mockImplementation((_id: string, b: Record<string, unknown>) => Promise.resolve({ tenant_id: "t-a", ...b }));
});
afterEach(cleanup);

describe("WorkspaceAccessModal", () => {
  it("D3: nothing is written until Save, and Save writes once with labelled limits", async () => {
    const { d, onSaved } = mount();
    fireEvent.change(within(d).getByLabelText("Lookups per question"), { target: { value: "6" } });
    fireEvent.change(within(d).getByLabelText("AI tokens per day"), { target: { value: "500000" } });
    expect(setAITenantAccess).not.toHaveBeenCalled();
    expect((within(d).getByLabelText("Lookups per question") as HTMLInputElement).placeholder).toBe("Default 4");
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(setAITenantAccess).toHaveBeenCalledTimes(1);
    expect(setAITenantAccess).toHaveBeenCalledWith("t-a", { assistant_enabled: true, investigations_enabled: true, max_calls: 6, daily_tokens: 500000 });
    expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ max_calls: 6, daily_tokens: 500000 }));
  });

  it("MCP is disabled until the platform switch is on", () => {
    const { d } = mount({ mcpFeature: false });
    expect((within(d).getByTestId("iris-mcp-toggle") as HTMLInputElement).disabled).toBe(true);
  });

  it("sends mcp_enabled only when this edit touched it", async () => {
    let { d } = mount({ row: { ...row, mcp_enabled: true } });
    fireEvent.click(within(d).getByTestId("iris-assistant-toggle"));
    fireEvent.click(within(d).getByTestId("iris-assistant-toggle"));
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(setAITenantAccess.mock.calls[0][1]).not.toHaveProperty("mcp_enabled");
    cleanup();
    ({ d } = mount());
    fireEvent.click(within(d).getByTestId("iris-mcp-toggle"));
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(setAITenantAccess.mock.calls[1][1]).toEqual(expect.objectContaining({ mcp_enabled: true }));
  });

  it("turning active probes on states the risk and needs the acknowledgement, then sends it", async () => {
    const { d } = mount();
    expect(within(d).queryByTestId("iris-probes-risk")).toBeNull();
    fireEvent.click(within(d).getByTestId("iris-probes-toggle"));
    expect(within(d).getByTestId("iris-probes-risk").textContent).toMatch(/3 pings, one traceroute/);
    expect(within(d).getByTestId("iris-probes-risk").textContent).toMatch(/Nothing is sent from a customer device/);
    const save = within(d).getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.click(within(d).getByTestId("iris-probes-ack"));
    await act(async () => { fireEvent.click(save); });
    expect(setAITenantAccess).toHaveBeenCalledWith("t-a", expect.objectContaining({ probes_enabled: true, probes_acknowledged: true }));
  });

  it("active probes are disabled until the installation offers them and investigations are on", () => {
    let { d } = mount({ probesFeature: false });
    expect((within(d).getByTestId("iris-probes-toggle") as HTMLInputElement).disabled).toBe(true);
    cleanup();
    ({ d } = mount({ row: { ...row, investigations_enabled: false } }));
    expect((within(d).getByTestId("iris-probes-toggle") as HTMLInputElement).disabled).toBe(true);
  });

  it("turning the assistant off turns investigations off with it", async () => {
    const { d } = mount();
    fireEvent.click(within(d).getByTestId("iris-assistant-toggle"));
    expect((within(d).getByTestId("iris-investigations-toggle") as HTMLInputElement).checked).toBe(false);
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(setAITenantAccess).toHaveBeenCalledWith("t-a", expect.objectContaining({ assistant_enabled: false, investigations_enabled: false }));
  });

  it("a limit out of range blocks Save", () => {
    const { d } = mount();
    fireEvent.change(within(d).getByLabelText("Lookups per question"), { target: { value: "12" } });
    expect(within(d).getByText("0 to 8.")).toBeTruthy();
    expect((within(d).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("Cancel writes nothing, and a refusal is shown in the dialog", async () => {
    let { d, onClose } = mount();
    fireEvent.click(within(d).getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
    expect(setAITenantAccess).not.toHaveBeenCalled();
    cleanup();
    setAITenantAccess.mockRejectedValue(new Error("500 Internal Server Error"));
    ({ d } = mount());
    await act(async () => { fireEvent.click(within(d).getByRole("button", { name: "Save" })); });
    expect(within(d).getByRole("alert").textContent).toBeTruthy();
  });
});
