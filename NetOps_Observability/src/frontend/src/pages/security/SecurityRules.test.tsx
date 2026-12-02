// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SecurityRules.test.tsx — the rule editor. The load-bearing assertion is the
// PUT body: enablement only, changed rules only, no server-owned field.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";

const securityRules = vi.fn();
const securityRulesUpdate = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    securityRules: (...a: unknown[]) => securityRules(...a),
    securityRulesUpdate: (...a: unknown[]) => securityRulesUpdate(...a),
  },
}));

import SecurityRules from "./SecurityRules";
import { RULES, RULES_WIRE, RULES_WIRE_LEGACY } from "./fixtures";

afterEach(cleanup);
beforeEach(() => {
  securityRules.mockReset(); securityRulesUpdate.mockReset();
  securityRules.mockResolvedValue(RULES);
  securityRulesUpdate.mockImplementation(async (updates: { rule_id: string; enabled: boolean }[]) =>
    RULES.map((r) => ({ ...r, enabled: updates.find((u) => u.rule_id === r.rule_id)?.enabled ?? r.enabled })));
});

describe("Detection rules", () => {
  it("lists every rule with its fidelity badge and seam-awareness", async () => {
    render(<SecurityRules />);
    expect(await screen.findByText("netrule.telnet_vty")).toBeTruthy();
    expect(screen.getByText("high")).toBeTruthy();
    expect(screen.getByText("medium")).toBeTruthy();
    expect(screen.getByText("low")).toBeTruthy();
    expect(screen.getAllByText("seam-aware")).toHaveLength(1);
  });

  it("saving is inert until something actually changes", async () => {
    render(<SecurityRules />);
    await screen.findByText("netrule.telnet_vty");
    expect(screen.getByRole("button", { name: "No changes" }).hasAttribute("disabled")).toBe(true);
  });

  it("PUTs {rule_id, enabled} for the CHANGED rule only", async () => {
    render(<SecurityRules />);
    fireEvent.click(await screen.findByLabelText("Enable netrule.snmp_v3"));
    fireEvent.click(screen.getByRole("button", { name: "Save 1 change" }));
    await waitFor(() => expect(securityRulesUpdate).toHaveBeenCalled());
    expect(securityRulesUpdate.mock.calls[0][0]).toEqual([{ rule_id: "netrule.snmp_v3", enabled: true }]);
  });

  it("never sends a server-owned field back", async () => {
    render(<SecurityRules />);
    fireEvent.click(await screen.findByLabelText("Enable netrule.telnet_vty"));
    fireEvent.click(screen.getByRole("button", { name: "Save 1 change" }));
    await waitFor(() => expect(securityRulesUpdate).toHaveBeenCalled());
    for (const body of securityRulesUpdate.mock.calls[0][0]) {
      expect(Object.keys(body).sort()).toEqual(["enabled", "rule_id"]);
    }
  });

  it("toggling back to the original value cancels the change", async () => {
    render(<SecurityRules />);
    const box = await screen.findByLabelText("Enable netrule.snmp_v3");
    fireEvent.click(box);
    expect(screen.getByRole("button", { name: "Save 1 change" })).toBeTruthy();
    fireEvent.click(screen.getByLabelText("Enable netrule.snmp_v3"));
    await waitFor(() => expect(screen.getByRole("button", { name: "No changes" })).toBeTruthy());
  });

  it("a refused save surfaces the error instead of pretending it applied", async () => {
    securityRulesUpdate.mockRejectedValue(new Error("403 Forbidden: administration:admin required"));
    render(<SecurityRules />);
    fireEvent.click(await screen.findByLabelText("Enable netrule.snmp_v3"));
    fireEvent.click(screen.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/403 Forbidden/);
  });

  it("an empty inventory says nothing is being evaluated, not that nothing was found", async () => {
    securityRules.mockResolvedValue([]);
    render(<SecurityRules />);
    expect(await screen.findByText(/No rules are registered/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Ask Iris about a disabled rule/i })).toBeTruthy();
  });
});

// ── the served body ─────────────────────────────────────────────────────────
//
// The page mounts against the EXACT body the API returns (RULES_WIRE) and the
// body an OLDER backend returned (RULES_WIRE_LEGACY: threat rules with a
// `"mitre":"T1071"` STRING, the shape that once white-screened this page). The
// threat family and its technique column were removed (owner 2026-12-02,
// security PR0); an api still serving them during a rolling deploy must not
// take the page down, and the field it carries is simply not rendered.
describe("Detection rules — the served body", () => {
  it("renders the current wire body: hardening and exposure rules", async () => {
    securityRules.mockResolvedValue(RULES_WIRE);
    render(<SecurityRules />);
    expect(await screen.findByText("bootp-server")).toBeTruthy();
    expect(screen.getByText("exposure-ssh")).toBeTruthy();
    expect(screen.getByText(new RegExp(`${RULES_WIRE.length} of ${RULES_WIRE.length} rules enabled`))).toBeTruthy();
    expect(screen.queryByRole("columnheader", { name: /Technique/ })).toBeNull();
  });

  it("survives an older backend's body with a STRING-valued mitre", async () => {
    securityRules.mockResolvedValue(RULES_WIRE_LEGACY);
    render(<SecurityRules />);
    expect(await screen.findByText("flow-beaconing")).toBeTruthy();
    expect(screen.getByText("bootp-server")).toBeTruthy();
    expect(screen.queryByText("T1071")).toBeNull();
  });
});
