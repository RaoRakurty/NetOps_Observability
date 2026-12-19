// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, type ProcessorCatalog, type ProcessorRule } from "../services/api";
import ProcessorsAdmin, { NO_RULE_PERMISSION } from "./ProcessorsAdmin";

const catalog: ProcessorCatalog = {
  actions: [
    { type: "redact_pattern", label: "Redact pattern", edge_capable: true, targets_field: true },
    { type: "mask", label: "Mask", edge_capable: true, targets_field: true },
    { type: "seal", label: "Seal (reversible)", edge_capable: true, targets_field: true },
  ],
  matchers: [{ type: "equals", label: "Equals", edge_capable: true }],
  managed_rules: [
    { id: "us_ssn", name: "US SSN Detector", category: "pii", description: "SSNs.", pattern: "x", version: 2, replacement: "[SSN]" },
    { id: "email", name: "Email Detector", category: "pii", description: "Emails.", pattern: "x", version: 1, replacement: "[EMAIL]" },
    { id: "password_field", name: "Secret Field Detector", category: "secret", description: "By name.", pattern: "", keys: ["password"], version: 4, replacement: "[REDACTED]" },
  ],
  lanes: ["syslog", "snmptrap", "cloudlogs", "security", "flows"],
  seal_available: false,
};
const rule = (over: Partial<ProcessorRule>): ProcessorRule => ({
  id: "r1", name: "Card mask", lane: "syslog", type: "mask", field: "card", keep_last: 0, enabled: true, order: 1, version: 2,
  created_at: "2026-12-14T00:00:00Z", updated_at: "2026-12-14T00:00:00Z", ...over,
});

describe("data handling rules", () => {
  beforeEach(() => {
    vi.spyOn(api, "processorCatalog").mockResolvedValue(catalog);
  });
  afterEach(() => { vi.restoreAllMocks(); });

  it("names the permission the rules need when the caller lacks it", async () => {
    vi.spyOn(api, "processorRules").mockRejectedValue(new Error('403 Forbidden: {"error":"forbidden"}'));
    render(<ProcessorsAdmin />);
    expect(await screen.findByText(NO_RULE_PERMISSION)).toBeTruthy();
  });

  it("keeps 'show nothing' when a rule is edited", async () => {
    const list = vi.spyOn(api, "processorRules").mockResolvedValue({ rules: [rule({})], count: 1 });
    const save = vi.spyOn(api, "processorRuleUpdate").mockResolvedValue(rule({}));
    render(<ProcessorsAdmin />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.click(await screen.findByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0][1].keep_last).toBe(0);
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  });

  it("says when an enabled rule is not running", async () => {
    vi.spyOn(api, "processorRules").mockResolvedValue({ rules: [rule({ problem: "the pipeline cannot run this pattern" })], count: 1 });
    render(<ProcessorsAdmin />);
    expect(await screen.findByText("Not running")).toBeTruthy();
    expect(screen.queryByText("Enabled")).toBeNull();
  });

  it("adds a whole category to several lanes, without repeating what is there", async () => {
    vi.spyOn(api, "processorRules").mockResolvedValue({ rules: [rule({ id: "r2", managed_rule_id: "email", lane: "syslog" })], count: 1 });
    const list = vi.mocked(api.processorRules);
    const clone = vi.spyOn(api, "processorClone").mockResolvedValue(rule({}));
    render(<ProcessorsAdmin />);
    const open = screen.getByRole("button", { name: "Add detectors" });
    await waitFor(() => expect((open as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(open);
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.click(dialog.getByLabelText("All Personal"));
    fireEvent.click(dialog.getByLabelText("All Secrets"));
    fireEvent.click(dialog.getByLabelText("SNMP traps"));
    fireEvent.click(dialog.getByRole("button", { name: "Add 5" }));
    await waitFor(() => expect(clone).toHaveBeenCalledTimes(5));
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
    expect(clone.mock.calls.map(([b]) => `${b.managed_rule_id}/${b.lane}/${b.field}`).sort()).toEqual([
      "email/snmptrap/*", "password_field/snmptrap/", "password_field/syslog/", "us_ssn/snmptrap/*", "us_ssn/syslog/*",
    ]);
  });

  it("does not offer sealing where it cannot work", async () => {
    vi.spyOn(api, "processorRules").mockResolvedValue({ rules: [], count: 0 });
    render(<ProcessorsAdmin />);
    const add = screen.getByRole("button", { name: "+ New processor" });
    await waitFor(() => expect((add as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(add);
    expect(((await screen.findByText("Seal (reversible)")).closest("button") as HTMLButtonElement).disabled).toBe(true);
  });
});
