// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type AuditEvent, type AuditQuery } from "../services/api";
import AuditLog from "./AuditLog";
import { auditChanges, auditEvent, auditMore, auditResult, auditRole, auditSignIn, auditUser } from "./auditWords";

const ev = (over: Partial<AuditEvent>): AuditEvent => ({
  id: "1", time: "2026-12-13T03:00:00Z", actor: "", method: "GET", path: "/api/x", status: 200, decision: "allow", ...over,
});
const dana = { actor: "u_3f", actor_name: "Dana Lee", actor_username: "dana", role: "operator", sign_in: "sso" as const, tenant_name: "Acme Retail" };

describe("audit log wording", () => {
  it("names the person, then the username", () => {
    expect(auditUser(ev(dana))).toEqual({ name: "Dana Lee", note: "dana", id: "u_3f" });
    expect(auditUser(ev({ actor: "admin" })).name).toBe("admin");
    expect(auditUser(ev({ actor: "u_3f9a" }))).toEqual({ name: "Deleted account", note: "u_3f9a", id: "u_3f9a" });
    expect(auditUser(ev({ actor: "apikey:k1", actor_name: "SIEM export", actor_username: "cx_ab" })).note).toBe("API key cx_ab…");
    expect(auditUser(ev({})).name).toBe("");
  });
  it("never shows a refused sign-in as something the account holder did", () => {
    const e = ev({ account: "u_3f", account_name: "Dana Lee", decision: "deny", status: 401, method: "POST", path: "/api/auth/login",
      detail: { action: "login.refused", reason: "wrong_password", account: "u_3f" } });
    expect(auditUser(e)).toEqual({ name: "Dana Lee", note: "not signed in", id: "u_3f" });
    expect([auditEvent(e), auditMore(e), auditResult(e).label]).toEqual(["Sign-in refused", "wrong password", "Refused"]);
  });
  it("says who asked for a background capture, and which login it used", () => {
    expect(auditUser(ev({ actor: "system:packet-capture", account: "u_3f", account_name: "Dana Lee" })))
      .toEqual({ name: "Correlix", note: "Packet capture · for Dana Lee", id: "u_3f" });
    expect(auditMore(ev({ detail: { action: "pcap_capture_started", device: "core-1", interface: "Gi1", device_login: "tenant" } })))
      .toBe("Gi1 · tenant device login");
  });
  it("says the role and the sign-in in words", () => {
    expect([auditRole(ev(dana)), auditSignIn(ev(dana))]).toEqual(["Operator", "Single sign-on (SSO)"]);
    expect([auditRole(ev({ role: "noc-tier-2" })), auditSignIn(ev({ sign_in: "password" }))]).toEqual(["Noc tier 2", "Password"]);
    expect([auditRole(ev({})), auditSignIn(ev({}))]).toEqual(["", ""]);
  });
  it("shows what a change replaced", () => {
    const e = ev({ detail: { action: "user.updated", target_name: "Dana Lee", changes: [
      { field: "role", old: "read-only", new: "operator" }, { field: "email", old: "a@x", new: "" },
      { field: "password", old: "", new: "changed, value (hidden)" }, null] } });
    expect(auditEvent(e)).toBe("User changed");
    expect(auditMore(e)).toBe("role: read-only → operator · email: a@x → (empty) · password: changed, value (hidden)");
    expect(auditChanges(ev({ detail: { flag: "FEATURE_X", from: false, to: true } }))).toEqual([{ field: "FEATURE_X", from: "off", to: "on" }]);
    expect(auditMore(ev({ detail: { action: "role.updated", changes: [] } }))).toBe("nothing changed");
  });
  it("gives every request a readable title", () => {
    const t = (method: string, path: string, detail?: Record<string, unknown>) => auditEvent(ev({ method, path, detail }));
    expect(t("SSH_OPEN", "/api/devices/r1/ssh")).toBe("Device terminal opened");
    expect(t("SESSION", "/session/SESSION_CREATED", { event: "SESSION_CREATED" })).toBe("Signed in");
    expect(t("SESSION", "/session/SESSION_REVOKED", { event: "SESSION_REVOKED", reason: "logout" })).toBe("Signed out");
    expect(t("PUT", "/api/settings/required-tags")).toBe("Changed settings required tags");
    expect(t("DELETE", "/api/dem/targets/9f3ab2c4d5e6f7a8")).toBe("Deleted dem targets");
    expect(t("POST", "/api/x", { action: "tac.capture.save", file: { a: 1 } })).toBe("Tac capture save");
    expect(t("POST", "/api/x", { action: "constructor" })).toBe("Constructor");
  });
  it("does not call an ended session or a missing page a refusal", () => {
    expect(auditResult(ev({ method: "SESSION", decision: "deny", status: 0 })).label).toBe("Ended");
    expect(auditResult(ev({ decision: "deny", status: 404 })).label).toBe("Not found");
    expect(auditResult(ev({ decision: "deny", status: 403 })).label).toBe("Refused");
    expect(auditResult(ev({ decision: "error", status: 502 })).label).toBe("Failed");
  });
});

describe("audit log page", () => {
  afterEach(() => vi.restoreAllMocks());
  const row = ev({ ...dana, id: "e1", method: "PUT", path: "/api/users/u_9", kind: "change", resource: "Sam Roe", remote: "10.0.0.9",
    detail: { action: "user.updated", changes: [{ field: "role", old: "read-only", new: "operator" }] } });
  const show = async (answer: (q: AuditQuery, limit?: number, offset?: number) => Promise<{ audit: AuditEvent[]; total: number; returned: number; complete: boolean }>) => {
    const spy = vi.spyOn(api, "audit").mockImplementation(answer);
    vi.spyOn(api, "listUsers").mockResolvedValue([{ id: "u_3f", username: "dana", display_name: "Dana Lee", role: "operator" } as never]);
    await act(async () => { render(<AuditLog />); });
    return spy;
  };

  it("shows user, role, sign-in and tenant, and the details on a click", async () => {
    const spy = await show(async () => ({ audit: [row], total: 1, returned: 1, complete: true }));
    for (const t of ["Dana Lee", "Operator", "Single sign-on (SSO)", "Acme Retail", "User changed", "Sam Roe", "Allowed"]) {
      expect(screen.getAllByText(t).length).toBeGreaterThan(0);
    }
    expect(spy.mock.calls[0][0]).toMatchObject({ kind: "change,signin,access", routine: "hide" });
    fireEvent.click(screen.getByText("User changed"));
    expect(screen.getByText("10.0.0.9")).toBeTruthy();
    await act(async () => { fireEvent.click(screen.getByText("Only this user")); });
    expect(spy.mock.calls.at(-1)?.[0].account).toBe("u_3f");
  });

  it("filters on the server, and shows upkeep only under Everything", async () => {
    const spy = await show(async () => ({ audit: [row], total: 1, returned: 1, complete: true }));
    await act(async () => { fireEvent.change(screen.getByLabelText("Show"), { target: { value: "" } }); });
    expect(spy.mock.calls.at(-1)?.[0]).toMatchObject({ kind: "", routine: "show" });
    await act(async () => { fireEvent.change(screen.getByLabelText("Result"), { target: { value: "refused" } }); });
    expect(spy.mock.calls.at(-1)?.[0].result).toBe("refused");
  });

  it("loads older events once each", async () => {
    const spy = await show(async (_q, _l, offset = 0) => ({ audit: offset ? [row, { ...row, id: "e2", resource: "Kim Oh" }] : [row], total: 2, returned: 1, complete: false }));
    await act(async () => { fireEvent.click(screen.getByText("Load older")); });
    expect(spy.mock.calls.at(-1)?.[2]).toBe(1);
    await waitFor(() => expect(screen.getByText("Kim Oh")).toBeTruthy());
    expect(screen.getAllByText("Sam Roe")).toHaveLength(1);
  });

  it("says so when the log cannot be read, and never shows that as empty", async () => {
    await show(async () => { throw new Error("503"); });
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.queryByText("No events match these filters.")).toBeNull();
  });

  it("says when a file does not hold everything", async () => {
    await show(async () => ({ audit: [row], total: 1, returned: 1, complete: true }));
    vi.spyOn(api, "auditExport").mockResolvedValue(false);
    await act(async () => { fireEvent.click(screen.getByText("CSV")); });
    expect(screen.getByText(/newest events only/)).toBeTruthy();
  });
});
