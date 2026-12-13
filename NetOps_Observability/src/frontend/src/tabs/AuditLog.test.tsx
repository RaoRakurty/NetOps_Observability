// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, expect, it } from "vitest";
import type { AuditEvent } from "../services/api";
import { auditWhat, auditWho } from "./AuditLog";

const ev = (over: Partial<AuditEvent>): AuditEvent => ({
  id: "1", time: "2026-12-13T03:00:00Z", actor: "", method: "GET", path: "/api/x", status: 200, decision: "allow", ...over,
});

describe("audit log wording", () => {
  it("names the person, not the account id", () => {
    expect(auditWho(ev({ actor: "u_3f", actor_name: "Dana Lee" }))).toBe("Dana Lee");
    expect(auditWho(ev({ actor: "admin" }))).toBe("admin");
    expect(auditWho(ev({}))).toBe("");
  });
  it("never shows a refused sign-in as something the account holder did", () => {
    const e = ev({ account: "u_3f", account_name: "Dana Lee", decision: "deny",
      detail: { action: "login.refused", reason: "wrong_password", account: "u_3f" } });
    expect(auditWho(e)).toBe("Not signed in (tried Dana Lee)");
    expect(auditWhat(e)).toBe("Sign-in refused · wrong password");
  });
  it("says who asked for a background capture, and which login it used", () => {
    expect(auditWho(ev({ actor: "system:packet-capture", account: "u_3f", account_name: "Dana Lee" })))
      .toBe("system:packet-capture for Dana Lee");
    expect(auditWhat(ev({ detail: { action: "pcap_capture_started", device: "core-1", interface: "Gi1", device_login: "tenant" } })))
      .toBe("Packet capture started · core-1 · Gi1 · tenant device login");
  });
  it("shows what a change replaced", () => {
    expect(auditWhat(ev({ detail: { action: "user.updated", target: "u_3f", target_name: "Dana Lee", changes: [
      { field: "role", old: "read-only", new: "operator" }, { field: "email", old: "a@x", new: "" },
      { field: "display_name", old: "", new: "Dana Lee" }, { field: "password", old: "", new: "changed, value (hidden)" }, null] } })))
      .toBe("User changed · Dana Lee · role: read-only → operator · email: a@x → (empty) · display name: Dana Lee · password: changed, value (hidden)");
    expect(auditWhat(ev({ detail: { action: "role.updated", target: "ops", changes: [] } })))
      .toBe("Role changed · ops · nothing changed");
    expect(auditWhat(ev({ detail: { action: "feature_flag_set", flag: "FEATURE_X", from: false, to: true } })))
      .toBe("Feature switch changed · FEATURE X: off → on");
  });
  it("falls back to the raw action, and ignores detail that is not text", () => {
    expect(auditWhat(ev({ detail: { action: "tac.capture.save", file: { a: 1 } } }))).toBe("tac.capture.save");
    expect(auditWhat(ev({}))).toBe("");
  });
});
