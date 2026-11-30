// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// readiness — the page's mirror of ResolvePolicyState (internal/ticketing
// policy_select.go) and the sweeper's no-connection skip. Each case below is a
// branch of the server's decision; if the server changes, this file is where
// the mirror has to be re-read.

import { describe, it, expect } from "vitest";
import type { IncidentPolicy, ItsmConfig } from "../../../services/api";
import { connected, heldDestinations, readiness, ruleFor } from "./readiness";
import { actionLabel, actorLabel, deliveryStatus, laneOf, systemLabel } from "../ticketLabels";

const pol = (o: Partial<IncidentPolicy>): IncidentPolicy => ({ id: "p", name: "p", external_system: "servicenow", enabled: true, ...o } as IncidentPolicy);
const cfg = (o: Partial<Record<string, unknown>> = {}): ItsmConfig => ({
  servicenow: { enabled: true, configured: true, instance_url: "x", user: "u" },
  jira: { enabled: false, configured: false, base_url: "", email: "" },
  pagerduty: { enabled: true, has_routing_key: true },
  slack: { enabled: true, has_webhook: false },
  teams: { enabled: false, has_webhook: true },
  ...o,
} as unknown as ItsmConfig);
const row = (rows: ReturnType<typeof readiness>, id: string) => rows.find((r) => r.id === id)!;

describe("connected — configured AND enabled, as the sweeper delivers", () => {
  it("needs both halves for every destination", () => {
    const c = cfg();
    expect(connected(c, "servicenow")).toBe(true);
    expect(connected(c, "jira")).toBe(false);
    expect(connected(c, "pagerduty")).toBe(true);
    expect(connected(c, "slack")).toBe(false); // enabled, no webhook
    expect(connected(c, "teams")).toBe(false); // webhook, not enabled
    expect(connected(undefined, "servicenow")).toBe(false);
  });
});

describe("ruleFor — ResolvePolicyState", () => {
  it("no rule: ServiceNow gets the built-in rule, every other destination is opt-in", () => {
    expect(ruleFor([], "servicenow").kind).toBe("built-in");
    for (const id of ["jira", "pagerduty", "slack", "teams"] as const) expect(ruleFor([], id).kind).toBe("opted-out");
  });
  it("exactly one enabled rule governs", () => {
    const r = ruleFor([pol({ id: "a", enabled: true }), pol({ id: "b", enabled: false })], "servicenow");
    expect(r.kind).toBe("active");
    expect(r.kind === "active" && r.policy.id).toBe("a");
  });
  it("rules that exist but are all off are an opt-out — the built-in rule does NOT come back", () => {
    expect(ruleFor([pol({ enabled: false })], "servicenow").kind).toBe("opted-out");
  });
  it("two enabled rules hold THAT destination only (per destination, fail closed)", () => {
    const ps = [pol({ id: "a" }), pol({ id: "b" }), pol({ id: "c", external_system: "pagerduty" })];
    expect(ruleFor(ps, "servicenow").kind).toBe("held");
    expect(ruleFor(ps, "pagerduty").kind).toBe("active");
    expect(heldDestinations(ps)).toEqual(["servicenow"]);
  });
  it("a rule with no destination counts as ServiceNow (the server's default)", () => {
    expect(ruleFor([pol({ external_system: "" })], "servicenow").kind).toBe("active");
  });
});

describe("readiness — will a root cause open a ticket, and why not", () => {
  it("built-in ServiceNow + connection opens tickets with no rule at all", () => {
    const r = row(readiness(cfg(), [], true), "servicenow");
    expect(r.opens).toBe(true);
    expect(r.ruleLabel).toBe("Built-in rule");
  });
  it("a connected opt-in destination without a rule says to add one", () => {
    const r = row(readiness(cfg(), [], true), "pagerduty");
    expect(r.opens).toBe(false);
    expect(r.reason).toBe("Add a rule to use it");
  });
  it("an active rule without a connection says not connected", () => {
    const r = row(readiness(cfg(), [pol({ external_system: "jira", name: "Jira all" })], true), "jira");
    expect(r.opens).toBe(false);
    expect(r.reason).toBe("Not connected");
    expect(r.ruleLabel).toBe("Jira all");
  });
  it("the platform switch beats everything", () => {
    for (const r of readiness(cfg(), [pol({})], false)) {
      expect(r.opens).toBe(false);
      expect(r.reason).toBe("Ticketing is off for the platform");
    }
  });
  it("a held destination says to turn one rule off", () => {
    const r = row(readiness(cfg(), [pol({ id: "a" }), pol({ id: "b" })], true), "servicenow");
    expect(r.opens).toBe(false);
    expect(r.reason).toBe("Turn one rule off");
  });
  it("an unknown platform switch (read failed) is not reported as off", () => {
    expect(row(readiness(cfg(), [], undefined), "servicenow").opens).toBe(true);
  });
});

describe("ticketLabels — wire tokens in NOC-admin words", () => {
  it("names systems and actions, and shows an unknown token as sent", () => {
    expect(systemLabel("servicenow")).toBe("ServiceNow");
    expect(systemLabel("teams")).toBe("Microsoft Teams");
    expect(systemLabel("opsgenie")).toBe("opsgenie");
    expect(systemLabel("")).toBe("Not stated");
    expect(actionLabel("add_work_note")).toBe("Add note");
    expect(actionLabel("create")).toBe("Open ticket");
    expect(actionLabel("frob_widget")).toBe("frob widget");
  });
  it("delivery states carry a word and a semantic kind — dead letters read 'Gave up'", () => {
    expect(deliveryStatus("sent")).toMatchObject({ kind: "ok", label: "Delivered" });
    expect(deliveryStatus("dead_letter")).toMatchObject({ kind: "bad", label: "Gave up" });
    expect(deliveryStatus("retrying")).toMatchObject({ kind: "warn", label: "Retrying" });
    expect(deliveryStatus("pending")).toMatchObject({ kind: "info", label: "Queued" });
    expect(deliveryStatus("weird")).toMatchObject({ kind: "neutral", label: "weird" });
  });
  it("lanes group the states the way an operator asks", () => {
    expect(["pending", "retrying"].map(laneOf)).toEqual(["queued", "queued"]);
    expect(["failed", "dead_letter"].map(laneOf)).toEqual(["failed", "failed"]);
    expect(laneOf("sent")).toBe("delivered");
    expect(laneOf("")).toBe("other");
  });
  it("actors: the system is Correlix, a user is named", () => {
    expect(actorLabel("system")).toBe("Correlix");
    expect(actorLabel("user:ops")).toBe("ops");
  });
});
