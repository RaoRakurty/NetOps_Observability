// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildRcaCase, buildCaseEvents, caseExtrasFromReport, ownEntityKeys, type CaseEventExtras } from "./rcaCase";
import { observedConditionKind } from "./rcaDocument";
import { isRoutingOrLinkKind, observationClassLabel, ROUTING_LINK_TOKENS } from "./labels";
import { signal, timeline, corrObject } from "../../test/factories";

// rcaCase.significance.test.ts — significance PR 2 (owner-approved design,
// 2026-12-05): the RCA/Problem page reads what the server already decides.
//
//  1. "Recovering" is the server's own-entity recovery (states.incident), never
//     "a clear anywhere in the window" — the window also carries other devices'
//     clears (lab: a vEdge-100 clear made a cEDGE case read "Recovering").
//  2. Next actions are the server's evidence-gated plan (next_actions), never a
//     template's raw first steps (lab: EXSTART/MTU advice on a config read).
//  3. Titles and lane words come from the evidence KIND, never the lane alone
//     (a configuration trap rides the control-plane lane; it is not routing).

const EXSTART_STEP = "If the neighbor is stuck in EXSTART/EXCHANGE, verify ip mtu on both ends; stabilize the interface if it is flapping";

// The lab's cEDGE-80 object (P-CFD19E): an admin logout relayed by vManage, a
// configuration trap, a warn-level CPU shift — and, in the same time bounds, an
// unrelated vEdge-100 interface clear the window slice carries tenant-wide. The
// OSPF template ranked first with none of its required evidence seen.
function cedge80() {
  const tl = timeline({
    verdict_tier: "undetermined", top_hypothesis: "undetermined",
    signals: [
      signal({ kind: "controller_alarm", modality_class: "management_plane", source: "controller", observer_type: "controller",
        observer_id: "ctl-vmanage-1", collection_path: "via_controller", entity_type: "device", entity_id: "cEDGE-80",
        ts: "2026-06-16 19:25:01", is_trigger: false }),
      signal({ kind: "device_config_change", modality_class: "control_plane", source: "trap", entity_type: "device",
        entity_id: "cEDGE-80", metric_name: "", ts: "2026-06-16 19:25:02" }),
      // the self-echo loop re-read the config about once a minute
      signal({ kind: "device_config_change", modality_class: "control_plane", source: "trap", entity_type: "device",
        entity_id: "cEDGE-80", metric_name: "", ts: "2026-06-16 19:26:02", is_trigger: false }),
      signal({ kind: "device_resource_anomaly", modality_class: "device_telemetry", source: "metric", entity_type: "device",
        entity_id: "cEDGE-80", metric_name: "cpu", ts: "2026-06-16 19:25:30", is_trigger: false }),
      signal({ kind: "link_state_change_clear", modality_class: "control_plane", source: "syslog", entity_type: "interface",
        entity_id: "vEdge-100:ge0/1", attached: false, is_trigger: false, ts: "2026-06-16 19:25:40" }),
    ],
  });
  const ospf = {
    id: "sig.ent.access.ospf-adjacency-flap", title: "OSPF adjacency flap", confidence: 0, coverage: 0,
    satisfied: [], missing: ["ospf_adjacency_change"],
    verdict: { verdict_tier: "undetermined", owner: "netops", first_steps: [
      "Identify the OSPF neighbor and the flap trigger (dead-timer expiry, MTU mismatch, area/auth change, interface bounce)",
      EXSTART_STEP,
    ] },
  };
  const obj = corrObject({
    verdict_tier: "undetermined", top_hypothesis: "undetermined", state: "open", signal_count: 4,
    hypotheses: JSON.stringify({ ranking: { hypotheses: [ospf] } }),
  });
  return { tl, obj };
}

const build = (extras?: CaseEventExtras) => {
  const { tl, obj } = cedge80();
  return buildRcaCase(tl, obj, {}, "netops", [], undefined, extras);
};
const lifecyclePill = (c: ReturnType<typeof build>) => c.pills.find((p) => p.text.startsWith("Incident:"))?.text;

describe("significance PR 2 · Recovering is the server's own-entity rule", () => {
  it("another device's clear in the window never makes the case read Recovering", () => {
    expect(lifecyclePill(build())).toBe("Incident: Active");
    expect(lifecyclePill(build({ incidentState: "active" }))).toBe("Incident: Active");
  });

  it("reads Recovering only when the server says so", () => {
    expect(lifecyclePill(build({ incidentState: "recovering" }))).toBe("Incident: Recovering");
  });

  it("a closed object never reads an open state from the server field", () => {
    // Tracker 533: a closed case takes the server's closed-state word
    // (recovered / no_longer_observed); a stale open word reads only Closed.
    const { tl, obj } = cedge80();
    const c = buildRcaCase(tl, { ...obj, state: "closed" }, {}, "netops", [], undefined, { incidentState: "active" });
    expect(lifecyclePill(c)).toBe("Incident: Closed");
  });

  it("caseExtrasFromReport carries only the server's known lifecycle states", () => {
    expect(caseExtrasFromReport({ states: { incident: "recovering" } }).incidentState).toBe("recovering");
    expect(caseExtrasFromReport({ states: { incident: "RECOVERING!" } }).incidentState).toBeUndefined();
    expect(caseExtrasFromReport({ states: { incident: 7 as unknown as string } }).incidentState).toBeUndefined();
    expect(caseExtrasFromReport(null)).toEqual({});
  });
});

describe("significance PR 2 · the event timeline shows only the case's own clears", () => {
  it("drops another device's clear and keeps the case's own", () => {
    const { tl, obj } = cedge80();
    expect(JSON.stringify(buildCaseEvents(tl, obj))).not.toMatch(/vEdge-100|cleared/);

    const own = timeline({
      signals: [
        signal({ kind: "link_state_change", entity_type: "interface", entity_id: "r1:Gi1", ts: "2026-06-16 19:25:06" }),
        signal({ kind: "link_state_change_clear", entity_type: "interface", entity_id: "r1:Gi1", attached: false, ts: "2026-06-16 19:25:40" }),
        signal({ kind: "link_state_change_clear", entity_type: "interface", entity_id: "r1:Gi2", attached: false, ts: "2026-06-16 19:25:20" }),
      ],
    });
    const cleared = buildCaseEvents(own, corrObject()).filter((e) => /cleared/.test(e.label));
    expect(cleared).toHaveLength(1);
    expect(cleared[0]).toMatchObject({ ts: "2026-06-16 19:25:40", label: "Link up/down cleared on r1" });
  });

  it("the own-entity key is type + id; an empty id names nothing", () => {
    const keys = ownEntityKeys([
      signal({ kind: "link_state_change", entity_type: "interface", entity_id: "r1:Gi1" }),
      signal({ kind: "link_state_change_clear", entity_type: "interface", entity_id: "r1:Gi9" }),
      signal({ kind: "device_alarm", entity_type: "device", entity_id: "" }),
      signal({ kind: "if_errors", entity_type: "interface", entity_id: "r1:Gi3", attached: false }),
    ]);
    expect([...keys]).toEqual(["interface\u0000r1:Gi1"]);
  });
});

describe("significance PR 2 · next actions pass the server's evidence gate", () => {
  const texts = (c: ReturnType<typeof build>) => c.nextActions.map((a) => a.text).join(" | ");

  it("never prints a below-floor template's raw first steps", () => {
    const c = build();
    expect(texts(c)).not.toMatch(/EXSTART|OSPF|mtu/i);
    expect(c.nextActions[0].text).toMatch(/^Check the affected device\/interface state/);
  });

  it("shows the server's gated plan, in its order, monitoring as MONITOR", () => {
    const c = build(caseExtrasFromReport({ next_actions: [
      { priority: 1, action: "Continue monitoring under the active policy", owner: "NOC", purpose: "monitoring" },
    ] }));
    expect(c.nextActions[0]).toMatchObject({ badge: "MONITOR", text: "Continue monitoring under the active policy" });
    expect(texts(c)).not.toMatch(/EXSTART/);
    // no ticket decision in the report: the page does not invent a hold
    expect(c.nextActions.some((a) => a.badge === "HOLD")).toBe(false);
  });

  it("shows a HOLD step exactly when the ticket policy holds, with its reason", () => {
    const steps = (rec: string) => build(caseExtrasFromReport({ next_actions: [],
      decision: { ticket_recommended: rec, ticket_recommend_reason: "one check source is not enough" } })).nextActions;
    expect(steps("hold").at(-1)).toMatchObject({ badge: "HOLD", text: "The ticket policy holds the ticket: one check source is not enough." });
    expect(steps("open").some((a) => a.badge === "HOLD")).toBe(false);
  });

  it("an empty server plan is an answer — still no raw template steps", () => {
    const c = build(caseExtrasFromReport({ next_actions: [] }));
    expect(texts(c)).not.toMatch(/EXSTART|OSPF/);
  });

  it("caseExtrasFromReport validates the plan (strings only, bounded)", () => {
    const long = "x".repeat(1000);
    const got = caseExtrasFromReport({ next_actions: [
      { action: "  Check the BGP session  ", purpose: "discrimination" }, { action: "" }, { action: 5 }, null, "nope",
      { action: long }, ...Array.from({ length: 20 }, (_, i) => ({ action: `step ${i}` })),
    ] }).gatedActions ?? [];
    expect(got[0]).toEqual({ action: "Check the BGP session", purpose: "discrimination" });
    expect(got[1].action).toHaveLength(300);
    expect(got).toHaveLength(8);
    expect(caseExtrasFromReport({}).gatedActions).toBeUndefined();
  });
});

describe("significance PR 2 · titles and lane words come from the evidence kind", () => {
  it("a configuration trap never reads as routing (the cEDGE-80 lab object)", () => {
    const c = build();
    expect(c.title).toBe("Device config change");
    expect(c.subtitle).toBe("Device-health evidence and device alarms");
    const words = [c.title, c.subtitle, ...c.hypotheses.map((h) => h.hypo), c.why[0].text, c.possiblyCause,
      ...c.evidence.map((e) => e.title), ...c.timeline.map((l) => l.label), ...c.events.map((e) => e.detail ?? "")].join(" | ");
    expect(words).not.toMatch(/routing/i);
    expect(c.evidence.find((e) => e.variant !== "missing" && e.title === "Device alarms")).toBeTruthy();
    expect(c.timeline.map((l) => l.label)).toContain("Device alarms");
    expect(c.events.find((e) => /Device config change/.test(e.label))?.detail).toMatch(/^Device alarms/);
  });

  it("the server's title still wins when the report carries one", () => {
    const c = build(caseExtrasFromReport({ title: "Device config change on cEDGE-80" }));
    expect(c.title).toBe("Device config change on cEDGE-80");
  });

  it("a real routing event still reads as routing", () => {
    const tl = timeline({
      signals: [
        signal({ kind: "bgp_adjacency_change", entity_id: "r1:10.0.0.2", attrs: '{"peer":"10.0.0.2"}' }),
        signal({ kind: "device_config_change", source: "trap", entity_id: "r1", is_trigger: false }),
      ],
    });
    const c = buildRcaCase(tl, corrObject({ signal_count: 2 }), {}, "netops", []);
    expect(c.subtitle).toBe("Routing/link evidence");
    expect(c.timeline.map((l) => l.label)).toContain("Routing / link");
    expect(c.hypotheses.map((h) => h.hypo)).toContain("Customer-impacting routing issue");
  });

  it("a link event on the control-plane lane keeps the routing/link lane name", () => {
    const tl = timeline({ signals: [signal({ kind: "link_state_change", entity_type: "interface", entity_id: "r1:Gi1" })] });
    const c = buildRcaCase(tl, corrObject(), {}, "netops", []);
    expect(c.title).toBe("Link up/down");
    expect(c.timeline.map((l) => l.label)).toContain("Routing / link");
  });

  it("two streams on the page confirm nothing without the server's claims", () => {
    const tl = timeline({
      verdict_tier: "confirmed",
      signals: [
        signal({ kind: "device_config_change", source: "trap", entity_id: "r1" }),
        signal({ kind: "flow_volume_anomaly", modality_class: "passive_flow", entity_id: "r1", is_trigger: false }),
      ],
    });
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "confirmed", signal_count: 2 }), {}, "netops", []);
    // Only the server's recorded independent pair confirms a fault.
    expect(c.confidence.level).not.toBe("confirmed_fault");
    expect(c.confidence.level).not.toBe("confirmed");
  });
});

describe("significance PR 2 · observedConditionKind mirrors the server's §3.1 pick", () => {
  const sig = (kind: string, over: Record<string, unknown> = {}) => ({ kind, attached: true, modality_class: "control_plane", ...over });

  it("prefers the kind carrying the headline's satisfied clauses", () => {
    const sigs = [sig("device_alarm"), sig("device_alarm"), sig("device_alarm"), sig("link_state_change")];
    expect(observedConditionKind(sigs, { satisfied: ["link_state_change|if_oper_down"] })).toBe("link_state_change");
  });

  it("else the most frequent kind, alphabetical on a tie; clears, security and standing findings never name it", () => {
    expect(observedConditionKind([sig("if_errors"), sig("device_alarm")])).toBe("device_alarm");
    expect(observedConditionKind([
      sig("security_signal", { modality_class: "security" }), sig("security_exposure"), sig("security_exposure"),
      sig("link_state_change_clear"), sig("link_state_change_clear"), sig("if_errors"), sig("cpu", { attached: false }),
    ])).toBe("if_errors");
    expect(observedConditionKind([])).toBe("");
  });
});

describe("significance PR 2 · the routing/link test mirrors the server", () => {
  it("names routing and link events, and nothing else on the lane", () => {
    for (const k of ["bgp_adjacency_change", "ospf_adjacency_change", "link_state_change", "link_state_change_clear", "tunnel_flap", "bfd_session_down"]) {
      expect(isRoutingOrLinkKind(k), k).toBe(true);
    }
    for (const k of ["device_config_change", "device_alarm", "controller_alarm", "device_resource_anomaly", "system_login_change"]) {
      expect(isRoutingOrLinkKind(k), k).toBe(false);
    }
  });

  it("an observation's class is named by its kind", () => {
    expect(observationClassLabel({ kind: "device_config_change", modality_class: "control_plane" })).toBe("Device alarms");
    expect(observationClassLabel({ kind: "link_state_change", modality_class: "control_plane" })).toBe("Routing & link events");
    expect(observationClassLabel({ kind: "bgp_state_anomaly", modality_class: "device_telemetry" })).toBe("Routing & link events");
    expect(observationClassLabel({ kind: "device_resource_anomaly", modality_class: "device_telemetry" })).toBe("Device health");
  });

  it("ROUTING_LINK_TOKENS is the server's rcaRoutingLinkTokens, word for word", () => {
    const goSrc = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../../../backend/internal/rca/rca_report.go"), "utf8");
    const block = /var rcaRoutingLinkTokens = \[\]string\{([^}]*)\}/.exec(goSrc);
    expect(block, "rcaRoutingLinkTokens not found in rca_report.go").not.toBeNull();
    const goTokens = [...(block?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    expect(goTokens.length).toBeGreaterThan(10);
    expect([...ROUTING_LINK_TOKENS]).toEqual(goTokens);
  });
});
