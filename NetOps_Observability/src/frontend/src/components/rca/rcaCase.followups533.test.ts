// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildRcaCase, caseExtrasFromReport, incidentLifecycle, INCIDENT_WORDS, type CaseEventExtras } from "./rcaCase";
import { observedConditionKind } from "./rcaDocument";
import { confirmAdvice } from "./confirmAdvice";
import { kindLabel } from "./labels";
import { signal, timeline, corrObject } from "../../test/factories";

// rcaCase.followups533.test.ts — tracker 533, the RCA page follow-ups found in
// significance PR 2 (#493):
//  1. a closed case takes the server's lifecycle word — "No longer observed"
//     is not "Recovered";
//  3. "What would confirm it" names only a protocol this case carries;
//  4. the observed-kind tie-break prefers the device's own observation, and
//     every kind reads the same on the page as on the PDF.
// (Item 2, the server step gate, is pinned in Go: rca_page_readside_test.go.)

// The lab's cEDGE-80 object: one controller-relayed admin event, one config
// trap, one CPU shift — and an OSPF template ranked first with none of its
// required evidence seen.
function cedge80(state = "open", extraSignals: ReturnType<typeof signal>[] = []) {
  const tl = timeline({
    verdict_tier: "undetermined", top_hypothesis: "undetermined",
    signals: [
      signal({ kind: "controller_alarm", modality_class: "management_plane", source: "controller", observer_type: "controller",
        observer_id: "ctl-vmanage-1", collection_path: "via_controller", entity_type: "device", entity_id: "cEDGE-80",
        ts: "2026-06-16 19:25:01", is_trigger: true }),
      signal({ kind: "device_config_change", modality_class: "control_plane", source: "trap", entity_type: "device",
        entity_id: "cEDGE-80", metric_name: "", ts: "2026-06-16 19:25:02", is_trigger: false }),
      signal({ kind: "device_resource_anomaly", modality_class: "device_telemetry", source: "metric", entity_type: "device",
        entity_id: "cEDGE-80", metric_name: "cpu", ts: "2026-06-16 19:25:30", is_trigger: false }),
      ...extraSignals,
    ],
  });
  const ospf = {
    id: "sig.ent.access.ospf-adjacency-flap", title: "OSPF adjacency flap", confidence: 0, coverage: 0,
    satisfied: [], missing: ["ospf_adjacency_change"],
    verdict: { verdict_tier: "undetermined", owner: "netops", first_steps: ["Identify the OSPF neighbor"] },
  };
  const obj = corrObject({
    verdict_tier: "undetermined", top_hypothesis: "sig.ent.access.ospf-adjacency-flap", state, signal_count: 3,
    hypotheses: JSON.stringify({ ranking: { hypotheses: [ospf] } }),
  });
  return { tl: { ...tl, top_hypothesis: "sig.ent.access.ospf-adjacency-flap" }, obj };
}

const build = (state: string, extras?: CaseEventExtras) => {
  const { tl, obj } = cedge80(state);
  return buildRcaCase(tl, obj, {}, "netops", [], undefined, extras);
};
const incidentPill = (c: ReturnType<typeof build>) => c.pills.find((p) => p.text.startsWith("Incident:"));
const wouldConfirm = (c: ReturnType<typeof build>) => c.why.find((w) => w.label === "What would confirm it")?.text ?? "";

describe("tracker 533 · 1 · a closed case reads the server's lifecycle word", () => {
  it("quiet without recovery evidence reads No longer observed — never Recovered", () => {
    const c = build("closed", caseExtrasFromReport({ states: { incident: "no_longer_observed" } }));
    expect(incidentPill(c)?.text).toBe("Incident: No longer observed");
    expect(incidentPill(c)?.tone).toBe("gray");
    expect(c.verdictState).not.toBe("recovered");
    expect(c.decision.text).toMatch(/no recovery was recorded/);
    expect(c.decision.text).not.toMatch(/cleared|recovered\b/i);
    expect(c.pills.map((p) => p.text).join(" ")).not.toMatch(/Recovered/);
  });

  it("reads Recovered only when the server saw recovery evidence", () => {
    const c = build("closed", caseExtrasFromReport({ states: { incident: "recovered" } }));
    expect(incidentPill(c)?.text).toBe("Incident: Recovered");
    expect(c.verdictState).toBe("recovered");
    expect(c.decision.text).toMatch(/^MONITOR — the fault has cleared/);
  });

  it("without the server's word a closed case is only Closed — no recovery claimed", () => {
    for (const extras of [undefined, { incidentState: "active" }, { incidentState: "recovering" }, { incidentState: "closed" }]) {
      const c = build("closed", extras);
      expect(incidentPill(c)?.text).toBe("Incident: Closed");
      expect(c.verdictState).not.toBe("recovered");
      expect(c.decision.text).not.toMatch(/cleared/);
    }
  });

  it("shows the state word of the report, so page and document never differ", () => {
    const words: Record<string, string> = { open: "No recovery recorded", partial: "Partly recovered", recovered: "Recovered", failed_again: "Failed again", event: "Single event", unknown: "Current state unknown" };
    for (const objState of ["open", "closed"]) for (const incident of ["active", "recovering", "recovered", "no_longer_observed"]) for (const [state, want] of Object.entries(words)) {
      const extras = caseExtrasFromReport({ states: { incident }, brief: { headline: { text: "A session was lost" }, incident: { state } } } as unknown as Parameters<typeof caseExtrasFromReport>[0]);
      expect(build(objState, extras).pills[1].text).toBe(want);
    }
    const merged = caseExtrasFromReport({ states: { incident: "merged" }, brief: { headline: { text: "A session was lost" }, incident: { state: "partial" } } } as unknown as Parameters<typeof caseExtrasFromReport>[0]);
    expect(build("closed", merged).pills[1].text).toBe("Incident: Merged into another case");
  });

  it("a merged case says where it went", () => {
    expect(incidentPill(build("closed", { incidentState: "merged" }))?.text).toBe("Incident: Merged into another case");
    expect(incidentPill(build("closed", { incidentState: "superseded" }))?.text).toBe("Incident: Merged into another case");
  });

  it("an open case is never quiet or recovered, whatever a stale report says", () => {
    expect(incidentPill(build("open", { incidentState: "no_longer_observed" }))?.text).toBe("Incident: Active");
    expect(incidentPill(build("open", { incidentState: "recovered" }))?.text).toBe("Incident: Active");
    expect(incidentPill(build("open", { incidentState: "recovering" }))?.text).toBe("Incident: Recovering");
  });

  it("incidentLifecycle: the whole table", () => {
    expect(incidentLifecycle("open", undefined)).toBe("active");
    expect(incidentLifecycle("open", "recovering")).toBe("recovering");
    expect(incidentLifecycle("closed", "recovered")).toBe("recovered");
    expect(incidentLifecycle("closed", "no_longer_observed")).toBe("no_longer_observed");
    expect(incidentLifecycle("closed", "merged")).toBe("merged");
    expect(incidentLifecycle("merged", undefined)).toBe("merged");
    expect(incidentLifecycle("closed", undefined)).toBe("closed");
    expect(incidentLifecycle(undefined, undefined)).toBe("closed");
    expect(INCIDENT_WORDS.no_longer_observed).toBe("No longer observed");
  });

  it("caseExtrasFromReport carries the server's quiet state through", () => {
    expect(caseExtrasFromReport({ states: { incident: "no_longer_observed" } }).incidentState).toBe("no_longer_observed");
  });
});

describe("tracker 533 · 3 · What would confirm it names only a protocol this case carries", () => {
  const deviceOnly = confirmAdvice("none", true);

  it("an unobserved leader's protocol is never cited (the cEDGE-80 OSPF template)", () => {
    const c = build("open");
    expect(wouldConfirm(c)).not.toMatch(/OSPF/);
    expect(wouldConfirm(c)).toBe(deviceOnly);
  });

  it("nor through a server title that carries the leader as a suffix", () => {
    const c = build("open", caseExtrasFromReport({ title: "Device config change on cEDGE-80 — possible OSPF adjacency flap" }));
    expect(c.title).toMatch(/OSPF/);
    expect(wouldConfirm(c)).not.toMatch(/OSPF/);
  });

  it("a leader with some required evidence seen still names what it misses", () => {
    const tl = timeline({
      top_hypothesis: "sig.ent.access.ospf-adjacency-flap",
      signals: [signal({ kind: "ospf_adjacency_change", entity_id: "r1:10.0.0.2" })],
    });
    const ospf = {
      id: "sig.ent.access.ospf-adjacency-flap", confidence: 0.5, coverage: 0.5,
      satisfied: ["ospf_adjacency_change"], missing: ["link_state_change|if_errors"],
      verdict: { verdict_tier: "suspected", owner: "netops" },
    };
    const obj = corrObject({ top_hypothesis: ospf.id, hypotheses: JSON.stringify({ ranking: { hypotheses: [ospf] } }) });
    expect(wouldConfirm(buildRcaCase(tl, obj, {}, "netops", []))).toBe(confirmAdvice("ospf", false));
  });

  it("with no leader, the protocol comes from the attached evidence", () => {
    const tl = timeline({ signals: [signal({ kind: "isis_adjacency_change", entity_id: "r1:0000.0000.0002" })] });
    expect(wouldConfirm(buildRcaCase(tl, corrObject(), {}, "netops", []))).toBe(confirmAdvice("isis", false));
  });

  it("an unattached observation never names it", () => {
    const { tl, obj } = cedge80("open", [signal({ kind: "bgp_adjacency_change", entity_id: "vEdge-100:10.1.1.1", attached: false, is_trigger: false })]);
    expect(wouldConfirm(buildRcaCase(tl, obj, {}, "netops", []))).not.toMatch(/BGP/);
  });
});

describe("tracker 533 · 4 · the observed-kind tie-break and the kind labels", () => {
  const s = (kind: string, modality_class: string) => ({ kind, attached: true, modality_class });

  it("on a tie the device's own observation names the case, not the controller's relay", () => {
    const sigs = [s("controller_alarm", "management_plane"), s("device_config_change", "control_plane")];
    expect(observedConditionKind(sigs)).toBe("device_config_change");
    expect(observedConditionKind([...sigs].reverse())).toBe("device_config_change");
  });

  it("more observations still win over directness", () => {
    expect(observedConditionKind([
      s("controller_alarm", "management_plane"), s("controller_alarm", "management_plane"), s("device_config_change", "control_plane"),
    ])).toBe("controller_alarm");
  });

  it("an exact tie is alphabetical, whatever the input order", () => {
    const sigs = [s("device_resource_anomaly", "device_telemetry"), s("device_config_change", "control_plane"), s("controller_alarm", "management_plane")];
    for (const order of [sigs, [...sigs].reverse(), [sigs[1], sigs[2], sigs[0]]]) {
      expect(observedConditionKind(order)).toBe("device_config_change");
    }
  });

  it("the page title of the cEDGE-80 case is the config change, as on the PDF", () => {
    expect(build("open").title).toBe("Device config change");
  });

  it("bgp_state_anomaly reads the same on the page as on the PDF", () => {
    expect(kindLabel("bgp_state_anomaly")).toBe("BGP neighbor change");
    const tl = timeline({ signals: [signal({ kind: "bgp_state_anomaly", entity_id: "wan-r2:192.168.100.5" })] });
    expect(buildRcaCase(tl, corrObject(), {}, "netops", []).title).toBe("BGP neighbor change");
  });

  it("every kind in the Go table has plain words — no engine id leaks into a title", () => {
    const fixture = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../../../contracts/noc_label_parity.json"), "utf8")) as { kind_labels: Record<string, string> };
    const kinds = Object.keys(fixture.kind_labels);
    expect(kinds.length).toBeGreaterThan(50);
    expect(kinds.filter((k) => kindLabel(k).includes("_"))).toEqual([]);
    // the humanizer's last resort ("Bgp state anomaly", "Lb 5xx") never shows
    // for a protocol-named kind: an acronym keeps its capitals
    const lowerAcronym = /\b(Bgp|Ospf|Isis|Igp|Bfd|Lb|Ipsec|Dns|Qos|Evpn|Fhrp|Vtep|Tloc|Tcp|Tls|Http|Icmp)\b/;
    expect(kinds.filter((k) => lowerAcronym.test(kindLabel(k)))).toEqual([]);
  });
});
