// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { describe, it, expect } from "vitest";
import { buildRcaCase, buildCaseEvents, caseExtrasFromReport, monitoringWatch, EXAMPLE_CASE, flowsLaneHref, deviceLabel, type CaseEventExtras } from "./rcaCase";
import { flowsHref, parseDeepLink } from "../../lib/flowsLink";
import { signal, timeline, corrObject } from "../../test/factories";

// These tests pin the ADAPTER (buildRcaCase) — the wiring between a real
// correlation object/timeline and every widget in the RCA workspace. They guard:
// data correctness per widget, honest degradation (suspected vs confirmed),
// and the copy rules (no product name, no overclaim, suspected ≠ confirmed).

const ALL_PLANES = 4; // device_telemetry · control_plane · passive_flow · active_probe

describe("buildRcaCase — suspected single-signal routing object", () => {
  const tl = timeline({
    verdict_tier: "suspected",
    top_hypothesis: "undetermined",
    signals: [signal({
      kind: "bgp_state_anomaly", modality_class: "control_plane",
      entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', attached: true,
    })],
  });
  const obj = corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1 });
  const c = buildRcaCase(tl, obj, {}, "NetOps", []);

  it("titles it factually by observed condition (no speculative 'Possible …')", () => {
    // Significance PR 2: named by the observed KIND, not the lane it rode —
    // in the Go table's words, the same as the PDF (tracker 533).
    expect(c.title).toBe("BGP neighbor change");
    expect(c.title).not.toMatch(/^Possible/);
  });

  it("status pills carry ONE certainty phrase (owner D4) + the lifecycle", () => {
    const texts = c.pills.map((p) => p.text);
    // no cause hypothesis leads (top undetermined) → the fourth phrase
    expect(texts).toEqual(["Cause not determined", "Incident: Active"]);
    expect(c.confidence).toMatchObject({ level: "undetermined", phrase: "Cause not determined" });
    expect(texts.join(" ")).not.toMatch(/Confidence:|Analysis:|CONFIRMED/);
  });

  it("decision is HOLD, not escalate", () => {
    expect(c.decision.tone).toBe("");
    expect(c.decision.text).toMatch(/^HOLD/);
  });

  it("impact reports no confirmed customer impact + resolves device/peer", () => {
    // telemetry-qualified (owner 2026-07-12): a routing-only window has no
    // impact telemetry, so impact is NOT OBSERVABLE — never a bare "no impact".
    expect(c.impact[0]).toMatchObject({ k: "Impact", v: "Impact not observable — no impact telemetry in this window" });
    expect(c.impact.find((r) => r.k === "Affected device")?.v).toBe("wan-r2");
    expect(c.impact.find((r) => r.k === "Affected peer")?.v).toBe("192.168.100.5");
    expect(c.impact.find((r) => r.k === "Scope type")?.v).toBe("Routing adjacency");
  });

  it("without the report the summary says so and claims nothing", () => {
    expect(c.summary).toMatch(/^The incident report is not loaded\./);
  });

  it("confidence ladder stops at Suspected (Probable/Confirmed locked)", () => {
    expect(c.ladder).toHaveLength(4);
    expect(c.ladder[0].state).toBe("done");      // Detected
    // owner 2026-07-19: no "Observed" epistemic label anywhere in operator UI
    expect(c.ladder[0].label).toBe("✓ Detected");
    expect(c.ladder[1].state).toBe("active");     // Suspected
    expect(c.ladder[2].state).toBe("next");       // Probable (locked)
    expect(c.ladder[3].state).toBe("next");       // Confirmed (locked)
    expect(c.ladder[3].label).toContain("🔒");
  });

  it("evidence matrix has one card per plane; routing is the main card", () => {
    expect(c.evidence).toHaveLength(ALL_PLANES);
    const routing = c.evidence.find((e) => e.title === "Routing / link");
    expect(routing?.variant).toBe("main");
    const device = c.evidence.find((e) => e.title === "Device health");
    expect(device?.variant).toBe("missing");
    expect(device?.pill.text).toBe("Nothing collected");
  });

  it("timeline shows ALL standard lanes (empty ones included)", () => {
    expect(c.timeline).toHaveLength(ALL_PLANES);
    const routing = c.timeline.find((l) => l.label === "Routing / link");
    expect(routing?.markers.length).toBeGreaterThan(0);
    const flow = c.timeline.find((l) => l.label === "Traffic flow");
    expect(flow?.markers).toHaveLength(0); // present but empty → shows what's missing
  });

  it("without the server's ticket decision it recommends nothing", () => {
    expect(c.ticket.callout.strong).toBe("No ticket recommendation:");
    expect(c.ticket.rows.find((r) => r.k === "Ticket recommendation")?.v).toBe("Not evaluated");
    expect(c.aside.find((r) => r.k === "Suggested ticket")?.v).toBe("Not evaluated — the report was not read");
  });

  it("claims no ticket hold when the report was not read", () => {
    expect(c.nextActions.some((a) => a.badge === "HOLD")).toBe(false);
  });

  it("is not flagged synthetic and exposes a debug model", () => {
    expect(c.synthetic).toBe(false);
    expect(c.debug.model).toBeTruthy();
  });
});

// The server's claims for a confirmed fault: only they confirm anything.
const serverConfirmed = {
  claims: { fault: "confirmed", rootCause: "possible", headline: { level: "confirmed_fault", phrase: "Confirmed fault — cause not determined." } },
} as unknown as CaseEventExtras;

describe("buildRcaCase — confirmed multi-plane object", () => {
  const tl = timeline({
    verdict_tier: "confirmed",
    top_hypothesis: "bgp-flap",
    signals: [
      signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', ts: "2026-06-16 19:25:06" }),
      signal({ kind: "device_resource_anomaly", modality_class: "device_telemetry", entity_id: "wan-r2", ts: "2026-06-16 19:25:10", is_trigger: false }),
      signal({ kind: "flow_volume_anomaly", modality_class: "passive_flow", entity_id: "wan-r2", ts: "2026-06-16 19:25:20", is_trigger: false }),
    ],
  });
  const obj = corrObject({ verdict_tier: "confirmed", top_hypothesis: "bgp-flap", state: "open", signal_count: 3 });
  const c = buildRcaCase(tl, obj, {}, "NetOps", ["Check wan-r2 interface counters"], undefined, serverConfirmed);

  it("a confirmed fault is never worded as a confirmed cause", () => {
    const texts = c.pills.map((p) => p.text);
    expect(texts).toContain("Confirmed fault — cause not determined.");
    expect(texts).not.toContain("Confirmed cause");
    expect(c.confidence.level).toBe("confirmed_fault");
  });

  it("decision opens an incident on confirmed independent evidence", () => {
    expect(c.decision.tone).toBe("confirmed");
    expect(c.decision.text).toMatch(/^OPEN INCIDENT/);
    expect(c.decision.text).toMatch(/two independent sources measured the same fault/i);
  });

  it("impact reads the impact axes, never the verdict (owner review gap 1)", () => {
    // a confirmed FAULT with a flow change only: impact is indicated, real
    // users are not measured — the verdict never manufactures impact.
    expect(c.impact[0].v).toBe("Impact indicated, not measured");
    expect(c.impact.find((r) => r.k === "Real users")?.v).toBe("not measured");
    expect(c.affected.find((a) => a.axis === "Real users")?.state).toBe("not measured");
    expect(c.affected.find((a) => a.axis === "Real traffic (flow records)")?.state).toBe("indicated");
    expect(JSON.stringify(c)).not.toMatch(/customer impact is confirmed/i);
  });

  it("ladder reaches Confirmed", () => {
    expect(c.ladder[2].state).toBe("done");    // Probable
    expect(c.ladder[3].state).toBe("active");   // Confirmed
    expect(c.ladder[3].label).toContain("✓");
  });

  it("uses the supplied playbook steps as next actions", () => {
    expect(c.nextActions[0].text).toBe("Check wan-r2 interface counters");
  });
});

// #113 (owner directive 2026-07-18): ownership must name the seam's responsible
// party from the matched signature — never a hardcoded "NOC" catch-all. NOC
// appears only when the engine has no attribution at all.
describe("buildRcaCase — seam ownership attribution (#113)", () => {
  const suspectedTl = timeline({
    verdict_tier: "suspected",
    top_hypothesis: "undetermined",
    signals: [signal({ kind: "probe_loss", modality_class: "active_probe", entity_id: "site-a>saas", attached: true })],
  });
  const suspectedObj = corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1 });

  it("suspected + engine attribution → 'Possible owner: <label> — unconfirmed', no hardcoded NOC", () => {
    const c = buildRcaCase(suspectedTl, suspectedObj, {}, "isp", []);
    const possible = c.aside.find((r) => r.k === "Possible owner");
    expect(possible?.v).toBe("ISP / carrier — unconfirmed");
    expect(c.aside.some((r) => r.v === "NOC")).toBe(false);
    expect(c.aside.some((r) => r.k === "Owner")).toBe(false); // unconfirmed never claims "Owner"
  });

  it("registry entry upgrades the class label to the tenant's actual party (#113 slice 2)", () => {
    const c = buildRcaCase(suspectedTl, suspectedObj, {}, "isp", [], { isp: { name: "Lumen (DIA #12345)", contact: "noc@lumen.example" } });
    expect(c.aside.find((r) => r.k === "Possible owner")?.v).toBe("Lumen (DIA #12345) · ISP / carrier — unconfirmed");
  });

  it("suspected + no attribution → honest 'Not yet narrowed — NOC triage'", () => {
    const c = buildRcaCase(suspectedTl, suspectedObj, {}, "", []);
    expect(c.aside.find((r) => r.k === "Possible owner")?.v).toBe("Not yet narrowed — NOC triage");
  });

  it("unconfirmed with a hypothesis reads 'possibly because of X' + evidence state — never a bare 'Not identified' (#113 point 4)", () => {
    const tl = timeline({
      verdict_tier: "suspected",
      top_hypothesis: "sig.ent.wan-edge.bgp-peer-down",
      signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', attached: true })],
    });
    const obj = corrObject({
      verdict_tier: "suspected", state: "open", top_hypothesis: "sig.ent.wan-edge.bgp-peer-down",
      evidence_missing: '["peer-side routing evidence not observed"]',
    });
    const c = buildRcaCase(tl, obj, {}, "isp", []);
    const root = c.aside.find((r) => r.k === "Cause");
    expect(root?.v).toMatch(/^Possibly because of .+/);
    expect(root?.v).toBe(c.confidence.phrase);
    expect(root?.v).not.toBe("Not identified");
    expect(c.aside.find((r) => r.k === "Evidence state")?.v).toContain("peer-side routing evidence not observed");
  });

  it("no supported hypothesis → honest absence wording, no invented cause (#113 point 4)", () => {
    const c = buildRcaCase(suspectedTl, suspectedObj, {}, "", []);
    const root = c.aside.find((r) => r.k === "Cause");
    expect(root?.v).toBe("Cause not determined");
  });

  it("confirmed + attribution → 'Owner: <label>' and ticket assignment uses the label", () => {
    const tl = timeline({
      verdict_tier: "confirmed",
      top_hypothesis: "bgp-flap",
      signals: [
        signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', ts: "2026-06-16 19:25:06" }),
        signal({ kind: "device_resource_anomaly", modality_class: "device_telemetry", entity_id: "wan-r2", ts: "2026-06-16 19:25:10", is_trigger: false }),
        signal({ kind: "flow_volume_anomaly", modality_class: "passive_flow", entity_id: "wan-r2", ts: "2026-06-16 19:25:20", is_trigger: false }),
      ],
    });
    const obj = corrObject({ verdict_tier: "confirmed", top_hypothesis: "bgp-flap", state: "open", signal_count: 3 });
    const c = buildRcaCase(tl, obj, {}, "cloud_provider", [], undefined, serverConfirmed);
    expect(c.aside.find((r) => r.k === "Owner")?.v).toBe("Cloud provider");
    expect(c.aside.some((r) => r.k === "Possible owner")).toBe(false);
    expect(c.ticket.rows.find((r) => r.k === "Assignment")?.v).toBe("Cloud provider");
  });

  // The panel beside the report repeats the report's facts. It used to work them out
  // again from the raw rows, and said "Only probes saw this" beside a router's own event.
  it("with the report loaded, cause, owner, evidence and scope are the report's", () => {
    const tl = timeline({
      verdict_tier: "suspected", top_hypothesis: "sig.ent.middle-mile.dia-egress-latency",
      signals: [signal({ kind: "if_util_high", modality_class: "device_telemetry", entity_type: "interface", entity_id: "wan-r4:Gi0/0/1" }), signal({ kind: "probe_rtt_anomaly", is_trigger: false })],
    });
    const obj = corrObject({
      verdict_tier: "suspected", top_hypothesis: "sig.ent.middle-mile.dia-egress-latency", state: "open", affected: '{"interfaces":["wan-r4:Gi0/0/1"]}',
      evidence_missing: '["sig.ent.middle-mile.dia-egress-latency: single modality class (active_probe); need ≥2 — every modality has a blind spot"]',
    });
    const claimsOf = (fault: string, headline: object) => ({ version: "claims/1", headline, fault: { state: fault, basis: "The report's own sentence." }, root_cause: { state: "not_determined" } });
    const panel = (report: object) => buildRcaCase(tl, obj, {}, "isp", [], undefined, caseExtrasFromReport(report as never));
    const row = (c: ReturnType<typeof panel>, k: string) => c.aside.find((r) => r.k === k)?.v;

    const suspected = panel({ claims: claimsOf("suspected", { key: "not_determined", phrase: "Cause not determined" }), document: { owner: { owner: "NOC" } } });
    expect(row(suspected, "Evidence state")).toBeUndefined();
    expect(suspected.evidenceSummary.verdictReason).toBe("The report's own sentence.");
    expect(row(suspected, "Possible owner")).toBe("Not yet narrowed — NOC triage");
    expect(row(suspected, "Affected")).toBe("wan-r4:Gi0/0/1");

    const confirmed = panel({ claims: claimsOf("confirmed", { key: "confirmed_fault", phrase: "Confirmed fault — cause not determined." }), document: { owner: { owner: "Application team" } } });
    expect(row(confirmed, "Cause")).toBe("Cause not determined");
    expect(row(confirmed, "Owner")).toBe("Application team");
  });

  // Lab case of 22 December: the case page said "SD-WAN controller unreachable", the path panel
  // and the troubleshooting page "packet loss or link instability on the SD-WAN overlay. To
  // engage: SD-WAN vendor". No packet was measured, and the report names no owner.
  it("a count of small events affects no device", () => {
    const obj = corrObject({ affected: JSON.stringify({ devices: ["edge-1", "edge-2"] }) });
    const report = { brief: { headline: { form: "counter", text: "Low-severity records counted in a busy period: no incident" } } };
    const c = buildRcaCase(timeline({ signals: [] }), obj, {}, "", [], undefined, caseExtrasFromReport(report as never));
    expect(c.affectedSummary).toBe("No incident");
    expect(c.impact.some((r) => r.k === "Affected devices")).toBe(false);
  });

  it("a lost controller connection is no packet loss, and one case has one possible cause and one owner", () => {
    const sig = "sig.ent.wan-edge.sdwan-controller-unreachable";
    const tl = timeline({ verdict_tier: "suspected", top_hypothesis: sig, signals: [
      signal({ kind: "controller_control_connection_loss", modality_class: "control_plane", entity_type: "device", entity_id: "edge-1" }),
      signal({ kind: "controller_bfd_down", modality_class: "control_plane", entity_type: "device", entity_id: "edge-2", is_trigger: false })] });
    const obj = corrObject({ verdict_tier: "suspected", top_hypothesis: sig, state: "closed", affected: JSON.stringify({ devices: ["edge-1", "edge-2"] }) });
    const report = (key: string, phrase: string) => ({ claims: { version: "claims/1", headline: { key, phrase }, fault: { state: "suspected", basis: "b" }, root_cause: { state: "not_determined" } },
      document: { owner: { owner: "NOC" } } });
    const words = "SD-WAN controller unreachable (many edges lost the same controller)";

    const read = buildRcaCase(tl, obj, {}, "sdwan_vendor", [], undefined, caseExtrasFromReport(report("possible_cause", `Possibly because of ${words}`) as never));
    expect(read.possiblyCause).toBe(words);
    expect(read.ownershipLabel).toBe("");
    expect(read.ownerRow).toEqual({ k: "Possible owner", v: "Not yet narrowed — NOC triage" });
    expect(read.ownerRow).toEqual(read.aside.find((r) => r.k === "Possible owner"));
    expect(read.affectedSummary).toBe(read.aside.find((r) => r.k === "Affected")?.v);

    // the report determined no cause: no surface offers one
    expect(buildRcaCase(tl, obj, {}, "sdwan_vendor", [], undefined, caseExtrasFromReport(report("not_determined", "Cause not determined") as never)).possiblyCause).toBe("");

    // no report read: what was seen, and still no packet loss
    const unread = buildRcaCase(tl, obj, {}, "sdwan_vendor", []);
    expect(unread.possiblyCause).not.toMatch(/packet loss/);
    expect(unread.possiblyCause).not.toBe("");
    const lossy = timeline({ verdict_tier: "suspected", top_hypothesis: sig, signals: [signal({ kind: "probe_loss" })] });
    expect(buildRcaCase(lossy, obj, {}, "sdwan_vendor", []).possiblyCause).toMatch(/packet loss/);
  });
});

describe("buildRcaCase — copy guards (operator view)", () => {
  const tl = timeline({ signals: [signal({ entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}' })] });
  const obj = corrObject();
  const c = buildRcaCase(tl, obj, {}, "NetOps", []);
  const operatorText = JSON.stringify({
    title: c.title, subtitle: c.subtitle, summary: c.summary, why: c.why,
    impact: c.impact, decision: c.decision, ticket: c.ticket,
    evidence: c.evidence, hypotheses: c.hypotheses, nextActions: c.nextActions,
    assistant: c.assistant.questions,
  });

  it("never product-brands the operator copy", () => {
    expect(operatorText).not.toMatch(/Correlix/);
  });

  it("never claims a likely fault location for an unconfirmed object", () => {
    expect(operatorText).not.toMatch(/Likely fault location/i);
  });

  it("never uses 'BGP session up' as RCA wording", () => {
    expect(operatorText).not.toMatch(/BGP session up/i);
  });
});

describe("buildRcaCase — ≥2 independent-stream confirmation guard", () => {
  // HARD RULE: the engine may say verdict_tier=confirmed, but the UI must NEVER
  // render "confirmed root cause" on a single independent evidence stream — a
  // routing event + a device-health event on the same area is ONE stream, not two.
  const tl = timeline({
    verdict_tier: "confirmed", top_hypothesis: "bgp-flap",
    signals: [
      signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}' }),
      signal({ kind: "device_resource_anomaly", modality_class: "device_telemetry", entity_id: "wan-r2", is_trigger: false }),
    ],
  });
  const c = buildRcaCase(tl, corrObject({ verdict_tier: "confirmed", state: "open", signal_count: 2 }), {}, "NetOps", []);

  it("downgrades single-stream 'confirmed' below Confirmed cause", () => {
    const texts = c.pills.map((p) => p.text);
    expect(texts).not.toContain("Confirmed cause");
    expect(texts[0]).toMatch(/^Possibly because of /);
  });
  it("does not OPEN an incident on a single stream", () => {
    expect(c.decision.text).not.toMatch(/^OPEN INCIDENT/);
    expect(c.impact[0].v).toMatch(/^(No customer impact confirmed within available telemetry coverage|Impact not observable)/);
  });
});

describe("EXAMPLE_CASE (synthetic golden)", () => {
  it("is flagged synthetic and fully populated", () => {
    expect(EXAMPLE_CASE.synthetic).toBe(true);
    expect(EXAMPLE_CASE.evidence.length).toBeGreaterThan(0);
    expect(EXAMPLE_CASE.timeline.length).toBeGreaterThan(0);
    expect(EXAMPLE_CASE.ladder).toHaveLength(4);
  });
});

describe("buildRcaCase — cloud evidence section (#81 P3G 1c)", () => {
  const cloudHealth = signal({ source: "cloud", kind: "cloud_health", modality_class: "device_telemetry", entity_type: "app", entity_id: "billing", attrs: '{"app":"billing","account":"123","region":"us-east-1"}', severity: "high" });
  const cloudRes = signal({ source: "cloud", kind: "database_metric", modality_class: "device_telemetry", entity_type: "cloud_resource", entity_id: "billing-db", attrs: '{"account":"123","region":"us-east-1"}', metric_name: "connections_pct", value: 98, severity: "warn", is_trigger: false });
  const cloudChange = signal({ source: "cloud", kind: "cloud_change", modality_class: "control_plane", entity_type: "cloud_resource", entity_id: "billing-svc", attrs: '{"account":"123","region":"us-east-1"}', is_trigger: false });

  it("omits the cloud section when there is no cloud evidence (network RCA untouched)", () => {
    const c = buildRcaCase(timeline({ signals: [signal({})] }), corrObject(), {}, "NetOps", []);
    expect(c.cloud).toBeUndefined();
  });

  it("a cloud-only object builds a single-plane (not corroborated) section", () => {
    const tl = timeline({ verdict_tier: "suspected", signals: [cloudHealth, cloudRes, cloudChange] });
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", signal_count: 3 }), {}, "AppOps", []);
    expect(c.cloud).toBeDefined();
    expect(c.cloud!.app).toBe("billing");
    expect(c.cloud!.account).toBe("123");
    expect(c.cloud!.region).toBe("us-east-1");
    expect(c.cloud!.crossPlane).toBe(false);
    expect(c.cloud!.resources.map((r) => r.name)).toContain("billing-db");
    expect(c.cloud!.resources[0].finding).toMatch(/connections_pct/);
    expect(c.cloud!.changes).toHaveLength(1);
    expect(c.cloud!.note).toMatch(/single|suspected at best/i);
  });

  it("a cloud symptom + an independent network observer reads as corroborated", () => {
    const probe = signal({ source: "lab", kind: "probe_loss", modality_class: "active_probe", entity_type: "path", entity_id: "branch->billing", is_trigger: false });
    const tl = timeline({ verdict_tier: "confirmed", signals: [cloudHealth, probe] });
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "confirmed", signal_count: 2 }), {}, "AppOps", []);
    expect(c.cloud!.crossPlane).toBe(true);
    expect(c.cloud!.note).toMatch(/corroborated|independent/i);
  });

  it("titles a cloud object app-centric, not by the network plane it rides", () => {
    // cloud_health/database_metric map onto device_telemetry — the title must NOT
    // read "Device health change"; it must name the cloud app.
    const tl = timeline({ verdict_tier: "suspected", signals: [cloudHealth, cloudRes] });
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", signal_count: 2 }), {}, "AppOps", []);
    expect(c.title).toBe("Cloud application issue — billing");
    expect(c.title).not.toMatch(/device/i);
  });

  it("ignores cleared and unattached cloud signals in the count", () => {
    const cleared = signal({ source: "cloud", kind: "cloud_health_clear", entity_type: "app", entity_id: "billing", attached: true });
    const unattached = signal({ source: "cloud", kind: "cloud_health", entity_type: "app", entity_id: "ghost", attached: false });
    const tl = timeline({ signals: [cloudHealth, cleared, unattached] });
    const c = buildRcaCase(tl, corrObject({ signal_count: 1 }), {}, "AppOps", []);
    expect(c.cloud!.signalCount).toBe(1);
  });
});

describe("buildRcaCase — application impact section (#81 P5)", () => {
  // The UI reads the engine's authoritative app_impact projection off the object.
  const teamsImpact = JSON.stringify({
    apps: [{ app: "Microsoft Teams", band: "authoritative", state: "fused", sources: ["ngfw_app_id", "ip_catalog"], evidence_score: 92, provider: "Microsoft" }],
  });

  it("omits the section when the object carries no app_impact (network RCA untouched)", () => {
    const c = buildRcaCase(timeline({ signals: [signal({})] }), corrObject(), {}, "NetOps", []);
    expect(c.appImpact).toBeUndefined();
  });

  it("names the affected app with provenance from the engine projection", () => {
    const c = buildRcaCase(timeline({ signals: [signal({})] }), corrObject({ app_impact: teamsImpact }), {}, "NetOps", []);
    expect(c.appImpact).toBeDefined();
    expect(c.appImpact!.apps).toHaveLength(1);
    const a = c.appImpact!.apps[0];
    expect(a.app).toBe("Microsoft Teams");
    expect(a.band).toBe("authoritative");
    expect(a.state).toBe("fused");
    expect(a.evidenceScore).toBe(92);
    expect(a.sources).toEqual(["ngfw_app_id", "ip_catalog"]);
    expect(a.provider).toBe("Microsoft");
  });

  it("renders multiple impacted apps verbatim", () => {
    const impact = JSON.stringify({ apps: [
      { app: "Zoom", band: "high", state: "fused", sources: ["ngfw_app_id"], evidence_score: 88 },
      { app: "Salesforce", band: "medium", state: "inferred", sources: ["ip_catalog"], evidence_score: 55 },
    ] });
    const c = buildRcaCase(timeline({ signals: [signal({})] }), corrObject({ app_impact: impact }), {}, "NetOps", []);
    expect(c.appImpact!.apps.map((a) => a.app)).toEqual(["Zoom", "Salesforce"]);
    expect(c.appImpact!.apps[0].evidenceScore).toBe(88);
  });

  it("tolerates absent/malformed app_impact (no section, no crash)", () => {
    expect(buildRcaCase(timeline({ signals: [signal({})] }), corrObject({ app_impact: "" }), {}, "NetOps", []).appImpact).toBeUndefined();
    expect(buildRcaCase(timeline({ signals: [signal({})] }), corrObject({ app_impact: "not-json" }), {}, "NetOps", []).appImpact).toBeUndefined();
    expect(buildRcaCase(timeline({ signals: [signal({})] }), corrObject({ app_impact: "{}" }), {}, "NetOps", []).appImpact).toBeUndefined();
  });
});

// ── "Affected" aside row (2026-09-02) — the sixth NOC header question answered
// above the fold. It reports SCALE only, from exactly what the "Impact & blast
// radius" panel already shows (affected device / adjacency peer + the engine's
// app_impact projection). It never invents a site or user count, and it never
// prints "0 devices" when the blast radius is simply unknown.
describe("buildRcaCase — the aside answers \"What is affected\"", () => {
  const affected = (c: ReturnType<typeof buildRcaCase>) => c.aside.find((r) => r.k === "Affected")?.v;

  it("counts device + peer and names the impacted apps", () => {
    const tl = timeline({
      signals: [signal({
        kind: "bgp_state_anomaly", modality_class: "control_plane",
        entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', attached: true,
      })],
    });
    const appImpact = JSON.stringify({ apps: [
      { app: "Checkout API", band: "authoritative", state: "fused", sources: ["ngfw_app_id"], evidence_score: 91 },
      { app: "Salesforce", band: "medium", state: "inferred", sources: ["ip_catalog"], evidence_score: 55 },
    ] });
    const c = buildRcaCase(tl, corrObject({ app_impact: appImpact }), {}, "NetOps", []);
    expect(affected(c)).toBe("1 device · 1 peer · Checkout API (+1 app)");
  });

  it("reports only what is known when the object names a device and nothing else", () => {
    const tl = timeline({
      signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2", attrs: "{}", attached: true })],
    });
    const c = buildRcaCase(tl, corrObject(), {}, "NetOps", []);
    expect(affected(c)).toBe("1 device");
  });

  it("says \"Not yet determined\" when the blast radius is unknown (never \"0 devices\")", () => {
    const tl = timeline({ signals: [signal({ kind: "probe_loss", modality_class: "active_probe", entity_id: "probe-dallas", attached: true })] });
    const c = buildRcaCase(tl, corrObject(), {}, "NetOps", []);
    expect(affected(c)).toBe("Not yet determined");
    expect(affected(c)).not.toMatch(/\b0\b/);
  });

  it("counts the engine's affected.devices list, not just the trigger device", () => {
    const tl = timeline({
      signals: [signal({
        kind: "bgp_state_anomaly", modality_class: "control_plane",
        entity_id: "wan-r2:192.168.100.5", attrs: '{"peer":"192.168.100.5"}', attached: true,
      })],
    });
    const appImpact = JSON.stringify({ apps: [
      { app: "Checkout API", band: "authoritative", state: "fused", sources: ["ngfw_app_id"], evidence_score: 91 },
      { app: "Salesforce", band: "medium", state: "inferred", sources: ["ip_catalog"], evidence_score: 55 },
    ] });
    const obj = corrObject({
      app_impact: appImpact,
      affected: JSON.stringify({ devices: ["wan-r2", "core-sw-1", "edge-fw-1"] }),
    });
    const c = buildRcaCase(tl, obj, {}, "NetOps", []);
    expect(affected(c)).toBe("3 devices · 1 peer · Checkout API (+1 app)");
    // header and the "Impact & blast radius" panel are ONE source of truth
    expect(c.impact.find((r) => r.k === "Affected devices")?.v).toBe("3 devices");
  });

  it("falls back to the routing device when affected.devices is absent or malformed", () => {
    const tl = timeline({
      signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2", attrs: "{}", attached: true })],
    });
    for (const aff of ["{}", "", "not-json", JSON.stringify({ paths: ["a -> b"] })]) {
      const c = buildRcaCase(tl, corrObject({ affected: aff }), {}, "NetOps", []);
      expect(affected(c), `affected=${aff}`).toBe("1 device");
      expect(c.impact.find((r) => r.k === "Affected devices")?.v).toBe("1 device");
    }
  });

  it("dedupes the trigger device against the list and drops internal names", () => {
    const tl = timeline({
      signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2", attrs: "{}", attached: true })],
    });
    const obj = corrObject({ affected: JSON.stringify({ devices: ["wan-r2", "wan-r2", "core-sw-1", "clickhouse", ""] }) });
    expect(affected(buildRcaCase(tl, obj, {}, "NetOps", []))).toBe("2 devices");
  });

  it("sits directly under the ownership row and survives the PDF export contract", () => {
    const c = buildRcaCase(timeline({ signals: [signal({ attached: true })] }), corrObject(), {}, "NetOps", []);
    const keys = c.aside.map((r) => r.k);
    const own = Math.max(keys.indexOf("Owner"), keys.indexOf("Possible owner"));
    expect(own).toBeGreaterThanOrEqual(0);
    expect(keys[own + 1]).toBe("Affected");
    // rcaExport renders data.aside by iteration — every row must be a k/v pair.
    for (const r of c.aside) { expect(typeof r.k).toBe("string"); expect(typeof r.v).toBe("string"); }
  });
});

describe("buildRcaCase — canonical 5-state verdict (convergence)", () => {
  const tl = timeline({
    verdict_tier: "suspected", top_hypothesis: "undetermined",
    signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", attached: true })],
  });

  it("an open suspected object → verdictState 'suspected'", () => {
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1 }), {}, "NetOps", []);
    expect(c.verdictState).toBe("suspected");
    expect(Array.isArray(c.ruledOut)).toBe(true);
    expect(Array.isArray(c.whyNot)).toBe(true);
  });

  it("a closed object the server saw recover → verdictState 'recovered' and a RECOVERED pill", () => {
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "closed", signal_count: 1 }), {}, "NetOps", [], undefined, { incidentState: "recovered" });
    expect(c.verdictState).toBe("recovered");
    expect(c.pills.map((p) => p.text)).toContain("Incident: Recovered");
  });

  it("a closed object without the server's word claims no recovery (tracker 533)", () => {
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "closed", signal_count: 1 }), {}, "NetOps", []);
    expect(c.verdictState).toBe("suspected");
    expect(c.pills.map((p) => p.text)).toContain("Incident: Closed");
  });

  it("a contradicted top hypothesis → verdictState 'contradicted' + ruledOut populated", () => {
    const obj = corrObject({
      verdict_tier: "suspected", state: "open", signal_count: 2,
      hypotheses: JSON.stringify({ ranking: { hypotheses: [{ contradicted: true, contradictions: ["link_state_change"], verdict: { reasons: ["routing remained stable"] } }] } }),
    });
    const c = buildRcaCase(tl, obj, {}, "NetOps", []);
    expect(c.verdictState).toBe("contradicted");
    expect(c.ruledOut.length).toBeGreaterThan(0);
    expect(c.whyNot).toContain("routing remained stable");
  });
});

// ── Evidence summary (owner directive 2026-07-18, rca-evidence-summary.md) ────
// Symptoms · independent sources · duration replace the raw "Signals: N" line;
// repetition renders as per-symptom time density, never as a count posing as
// evidence; the verdict names its reason in words (never a percentage); the raw
// observation total trails, de-emphasized. The word "Signals" never reaches
// operator-facing text.
import { buildEvidenceSummary, bucketTimes, EVIDENCE_BUCKETS } from "./rcaCase";

describe("bucketTimes — render-side density bucketing", () => {
  it("distributes and clamps timestamps into n buckets", () => {
    const start = Date.parse("2026-06-16T19:00:00Z");
    const end = start + 20 * 60_000;
    const got = bucketTimes(
      [start, start + 10 * 60_000, end, start - 60_000, end + 60_000],
      start, end, 4,
    );
    expect(got).toEqual([2, 0, 1, 2]);
    expect(got.reduce((a, b) => a + b, 0)).toBe(5); // nothing dropped, nothing invented
  });
});

describe("buildEvidenceSummary — repeats collapse into one symptom's density", () => {
  const sigs = [
    ...Array.from({ length: 5 }, (_, i) => signal({
      kind: "probe_loss", modality_class: "active_probe",
      ts: `2026-06-16 19:25:${String(10 + i * 10).padStart(2, "0")}`, attached: true,
    })),
    signal({ kind: "bgp_adjacency_change", modality_class: "control_plane", ts: "2026-06-16 19:25:30", attached: true }),
    signal({ kind: "probe_loss_clear", modality_class: "active_probe", ts: "2026-06-16 19:26:00", attached: false }),
  ];
  const es = buildEvidenceSummary(sigs, "2026-06-16 19:25:00", "2026-06-16 19:26:15",
    true, ["Active checks", "Routing / link"], "suspected", 300);

  it("counts distinct symptoms, not raw repeats", () => {
    expect(es.symptoms).toBe(2);
    expect(es.rows).toHaveLength(2);
    const loss = es.rows.find((r) => r.observations === 5);
    expect(loss).toBeTruthy();
    expect(loss!.buckets).toHaveLength(EVIDENCE_BUCKETS);
    expect(loss!.buckets.reduce((a, b) => a + b, 0)).toBe(5);
  });

  it("orders symptoms by onset (earliest first) and keeps the raw total as a trailing fact", () => {
    expect(es.rows[0].observations).toBe(5); // probe_loss started 19:25:10, bgp at 19:25:30
    expect(es.observations).toBe(300);
  });

  it("verdict reason is words, never a percentage, and never says 'signal'", () => {
    expect(es.verdictReason.length).toBeGreaterThan(0);
    expect(es.verdictReason).not.toMatch(/%/);
    expect(es.verdictReason).not.toMatch(/\bsignals?\b/i);
  });

  it("a single-source case reads honestly weak and names the solo source", () => {
    const solo = buildEvidenceSummary(
      [signal({ kind: "probe_loss", modality_class: "active_probe", ts: "2026-06-16 19:25:10", attached: true })],
      "2026-06-16 19:25:00", "2026-06-16 19:26:15", true, ["Active checks"], "suspected", 240);
    expect(solo.verdictReason).toMatch(/only active checks saw this/i);
    expect(solo.verdictReason).toMatch(/second independent source/i);
  });
});

describe("evidence summary in the workspace aside (no 'Signals' line)", () => {
  const tl = timeline({
    verdict_tier: "suspected", top_hypothesis: "undetermined",
    signals: [
      signal({ kind: "probe_loss", modality_class: "active_probe", ts: "2026-06-16 19:25:10", attached: true }),
      signal({ kind: "probe_loss", modality_class: "active_probe", ts: "2026-06-16 19:25:40", attached: true, signal_id: "s2" }),
    ],
    counts: {
      total: 240, attached: 2, unattached: 0, recovery: 0, unlinked: 0, attached_observers: 1,
      by_modality: { active_probe: 240 }, attached_by_modality: { active_probe: 2 },
      by_role: {}, by_grounding: {}, by_status: {},
    } as any,
  });
  const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "open", signal_count: 240 }), {}, "NetOps", []);

  it("the aside headlines evidence quality and demotes the raw count", () => {
    const keys = c.aside.map((r) => r.k);
    expect(keys).not.toContain("Signals");
    const ev = c.aside.find((r) => r.k === "Evidence");
    // Without the server report the page counts kinds of evidence and says so.
    expect(ev?.v).toMatch(/^1 symptom · 1 kind of evidence · (\d+h )?\d+m to the last observation$/);
    expect(ev?.v).not.toMatch(/independent|ongoing/);
  });

  it("prints the server report's own count of confirming sources, as the PDF does", () => {
    const evOf = (n: unknown) => buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "open", signal_count: 240 }), {}, "NetOps", [], undefined,
      caseExtrasFromReport({ brief: { headline: { text: "x" }, incident: { state: "open", confirming_sources: n } } } as any)).aside.find((r) => r.k === "Evidence")?.v;
    expect(evOf(0)).toMatch(/1 symptom · 0 confirming sources · /);
    expect(evOf(1)).toMatch(/· 1 confirming source · /);
    // Not a count: the page falls back to what it can count itself.
    for (const bad of [-1, 1.5, "2", null]) expect(evOf(bad)).toMatch(/1 kind of evidence/);
  });

  it("an open case says what was last observed, never that it is active", () => {
    const pillsOf = (state: string) => buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1 }), {}, "NetOps", [], undefined,
      caseExtrasFromReport({ states: { incident: "active" }, brief: { headline: { text: "x" }, incident: { state } } } as any)).pills.map((p) => p.text);
    expect(pillsOf("open")).toContain("No recovery recorded");
    expect(pillsOf("recovered")).toContain("Recovered");
    expect(pillsOf("failed_again")).toContain("Failed again");
    expect(pillsOf("failed_again")).not.toContain("No recovery recorded");
    expect(pillsOf("open").join(" ")).not.toMatch(/Active/i);
  });

  it("the raw count trails", () => {
    const keys = c.aside.map((r) => r.k);
    const obs = c.aside.find((r) => r.k === "Observations");
    expect(obs?.v).toBe("240 collected");
    // raw volume trails the quality line
    expect(keys.indexOf("Observations")).toBeGreaterThan(keys.indexOf("Evidence"));
  });

  it("carries the render-ready summary for the density bars", () => {
    expect(c.evidenceSummary?.rows.length).toBe(1);
    expect(c.evidenceSummary?.verdictReason).toMatch(/only active checks saw this/i);
  });
});

describe("buildCaseEvents — chronological event timeline (owner P1 2026-07-19)", () => {
  const tl = timeline({
    verdict_tier: "suspected",
    signals: [
      signal({ ts: "2026-06-16 19:25:06", kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", is_trigger: true }),
      signal({ ts: "2026-06-16 19:25:31", kind: "packet_loss_anomaly", modality_class: "active_probe", entity_id: "probe-dallas", is_trigger: false }),
      // later repeat of an already-seen symptom — must NOT create a second entry
      signal({ ts: "2026-06-16 19:25:52", kind: "bgp_state_anomaly", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", is_trigger: false }),
      // recovery clear
      signal({ ts: "2026-06-16 19:29:10", kind: "bgp_state_anomaly_clear", modality_class: "control_plane", entity_id: "wan-r2:192.168.100.5", is_trigger: false, attached: false }),
    ],
  });
  const obj = corrObject({ created_at: "2026-06-16 19:25:40" } as never);
  const events = buildCaseEvents(tl, obj, {
    times: { recovered_at: "2026-06-16 19:31:02", service_verified: true },
    promotion: { manual: { promoted_by: "rao", promoted_at: "2026-06-16 19:30:00" } },
    verification: {
      run_id: "r1", correlation_id: tl.correlation_id, trigger: "manual", actor: "rao",
      started_at: "2026-06-16 19:27:00", status: "completed", devices: ["wan-r2"],
      results: [{ check: "iface", device_id: "wan-r2", target: "wan-r2", method: "snmp",
        status: "pass", ts: "2026-06-16 19:27:04", duration_ms: 90, refutes_kinds: ["bgp_state_anomaly"] }],
    },
  });

  it("is sorted ascending and every entry carries a real payload timestamp", () => {
    const ts = events.map((e) => Date.parse(e.ts.replace(" ", "T") + "Z"));
    expect([...ts].sort((a, b) => a - b)).toEqual(ts);
    expect(events.every((e) => !Number.isNaN(Date.parse(e.ts.replace(" ", "T") + "Z")))).toBe(true);
  });

  it("first sighting per symptom only — repeats collapse; the first is marked First symptom", () => {
    const bgp = events.filter((e) => /BGP neighbor change on wan-r2/i.test(e.label) && !/cleared/i.test(e.label));
    expect(bgp).toHaveLength(1);
    expect(events[0].label).toMatch(/^First symptom — /);
    expect(events[0].detail).toContain("detection trigger");
  });

  it("a second kind of evidence is named, and never called an independent source", () => {
    const spread = events.find((e) => /probe-dallas/.test(e.label));
    // "Independent source" is what confirms a fault; the same case may count none.
    expect(spread?.detail).toContain("another kind of evidence");
    expect(events.map((e) => e.detail).join(" ")).not.toMatch(/independent/);
  });

  it("includes case-opened, promotion, verification and recovery milestones", () => {
    const labels = events.map((e) => e.label);
    expect(labels).toContain("Case opened — related evidence grouped into one case");
    expect(labels).toContain("Promoted to RCA case by rao");
    expect(labels.some((l) => l.startsWith("Verification battery run — devices healthy — refuting"))).toBe(true);
    expect(labels).toContain("Service recovery confirmed");
    expect(labels.some((l) => /cleared on wan-r2/.test(l))).toBe(true);
  });

  it("a recovery with no end-to-end check never reads as service recovery", () => {
    const noService = buildCaseEvents(tl, obj, { times: { recovered_at: "2026-06-16 19:31:02" } });
    const labels = noService.map((e) => e.label);
    expect(labels).toContain("Recovery confirmed — service not verified");
    expect(labels).not.toContain("Service recovery confirmed");
    const ev = noService.find((e) => e.label === "Recovery confirmed — service not verified");
    expect(ev?.detail).toBe("no end-to-end check covered this incident");
  });

  it("the watch list says the real window and, once it ended, what monitoring found", () => {
    expect(monitoringWatch(undefined)[0]).toContain("30 minutes by default");
    expect(monitoringWatch({ times: { monitoring_until: "2026-07-12 18:45:00 UTC" } })[0]).toBe("Monitoring window: until 2026-07-12 18:45:00 UTC.");
    const ended = caseExtrasFromReport({ times: { monitoring_until: "x" }, states: { monitoring: "not_verified", monitoring_basis: "not verified: no telemetry from r1" } } as never);
    expect(monitoringWatch(ended)).toEqual(["not verified: no telemetry from r1"]);
    const active = caseExtrasFromReport({ times: { monitoring_until: "x" }, states: { monitoring: "active", monitoring_basis: "Monitoring for recurrence until x." } } as never);
    expect(monitoringWatch(active)[0]).toBe("Monitoring window: until x.");
  });

  it("caseExtrasFromReport carries service_verified only when the report says true", () => {
    expect(caseExtrasFromReport({ times: { recovered_at: "x", service_verified: true } } as never).times?.service_verified).toBe(true);
    expect(caseExtrasFromReport({ times: { recovered_at: "x" } } as never).times?.service_verified).toBe(false);
  });

  it("never invents timestamps — no extras ⇒ only signal + case events", () => {
    const bare = buildCaseEvents(tl, corrObject(), undefined);
    expect(bare.some((e) => /Promoted|Verification|recovery confirmed/i.test(e.label))).toBe(false);
  });

  it("buildRcaCase carries the events on the case", () => {
    const c = buildRcaCase(tl, obj, {}, "isp", []);
    expect((c.events ?? []).length).toBeGreaterThan(0);
  });
});

// ── Security evidence class (T2b) + parser-rule fidelity (A7) ────────────────
// The engine's fourth evidence class is a VERDICT plane: a rule/benchmark/
// advisory evaluated against captured state, published on the evidence bus with
// modality_class "security". These tests pin that it is accounted as its OWN
// independent source class (so security + BGP reads "2 independent sources"),
// that it can never confirm alone, and that its rows carry the attribution the
// operator needs (seam · internet exposure · witnessing provider) plus the
// weakest parser-rule fidelity behind them.

const SEC_ATTRS = JSON.stringify({
  evidence_class: "security", evidence_subclass: "exposure",
  rule_id: "netrule.exposed_mgmt", parser_rev: "bus", rules_hash: "abc123",
  fidelity: "doc_claimed", seam_id: "seam-7", seam_type: "DIA", internet_facing: true,
});

function securitySignal(over: Record<string, unknown> = {}) {
  return signal({
    kind: "security_exposure", source: "security", modality_class: "security",
    observer_type: "platform", observer_id: "security:vuln", collection_path: "via_aggregator",
    entity_id: "edge-r1", entity_type: "device", metric_name: "", severity: "warning",
    attrs: SEC_ATTRS, attached: true, is_trigger: false,
    ...over,
  });
}

function bgpSignal(over: Record<string, unknown> = {}) {
  return signal({
    kind: "bgp_adjacency_change", modality_class: "control_plane",
    entity_id: "edge-r1:192.168.100.5", attrs: JSON.stringify({ peer: "192.168.100.5", fidelity: "live_validated" }),
    attached: true, ts: "2026-06-16 19:25:30", ...over,
  });
}

describe("buildRcaCase — security evidence is its own independent source class", () => {
  const tl = timeline({
    verdict_tier: "confirmed", top_hypothesis: "sig.ent.security.exposure-story",
    signals: [bgpSignal(), securitySignal()],
  });
  const c = buildRcaCase(tl, corrObject({ verdict_tier: "confirmed", signal_count: 2 }), {}, "netops", []);

  it("counts security as a source, but never as a confirming measurement (owner D1/D3)", () => {
    expect(c.evidenceSummary?.sources).toBe(2);
    // the exposure story was the engine's top and "confirmed" — it is background
    expect(c.confidence.phrase).not.toBe("Confirmed cause");
    expect(c.verdictState).not.toBe("confirmed");
    expect(c.background.map((b) => b.title)).toContain("Known security exposure on this device");
  });

  it("never labels the class with the engine word", () => {
    const printed = JSON.stringify(c);
    expect(printed).not.toMatch(/\bSignals\b/);
  });

  it("adds a security evidence row named by its lane subclass, beside the four planes", () => {
    expect(c.evidence).toHaveLength(ALL_PLANES + 1);
    const sec = c.evidence.find((e) => e.title === "Exposure");
    expect(sec).toBeTruthy();
    expect(sec?.variant).toBe("confirm");
    expect(sec?.finding).toBe("1 observation used.");
    expect(sec?.foot).toMatch(/rule verdict, not a wire measurement/);
  });

  it("chips the security row with its seam, internet exposure and provider", () => {
    const sec = c.evidence.find((e) => e.title === "Exposure");
    expect(sec?.chips).toEqual(["Seam: ISP (seam-7)", "Internet-facing", "Observed by vuln"]);
  });

  it("grades the security row with the parser-rule fidelity the evidence declared", () => {
    expect(c.evidence.find((e) => e.title === "Exposure")?.fidelity).toBe("doc_claimed");
    expect(c.evidence.find((e) => e.title === "Routing / link")?.fidelity).toBe("live_validated");
  });

  it("gives the evidence summary row the subclass label, not a plane label", () => {
    const row = c.evidenceSummary?.rows.find((r) => r.label === "Security exposure finding");
    expect(row?.source).toBe("Exposure");
    expect(row?.fidelity).toBe("doc_claimed");
  });

  it("shows a security lane in the evidence timeline only because security evidence exists", () => {
    const lane = c.timeline.find((l) => l.label === "Security evidence");
    expect(lane?.markers.length).toBe(1);
    // a network-only case keeps exactly the four standard lanes
    const netOnly = buildRcaCase(timeline({ signals: [bgpSignal()] }), corrObject(), {}, "netops", []);
    expect(netOnly.timeline).toHaveLength(ALL_PLANES);
    expect(netOnly.evidence).toHaveLength(ALL_PLANES);
  });

  it('the "Why" rows never call a security-backed verdict confirmed', () => {
    expect(c.why.map((w) => w.label)).toEqual(["What the evidence shows", "Why not confirmed", "What would confirm it"]);
    expect(c.why.find((w) => w.label === "Why not confirmed")?.text).toMatch(/not a measurement of the fault/);
  });

  it("security evidence rows are stable (snapshot)", () => {
    expect(c.evidence.filter((e) => e.title === "Exposure")).toMatchSnapshot();
  });
});

describe("buildRcaCase — security evidence alone can never confirm", () => {
  const tl = timeline({
    verdict_tier: "confirmed", top_hypothesis: "sig.ent.security.exposure-story",
    signals: [securitySignal()],
  });
  const c = buildRcaCase(tl, corrObject({ verdict_tier: "confirmed", signal_count: 1 }), {}, "netops", []);

  it("reports exactly 1 independent source", () => {
    expect(c.evidenceSummary?.sources).toBe(1);
    expect(c.evidenceSummary?.verdictReason).toBe("Only security evidence saw this — a second independent source is needed to confirm.");
  });

  it("reads Cause not determined even though the engine tier says confirmed", () => {
    expect(c.pills.map((p) => p.text)).toContain("Cause not determined");
    expect(c.pills.map((p) => p.text)).not.toContain("Confirmed cause");
    expect(c.verdictState).toBe("undetermined");
  });

  it("titles and describes it as a security finding without inventing a network cause", () => {
    const sec = c.evidence.find((e) => e.title === "Exposure");
    expect(sec?.variant).toBe("main");
    expect(sec?.pill.text).toBe("Main evidence");
  });
});

describe("buildRcaCase — fidelity gap (A7) is rendered only when the engine sends it", () => {
  // A causal leader carries the gap — a background story's verdict is never the
  // headline's (owner D1), so its gap would not explain the headline.
  const hypotheses = (verdict: Record<string, unknown>) => JSON.stringify({
    ranking: { hypotheses: [{ id: "sig.ent.wan-edge.bgp-peer-flap", verdict }] },
  });
  const tl = timeline({
    verdict_tier: "suspected", top_hypothesis: "sig.ent.wan-edge.bgp-peer-flap",
    signals: [bgpSignal(), securitySignal()],
  });

  it("names the rules that held confirmation back", () => {
    const c = buildRcaCase(tl, corrObject({
      hypotheses: hypotheses({ reasons: [], fidelity_gap: ["netrule.exposed_mgmt", "cisco.ios.link_updown"], fidelity_min: "doc_claimed" }),
    }), {}, "netops", []);
    expect(c.fidelityGap).toEqual(["netrule.exposed_mgmt", "cisco.ios.link_updown"]);
    expect(c.fidelityMin).toBe("doc_claimed");
    expect(c.ladderNote).toBe("Confirmation held back — evidence from unvalidated parser rules: netrule.exposed_mgmt, cisco.ios.link_updown");
  });

  it("renders nothing at all when the engine sends no gap (flag off)", () => {
    const c = buildRcaCase(tl, corrObject({ hypotheses: hypotheses({ reasons: [] }) }), {}, "netops", []);
    expect(c.fidelityGap).toBeUndefined();
    expect(c.fidelityMin).toBeUndefined();
    expect(c.ladderNote).toBeUndefined();
  });

  it("truncates a very long gap list honestly rather than overflowing the ladder", () => {
    const ids = Array.from({ length: 11 }, (_, i) => `rule.${i}`);
    const c = buildRcaCase(tl, corrObject({ hypotheses: hypotheses({ fidelity_gap: ids }) }), {}, "netops", []);
    expect(c.ladderNote).toContain("rule.7");
    expect(c.ladderNote).not.toContain("rule.8");
    expect(c.ladderNote).toContain("(+3 more)");
  });

  it("never upgrades the verdict the engine gave, gap or no gap", () => {
    const c = buildRcaCase(tl, corrObject({ hypotheses: hypotheses({ fidelity_gap: ["r1"] }) }), {}, "netops", []);
    expect(c.pills.map((p) => p.text)).not.toContain("Confirmed cause");
  });
});

// ── P-424934 (owner review 2026-11-11): a standing exposure finding and a BGP
// report through vManage, persisted as CONFIRMED with the exposure story on top
// and a security + via_controller confirming pair. The RCA view must read
// "Possibly because of …" (or "Cause not determined"), put the finding in the
// background band, claim no impact and draw no definitive break.
function p424934(withCausal = true, extras?: CaseEventExtras) {
  const story = {
    id: "sig.ent.security.exposure-story", confidence: 1, confidence_label: "confirmed",
    satisfied: ["security_exposure", "bgp_adjacency_change|link_state_change"], missing: [],
    operator_phrase: "This device carries a known exposure and is showing a network fault at the same time — the two are on one node, not yet proven to be one cause",
    verdict: {
      verdict_tier: "confirmed", owner: "netops",
      independent_pair: ["ctl-vmanage-bfa81d722501", "security:netrule"],
      trusted_modalities: ["control_plane", "security"],
      first_steps: ["Open the exposure evidence (advisory + affected version) on this device"],
    },
  };
  const bgp = {
    id: "sig.ent.wan-edge.bgp-peer-flap", confidence: 1, confidence_label: "suspected",
    satisfied: ["bgp_adjacency_change"], missing: ["control-plane source"],
    verdict: { verdict_tier: "suspected", owner: "netops", reasons: ["single modality class (control_plane); need >=2"],
      first_steps: ["Check the BGP session state and last reset reason on cEDGE-81"] },
  };
  const hyps = withCausal ? [story, bgp] : [story];
  const tl = timeline({
    verdict_tier: "confirmed", top_hypothesis: "sig.ent.security.exposure-story",
    signals: [
      signal({ kind: "bgp_adjacency_change", source: "controller", modality_class: "control_plane",
        observer_type: "controller", observer_id: "ctl-vmanage-bfa81d722501", collection_path: "via_controller",
        entity_id: "cEDGE-81:192.168.200.34", attrs: '{"peer":"192.168.200.34","state":"idle","peer_router_id":"0.0.0.0"}', attached: true }),
      signal({ kind: "bgp_adjacency_change", source: "controller", modality_class: "control_plane",
        observer_type: "controller", observer_id: "ctl-vmanage-bfa81d722501", collection_path: "via_controller",
        entity_id: "cEDGE-81:192.168.200.34", attrs: '{"peer":"192.168.200.34"}', attached: true, ts: "2026-06-16 19:25:40", is_trigger: false }),
      signal({ kind: "security_exposure", source: "security", modality_class: "security",
        observer_type: "platform", observer_id: "security:netrule", collection_path: "via_aggregator",
        entity_id: "cEDGE-81", metric_name: "", attrs: '{"control_title":"Telnet permitted on management lines"}',
        attached: true, is_trigger: false, ts: "2026-06-16 19:28:00" }),
    ],
  });
  const obj = corrObject({
    verdict_tier: "confirmed", top_hypothesis: "sig.ent.security.exposure-story", signal_count: 3,
    hypotheses: JSON.stringify({ ranking: { hypotheses: hyps } }),
    affected: JSON.stringify({ devices: ["cEDGE-81"], sites: ["ACME-RETAIL"] }),
  });
  return buildRcaCase(tl, obj, {}, "netops", [], undefined, extras);
}

describe("buildRcaCase — P-424934: a background story never confirms (owner D1/D3/D4)", () => {
  const c = p424934();

  it("reads 'Possibly because of' the causal story, never 'Confirmed cause'", () => {
    expect(c.confidence.level).toBe("suspected");
    expect(c.confidence.phrase).toMatch(/^Possibly because of /);
    expect(c.pills[0].text).toBe(c.confidence.phrase);
    expect(JSON.stringify(c.pills)).not.toMatch(/Confirmed cause/);
    expect(c.verdictState).toBe("suspected");
  });

  it("titles it by the network story, never the exposure template title", () => {
    // The causal leader is sig.ent.wan-edge.bgp-peer-flap; its NOC title mirrors
    // noclabel (src/contracts/noc_label_parity.json, RCA document v2 §3.2).
    expect(c.title).toBe("BGP session loss or change — WAN edge");
    expect(c.whatBroke).toBe("BGP session loss or change — WAN edge on cEDGE-81 · site ACME-RETAIL");
    expect(JSON.stringify(c)).not.toMatch(/Exposed device is also failing/);
  });

  it("puts the security finding in the background band — with its control, not as a cause", () => {
    const titles = c.background.map((b) => b.title);
    expect(titles).toContain("Known security exposure on this device");
    expect(titles).toContain("Telnet permitted on management lines");
    for (const b of c.background) expect(b.detail).toMatch(/background|not a cause/i);
    // never in "other explanations" either — background is not ranked
    expect(c.others.map((o) => o.title)).not.toContain("Known security exposure on this device");
  });

  it("claims no impact: security is never an impact stream and the verdict never implies impact", () => {
    expect(c.affected.every((a) => a.axis === "Sites" || a.state === "not measured")).toBe(true);
    expect(c.impact[0].v).toBe("Impact not observable — no impact telemetry in this window");
    expect(c.decision.text).not.toMatch(/^OPEN INCIDENT/);
  });

  it("names the sources in plain words and counts one controller as one witness", () => {
    expect(c.howWeKnow.map((r) => r.text)).toEqual(["vManage reported BGP neighbor change (2 observations)."]);
    expect(c.oneWitness).toBe("Every observation above came through vManage, so together they count as one witness.");
  });

  it("never paints a definitive break and takes the steps from the server's gated plan", () => {
    expect(c.measuredBreak).toBe(false);
    // Significance PR 2: no server plan → no template step at all (neither the
    // causal story's nor the background story's), only the generic check.
    const texts = c.nextActions.map((a) => a.text).join(" | ");
    expect(texts).not.toMatch(/BGP session state|exposure evidence/);
    // The server plans from the CAUSAL blob (background stories leave it first),
    // so its gated plan leads with the BGP step — and the page shows exactly that.
    const withPlan = p424934(true, caseExtrasFromReport({
      next_actions: [{ action: "Check the BGP session state and last reset reason on cEDGE-81", purpose: "discrimination" }],
    }));
    expect(withPlan.nextActions[0].text).toBe("Check the BGP session state and last reset reason on cEDGE-81");
    expect(withPlan.nextActions.map((a) => a.text).join(" | ")).not.toMatch(/exposure evidence/);
  });

  it("a background-only object reads 'Cause not determined'", () => {
    const only = p424934(false);
    expect(only.confidence).toMatchObject({ level: "undetermined", phrase: "Cause not determined" });
    expect(only.background.map((b) => b.title)).toContain("Known security exposure on this device");
    expect(only.verdictState).toBe("undetermined");
  });
});

describe("buildRcaCase — impact axes come from the server report when present", () => {
  it("a measured real-user axis reads 'Customer impact measured' whatever the verdict", () => {
    const tl = timeline({ verdict_tier: "suspected", top_hypothesis: "undetermined", signals: [signal({ attached: true })] });
    const c = buildRcaCase(tl, corrObject(), {}, "netops", [], undefined, { impact: { real_user: "confirmed", synthetic: "not_observable" } });
    expect(c.affected.find((a) => a.axis === "Real users")?.state).toBe("measured");
    expect(c.impact[0].v).toBe("Customer impact measured");
    expect(c.confidence.level).toBe("undetermined"); // impact never lifts the cause
  });
});

describe("buildRcaCase — controller-namespace ids render as inventory names (P-424934)", () => {
  const ID = "ctl-vmanage-bfa81d722501";
  const tl = timeline({
    verdict_tier: "suspected",
    top_hypothesis: "undetermined",
    signals: [signal({
      kind: "bgp_adjacency_change", modality_class: "management_plane",
      entity_id: `${ID}:192.168.200.34`, attrs: '{"peer":"192.168.200.34"}', attached: true,
    })],
  });
  const obj = corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1,
    affected: JSON.stringify({ devices: [ID] }) });
  const names = new Map([[ID, "cEDGE-81"]]);

  it("names the device from the inventory in the events and the routing context", () => {
    const c = buildRcaCase(tl, obj, {}, "NetOps", [], undefined, { deviceNames: names });
    expect(JSON.stringify(c)).toContain("cEDGE-81");
    expect(c.events.some((e) => e.label.includes("cEDGE-81"))).toBe(true);
    expect(c.events.some((e) => e.label.includes(ID))).toBe(false);
  });

  it("keeps the id when the inventory does not know it (display only, never invented)", () => {
    const c = buildRcaCase(tl, obj, {}, "NetOps", []);
    expect(c.events.some((e) => e.label.includes(ID))).toBe(true);
    expect(JSON.stringify(c)).not.toContain("cEDGE-81");
  });

  it("names the only source in the reasons why a case is not confirmed", () => {
    const one = { ...obj, evidence_missing: JSON.stringify([`sig.ent.wan-edge.x: single observer (${ID}); need ≥2`]) };
    const text = JSON.stringify(buildRcaCase(tl, one, {}, "NetOps", [], undefined, { deviceNames: names }));
    expect(text).toContain("Only one source (cEDGE-81) recorded the fault");
    expect(text).not.toContain(`(${ID})`);
  });

  it("buildCaseEvents takes the same map", () => {
    const ev = buildCaseEvents(tl, obj, { deviceNames: names });
    expect(ev.some((e) => e.label.includes("cEDGE-81"))).toBe(true);
  });
});

// The traffic lane links to Explore → Flows (2026-11-12), scoped to the
// exporter interface the flow evidence grounds on (`<exporter>:if<ifIndex>`,
// correlation producers.flow_sample) and to the case window.
describe("traffic lane → Explore → Flows", () => {
  const flow = (over: Partial<Parameters<typeof signal>[0]> = {}) =>
    signal({ kind: "flow_volume_anomaly", modality_class: "passive_flow", entity_type: "interface", entity_id: "10.1.0.1:if7", ...over });
  const ws = Date.parse("2026-06-16T19:25:00Z");
  const we = Date.parse("2026-06-16T19:26:15Z");

  it("the lane carries a link scoped to the exporter interface and the case window", () => {
    const c = buildRcaCase(timeline({ signals: [signal({}), flow()] }), corrObject(), {}, "NetOps", []);
    const lane = c.timeline.find((l) => l.label === "Traffic flow");
    expect(lane?.href).toBe(flowsHref({ device: "10.1.0.1", ifIndex: "7", from: ws, to: we }));
    // Only the traffic lane links out.
    expect(c.timeline.filter((l) => l.href).length).toBe(1);
  });

  it("prefers attached evidence, and still carries the window when there is no flow evidence", () => {
    const sigs = [flow({ attached: false, entity_id: "10.9.9.9:if1" }), flow({ entity_id: "10.1.0.1:if3" })];
    expect(flowsLaneHref(sigs, ws, we)).toContain("device=10.1.0.1&if=3");
    expect(flowsLaneHref([signal({})], ws, we)).toBe(flowsHref({ from: ws, to: we }));
    expect(flowsLaneHref([flow({ entity_id: "not-an-interface" })], NaN, NaN)).toBe("#/explore/flows");
  });

  it("the link reads back as the same device, interface and window", () => {
    expect(parseDeepLink(flowsLaneHref([flow()], ws, we))).toEqual({ device: "10.1.0.1", ifIndex: "7", from: ws, to: we });
  });
});

describe("hostnames on the RCA case, never the internal id (owner 2026-11-23)", () => {
  const names = new Map([["cedge-81-dde8d64d", "cEDGE-81"], ["vedge-51-79fbba30", "vEdge-51"]]);
  it("deviceLabel names a device, an interface (colon form) and both ends of a path", () => {
    expect(deviceLabel("cedge-81-dde8d64d", names)).toBe("cEDGE-81");
    expect(deviceLabel("cedge-81-dde8d64d:Gi2", names)).toBe("cEDGE-81:Gi2");
    expect(deviceLabel("vedge-51-79fbba30->cedge-81-dde8d64d", names)).toBe("vEdge-51 → cEDGE-81");
    expect(deviceLabel("edge-9-aaaa:Gi1", names)).toBe("edge-9-aaaa:Gi1"); // unknown: unchanged
  });
  it("the server report title reads with the device named", () => {
    const tl = timeline({ verdict_tier: "suspected", top_hypothesis: "undetermined", signals: [signal({ kind: "link_down", entity_id: "cedge-81-dde8d64d:Gi2", attached: true })] });
    const obj = corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1 });
    const c = buildRcaCase(tl, obj, {}, "NetOps", [], undefined, { reportTitle: "Interface down on cedge-81-dde8d64d:Gi2", deviceNames: names });
    expect(c.title).toBe("Interface down on cEDGE-81:Gi2");
    expect(c.title).not.toContain("dde8d64d");
  });
  it("the server's sentences and steps read with the device named, as the PDF prints them", () => {
    const tl = timeline({ verdict_tier: "suspected", top_hypothesis: "undetermined", signals: [signal({ kind: "link_down", entity_id: "cedge-81-dde8d64d:Gi2", attached: true })] });
    const extras = caseExtrasFromReport({
      brief: { headline: { text: "cedge-81-dde8d64d restarted" }, finding: { text: "cedge-81-dde8d64d sent 2 start messages." }, now: { text: "Last reported by cedge-81-dde8d64d." },
        impact: { text: "Not measured." }, next: { owner: "NOC", check: "Verify cedge-81-dde8d64d: restart reason", outcomes: [{ if: "Crash", then: "Collect the crash file of cedge-81-dde8d64d" }] } },
      next_actions: [{ action: "Check cedge-81-dde8d64d again" }],
    } as unknown as Parameters<typeof caseExtrasFromReport>[0]);
    expect(extras.brief?.headline).toBe("cedge-81-dde8d64d restarted"); // the server's words, before the names are put in
    const c = buildRcaCase(tl, corrObject({ verdict_tier: "suspected", state: "open", signal_count: 1 }), {}, "NetOps", [], undefined, { ...extras, deviceNames: names });
    expect(c.brief?.headline).toBe("cEDGE-81 restarted");
    expect(c.brief?.next.outcomes[0].then).toBe("Collect the crash file of cEDGE-81");
    expect(JSON.stringify([c.brief, c.whatBroke, c.nextActions])).not.toContain("dde8d64d");
  });
});

// Governance policy 3 (P3-1): the page repeats the ticket policy's own
// recommendation and never names a ticket priority of its own.
describe("ticket recommendation comes from the server report", () => {
  const build = (decision: unknown, tier = "confirmed") => {
    const tl = timeline({ verdict_tier: tier, top_hypothesis: "bgp-flap", signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane" })] });
    const obj = corrObject({ verdict_tier: tier, top_hypothesis: "bgp-flap", state: "open" });
    return buildRcaCase(tl, obj, {}, "cloud_provider", [], undefined, caseExtrasFromReport({ decision } as never));
  };
  const row = (c: ReturnType<typeof build>, k: string) => c.ticket.rows.find((r) => r.k === k)?.v;

  it("open: says open, and leaves the priority to the ticket policy", () => {
    const c = build({ ticket_recommended: "open", ticket_recommend_reason: "confirmed fault" });
    expect(c.aside.find((r) => r.k === "Suggested ticket")?.v).toBe("Open a ticket");
    expect(c.ticket.callout.strong).toBe("Open a ticket:");
    expect(row(c, "Priority")).toBe("Set by your ticket policy");
    expect(JSON.stringify([c.ticket, c.aside])).not.toMatch(/\bP[1-4]\b/);
  });

  it("hold: a confirmed tier the policy holds never reads as open", () => {
    const c = build({ ticket_recommended: "hold", ticket_recommend_reason: "ticketing policy disabled" });
    expect(c.aside.find((r) => r.k === "Suggested ticket")?.v).toBe("Hold — ticketing policy disabled");
    expect(row(c, "Ticket recommendation")).toBe("Hold");
    expect(row(c, "Reason")).toBe("ticketing policy disabled");
  });

  it("a closed case offers no ticket, whatever the policy said while it was open", () => {
    for (const rec of ["open", "hold"]) {
      const c = buildRcaCase(timeline({ verdict_tier: "suspected", signals: [signal({ kind: "bgp_state_anomaly", modality_class: "control_plane" })] }),
        corrObject({ verdict_tier: "suspected", state: "closed" }), {}, "cloud_provider", [], undefined,
        caseExtrasFromReport({ decision: { ticket_recommended: rec, ticket_recommend_reason: "x" } } as never));
      expect(c.aside.find((r) => r.k === "Suggested ticket")?.v).toBe("None — the case is closed");
      expect(row(c, "Ticket recommendation")).toBe("None — the case is closed");
    }
  });

  it("a malformed decision is not a recommendation", () => {
    for (const d of [null, "open", { ticket_recommended: "P1" }, { ticket_recommended: 1 }]) {
      expect(row(build(d), "Ticket recommendation")).toBe("Not evaluated");
    }
  });
});
