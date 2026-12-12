// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// questionCatalogue.ts — the TWO starter questions on the empty Iris panel and
// the catalogue of question TYPES behind "See what you can ask" (owner,
// 2026-12-12: "just add two questions and give a path to show what type of
// questions can be asked").
//
// EVERY phrasing here was checked against the router that answers it, not
// written from memory. Where it lands:
//
//   classic  — ai.Classify (src/backend/ai/orchestrator.go) or a slash
//              command's canonical text (ai/commands.go); works key-free and
//              without the data arm.
//   skill    — a troubleshooting method whose CASES.yaml selects it for this
//              shape of question (ai/skills/<id>/CASES.yaml); needs a device.
//   data     — the deterministic NL query grammar (internal/nlquery) compiles
//              it; checked against compile.Compiler with the corpus's own
//              fixture (the golden corpus in internal/nlquery/testdata/golden
//              holds the same or the same-shaped question). The data arm is
//              reached only with the `ai.nlquery` entitlement
//              (ai_handlers.go aiNLQueryRunning), so these are HIDDEN without
//              it — the catalogue never lists a question Iris cannot answer
//              for this caller.
//
// The backend's /api/ai/commands registry covers the slash commands only; it
// is not a catalogue of free-text question types, so this file is the source
// for the panel and questionCatalogue.test.ts pins it.

/** A part of a question the operator must fill in, written <like this>. */
const PLACEHOLDER = /<[^<>]+>/;

export interface CatalogueQuestion {
  text: string;
  /** Answered only through the NL data arm (ai.nlquery entitlement). */
  needsData?: boolean;
}

export interface CatalogueGroup {
  id: string;
  title: string;
  /** components/Icon name. */
  icon: "alerts" | "server" | "route" | "flows" | "git-compare" | "settings";
  blurb: string;
  questions: CatalogueQuestion[];
}

export const QUESTION_CATALOGUE: readonly CatalogueGroup[] = [
  {
    id: "problems",
    title: "Problems & cases",
    icon: "alerts",
    blurb: "What is wrong now, what to work first, and what happened.",
    questions: [
      { text: "What's going on right now?" },                                   // classic: current_state (/status)
      { text: "Explain the top incident" },                                      // classic: top_incident (/top)
      { text: "What happened overnight?" },                                      // classic: time_range_summary (/history)
      { text: "Which incidents are still undetermined?", needsData: true },       // data: incidents-007
      { text: "What's abnormal right now for this time of week?", needsData: true }, // data: seasonal-001
    ],
  },
  {
    id: "devices",
    title: "Devices & interfaces",
    icon: "server",
    blurb: "Health, load and errors on your devices and their ports.",
    questions: [
      { text: "Is <device> healthy?" },                                          // data with ai.nlquery (device verdict); else skill osi-bisection
      { text: "Which devices are offline?", needsData: true },                   // data: device liveness
      { text: "Top 5 devices by CPU in the last hour.", needsData: true },       // data: ranking-002
      { text: "Which 5 interfaces are busiest?", needsData: true },              // data: field-2026-11-006
      { text: "Show interface errors on <device> today.", needsData: true },     // data: interfaces
    ],
  },
  {
    id: "routing",
    title: "Routing (BGP, OSPF)",
    icon: "route",
    blurb: "Session state, flaps, and why a neighbour is down.",
    questions: [
      { text: "Which BGP sessions are down right now?", needsData: true },       // data: bgp-002
      { text: "Show BGP flaps in the last 24 hours.", needsData: true },         // data: bgp-001
      { text: "Why is BGP down on <device>?" },                                  // skill: bgp-session-down ("why is bgp down on edge-1")
      { text: "Why is OSPF down on <device>?" },                                 // skill: ospf-adjacency ("ospf down on edge-1")
    ],
  },
  {
    id: "traffic",
    title: "Traffic & flows",
    icon: "flows",
    blurb: "Who is using the network, from flow records.",
    questions: [
      { text: "Show me the top talkers" },                                       // classic: flow_analytics_summary (/flows); data with ai.nlquery
      { text: "Top talkers on <device> in the last hour.", needsData: true },    // data: flows-003
    ],
  },
  {
    id: "changes",
    title: "Changes & config",
    icon: "git-compare",
    blurb: "What changed, where, and a read-only review of a planned change.",
    questions: [
      { text: "What changed in the last hour?", needsData: true },               // data: changes-001
      { text: "Show config changes on <device> today.", needsData: true },       // data: configuration-001
      { text: "Review this change plan: <paste the plan>" },                     // classic: change_review (change_assist_route.go)
    ],
  },
  {
    id: "platform",
    title: "Correlix setup & integrations",
    icon: "settings",
    blurb: "How to set things up, where a setting lives, and whether integrations are healthy.",
    questions: [
      { text: "How do I set up SNMP discovery?" },                               // classic: product_question (routing golden r-howto-005)
      { text: "Where do I configure ServiceNow?" },                              // classic: product_navigation
      { text: "Are my integrations healthy?" },                                  // classic: integration_health_summary
    ],
  },
];

/** The catalogue as THIS caller can use it: data-arm questions only with ai.nlquery; empty groups dropped. */
export function catalogueFor(opts: { nlquery: boolean }): CatalogueGroup[] {
  return QUESTION_CATALOGUE
    .map((g) => ({ ...g, questions: g.questions.filter((q) => opts.nlquery || !q.needsData) }))
    .filter((g) => g.questions.length > 0);
}

/** How a starter is asked: the grounded summary, the top incident, or a sent question. */
export type StarterAction = "now" | "topIncident" | "send";

export interface Starter {
  label: string;
  action: StarterAction;
  icon: "copilot" | "alerts" | "route";
}

/**
 * The two starter questions. One about what is wrong right now (always), one
 * about protocol health — the BGP sessions that are down — when the data arm
 * can answer it; without ai.nlquery the second is the top incident instead,
 * because "which BGP sessions are down" would otherwise get the "I didn't
 * catch that" answer.
 */
export function startersFor(opts: { nlquery: boolean }): [Starter, Starter] {
  return [
    { label: "What's going on right now?", action: "now", icon: "copilot" },
    opts.nlquery
      ? { label: "Which BGP sessions are down right now?", action: "send", icon: "route" }
      : { label: "Explain the top incident", action: "topIncident", icon: "alerts" },
  ];
}

/** Whether a question has a part to fill in before it can be asked. */
export function isTemplate(text: string): boolean {
  return PLACEHOLDER.test(text);
}

/** [start, end) of the first part to fill in, or null. */
export function placeholderRange(text: string): [number, number] | null {
  const m = PLACEHOLDER.exec(text);
  return m ? [m.index, m.index + m[0].length] : null;
}
