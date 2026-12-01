// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// readiness — "will a root cause open a ticket here, and if not, why?" for each
// destination, computed from the two reads the page already makes
// (/api/notify/itsm and /api/incident-policies). It mirrors the server's
// decision, so the page can say the true thing at a glance:
//
//   · the platform switch (`ticketing_running`) gates everything;
//   · ResolvePolicyState (internal/ticketing/policy_select.go): exactly one
//     enabled rule governs a destination; rules that exist but are all off are
//     an opt-out; two enabled rules HOLD that destination (fail closed); no
//     rule at all is the built-in rule for ServiceNow and nothing for the rest
//     (every other destination is opt-in);
//   · the sweeper skips a destination with no connection
//     (ticketing_sweeper.go — "a tenant with no connection can never send").
//
// The server stays the authority: this is a mirror for the screen, kept honest
// by readiness.test.ts.

import type { IncidentPolicy, ItsmConfig } from "../../../services/api";

export type DestinationId = "servicenow" | "jira" | "pagerduty" | "slack" | "teams";

export const DESTINATIONS: { id: DestinationId; name: string }[] = [
  { id: "servicenow", name: "ServiceNow" },
  { id: "jira", name: "Jira" },
  { id: "pagerduty", name: "PagerDuty" },
  { id: "slack", name: "Slack" },
  { id: "teams", name: "Microsoft Teams" },
];

/** Configured AND enabled — the condition the sweeper delivers under. */
export function connected(cfg: ItsmConfig | undefined, id: DestinationId): boolean {
  switch (id) {
    case "servicenow": return !!(cfg?.servicenow?.configured && cfg.servicenow.enabled);
    case "jira": return !!(cfg?.jira?.configured && cfg.jira.enabled);
    case "pagerduty": return !!(cfg?.pagerduty?.enabled && cfg.pagerduty.has_routing_key);
    case "slack": return !!(cfg?.slack?.enabled && cfg.slack.has_webhook);
    case "teams": return !!(cfg?.teams?.enabled && cfg.teams.has_webhook);
  }
}

export type RuleState =
  | { kind: "active"; policy: IncidentPolicy }
  | { kind: "built-in" }
  | { kind: "opted-out"; policy?: IncidentPolicy }
  | { kind: "held"; policies: IncidentPolicy[] };

/** The rule that governs one destination (ResolvePolicyState). */
export function ruleFor(policies: readonly IncidentPolicy[], id: DestinationId): RuleState {
  const mine = policies.filter((p) => (p.external_system || "servicenow") === id);
  if (mine.length === 0) return id === "servicenow" ? { kind: "built-in" } : { kind: "opted-out" };
  const on = mine.filter((p) => p.enabled);
  if (on.length === 1) return { kind: "active", policy: on[0] };
  if (on.length === 0) return { kind: "opted-out", policy: mine[0] };
  return { kind: "held", policies: on };
}

export type Readiness = {
  id: DestinationId;
  name: string;
  connected: boolean;
  rule: RuleState;
  /** The words for the rule column. */
  ruleLabel: string;
  /** True when a root cause that passes the rule would open a ticket here. */
  opens: boolean;
  /** Why not, in a few plain words — empty when it opens. */
  reason: string;
};

export function ruleLabel(r: RuleState): string {
  switch (r.kind) {
    case "active": return r.policy.name || "Unnamed rule";
    case "built-in": return "Built-in rule";
    case "opted-out": return r.policy ? "Rule turned off" : "No rule";
    case "held": return "Two rules on — held";
  }
}

/**
 * One row per destination. `running === false` is the platform switch; an
 * unknown `running` (the read failed) is treated as on, because the rules
 * read itself would have failed too and the page says that separately.
 */
export function readiness(
  cfg: ItsmConfig | undefined,
  policies: readonly IncidentPolicy[],
  running: boolean | undefined,
): Readiness[] {
  return DESTINATIONS.map(({ id, name }) => {
    const isOn = connected(cfg, id);
    const rule = ruleFor(policies, id);
    let reason = "";
    if (running === false) reason = "Ticketing is off for the platform";
    else if (rule.kind === "held") reason = "Turn one rule off";
    else if (rule.kind === "opted-out") reason = rule.policy ? "Its rule is off" : "Add a rule to use it";
    else if (!isOn) reason = "Not connected";
    return { id, name, connected: isOn, rule, ruleLabel: ruleLabel(rule), opens: reason === "", reason };
  });
}

/** Destinations held by two enabled rules (the per-destination fail-closed state). */
export function heldDestinations(policies: readonly IncidentPolicy[]): DestinationId[] {
  return DESTINATIONS.map((d) => d.id).filter((id) => ruleFor(policies, id).kind === "held");
}
