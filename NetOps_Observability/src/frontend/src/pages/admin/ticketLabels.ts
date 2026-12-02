// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// ticketLabels — the words Administration → RCA Tickets shows for the wire
// values of the ticket outbox and audit trail (internal/ticketing model.go).
// The wire keeps its own tokens; the screen speaks NOC-admin words, and an
// unknown token is shown as it came rather than guessed at.

import type { StatusKind } from "../../components/kit";

const SYSTEMS: Record<string, string> = {
  servicenow: "ServiceNow",
  jira: "Jira",
  pagerduty: "PagerDuty",
  slack: "Slack",
  teams: "Microsoft Teams",
};

/** "servicenow" → "ServiceNow"; an unknown system is shown as sent. */
export function systemLabel(system: string | undefined): string {
  const s = (system || "").trim();
  if (!s) return "Not stated";
  return SYSTEMS[s.toLowerCase()] ?? s;
}

const ACTIONS: Record<string, string> = {
  create: "Open ticket",
  update: "Update ticket",
  add_work_note: "Add note",
  // The one "root cause cleared" note when a root cause closes (owner O11):
  // a work note / comment on a ticket, a follow-up on Slack or Teams.
  close_note: "Add close note",
  resolve: "Resolve ticket",
  reopen: "Reopen ticket",
};

/**
 * "add_work_note" → "Add note". With the destination, a PagerDuty resolve
 * reads "Resolve page": pages are the one thing Correlix resolves itself.
 */
export function actionLabel(action: string | undefined, system?: string): string {
  const a = (action || "").trim().toLowerCase();
  if (!a) return "Not stated";
  if (a === "resolve" && (system || "").trim().toLowerCase() === "pagerduty") return "Resolve page";
  return ACTIONS[a] ?? a.replace(/_/g, " ");
}

/** A close action (close note or page resolve) is sent once per ticket and never retried by hand. */
export function isCloseAction(action: string | undefined): boolean {
  const a = (action || "").trim().toLowerCase();
  return a === "close_note" || a === "resolve";
}

/** Delivery states, grouped the way an operator asks about them. */
export type DeliveryLane = "queued" | "failed" | "delivered" | "other";

export function laneOf(status: string | undefined): DeliveryLane {
  switch ((status || "").toLowerCase()) {
    case "pending":
    case "retrying":
      return "queued";
    case "failed":
    case "dead_letter":
      return "failed";
    case "sent":
      return "delivered";
    default:
      return "other";
  }
}

/** The chip for one outbox state: a word and a semantic kind, never colour alone. */
export function deliveryStatus(status: string | undefined): { kind: StatusKind; label: string; title: string } {
  const s = (status || "").toLowerCase();
  switch (s) {
    case "sent":
      return { kind: "ok", label: "Delivered", title: "The destination accepted it." };
    case "pending":
      return { kind: "info", label: "Queued", title: "Waiting for its first attempt." };
    case "retrying":
      return { kind: "warn", label: "Retrying", title: "The destination refused it; another attempt is scheduled." };
    case "failed":
      return { kind: "bad", label: "Failed", title: "The last attempt was refused." };
    case "dead_letter":
      return { kind: "bad", label: "Gave up", title: "Every attempt was refused. No further attempt will be made." };
    default:
      return { kind: "neutral", label: status || "Not stated", title: status || "Not stated" };
  }
}

/** "user:ops" → "ops"; "system" → "Correlix". */
export function actorLabel(actor: string | undefined): string {
  const a = (actor || "").trim();
  if (!a) return "Not stated";
  if (a === "system") return "Correlix";
  return a.startsWith("user:") ? a.slice(5) || a : a;
}
