// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// auditWords — an audit record in the words of the Audit Log page. The record
// stores ids, methods and paths; an administrator reads who, what and whether
// it was allowed. Nothing here invents a fact: what the record does not say is
// left out, and the raw record stays one click away.

import type { AuditEvent } from "../services/api";
import type { StatusKind } from "../components/kit";

/** The person (or machine) a record is about, for the User column. */
export interface AuditUser {
  /** The name to show. "" when the record names nobody. */
  name: string;
  /** A second line: the username, or what the first line leaves out. */
  note: string;
  /** The permanent account id, for the filter and the details. */
  id: string;
}

const SYSTEM_TEXT: Record<string, string> = {
  "system:packet-capture": "Packet capture",
  "system:config-backup": "Configuration backup",
  "system:config-sync": "Configuration sync",
};

export function auditUser(e: AuditEvent): AuditUser {
  const actor = e.actor || "";
  const account = e.account || "";
  const accountName = e.account_name || e.account_username || account;
  if (actor.startsWith("system")) {
    const step = SYSTEM_TEXT[actor] ?? actor.replace(/^system:?/, "").replace(/[-_]+/g, " ");
    return { name: "Correlix", id: account,
      note: [step, account && `for ${accountName}`].filter(Boolean).join(" · ") || "background work" };
  }
  if (actor) {
    const name = e.actor_name || e.actor_username || "";
    if (actor.startsWith("apikey:")) {
      return { name: name || "API key", note: e.actor_username ? `API key ${e.actor_username}…` : actor.slice(7), id: actor };
    }
    // An id nobody can resolve is a deleted account, not a name.
    if (!name) return { name: /^(u_|fed_)/.test(actor) ? "Deleted account" : actor, note: /^(u_|fed_)/.test(actor) ? actor : "", id: actor };
    return { name, note: e.actor_username && e.actor_username !== name ? e.actor_username : "", id: actor };
  }
  // Nobody was signed in. The account is what the attempt was FOR.
  if (account) return { name: accountName, note: "not signed in", id: account };
  return { name: "", note: "", id: "" };
}

const ROLE_TEXT: Record<string, string> = {
  "super-admin": "Super admin",
  "org-admin": "Organization admin",
  "operator": "Operator",
  "read-only": "Read only",
};

export function auditRole(e: AuditEvent): string {
  const r = e.role ?? "";
  return ROLE_TEXT[r] ?? (r ? r.charAt(0).toUpperCase() + r.slice(1).replace(/[-_]+/g, " ") : "");
}

const SIGN_IN_TEXT: Record<string, string> = {
  password: "Password",
  sso: "Single sign-on (SSO)",
  ldap: "LDAP directory",
  tacacs: "TACACS+",
  api_key: "API key",
};

export function auditSignIn(e: AuditEvent): string {
  return SIGN_IN_TEXT[e.sign_in ?? ""] ?? e.sign_in ?? "";
}

/** The state shown in the Result column. */
export function auditResult(e: AuditEvent): { kind: StatusKind; label: string } {
  // A session that ran out is stored as "deny", but nobody was refused.
  if (e.method === "SESSION" && e.decision === "deny") return { kind: "neutral", label: "Ended" };
  if (e.decision === "error") return { kind: "warn", label: "Failed" };
  if (e.decision === "deny") return e.status === 404 ? { kind: "neutral", label: "Not found" } : { kind: "deny", label: "Refused" };
  return { kind: "allow", label: "Allowed" };
}

const ACTION_TEXT: Record<string, string> = {
  licence_install: "License install",
  licence_remove: "License removal",
  "login.refused": "Sign-in refused",
  "login": "Sign-in",
  "SESSION_CREATED": "Signed in",
  "SESSION_REFRESHED": "Session renewed",
  "SESSION_IDLE_EXPIRED": "Session ended: no activity",
  "SESSION_ABSOLUTE_EXPIRED": "Session ended: time limit",
  "SESSION_REVOKED": "Session ended",
  "password.change": "Password change",
  "download": "File downloaded",
  "audit.export": "Audit log downloaded",
  "report.download": "Report opened",
  "report_link.opened": "Report link opened",
  "rca_report.download": "RCA report opened",
  "grafana.opened": "Grafana opened",
  "netbox.opened": "NetBox opened",
  "logs.raw_console": "Raw log console opened",
  "logs.search": "Logs searched",
  "logs.severity_counts": "Log counts read",
  "ai.search_logs": "Logs searched by Iris",
  "ai.ask": "Question asked to Iris",
  "ai.learning.refresh": "Iris learning refreshed",
  "pcap_capture_started": "Packet capture started",
  "pcap_capture_fetched": "Packet capture collected",
  "pcap_capture_failed": "Packet capture failed",
  "pcap_capture_downloaded": "Packet capture downloaded",
  "pcap_capture_deleted": "Packet capture deleted",
  "config_backup_trigger": "Configuration backup started",
  "config_backup_capture": "Configuration saved",
  "config_backup_capture_failed": "Configuration backup failed",
  "config_backup_auto_baseline": "Configuration baseline set",
  "config_backup_diff_read": "Configuration changes read",
  "config_sync_verdict_changed": "Configuration sync state changed",
  "user.created": "User created",
  "user.updated": "User changed",
  "user.deleted": "User deleted",
  "role.created": "Role created",
  "role.updated": "Role changed",
  "role.deleted": "Role deleted",
  "security_settings.updated": "Sign-in and password rules changed",
  "config_backup_login_set": "Device login saved",
  "config_backup_login_cleared": "Device login removed",
  "capture_login_set": "Packet capture account saved",
  "capture_login_cleared": "Packet capture account removed",
  "device_signin_set": "Device sign-in changed",
  "ssh_host_key_forgotten": "Saved device SSH key removed",
  "config_sync_settings_set": "Sync interval changed",
  "processor.created": "Data handling rule created",
  "processor.updated": "Data handling rule changed",
  "processor.restored": "Data handling rule restored",
  "processor.deleted": "Data handling rule deleted",
  "feature_flag_set": "Feature switch changed",
  "set_time_display": "Time display changed",
  "set_overview_default": "Team Overview changed",
  "set_verification_config": "Active verification changed",
  "set_required_tags": "Required tags changed",
  "set_rca_window": "RCA window changed",
  "set_attribution_precedence": "Application attribution order changed",
  "set_seam_owners": "Seam owners changed",
  "protocol_diagnostics.collect": "Diagnostics collected from a device",
};

// Requests whose record carries no action of its own. First match wins.
const PATH_TEXT: [RegExp, string][] = [
  [/^SSH_OPEN /, "Device terminal opened"],
  [/^SSH_CLOSE /, "Device terminal closed"],
  [/^SSH_DENY /, "Device terminal refused"],
  [/^POST \/api\/devices\/[^/]+\/ssh-ticket$/, "Device terminal requested"],
  [/^POST \/api\/devices\/[^/]+\/ssh\/sessions$/, "Device terminal connected"],
  [/^POST \/api\/devices\/[^/]+\/ssh\/sessions\/(input|resize)$/, "Device terminal used"],
  [/^POST \/api\/devices\/[^/]+\/config\/backup$/, "Configuration backup started"],
  [/^POST \/api\/auth\/logout$/, "Signed out"],
  [/^POST \/api\/auth\/(mfa\/|ldap\/|tacacs\/)?login$/, "Sign-in"],
  [/^LOGIN /, "Sign-in refused"],
  [/^POST \/api\/auth\/refresh$/, "Session renewal"],
  [/^GET \/api\/auth\/osd-gate$/, "Embedded console check"],
  [/ \/api\/platform\/features/, "Feature switch changed"],
  [/^POST \/api\/ai\/ask$/, "Question asked to Iris"],
  [/^POST \/api\/ai\/conversations$/, "Iris conversation started"],
  [/ \/api\/internal\//, "Call between Correlix services"],
];

const VERB: Record<string, string> = { POST: "Created or ran", PUT: "Changed", PATCH: "Changed", DELETE: "Deleted",
  GET: "Read", DOWNLOAD: "Downloaded", CONSOLE: "Opened" };

/** What happened, as a short title. */
export function auditEvent(e: AuditEvent): string {
  const d = e.detail ?? {};
  const code = text(d.action) || text(d.event);
  if (code === "SESSION_REVOKED" && d.reason === "logout") return "Signed out";
  if (Object.prototype.hasOwnProperty.call(ACTION_TEXT, code)) return ACTION_TEXT[code];
  const request = `${e.method} ${e.path}`;
  const known = PATH_TEXT.find(([re]) => re.test(request));
  if (known) return known[1];
  if (code) return sentence(code);
  // "PUT /api/settings/required-tags/ab12cd34ef" → "Changed settings required tags".
  const words = e.path.replace(/^\/api\//, "").split("/").filter((s) => s && !isId(s)).slice(0, 3).join(" ").replace(/[-_]+/g, " ");
  return `${VERB[e.method] ?? e.method} ${words}`.trim();
}

const isId = (s: string) => /\d/.test(s) && (s.length > 12 || /^\d+$/.test(s));
const sentence = (code: string) => {
  const s = code.replace(/[._-]+/g, " ").trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
};
const text = (v: unknown): string => (typeof v === "string" ? v : "");

const REASON_TEXT: Record<string, string> = {
  wrong_password: "wrong password",
  wrong_code: "wrong authentication code",
  unknown_account: "no such account",
  account_disabled: "account disabled",
  account_unavailable: "account not available",
  account_policy: "blocked by account policy",
  tenant_suspended: "tenant suspended",
  directory_refused: "refused by the directory server",
  locked: "account locked after failed sign-ins",
  max_sessions: "too many sessions open",
  concurrent_login_deny: "signed in somewhere else",
};

const LOGIN_TEXT: Record<string, string> = {
  tenant: "tenant device login",
  platform: "platform default device login",
  support: "support device login",
};

/** One line of extra facts under the event: why, on what interface, what it
 *  changed. "" when the record says nothing more. */
export function auditMore(e: AuditEvent): string {
  const d = e.detail ?? {};
  const reason = text(d.reason);
  const file = text(d.file) || text(d.report);
  return [
    reason === "logout" ? "" : REASON_TEXT[reason] ?? reason,
    text(d.interface),
    file === e.resource ? "" : file,
    text(d.format),
    LOGIN_TEXT[text(d.device_login)] ?? "",
    ...auditChanges(e).map((c) => (c.from || c.to ? `${c.field}: ${c.from ? `${c.from} → ` : ""}${c.to || "(empty)"}` : c.field)),
  ].filter(Boolean).join(" · ");
}

export interface AuditChange { field: string; from: string; to: string }

const value = (v: unknown): string =>
  typeof v === "string" ? v : typeof v === "boolean" ? (v ? "on" : "off") : typeof v === "number" ? String(v) : "";

/** What a change replaced. The server lists the fields and has already hidden
 *  every secret's value. */
export function auditChanges(e: AuditEvent): AuditChange[] {
  const d = e.detail ?? {};
  if (Array.isArray(d.changes)) {
    if (d.changes.length === 0) return [{ field: "nothing changed", from: "", to: "" }];
    return d.changes.flatMap((c: unknown) => {
      if (typeof c !== "object" || c === null) return [];
      const { field, old, new: now } = c as Record<string, unknown>;
      return typeof field === "string" ? [{ field: field.replace(/[_.]+/g, " "), from: value(old), to: value(now) }] : [];
    });
  }
  // Feature switches and the sync interval record one value each.
  return value(d.to) ? [{ field: value(d.flag) || "value", from: value(d.from), to: value(d.to) }] : [];
}
