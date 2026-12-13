// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { fmtDateTime } from "../lib/time";
import { useEffect, useMemo, useState } from "react";
import { api, AuditEvent } from "../services/api";
import DataTable, { Column } from "../components/DataTable";
import { operatorError } from "../lib/errors";
import { PageHeader } from "../components/kit";
// Audit Log — the tenant-scoped trail of mutations and denials. The backend
// returns only events the caller may see (platform owner: all; tenant admin:
// own tenant). Admin-gated.

function decisionClass(d: string): string {
  if (d === "allow") return "cell-ok";
  if (d === "deny") return "cell-bad";
  return "cell-warn";
}

// Who the record is about. A refused sign-in has no actor (nobody was signed
// in), so it says which account was tried, and a background step says who asked.
export function auditWho(e: AuditEvent): string {
  const actor = e.actor_name || e.actor || "";
  const account = e.account_name || e.account || "";
  if (!account) return actor;
  return actor ? `${actor} for ${account}` : `Not signed in (tried ${account})`;
}

const ACTION_TEXT: Record<string, string> = {
  "login.refused": "Sign-in refused",
  "login": "Sign-in",
  "password.change": "Password change",
  "download": "File downloaded",
  "report.download": "Report opened",
  "report_link.opened": "Report link opened",
  "rca_report.download": "RCA report opened",
  "grafana.opened": "Grafana opened",
  "netbox.opened": "NetBox opened",
  "logs.raw_console": "Raw log console opened",
  "pcap_capture_started": "Packet capture started",
  "pcap_capture_fetched": "Packet capture collected",
  "pcap_capture_failed": "Packet capture failed",
  "pcap_capture_downloaded": "Packet capture downloaded",
  "pcap_capture_deleted": "Packet capture deleted",
  "user.created": "User created",
  "user.updated": "User changed",
  "user.deleted": "User deleted",
  "role.created": "Role created",
  "role.updated": "Role changed",
  "role.deleted": "Role deleted",
  "security_settings.updated": "Sign-in and password rules changed",
  "config_backup_login_set": "Device login saved",
  "config_backup_login_cleared": "Device login removed",
  "config_sync_settings_set": "Sync interval changed",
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
  logout: "signed out",
};

const LOGIN_TEXT: Record<string, string> = {
  tenant: "tenant device login",
  platform: "platform default device login",
  support: "support device login",
};

// What happened, in words, from the record's own detail. "" when the method and
// path already say everything the record knows.
export function auditWhat(e: AuditEvent): string {
  const d = e.detail ?? {};
  const str = (k: string) => (typeof d[k] === "string" ? (d[k] as string) : "");
  const action = str("action");
  const parts = [
    ACTION_TEXT[action] ?? action,
    REASON_TEXT[str("reason")] ?? str("reason"),
    str("target_name") || str("target"),
    str("device") || str("device_id"),
    str("interface"),
    str("file") || str("report"),
    str("format"),
    LOGIN_TEXT[str("device_login")] ?? "",
  ];
  return [...parts, ...auditChanged(d)].filter(Boolean).join(" · ");
}

const asText = (v: unknown): string =>
  typeof v === "string" ? v : typeof v === "boolean" ? (v ? "on" : "off") : typeof v === "number" ? String(v) : "";

// What a change replaced: "role: read-only → operator". The server lists the
// fields and has already hidden every secret's value.
function auditChanged(d: Record<string, unknown>): string[] {
  const line = (field: string, from: string, to: string) =>
    `${field.replace(/[_.]+/g, " ")}: ${from ? `${from} → ${to || "(empty)"}` : to || "(empty)"}`;
  if (Array.isArray(d.changes)) {
    if (d.changes.length === 0) return ["nothing changed"];
    return d.changes.flatMap((c: unknown) => {
      if (typeof c !== "object" || c === null) return [];
      const { field, old, new: now } = c as Record<string, unknown>;
      return typeof field === "string" ? [line(field, asText(old), asText(now))] : [];
    });
  }
  // Feature switches and the sync interval record one value each.
  return asText(d.to) ? [line(asText(d.flag) || "value", asText(d.from), asText(d.to))] : [];
}

const muted: React.CSSProperties = { color: "var(--muted)" };

export default function AuditLog() {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [showSystem, setShowSystem] = useState(false);
  const columns = useMemo<Column<AuditEvent>[]>(() => [
    { key: "time", header: "Time", width: 168, sortable: true,
      sortValue: (e) => new Date(e.time).getTime() || 0,
      render: (e) => fmtDateTime(e.time) },
    { key: "actor", header: "Actor", width: 190, sortable: true, text: auditWho,
      render: (e) => {
        const who = auditWho(e);
        return who ? <span title={e.actor || who}>{who}</span> : <span style={muted}>—</span>;
      } },
    { key: "tenant", header: "Tenant", width: 110, text: (e) => (e.cross ? "platform" : e.tenant ?? ""),
      render: (e) => (e.cross ? <span style={muted}>platform</span> : e.tenant || "—") },
    { key: "action", header: "Action", text: (e) => `${e.method} ${e.path}`,
      render: (e) => <code title={`${e.method} ${e.path}`}>{e.method} {e.path}</code> },
    { key: "details", header: "Details", text: auditWhat,
      render: (e) => {
        const what = auditWhat(e);
        return what ? <span title={what}>{what}</span> : <span style={muted}>—</span>;
      } },
    { key: "status", header: "Status", width: 64, align: "right", sortable: true,
      sortValue: (e) => e.status, render: (e) => e.status },
    { key: "decision", header: "Decision", width: 92, sortable: true, text: (e) => e.decision,
      render: (e) => <span className={`pill ${decisionClass(e.decision)}`}>{e.decision}</span> },
    { key: "from", header: "From", width: 130, text: (e) => e.remote ?? "",
      render: (e) => <span style={{ ...muted, fontFamily: "var(--font-mono, monospace)", fontSize: 12.5 }}>{e.remote}</span> },
  ], []);

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const e = await api.audit(300, !showSystem);
        if (alive) {
          setEvents(e);
          setErr(null);
        }
      } catch (e) {
        if (alive) setErr(operatorError(e, "The audit log could not be loaded."));
      }
    };
    tick();
    const id = setInterval(tick, 20000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [showSystem]);

  if (err) return <div className="panel" style={{ padding: 20, color: "var(--muted)" }}>Could not load audit log: {err}</div>;
  if (!events) return <div style={{ padding: 20, color: "var(--muted)" }}>Loading…</div>;
  return (
    <div className="page-stack"><PageHeader icon="list" title="Audit Log" />
      <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 14 }}>
        <input type="checkbox" checked={showSystem} onChange={(e) => setShowSystem(e.target.checked)} />
        Show calls between Correlix's own services
      </label>
      {events.length === 0 ? <div style={{ padding: 20, color: "var(--muted)" }}>No audit events yet.</div> : <DataTable<AuditEvent>
        rows={events}
        columns={columns}
        rowKey={(e) => e.id}
        height="68vh"
        ariaLabel="Audit log"
        rowAccent={(e) => (e.decision === "deny" ? "var(--crit)" : e.decision === "allow" ? undefined : "var(--warn)")}
        initialSort={{ key: "time", dir: "desc" }}
      />}
    </div>
  );
}
