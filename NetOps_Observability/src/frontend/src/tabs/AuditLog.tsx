// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Audit Log — who did what, in which role and tenant, signed in how, and whether
// it was allowed. The API returns only the events the caller may see. The first
// view leaves out lookups and upkeep, which are most of the trail; every filter
// runs on the server, so it answers for the whole period and not for the rows
// that happen to be loaded.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type AdminUser, type AuditEvent, type AuditQuery } from "../services/api";
import DataTable, { type Column } from "../components/DataTable";
import Icon from "../components/Icon";
import { OutlinedButton, PageHeader, PillSelect, StatusChip } from "../components/kit";
import { operatorError } from "../lib/errors";
import { fmtDateTime } from "../lib/time";
import { auditChanges, auditEvent, auditMore, auditResult, auditRole, auditSignIn, auditUser } from "./auditWords";
import "./auditLog.css";

const PAGE = 200;
const REFRESH_MS = 20000;

const KINDS = [
  { value: "change,signin,access", label: "Changes, sign-ins, downloads" },
  { value: "change", label: "Changes" },
  { value: "signin", label: "Sign-ins and sign-outs" },
  { value: "access", label: "Downloads and consoles" },
  { value: "read", label: "Lookups" },
  { value: "system", label: "Correlix background work" },
  { value: "", label: "Everything" },
];
const RESULTS = [
  { value: "", label: "Any" },
  { value: "accepted", label: "Allowed" },
  { value: "refused", label: "Refused or failed" },
];
const PERIODS = [
  { value: "3600", label: "Last hour" },
  { value: "86400", label: "Last 24 hours" },
  { value: "604800", label: "Last 7 days" },
  { value: "2592000", label: "Last 30 days" },
  { value: "", label: "All time" },
];

function query(kind: string, account: string, result: string, period: string): AuditQuery {
  return {
    kind, account, result: result as AuditQuery["result"],
    // "Everything" means everything: upkeep is shown too.
    routine: kind ? "hide" : "show",
    since: period ? new Date(Date.now() - Number(period) * 1000).toISOString() : "",
  };
}

const userLabel = (u: AdminUser) => u.display_name || u.email || u.username;

function TwoLine({ first, second, title }: { first: string; second?: string; title?: string }) {
  if (!first) return <span className="au-none">—</span>;
  return (
    <span className="au-two" title={title ?? [first, second].filter(Boolean).join(" · ")}>
      <span>{first}</span>
      {second && <small>{second}</small>}
    </span>
  );
}

function Details({ e, onUser }: { e: AuditEvent; onUser: (id: string) => void }) {
  const [copied, setCopied] = useState("");
  const user = auditUser(e);
  const changes = auditChanges(e).filter((c) => c.from || c.to);
  const current = e.role_is_current ? " (now; this older record did not store it)" : "";
  const facts: [string, string][] = [
    ["User", [user.name, user.note].filter(Boolean).join(" · ") || "Nobody was signed in"],
    ["Role", auditRole(e) && auditRole(e) + current],
    ["Signed in with", auditSignIn(e) && auditSignIn(e) + current],
    ["Tenant", e.tenant_name ?? ""],
    ["Resource", e.resource ?? ""],
    ["Source address", e.remote ?? ""],
    ["Browser or tool", e.client ?? ""],
    ["Request", `${e.method} ${e.path}`],
    ["Response code", e.status ? String(e.status) : ""],
    ["Account ID", user.id],
    ["Session ID", e.session_id ?? ""],
    ["Elevated access grant", e.binding_id ?? ""],
    ["Event ID", e.id],
  ];
  const raw = JSON.stringify(e, null, 2);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(raw);
      setCopied("Copied");
    } catch {
      setCopied("Could not copy. Select the text instead.");
    }
  };
  return (
    <div className="au-details">
      <dl>
        {facts.filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
      </dl>
      {changes.length > 0 && (
        <table className="au-changes">
          <caption>What changed</caption>
          <thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead>
          <tbody>
            {changes.map((c, i) => <tr key={i}><td>{c.field}</td><td>{c.from || (c.to.endsWith("(hidden)") ? "(hidden)" : "(empty)")}</td><td>{c.to || "(empty)"}</td></tr>)}
          </tbody>
        </table>
      )}
      <div className="au-actions">
        {user.id && <OutlinedButton icon="users" onClick={() => onUser(user.id)}>Only this user</OutlinedButton>}
        <OutlinedButton icon="clipboard-check" onClick={copy}>Copy record</OutlinedButton>
        <span role="status">{copied}</span>
      </div>
      <details>
        <summary>Full record</summary>
        <pre>{raw}</pre>
      </details>
    </div>
  );
}

export default function AuditLog() {
  const [kind, setKind] = useState(KINDS[0].value);
  const [account, setAccount] = useState("");
  const [result, setResult] = useState("");
  const [period, setPeriod] = useState("604800");
  const [find, setFind] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [rows, setRows] = useState<AuditEvent[] | null>(null);
  const [total, setTotal] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [users, setUsers] = useState<AdminUser[]>([]);
  // Only the newest request may answer: a slow reply to an old filter must not
  // replace the rows of the one on screen.
  const turn = useRef(0);
  const extended = useRef(false);

  const load = useCallback(async () => {
    const mine = ++turn.current;
    try {
      const p = await api.audit(query(kind, account, result, period), PAGE);
      if (mine !== turn.current) return;
      setRows(p.audit);
      setTotal(p.total);
      setErr(null);
    } catch (e) {
      if (mine === turn.current) setErr(operatorError(e, "The audit log could not be loaded."));
    }
  }, [kind, account, result, period]);

  useEffect(() => {
    extended.current = false;
    setRows(null);
    setOpen(null);
    void load();
    const id = setInterval(() => { if (!extended.current) void load(); }, REFRESH_MS);
    return () => { clearInterval(id); turn.current++; };
  }, [load]);

  useEffect(() => {
    let dead = false;
    // Without the list the filter still offers everyone, and a row's details
    // can still narrow to its user.
    api.listUsers().then((u) => { if (!dead) setUsers(u); }).catch(() => undefined);
    return () => { dead = true; };
  }, []);

  const older = async () => {
    if (!rows?.length) return;
    const mine = ++turn.current;
    extended.current = true; // the refresh would drop what is about to load
    setBusy(true);
    try {
      const p = await api.audit(query(kind, account, result, period), PAGE, rows.length);
      if (mine !== turn.current) return;
      const have = new Set(rows.map((r) => r.id));
      setRows([...rows, ...p.audit.filter((r) => !have.has(r.id))]);
      setTotal(p.total);
    } catch (e) {
      if (mine === turn.current) setNote(operatorError(e, "Older events could not be loaded."));
    } finally {
      setBusy(false);
    }
  };

  const save = async (format: "csv" | "json") => {
    setNote("");
    setBusy(true);
    try {
      const whole = await api.auditExport(query(kind, account, result, period), format);
      setNote(whole ? "" : "The file holds the newest events only. Choose a shorter period to get the rest.");
    } catch (e) {
      setNote(operatorError(e, "The file could not be downloaded."));
    } finally {
      setBusy(false);
    }
  };

  const columns = useMemo<Column<AuditEvent>[]>(() => [
    { key: "time", header: "Time", width: 176, sortValue: (e) => new Date(e.time).getTime() || 0, render: (e) => fmtDateTime(e.time) },
    { key: "user", header: "User", width: "1.2fr", text: (e) => { const u = auditUser(e); return `${u.name} ${u.note}`; },
      render: (e) => { const u = auditUser(e); return <TwoLine first={u.name || "Nobody signed in"} second={u.note} title={u.id || undefined} />; } },
    { key: "role", header: "Role", width: 128, text: auditRole, render: (e) => auditRole(e) || <span className="au-none">—</span> },
    { key: "signin", header: "Signed in with", width: 172, text: auditSignIn, render: (e) => auditSignIn(e) || <span className="au-none">—</span> },
    { key: "tenant", header: "Tenant", width: 132, text: (e) => e.tenant_name ?? "", render: (e) => <span title={e.tenant_name}>{e.tenant_name || "—"}</span> },
    { key: "event", header: "Event", width: "2fr", text: (e) => `${auditEvent(e)} ${auditMore(e)} ${e.path}`,
      render: (e) => <TwoLine first={auditEvent(e)} second={auditMore(e)} /> },
    { key: "resource", header: "Resource", width: "1fr", text: (e) => e.resource ?? "",
      render: (e) => (e.resource ? <span title={e.resource}>{e.resource}</span> : <span className="au-none">—</span>) },
    { key: "result", header: "Result", width: 118, text: (e) => auditResult(e).label,
      render: (e) => { const r = auditResult(e); return <StatusChip kind={r.kind} label={r.label} />; } },
  ], []);

  const people = useMemo(() => {
    const list = users.map((u) => ({ value: u.id ?? u.username, label: userLabel(u) })).sort((a, b) => a.label.localeCompare(b.label));
    // A user picked from a record may not be in the list (deleted, an API key).
    if (account && !list.some((u) => u.value === account)) {
      const row = rows?.find((e) => auditUser(e).id === account);
      list.unshift({ value: account, label: (row && auditUser(row).name) || account });
    }
    return [{ value: "", label: "Everyone" }, ...list];
  }, [users, account, rows]);

  return (
    <div className="page-stack au-page">
      <PageHeader icon="list" title="Audit Log" count={rows ? Math.max(total, 0) : undefined}
        subtitle="Who did what in Correlix, and whether it was allowed."
        actions={<>
          <OutlinedButton icon="arrow-down" disabled={busy} onClick={() => void save("csv")}>CSV</OutlinedButton>
          <OutlinedButton icon="arrow-down" disabled={busy} onClick={() => void save("json")}>JSON</OutlinedButton>
        </>} />
      <div className="kit-toolbar">
        <PillSelect label="Show" lead="Show" value={kind} options={KINDS} onChange={setKind} />
        <PillSelect label="User" lead="User" icon="user" value={account} options={people} onChange={setAccount} />
        <PillSelect label="Result" lead="Result" value={result} options={RESULTS} onChange={setResult} />
        <PillSelect label="Period" icon="clock" value={period} options={PERIODS} onChange={setPeriod} />
        <label className="kit-select kit-pill au-find">
          <Icon name="search" size={15} />
          <input aria-label="Find in the events shown" placeholder="Find in the events shown" value={find} onChange={(e) => setFind(e.target.value)} />
        </label>
      </div>
      {note && <p className="au-note" role="status">{note}</p>}
      {err && <p className="au-note au-error" role="alert">{err}</p>}
      {!rows && !err && <p className="au-note">Loading…</p>}
      {rows && (
        <DataTable<AuditEvent>
          rows={rows} columns={columns} rowKey={(e) => e.id} rowHeight={48} height="66vh" filter={find} ariaLabel="Audit log"
          empty="No events match these filters." initialSort={{ key: "time", dir: "desc" }}
          onRowClick={(e) => setOpen((id) => (id === e.id ? null : e.id))} expandedKey={open}
          renderExpanded={(e) => <Details e={e} onUser={(id) => setAccount(id)} />} />
      )}
      {rows && rows.length > 0 && (
        <div className="au-foot">
          <span>{total > rows.length ? `Newest ${rows.length} of ${total} events` : `${rows.length} events`}</span>
          {total > rows.length && <OutlinedButton disabled={busy} onClick={() => void older()}>Load older</OutlinedButton>}
        </div>
      )}
    </div>
  );
}
