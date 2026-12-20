// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TicketRules — when a root cause opens a ticket (Administration → RCA Tickets
// → Ticket rules). Replaces the incident-policy table and editor that lived in
// tabs/admin.tsx.
//
//   · The list shows every rule plus the BUILT-IN ServiceNow rule when the
//     tenant has none: the server applies it (ResolvePolicyState), so the
//     screen must not read "0 rules" while ServiceNow tickets are being cut.
//   · New and Edit open a guided pop-up (Wizard): Where → When → Priority.
//   · "Test" opens its own pop-up and asks the server's dry run
//     (POST /api/incident-policies/{id}/test). It creates nothing.
//
// Gates are the server's: reads need administration read, writes administration
// write (requirePerm + the caller's tenant); the body never carries a tenant.

import { useCallback, useEffect, useState } from "react";
import {
  api,
  type IncidentPolicy,
  type IncidentPolicyTestFacts,
  type TicketPolicyDecision,
} from "../../../services/api";
import { Modal } from "../../../components/ui";
import Wizard from "../../../components/Wizard";
import { OutlinedButton, StatusChip } from "../../../components/kit";
import ConnectorGlyph from "../../../components/ConnectorGlyph";
import AskIris from "../../../components/AskIris";
import { operatorError } from "../../../lib/errors";
import { DESTINATIONS, ruleFor, type DestinationId } from "./readiness";
import { Field, Note, Toggle } from "./parts";

export type RulesRead = { policies: IncidentPolicy[]; running: boolean | undefined };

export function blankRule(system: DestinationId = "servicenow"): IncidentPolicy {
  return {
    id: "", name: "", external_system: system, enabled: true, min_verdict: "suspected",
    require_customer_facing: true, allow_probe_only: false, allow_internal_monitoring: false,
    suspected_requires_critical: true, require_persistence_seconds: 0, suppress_flapping_seconds: 0,
    assignment_group: "", default_impact: 2, default_urgency: 2,
  };
}

const destName = (id: string) => DESTINATIONS.find((d) => d.id === (id || "servicenow"))?.name ?? id;

/** What a rule asks for, in plain words, shortest first. */
export function ruleSummary(p: IncidentPolicy): string {
  const parts: string[] = [];
  parts.push(p.min_verdict === "confirmed" ? "Confirmed causes" : p.suspected_requires_critical ? "Confirmed, or suspected and critical" : "Confirmed or suspected");
  // Governance policy 3: a named affected entity is not proof of customer
  // impact, so the rule never calls it "customer-facing".
  if (p.require_customer_facing) parts.push("affected entity named");
  if (p.allow_probe_only) parts.push("probe-only allowed");
  if (p.allow_internal_monitoring) parts.push("internal allowed");
  if (p.require_persistence_seconds > 0) parts.push(`after ${duration(p.require_persistence_seconds)}`);
  return parts.join(" · ");
}

export function duration(s: number): string {
  if (s <= 0) return "at once";
  if (s % 3600 === 0) return `${s / 3600} h`;
  if (s % 60 === 0) return `${s / 60} min`;
  return `${s} s`;
}

/** Client-side checks the wizard runs before it lets a step advance. */
export function ruleProblems(p: IncidentPolicy): { name?: string; numbers?: string } {
  const out: { name?: string; numbers?: string } = {};
  if (!p.name.trim()) out.name = "Give the rule a name.";
  const inRange = (n: number | undefined, lo: number, hi: number) => n === undefined || (Number.isInteger(n) && n >= lo && n <= hi);
  if (!inRange(p.require_persistence_seconds, 0, 86400) || !inRange(p.suppress_flapping_seconds, 0, 86400)) {
    out.numbers = "Waits are whole seconds, at most one day.";
  } else if (!inRange(p.default_impact, 1, 4) || !inRange(p.default_urgency, 1, 4)) {
    out.numbers = "Impact and urgency are 1 to 4.";
  }
  return out;
}

const WAITS = [0, 60, 120, 300, 600, 900, 1800, 3600];
const LEVELS = [1, 2, 3, 4];
const levelText = (n: number) => (n === 1 ? "1 · High" : n === 2 ? "2 · Medium" : n === 3 ? "3 · Low" : "4 · Planning");

function WaitSelect({ id, value, onChange }: { id: string; value: number; onChange: (n: number) => void }) {
  const opts = WAITS.includes(value) ? WAITS : [...WAITS, value].sort((a, b) => a - b);
  return (
    <select id={id} className="rct-input" value={value} onChange={(e) => onChange(Number(e.target.value))}>
      {opts.map((s) => <option key={s} value={s}>{s === 0 ? "No wait" : duration(s)}</option>)}
    </select>
  );
}

/** The guided pop-up for a new rule or an edit. */
export function RuleWizard({ initial, onClose, onSaved }: { initial: IncidentPolicy; onClose: () => void; onSaved: () => void }) {
  const [p, setP] = useState<IncidentPolicy>(initial);
  const set = <K extends keyof IncidentPolicy>(k: K, v: IncidentPolicy[K]) => setP((cur) => ({ ...cur, [k]: v }));
  const problems = ruleProblems(p);
  const sn = (p.external_system || "servicenow") === "servicenow";

  const finish = async () => {
    const body = { ...p, name: p.name.trim() };
    if (p.id) await api.incidentPolicyUpdate(p.id, body);
    else await api.incidentPolicyCreate(body);
    onSaved();
  };

  return (
    <Modal title={p.id ? "Edit ticket rule" : "New ticket rule"} subtitle="One ticket per root cause." onClose={onClose}>
      <div className="rct-wizard" data-testid="rule-wizard">
        <Wizard
          finishLabel={p.id ? "Save rule" : "Create rule"}
          errorFallback="The rule was not saved."
          onCancel={onClose}
          onFinish={finish}
          steps={[
            {
              id: "where",
              title: "Where",
              hint: "Where the ticket goes. One rule can be on per destination.",
              isValid: () => !problems.name,
              render: () => (
                <div className="rct-form">
                  <Field label="Destination" htmlFor="rule-system">
                    <select id="rule-system" className="rct-input" value={p.external_system || "servicenow"} onChange={(e) => set("external_system", e.target.value)}>
                      {DESTINATIONS.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
                    </select>
                  </Field>
                  <Field label="Rule name" htmlFor="rule-name" hint={problems.name ?? "For example: Customer outages to Network Ops"}>
                    <input id="rule-name" className="rct-input" value={p.name} maxLength={120} onChange={(e) => set("name", e.target.value)} autoFocus />
                  </Field>
                  <Toggle label="Turn on when saved" checked={p.enabled} onChange={(v) => set("enabled", v)} testId="rule-enabled" />
                </div>
              ),
            },
            {
              id: "when",
              title: "When",
              hint: "Which root causes open a ticket.",
              isValid: () => !problems.numbers,
              render: () => (
                <div className="rct-form">
                  <Field label="Open for" htmlFor="rule-verdict">
                    <select id="rule-verdict" className="rct-input" value={p.min_verdict} onChange={(e) => set("min_verdict", e.target.value)}>
                      <option value="suspected">Suspected or confirmed causes</option>
                      <option value="confirmed">Confirmed causes only</option>
                    </select>
                  </Field>
                  {p.min_verdict === "suspected" && (
                    <Toggle label="Suspected causes only when critical" hint="A suspected cause below critical waits until it is confirmed."
                      checked={p.suspected_requires_critical} onChange={(v) => set("suspected_requires_critical", v)} />
                  )}
                  <Toggle label="Only faults that name an affected entity" hint="Skips faults with no affected device, path or application. This does not measure customer impact."
                    checked={p.require_customer_facing} onChange={(v) => set("require_customer_facing", v)} />
                  <Toggle label="Allow faults seen only by a probe" hint="Off: a probe alone is not enough evidence."
                    checked={p.allow_probe_only} onChange={(v) => set("allow_probe_only", v)} />
                  <Toggle label="Allow internal monitoring faults" hint="Off keeps Correlix's own monitoring out of your queue."
                    checked={p.allow_internal_monitoring} onChange={(v) => set("allow_internal_monitoring", v)} />
                  <Field label="Wait before opening" htmlFor="rule-persist" hint="A fault that clears sooner opens nothing.">
                    <WaitSelect id="rule-persist" value={p.require_persistence_seconds} onChange={(n) => set("require_persistence_seconds", n)} />
                  </Field>
                  {sn && (
                    <Field label="Don't reopen within" htmlFor="rule-flap" hint="After the ticket is resolved in ServiceNow.">
                      <WaitSelect id="rule-flap" value={p.suppress_flapping_seconds} onChange={(n) => set("suppress_flapping_seconds", n)} />
                    </Field>
                  )}
                  {problems.numbers && <Note tone="bad" role="alert">{problems.numbers}</Note>}
                </div>
              ),
            },
            {
              id: "priority",
              title: sn ? "Priority" : "Review",
              hint: sn ? "How ServiceNow ranks the ticket." : "Check the rule, then save.",
              isValid: () => !problems.numbers && !problems.name,
              render: () => sn ? (
                <div className="rct-form">
                  <Field label="Assignment group" htmlFor="rule-group" hint="Optional. Leave blank for ServiceNow's own routing.">
                    <input id="rule-group" className="rct-input" value={p.assignment_group ?? ""} maxLength={120} onChange={(e) => set("assignment_group", e.target.value)} placeholder="Network Ops L2" />
                  </Field>
                  <Field label="Impact" htmlFor="rule-impact">
                    <select id="rule-impact" className="rct-input" value={p.default_impact} onChange={(e) => set("default_impact", Number(e.target.value))}>
                      {LEVELS.map((n) => <option key={n} value={n}>{levelText(n)}</option>)}
                    </select>
                  </Field>
                  <Field label="Urgency" htmlFor="rule-urgency">
                    <select id="rule-urgency" className="rct-input" value={p.default_urgency} onChange={(e) => set("default_urgency", Number(e.target.value))}>
                      {LEVELS.map((n) => <option key={n} value={n}>{levelText(n)}</option>)}
                    </select>
                  </Field>
                  <details className="rct-details">
                    <summary>Priority for confirmed causes</summary>
                    <p className="rct-field-hint">Automatic unless set: confirmed and critical is 1 and 1; confirmed is urgency 1.</p>
                    {([
                      ["impact_confirmed_critical", "Impact · confirmed, critical"],
                      ["urgency_confirmed_critical", "Urgency · confirmed, critical"],
                      ["impact_confirmed", "Impact · confirmed"],
                      ["urgency_confirmed", "Urgency · confirmed"],
                    ] as [keyof IncidentPolicy, string][]).map(([k, label]) => (
                      <Field key={k} label={label} htmlFor={`rule-${k}`}>
                        <select id={`rule-${k}`} className="rct-input" value={Number(p[k] ?? 0)} onChange={(e) => set(k, Number(e.target.value) as never)}>
                          <option value={0}>Automatic</option>
                          {LEVELS.map((n) => <option key={n} value={n}>{levelText(n)}</option>)}
                        </select>
                      </Field>
                    ))}
                  </details>
                </div>
              ) : (
                <dl className="rct-review">
                  <dt>Destination</dt><dd>{destName(p.external_system)}</dd>
                  <dt>Name</dt><dd>{p.name || "—"}</dd>
                  <dt>Opens for</dt><dd>{ruleSummary(p)}</dd>
                  <dt>State</dt><dd>{p.enabled ? "On when saved" : "Off"}</dd>
                </dl>
              ),
            },
          ]}
        />
      </div>
    </Modal>
  );
}

const VERDICTS: { value: string; label: string }[] = [
  { value: "confirmed", label: "Confirmed" },
  { value: "suspected", label: "Suspected" },
  { value: "undetermined", label: "Not yet determined" },
];
const SEVERITIES: { value: string; label: string }[] = [
  { value: "crit", label: "Critical" }, { value: "high", label: "High" }, { value: "warn", label: "Warning" }, { value: "info", label: "Info" },
];

/** The dry run in its own pop-up: describe a root cause, ask the server. */
export function TestRuleDialog({ rules, initialId, onClose }: { rules: IncidentPolicy[]; initialId?: string; onClose: () => void }) {
  const [id, setId] = useState(initialId ?? rules[0]?.id ?? "");
  const [facts, setFacts] = useState<IncidentPolicyTestFacts>({ verdict: "confirmed", peak_severity: "crit", has_affected_entity: true, persistence_seconds: 300 });
  const [decision, setDecision] = useState<TicketPolicyDecision | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof IncidentPolicyTestFacts>(k: K, v: IncidentPolicyTestFacts[K]) => { setFacts((f) => ({ ...f, [k]: v })); setDecision(null); };

  const run = async () => {
    if (!id) return;
    setBusy(true); setErr(null);
    try { setDecision(await api.incidentPolicyTest(id, facts)); }
    catch (e) { setDecision(null); setErr(operatorError(e, "The test could not be run.")); }
    finally { setBusy(false); }
  };

  const runtimeNote = (d: TicketPolicyDecision): string | null => {
    switch (d.runtime_state) {
      case "shadowed": return `Not the rule in use: ${d.runtime_policy_name || "another rule"} governs this destination.`;
      case "held": return "This destination is held: two rules are on.";
      case "opted_out": return "This rule is off, so it opens nothing today.";
      default: return null;
    }
  };

  return (
    <Modal title="Test a rule" subtitle="Nothing is created." onClose={onClose}>
      <div className="rct-form" data-testid="rule-test">
        <Field label="Rule" htmlFor="test-rule">
          <select id="test-rule" className="rct-input" value={id} onChange={(e) => { setId(e.target.value); setDecision(null); }}>
            {rules.map((r) => <option key={r.id} value={r.id}>{`${r.name || "Unnamed rule"} · ${destName(r.external_system)}`}</option>)}
          </select>
        </Field>
        <p className="rct-sub">A root cause that is…</p>
        <Field label="Verdict" htmlFor="test-verdict">
          <select id="test-verdict" className="rct-input" value={facts.verdict} onChange={(e) => set("verdict", e.target.value)}>
            {VERDICTS.map((v) => <option key={v.value} value={v.value}>{v.label}</option>)}
          </select>
        </Field>
        <Field label="Worst severity" htmlFor="test-sev">
          <select id="test-sev" className="rct-input" value={facts.peak_severity ?? "crit"} onChange={(e) => set("peak_severity", e.target.value)}>
            {SEVERITIES.map((v) => <option key={v.value} value={v.value}>{v.label}</option>)}
          </select>
        </Field>
        <Field label="Lasting" htmlFor="test-persist">
          <WaitSelect id="test-persist" value={facts.persistence_seconds ?? 0} onChange={(n) => set("persistence_seconds", n)} />
        </Field>
        <Toggle label="Affects a device, path or application" checked={!!facts.has_affected_entity} onChange={(v) => set("has_affected_entity", v)} />
        <Toggle label="Seen only by a probe" checked={!!facts.probe_only} onChange={(v) => set("probe_only", v)} />
        <Toggle label="From internal monitoring" checked={!!facts.internal} onChange={(v) => set("internal", v)} />
        <div className="rct-actions">
          <button type="button" className="btn accent" onClick={() => { void run(); }} disabled={busy || !id} data-testid="rule-test-run">
            {busy ? "Testing…" : "Test"}
          </button>
        </div>
        {err && <Note tone="bad" role="alert">{err}</Note>}
        {decision && (
          <div className="rct-verdict" role="status" data-testid="rule-test-result">
            <StatusChip kind={decision.create ? "ok" : "neutral"} label={decision.create ? "Would open a ticket" : "Would not open a ticket"} />
            <span className="rct-verdict-reason">{decision.reason}</span>
            {runtimeNote(decision) && <Note tone="warn">{runtimeNote(decision)}</Note>}
          </div>
        )}
      </div>
    </Modal>
  );
}

/** The rules list with its pop-ups. Reports what it read so the page's
 *  status summary needs no second read. */
export default function TicketRules({ onLoaded, onChanged }: { onLoaded?: (r: RulesRead) => void; onChanged?: () => void }) {
  const [policies, setPolicies] = useState<IncidentPolicy[] | null>(null);
  const [running, setRunning] = useState<boolean | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const [canWrite, setCanWrite] = useState(false);
  const [editing, setEditing] = useState<IncidentPolicy | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(() => {
    api.incidentPolicies()
      .then((r) => { setPolicies(r.policies ?? []); setRunning(r.ticketing_running); setErr(null); })
      .catch((e: unknown) => { setPolicies(null); setErr(operatorError(e, "The ticket rules could not be read.")); });
  }, []);
  useEffect(() => {
    load();
    api.permissions().then((p) => setCanWrite((p.permissions?.administration ?? 0) >= 2)).catch(() => setCanWrite(false));
  }, [load]);
  useEffect(() => { if (policies) onLoaded?.({ policies, running }); /* parent setter */ // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policies, running]);

  const saved = () => { setEditing(null); load(); onChanged?.(); };

  const toggle = async (p: IncidentPolicy) => {
    setBusy(p.id); setErr(null);
    try { await api.incidentPolicyUpdate(p.id, { ...p, enabled: !p.enabled }); load(); onChanged?.(); }
    catch (e) { setErr(operatorError(e, p.enabled ? "The rule was not turned off." : "The rule was not turned on.")); }
    finally { setBusy(null); }
  };
  const remove = async (p: IncidentPolicy) => {
    if (!window.confirm(`Delete the rule "${p.name || "Unnamed rule"}"? Root causes stop opening tickets under it.`)) return;
    setBusy(p.id); setErr(null);
    try { await api.incidentPolicyDelete(p.id); load(); onChanged?.(); }
    catch (e) { setErr(operatorError(e, "The rule was not deleted.")); }
    finally { setBusy(null); }
  };

  const list = policies ?? [];
  const builtIn = policies !== null && ruleFor(list, "servicenow").kind === "built-in";

  return (
    <div className="rct-rules">
      {editing && <RuleWizard initial={editing} onClose={() => setEditing(null)} onSaved={saved} />}
      {testing !== null && list.length > 0 && <TestRuleDialog rules={list} initialId={testing || undefined} onClose={() => setTesting(null)} />}

      <div className="rct-toolbar">
        {canWrite && (
          <button type="button" className="btn accent" onClick={() => setEditing(blankRule())} data-testid="rule-new">
            New rule
          </button>
        )}
        {list.length > 0 && <OutlinedButton icon="play" onClick={() => setTesting("")} testId="rule-test-open">Test a rule</OutlinedButton>}
        <AskIris topic="admin.rca-ticketing.rules" label="ticket rules" />
      </div>

      {running === false && <Note tone="warn" role="status">Ticketing is off for the platform. No rule opens a ticket until a platform administrator turns it on.</Note>}
      {err && <Note tone="bad" role="alert">{err}</Note>}

      {policies === null && !err ? (
        <p className="rct-empty" role="status">Reading the rules…</p>
      ) : policies !== null && (
        <ul className="rct-list" aria-label="Ticket rules">
          {builtIn && (
            <li className="rct-row" data-testid="rule-built-in">
              <ConnectorGlyph connector="servicenow" size={18} className="rct-row-glyph" />
              <div className="rct-row-main">
                <span className="rct-row-title">Built-in rule</span>
                <span className="rct-row-detail">ServiceNow · Confirmed, or suspected and critical · affected entity named</span>
              </div>
              <StatusChip kind="ok" label="In use" title="Applies because no ServiceNow rule exists. Add a ServiceNow rule to replace it, or add one and turn it off to stop ServiceNow tickets." />
            </li>
          )}
          {list.map((p) => {
            const held = ruleFor(list, (p.external_system || "servicenow") as DestinationId).kind === "held" && p.enabled;
            return (
              <li key={p.id} className="rct-row" data-testid={`rule-${p.id}`}>
                <ConnectorGlyph connector={p.external_system || "servicenow"} size={18} className="rct-row-glyph" />
                <div className="rct-row-main">
                  <span className="rct-row-title">{p.name || "Unnamed rule"}</span>
                  <span className="rct-row-detail">{destName(p.external_system)} · {ruleSummary(p)}{p.assignment_group ? ` · ${p.assignment_group}` : ""}</span>
                </div>
                <span className="rct-row-state">
                  {held && <StatusChip kind="bad" label="Held" title="Two rules are on for this destination, so neither opens tickets. Turn one off." />}
                  {canWrite
                    ? <Toggle label={p.enabled ? "On" : "Off"} checked={p.enabled} disabled={busy === p.id} onChange={() => { void toggle(p); }} testId={`rule-toggle-${p.id}`} />
                    : !held && <StatusChip kind={p.enabled ? "ok" : "off"} label={p.enabled ? "On" : "Off"} />}
                </span>
                <div className="rct-row-actions">
                  <OutlinedButton onClick={() => setTesting(p.id)} label={`Test ${p.name}`}>Test</OutlinedButton>
                  {canWrite && (
                    <>
                      <OutlinedButton onClick={() => setEditing(p)}>Edit</OutlinedButton>
                      <OutlinedButton onClick={() => { void remove(p); }} disabled={busy === p.id} title={`Delete ${p.name || "this rule"}`}>Delete</OutlinedButton>
                    </>
                  )}
                </div>
              </li>
            );
          })}
          {list.length === 0 && !builtIn && <li className="rct-empty">No rules.</li>}
        </ul>
      )}
      {!canWrite && policies !== null && <Note>Read-only: changing rules needs administration write access.</Note>}
    </div>
  );
}
