// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RunbooksSection — Knowledge → Runbooks (tracker 337 N-F2): a workspace's own
// troubleshooting methods (Iris runs them) and procedures (a person follows
// them), as a table. "Add runbook" is a guided dialog: Kind (or a vendor
// procedure) → Name and when to use → Method (prefilled) → Test cases
// (prefilled; run them, per-case results) → Send for review. The starter is a
// SKILL.md and CASES pair the server proves against its own case gate (D6,
// internal/tenantrunbook/starter.go), so a runbook can be saved from it as is.
//
// A row opens the runbook: edit it (a new version, D5), run its cases, take it
// back, review it side by side, re-check it after a platform change, its links,
// its history, restore a version or stop using it.
//
// The calls and rules are the old page's (api.runbook*): the caller's own
// workspace only, cases pass before a version can be sent, the author is never
// offered Approve, the approval carries the hash of the text on screen, and
// Approve / Decline / Restore / Stop are offered only with administration:admin
// (D8) — the server still decides. All runbook text renders as text.

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type Runbook,
  type RunbookCaseProblem,
  type RunbookKind,
  type RunbookLink,
  type RunbookLinkType,
  type RunbookList,
  type RunbookTemplate,
} from "../../../services/api";
import { Modal, InfoTip } from "../../../components/ui";
import Wizard from "../../../components/Wizard";
import { OutlinedButton, StatusChip } from "../../../components/kit";
import { fmtDate } from "../../../lib/time";
import { httpFailure, operatorError } from "../../../lib/errors";
import Icon from "../../../components/Icon";
import AskIris from "../../../components/AskIris";
import { ByteCount, Chips, HelpLink, Refused, Row, RowButton, Tiles } from "./parts";
import { HistoryTable, ReviewBlock, type Run } from "./FactsSection";
import {
  RUNBOOK_NAME,
  activeRunbookVersion,
  caseNames,
  fillStarter,
  openRunbookVersion,
  runChip,
  stateChips,
  utf8Bytes,
} from "./irisAdminModel";

// The server's limits (internal/tenantrunbook, ai.ParseSkillSource).
export const SKILL_MD_BYTES = 16 * 1024;
export const CASES_BYTES = 32 * 1024;

const KIND_LABEL: Record<RunbookKind, string> = { investigative: "Iris runs it", mop: "A person follows it" };

const LINK_LABEL: Record<RunbookLinkType, string> = {
  alert: "Alert rule",
  signature: "Problem signature",
  entity: "Device, site, circuit or application",
  incident: "Incident",
};
const LINK_HINT: Record<RunbookLinkType, string> = {
  alert: "BgpSessionDown",
  signature: "bgp_session_down",
  entity: "device:edge-1",
  incident: "the incident id",
};

/** The case problems a 422 carries, or null when the failure is something else. */
export function caseProblems(e: unknown): RunbookCaseProblem[] | null {
  const f = httpFailure(e);
  if (!f || f.status !== 422) return null;
  try {
    const parsed = JSON.parse(f.body) as { problems?: RunbookCaseProblem[] };
    return Array.isArray(parsed.problems) ? parsed.problems : [];
  } catch {
    return [];
  }
}

type CaseRun = { passed: boolean; cases: string[]; problems: RunbookCaseProblem[] } | null;

/** Per-case results: a case with a problem failed, the others passed. */
function CaseResults({ run, yaml }: { run: CaseRun; yaml: string }) {
  if (!run) return null;
  const names = run.cases.length ? run.cases : caseNames(yaml);
  const general = run.problems.filter((p) => !p.case || !names.includes(p.case));
  return (
    <ul className="ia-results" data-testid="rbk-problems" role="status">
      {names.map((n) => {
        const ps = run.problems.filter((p) => p.case === n);
        const ok = run.passed || (ps.length === 0 && general.length === 0);
        return (
          <li key={n}>
            <StatusChip kind={ok ? "ok" : "failed"} label={ok ? "Passed" : "Failed"} />
            <span>{n}{ps.map((p, i) => <span key={i} className="ia-cell-sub">{p.message}</span>)}</span>
          </li>
        );
      })}
      {general.map((p, i) => (
        <li key={`g${i}`}><StatusChip kind="failed" label="Problem" /><span>{p.case ? `${p.case}: ` : ""}{p.message}</span></li>
      ))}
    </ul>
  );
}

export function RunbooksRow({ data, error, onRetry, canManage, open, setOpen, run }: {
  data: RunbookList | null;
  error: string | null;
  onRetry: () => void;
  canManage: boolean;
  open: { id: string; review?: boolean } | null;
  setOpen: (o: { id: string; review?: boolean } | null) => void;
  run: Run;
}) {
  const [adding, setAdding] = useState(false);
  const rbs = data?.runbooks ?? [];
  const running = rbs.filter((r) => r.kind === "investigative" && r.runs_in_iris && activeRunbookVersion(r)).length;
  const recheck = rbs.filter((r) => r.needs_recheck).length;
  const current = open ? rbs.find((r) => r.id === open.id) ?? null : null;

  return (
    <Row icon="file-text" title="Runbooks" topic="iris.runbook" testId="iris-row-runbooks"
      fact={data ? `${running} running in Iris${recheck ? ` · ${recheck} need a re-check` : ""} · ${rbs.length} of ${data.limits.runbooks}` : undefined}
      actions={data ? <OutlinedButton icon="plus" onClick={() => setAdding(true)}>Add runbook</OutlinedButton> : undefined}>
      {!data && error && <Refused text={error} onRetry={onRetry} />}
      {!data && !error && <p className="ia-empty">Loading…</p>}
      {data && rbs.length === 0 && <p className="ia-empty">No runbooks yet.</p>}
      {data && rbs.length > 0 && (
        <table className="ia-table" data-testid="rbk-status">
          <thead><tr><th>Runbook</th><th>State</th><th>In Iris</th><th>Updated</th><th /></tr></thead>
          <tbody>
            {rbs.map((r) => {
              const rc = runChip(r);
              return (
                <tr key={r.id} className="ia-click" tabIndex={0} onClick={() => setOpen({ id: r.id })}
                  onKeyDown={(e) => { if (e.key === "Enter") setOpen({ id: r.id }); }}>
                  <td><span className="ia-cell-main">{r.name}</span><span className="ia-cell-sub">{KIND_LABEL[r.kind]}</span></td>
                  <td><Chips chips={stateChips(r.versions)} /></td>
                  <td>{rc ? <Chips chips={[rc]} /> : "—"}</td>
                  <td>{fmtDate(r.updated_at)}</td>
                  <td className="ia-act"><RowButton chevron label={`Open ${r.name}`}>Open</RowButton></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {adding && data && (
        <AddRunbookWizard data={data} run={run} onClose={() => setAdding(false)} onDone={(id) => { setAdding(false); setOpen({ id }); }} />
      )}
      {current && data && (
        <RunbookModal rb={current} you={data.you} canManage={canManage} run={run} onClose={() => setOpen(null)} />
      )}
    </Row>
  );
}

// ── Add runbook ─────────────────────────────────────────────────────────────

type AddKind = RunbookKind | "vendor";

function AddRunbookWizard({ data, run, onClose, onDone }: {
  data: RunbookList;
  run: Run;
  onClose: () => void;
  onDone: (id: string) => void;
}) {
  const [kind, setKind] = useState<AddKind | "">("");
  const [name, setName] = useState("");
  const [when, setWhen] = useState("");
  const [md, setMd] = useState("");
  const [cases, setCases] = useState("");
  const [draftId, setDraftId] = useState<string | null>(null);
  const [saved, setSaved] = useState<{ md: string; cases: string } | null>(null);
  const [caseRun, setCaseRun] = useState<CaseRun>(null);
  const [checking, setChecking] = useState(false);
  const [checkErr, setCheckErr] = useState("");
  const [templates, setTemplates] = useState<RunbookTemplate[] | null>(null);
  const [templatesErr, setTemplatesErr] = useState("");
  const [template, setTemplate] = useState("");

  useEffect(() => {
    if (kind !== "vendor" || templates) return;
    api.runbookTemplates().then((r) => setTemplates(r.templates ?? [])).catch((e) => setTemplatesErr(operatorError(e, "Vendor procedures could not be loaded.")));
  }, [kind, templates]);

  const rk = kind === "mop" ? "mop" : "investigative";
  const starter = kind === "vendor" || !kind ? undefined : data.starter?.[rk];
  // The method and its cases follow the starter, filled with the name and
  // "when to use", until the administrator edits either text.
  const [edited, setEdited] = useState(false);
  useEffect(() => {
    if (edited || !starter) return;
    const f = fillStarter(starter, name, when);
    setMd(f.skill_md);
    setCases(rk === "mop" ? "" : f.cases_yaml);
  }, [edited, starter, name, when, rk]);

  const nameOK = RUNBOOK_NAME.test(name);
  const nameLine = /^name:\s*(\S+)\s*$/m.exec(md)?.[1] ?? "";
  const tooLong = utf8Bytes(md) > SKILL_MD_BYTES || utf8Bytes(cases) > CASES_BYTES;

  // The cases run against a SAVED draft: save (create or update) first, then check.
  const saveDraft = async (): Promise<string> => {
    if (draftId && saved && saved.md === md && saved.cases === cases) return draftId;
    const src = { skill_md: md, cases_yaml: rk === "mop" ? "" : cases };
    const id = draftId ? (await api.runbookDraft(draftId, src)).id : (await api.runbookCreate({ name, kind: rk, ...src })).id;
    setDraftId(id);
    setSaved({ md, cases });
    return id;
  };
  const runCases = async () => {
    setChecking(true);
    setCheckErr("");
    setCaseRun(null);
    try {
      const id = await saveDraft();
      const out = await api.runbookCheck(id);
      setCaseRun({ passed: out.passed, cases: caseNames(cases), problems: [] });
    } catch (e) {
      const cp = caseProblems(e);
      if (cp) setCaseRun({ passed: false, cases: caseNames(cases), problems: cp });
      else setCheckErr(operatorError(e, "The cases could not run."));
    } finally {
      setChecking(false);
    }
  };

  const finish = async () => {
    if (kind === "vendor") {
      const rb = await api.runbookAdopt(template, name || undefined);
      await run(async () => undefined, "Draft saved from the vendor procedure. Check it, then send it for review.");
      onDone(rb.id);
      return;
    }
    const id = await saveDraft();
    try {
      await api.runbookAct(id, "submit");
    } catch (e) {
      const cp = caseProblems(e);
      if (cp) {
        setCaseRun({ passed: false, cases: caseNames(cases), problems: cp });
        throw new Error("The cases did not pass, so it was not sent. It is saved as a draft.");
      }
      throw e;
    }
    await run(async () => undefined, rk === "mop" ? "Sent for review." : "Its cases passed. Sent for review.");
    onDone(id);
  };

  const steps = [
    {
      id: "kind",
      title: "Kind",
      isValid: () => !!kind,
      render: () => (
        <Tiles label="Kind of runbook" value={kind} onPick={(k) => setKind(k as AddKind)} options={[
          { id: "investigative", name: "Iris runs it", example: "A troubleshooting method: what to gather, what to look for, what next." },
          { id: "mop", name: "A person follows it", example: "A procedure. Iris shows it step by step and never runs it." },
          { id: "vendor", name: "Vendor procedure", example: "Start from a built-in upgrade procedure." },
        ]} />
      ),
    },
    ...(kind === "vendor"
      ? [{
        id: "template",
        title: "Procedure",
        isValid: () => !!template && (name === "" || nameOK),
        render: () => (
          <div className="ia-modal">
            {templatesErr && <Refused text={templatesErr} />}
            {!templates && !templatesErr && <p className="ia-empty">Loading…</p>}
            {templates && templates.length === 0 && <p className="ia-empty">No vendor procedures on this installation.</p>}
            {templates && templates.length > 0 && (
              <Tiles label="Vendor procedure" value={template} onPick={setTemplate}
                options={templates.map((t) => ({ id: t.name, name: t.title, example: `${t.applies_to} · ${t.source.title} (${t.source.version})` }))} />
            )}
            {templates?.find((t) => t.name === template) && (
              <ol className="ia-text" data-testid={`rbk-template-steps-${template}`} style={{ paddingLeft: 20 }}>
                {templates.find((t) => t.name === template)!.steps.map((s, i) => <li key={i}>{s}</li>)}
              </ol>
            )}
            {templates?.find((t) => t.name === template) && (() => {
              const t = templates.find((x) => x.name === template)!;
              // The source is shown as text, never as a link (the page does not navigate off-product).
              return <p className="ia-note" data-testid="rbk-template-source">Source: {t.source.title} ({t.source.version}) · {t.source.url}</p>;
            })()}
            <label className="ia-field">
              <span>Name <span className="ia-field-hint">(optional)</span></span>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder={template || "core-upgrade"} aria-label="Name" />
              {name && !nameOK && <span className="ia-field-error">Lower-case letters, digits and hyphens; start with a letter.</span>}
            </label>
          </div>
        ),
      }]
      : [
        {
          id: "name",
          title: "Name",
          isValid: () => nameOK && when.trim().length > 0,
          render: () => (
            <div className="ia-modal">
              <label className="ia-field">
                <span>Name <InfoTip label="Name rule">Lower-case letters, digits and hyphens, up to 48: wan-carrier-check.</InfoTip></span>
                <input value={name} onChange={(e) => setName(e.target.value)} placeholder={rk === "mop" ? "core-upgrade" : "wan-carrier-check"} aria-label="Name" />
                {name && !nameOK && <span className="ia-field-error">Lower-case letters, digits and hyphens; start with a letter.</span>}
              </label>
              <label className="ia-field">
                <span>When to use <InfoTip label="Example">The words a question uses: carrier brownout, circuit fault.</InfoTip></span>
                <input value={when} onChange={(e) => setWhen(e.target.value)} placeholder="carrier brownout, circuit fault" aria-label="When to use" />
              </label>
            </div>
          ),
        },
        {
          id: "method",
          title: "Method",
          isValid: () => !!md.trim() && utf8Bytes(md) <= SKILL_MD_BYTES && nameLine === name,
          render: () => {
            return (
              <div className="ia-modal">
                <label className="ia-field">
                  <span>The method (SKILL.md) <InfoTip label="Format">gather: what to read · look_for: what matters · decisions: next=, verdict=, escalate=.</InfoTip></span>
                  <textarea className="ia-src" rows={16} spellCheck={false} value={md} onChange={(e) => { setMd(e.target.value); setEdited(true); }} aria-label="Method text" />
                  <span className="ia-actions">
                    {nameLine !== name ? <span className="ia-field-error">The name: line must be {name}.</span> : <span />}
                    <span className="ia-spacer" />
                    <ByteCount text={md} limit={SKILL_MD_BYTES} />
                  </span>
                </label>
              </div>
            );
          },
        },
        ...(rk === "investigative"
          ? [{
            id: "cases",
            title: "Test cases",
            isValid: () => !!cases.trim() && !tooLong,
            render: () => (
              <div className="ia-modal">
                <label className="ia-field">
                  <span>Test cases (CASES.yaml) <AskIris topic="iris.runbook-cases" label="Test cases" /><InfoTip label="What a case says">A question, the evidence, what Iris must do (expect_*) and must never do (expect_never*).</InfoTip></span>
                  <textarea className="ia-src" rows={14} spellCheck={false} value={cases} onChange={(e) => { setCases(e.target.value); setEdited(true); setCaseRun(null); }} aria-label="Test cases" />
                  <span className="ia-actions"><span className="ia-spacer" /><ByteCount text={cases} limit={CASES_BYTES} /></span>
                </label>
                <div className="ia-actions">
                  <button type="button" className="btn" disabled={checking || tooLong || !cases.trim()} onClick={() => void runCases()}>
                    {checking ? "Running…" : "Run cases"}
                  </button>
                  {draftId && <span className="ia-field-hint">Saved as a draft.</span>}
                </div>
                {checkErr && <p className="ia-alert" role="alert">{checkErr}</p>}
                <CaseResults run={caseRun} yaml={cases} />
              </div>
            ),
          }]
          : []),
      ]),
  ];

  return (
    <div className="ia-wide">
      <Modal title="Add a runbook" subtitle="Iris uses it once its cases pass and a second administrator approves it" onClose={onClose}>
        <div className="ia-modal" data-testid="add-runbook-wizard">
          <HelpLink question="How do I write a runbook Iris runs, with test cases?" />
          <Wizard
            finishLabel={kind === "vendor" ? "Adopt as draft" : "Send for review"}
            errorFallback="The runbook could not be saved."
            onCancel={onClose}
            onFinish={finish}
            steps={steps}
          />
        </div>
      </Modal>
    </div>
  );
}

// ── One runbook ─────────────────────────────────────────────────────────────

function RunbookModal({ rb, you, canManage, run, onClose }: {
  rb: Runbook;
  you: string;
  canManage: boolean;
  run: Run;
  onClose: () => void;
}) {
  const open = openRunbookVersion(rb);
  const current = activeRunbookVersion(rb);
  const mine = !!open && open.author === you;
  const [editing, setEditing] = useState(false);
  const base = open?.state === "draft" ? open : current;
  const [md, setMd] = useState(base?.skill_md ?? "");
  const [cases, setCases] = useState(base?.cases_yaml ?? "");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");
  const [caseRun, setCaseRun] = useState<CaseRun>(null);
  useEffect(() => {
    setMd(base?.skill_md ?? "");
    setCases(base?.cases_yaml ?? "");
    setEditing(false);
  }, [base?.version, base?.skill_md, base?.cases_yaml]);

  const act = async (what: () => Promise<unknown>, said: string) => {
    setBusy(true);
    setErr("");
    setDone("");
    setCaseRun(null);
    try {
      const failed = await run(what, said);
      if (!failed) { setDone(said); setReason(""); return; }
      const cp = caseProblems(failed.cause);
      if (cp) {
        setErr("The cases did not pass, so nothing was changed.");
        setCaseRun({ passed: false, cases: caseNames(cases), problems: cp });
      } else setErr(failed.error);
    } finally {
      setBusy(false);
    }
  };

  const edited = md !== (base?.skill_md ?? "") || cases !== (base?.cases_yaml ?? "");
  const tooLong = utf8Bytes(md) > SKILL_MD_BYTES || utf8Bytes(cases) > CASES_BYTES;
  const versions = useMemo(() => [...rb.versions].sort((a, b) => b.version - a.version), [rb.versions]);
  const rc = runChip(rb);

  const sourceFields = (
    <section className="ia-modal" style={{ gap: 10 }}>
      <label className="ia-field">
        <span>The method (SKILL.md)</span>
        <textarea className="ia-src" rows={12} spellCheck={false} value={md} onChange={(e) => setMd(e.target.value)} aria-label={`${rb.name} method text`} />
        <span className="ia-actions"><span className="ia-spacer" /><ByteCount text={md} limit={SKILL_MD_BYTES} /></span>
      </label>
      {rb.kind === "investigative" && (
        <label className="ia-field">
          <span>Test cases (CASES.yaml)</span>
          <textarea className="ia-src" rows={10} spellCheck={false} value={cases} onChange={(e) => setCases(e.target.value)} aria-label={`${rb.name} test cases`} />
          <span className="ia-actions"><span className="ia-spacer" /><ByteCount text={cases} limit={CASES_BYTES} /></span>
        </label>
      )}
    </section>
  );

  return (
    <div className="ia-wide">
      <Modal title={rb.name} subtitle={KIND_LABEL[rb.kind]} onClose={onClose}>
        <div className="ia-modal" data-testid="runbook-modal">
          <span className="ia-chips">
            <Chips chips={stateChips(rb.versions)} />
            {rc && <Chips chips={[rc]} />}
          </span>
          {done && <p className="ia-status" role="status">{done}</p>}
          {err && <p className="ia-alert" role="alert">{err}</p>}
          <CaseResults run={caseRun} yaml={cases} />

          {rb.needs_recheck && current && (
            <div className="ia-actions">
              <span className="ia-warn-note" style={{ margin: 0 }}>The platform changed since its cases last passed.</span>
              <button type="button" className="btn" disabled={busy} onClick={() => void act(async () => {
                const r = await api.runbookRecheck(rb.id);
                if (!r.passed) setCaseRun({ passed: false, cases: caseNames(current.cases_yaml), problems: r.problems ?? [] });
              }, "Its cases ran again.")}>Re-run its cases</button>
            </div>
          )}

          {open?.state === "pending" && !mine ? (
            <ReviewBlock pre now={current?.skill_md ?? null} proposed={open} canManage={canManage} busy={busy} reason={reason} setReason={setReason}
              extra={<span><StatusChip kind={open.harness_passed ? "ok" : "warn"} label={open.harness_passed ? "Cases passed" : "Cases not passed"} /></span>}
              onApprove={() => void act(() => api.runbookAct(rb.id, "approve", { version: open.version, body_sha256: open.body_sha256, reason }), rb.kind === "mop" ? "Approved." : "Approved. Iris can run it from now on.")}
              onDecline={() => void act(() => api.runbookAct(rb.id, "reject", { version: open.version, reason }), "Declined.")} />
          ) : (
            <>
              {open?.state === "pending" && (
                <section>
                  <h3 className="ia-section-h">In review · version {open.version}</h3>
                  <p className="ia-note">{mine ? "Its cases passed. Waiting for another administrator to review it." : `Written by ${open.author}. Waiting for an administrator.`}</p>
                  {mine && (
                    <div className="ia-actions" style={{ marginTop: 10 }}>
                      <button type="button" className="btn" disabled={busy} onClick={() => void act(() => api.runbookAct(rb.id, "withdraw"), "Taken back to draft.")}>Take back to edit</button>
                    </div>
                  )}
                </section>
              )}
              {open?.state === "draft" && mine && (
                <>
                  {sourceFields}
                  <div className="ia-actions">
                    <button type="button" className="btn" disabled={busy || !edited || tooLong}
                      onClick={() => void act(() => api.runbookDraft(rb.id, { skill_md: md, cases_yaml: cases }), "Draft saved.")}>Save changes</button>
                    <button type="button" className="btn" disabled={busy || edited}
                      onClick={() => void act(() => api.runbookCheck(rb.id), rb.kind === "mop" ? "The procedure is valid." : "Every case passed.")}>Run its cases</button>
                    <button type="button" className="btn accent" disabled={busy || edited}
                      onClick={() => void act(() => api.runbookAct(rb.id, "submit"), "Its cases passed. Sent for review.")}>Send for review</button>
                    <span className="ia-spacer" />
                    <button type="button" className="btn" disabled={busy} onClick={() => void act(() => api.runbookDiscard(rb.id), "Draft discarded.")}>Discard draft</button>
                  </div>
                </>
              )}
              {open?.state === "draft" && !mine && <h3 className="ia-section-h">Draft by {open.author}</h3>}
              {!open && editing && (
                <>
                  {sourceFields}
                  <div className="ia-actions">
                    <button type="button" className="btn accent" disabled={busy || !edited || tooLong}
                      onClick={() => void act(() => api.runbookDraft(rb.id, { skill_md: md, cases_yaml: cases }), "Draft saved. Run its cases, then send it for review.")}>Save as draft</button>
                    <span className="ia-spacer" />
                    <button type="button" className="btn" disabled={busy} onClick={() => setEditing(false)}>Cancel</button>
                  </div>
                </>
              )}
              {!open && !editing && (
                <>
                  {current && (
                    <section>
                      <h3 className="ia-section-h">Approved · version {current.version}</h3>
                      <pre className="ia-pre">{current.skill_md}</pre>
                    </section>
                  )}
                  <div className="ia-actions">
                    <button type="button" className="btn accent" onClick={() => setEditing(true)}>{current ? "Edit" : "Write a new version"}</button>
                  </div>
                </>
              )}
            </>
          )}

          <details className="ia-details" style={{ marginTop: 4 }}>
            <summary><Icon name="chevron-right" size={16} />Links</summary>
            <div className="ia-details-body" style={{ paddingLeft: 0 }}><Links rb={rb} /></div>
          </details>
          <details className="ia-details" style={{ marginTop: 0 }}>
            <summary><Icon name="chevron-right" size={16} />History · {versions.length} {versions.length === 1 ? "version" : "versions"}</summary>
            <div className="ia-details-body" style={{ paddingLeft: 0 }}>
              {canManage && (
                <label className="ia-field">
                  <span>Reason <span className="ia-field-hint">(needed to restore or stop)</span></span>
                  <input value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason" />
                </label>
              )}
              <HistoryTable versions={versions} canManage={canManage} busy={busy || !reason.trim()}
                onRestore={(v) => void act(() => api.runbookAct(rb.id, "rollback", { to_version: v.version, reason }), `Version ${v.version} is approved again.`)} />
              {canManage && current && (
                <div className="ia-actions">
                  <button type="button" className="btn" disabled={busy || !reason.trim()}
                    onClick={() => void act(() => api.runbookAct(rb.id, "retire", { reason }), "Iris no longer uses this runbook.")}>Stop using this runbook</button>
                </div>
              )}
            </div>
          </details>
        </div>
      </Modal>
    </div>
  );
}

function Links({ rb }: { rb: Runbook }) {
  const [links, setLinks] = useState<RunbookLink[] | null>(null);
  const [loadErr, setLoadErr] = useState("");
  const [type, setType] = useState<RunbookLinkType>("signature");
  const [key, setKey] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const reload = useCallback(async () => {
    try {
      setLinks((await api.runbookLinks(rb.id)).links ?? []);
      setLoadErr("");
    } catch (e) {
      setLoadErr(operatorError(e, "Its links could not be loaded."));
    }
  }, [rb.id]);
  useEffect(() => { void reload(); }, [reload]);
  const change = async (t: RunbookLinkType, k: string, remove: boolean) => {
    setBusy(true);
    setErr("");
    try {
      setLinks((await api.runbookLink(rb.id, t, k, remove)).links ?? []);
      if (!remove) setKey("");
    } catch (e) {
      setErr(operatorError(e, remove ? "The link could not be removed." : "The link could not be added."));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="ia-modal" style={{ gap: 10 }}>
      {loadErr && <Refused text={loadErr} onRetry={() => void reload()} />}
      {links && links.length === 0 && <p className="ia-empty">Not linked to anything.</p>}
      {links && links.length > 0 && (
        <table className="ia-table">
          <tbody>
            {links.map((l) => (
              <tr key={`${l.link_type}:${l.link_key}`}>
                <td>{LINK_LABEL[l.link_type]}</td>
                <td className="ia-mono">{l.link_key}</td>
                <td className="ia-act"><button type="button" className="btn" disabled={busy} onClick={() => void change(l.link_type, l.link_key, true)}>Remove</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="ia-actions">
        <select value={type} onChange={(e) => setType(e.target.value as RunbookLinkType)} aria-label="Link type" className="ia-field">
          {(Object.keys(LINK_LABEL) as RunbookLinkType[]).map((t) => <option key={t} value={t}>{LINK_LABEL[t]}</option>)}
        </select>
        <span className="ia-field" style={{ flex: 1 }}>
          <input value={key} onChange={(e) => setKey(e.target.value)} placeholder={LINK_HINT[type]} aria-label="Link target" />
        </span>
        <button type="button" className="btn" disabled={busy || !key.trim()} onClick={() => void change(type, key.trim(), false)}>Add link</button>
      </div>
      {err && <p className="ia-alert" role="alert">{err}</p>}
    </div>
  );
}
