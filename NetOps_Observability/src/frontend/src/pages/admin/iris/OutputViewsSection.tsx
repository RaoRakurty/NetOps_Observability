// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// OutputViewsSection — Knowledge → Output views (Iris AI design §5.3, "capture,
// then shape"; internal/outputshape). How a captured show command's output
// READS for this workspace — on a TAC escalation's collection log and in the
// device output Iris is given.
//
// The row lists the views. "Add view" (and a row's "Edit") is a guided dialog:
// Command → Fields (optional) → Hide (optional) → Try it, then Create / Save.
// "Try it" is POST /api/tac/output-views/preview: the same checks and the same
// engine a saved view goes through, and it stores nothing.
//
// A view never changes what was collected: the TAC bundle carries the output as
// collected. The four checks run on the server; the dialog relays the verdict,
// each refusal named by its check. §3a: every call is the caller's own
// workspace (from the token) and nothing here sends a tenant. All text renders
// as text.

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type OutputView,
  type OutputViewList,
  type OutputViewPreview,
  type OutputViewProblem,
  type OutputViewWrite,
} from "../../../services/api";
import { Modal } from "../../../components/ui";
import Wizard from "../../../components/Wizard";
import { OutlinedButton, StatusChip } from "../../../components/kit";
import { httpFailure, operatorError } from "../../../lib/errors";
import { HelpLink, Refused, Row, RowButton } from "./parts";

/** The server's four checks, in the operator's words. */
export const CHECK_LABEL: Record<OutputViewProblem["check"], string> = {
  shape: "Format",
  pattern: "Pattern",
  complexity: "Too complex",
  scope: "Not allowed",
};

/** The named fields a pattern declares, in order: (?P<name>…) or (?<name>…). */
export function patternFields(pattern: string): string[] {
  const out: string[] = [];
  for (const m of pattern.matchAll(/\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>/g)) {
    if (!out.includes(m[1])) out.push(m[1]);
  }
  return out;
}

export type Draft = {
  id?: string;
  name: string;
  dialect: string;
  command: string;
  pattern: string;
  labels: Record<string, string>;
  hides: { pattern: string; label: string }[];
};

const EMPTY: Draft = { name: "", dialect: "", command: "", pattern: "", labels: {}, hides: [] };

function draftOf(v: OutputView): Draft {
  const labels: Record<string, string> = {};
  for (const f of v.extract?.fields ?? []) labels[f.group] = f.label ?? "";
  return {
    id: v.id,
    name: v.name,
    dialect: v.dialect ?? "",
    command: v.command,
    pattern: v.extract?.pattern ?? "",
    labels,
    hides: (v.redact ?? []).map((r) => ({ pattern: r.pattern, label: r.label ?? "" })),
  };
}

/** The wire body for a draft. Empty hide rows are dropped; fields follow the
 *  pattern's own order, each with its label when one was written. */
export function writeOf(d: Draft): OutputViewWrite {
  const body: OutputViewWrite = {
    name: d.name,
    dialect: d.dialect,
    command: d.command,
    redact: d.hides.filter((h) => h.pattern !== "").map((h) => ({ pattern: h.pattern, ...(h.label.trim() ? { label: h.label.trim() } : {}) })),
  };
  if (d.pattern !== "") {
    body.extract = {
      pattern: d.pattern,
      fields: patternFields(d.pattern).map((g) => ({ group: g, ...(d.labels[g]?.trim() ? { label: d.labels[g].trim() } : {}) })),
    };
  }
  return body;
}

/** The problems a 400 carries, or null when the failure is something else. */
function problemsOf(e: unknown): OutputViewProblem[] | null {
  const f = httpFailure(e);
  if (!f || f.status !== 400) return null;
  try {
    const parsed = JSON.parse(f.body) as { validation?: { problems?: OutputViewProblem[] } };
    return parsed.validation?.problems ?? null;
  } catch {
    return null;
  }
}

/** What a view does, in a few words. */
export function viewSummary(v: OutputView): string {
  const parts: string[] = [];
  const n = v.extract ? Math.max(v.extract.fields?.length ?? 0, patternFields(v.extract.pattern).length) : 0;
  if (n > 0) parts.push(`Picks out ${n} ${n === 1 ? "field" : "fields"}`);
  const h = v.redact?.length ?? 0;
  if (h > 0) parts.push(`Hides ${h} ${h === 1 ? "pattern" : "patterns"}`);
  return parts.join(" · ");
}

// Server answers are checked for shape before the row reads them (§3).
function normalList(v: OutputViewList): OutputViewList {
  return {
    ...v,
    views: Array.isArray(v?.views) ? v.views.filter((x) => x && typeof x.id === "string") : [],
    dialects: Array.isArray(v?.dialects) ? v.dialects : [],
    mask: typeof v?.mask === "string" ? v.mask : "[HIDDEN]",
    note: typeof v?.note === "string" ? v.note : "",
    limits: {
      views: 100, redactions: 16, fields: 12, pattern_bytes: 256, name_bytes: 80,
      command_bytes: 200, label_bytes: 40, sample_bytes: 65536, rows: 500,
      ...((v?.limits ?? {}) as Partial<OutputViewList["limits"]>),
    },
  };
}

export function OutputViewsRow() {
  const [data, setData] = useState<OutputViewList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [editing, setEditing] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(normalList(await api.outputViews()));
      setError(null);
    } catch (e) {
      setError(operatorError(e, "Output views could not be loaded."));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const platformName = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of data?.dialects ?? []) m[d.dialect] = d.display;
    return m;
  }, [data]);

  const remove = async (v: OutputView) => {
    setBusy(true);
    setNotice("");
    try {
      await api.outputViewDelete(v.id);
      setNotice(`Removed “${v.name}”.`);
    } catch (e) {
      setError(operatorError(e, "The view could not be removed."));
    } finally {
      setBusy(false);
      await load();
    }
  };

  const views = data?.views ?? [];
  return (
    <Row icon="code" title="Output views" topic="iris.output-view" testId="iris-row-output-views"
      fact={data ? `${views.length} of ${data.limits.views} · how show output reads, on screen and for Iris` : undefined}
      actions={data ? <OutlinedButton icon="plus" onClick={() => setEditing({ ...EMPTY })}>Add view</OutlinedButton> : undefined}>
      {notice && <p className="ia-status" role="status">{notice}</p>}
      {error && <Refused text={error} onRetry={() => void load()} />}
      {!data && !error && <p className="ia-empty">Loading…</p>}
      {data && views.length === 0 && <p className="ia-empty">No views yet. Output shows as collected.</p>}
      {data && views.length > 0 && (
        <table className="ia-table" data-testid="ovw-list">
          <thead><tr><th>View</th><th>Command</th><th>What it does</th><th /></tr></thead>
          <tbody>
            {views.map((v) => (
              <tr key={v.id} data-testid={`ovw-row-${v.id}`}>
                <td>
                  <span className="ia-cell-main">{v.name}</span>
                  <span className="ia-cell-sub">{v.dialect ? platformName[v.dialect] ?? v.dialect : "Every platform"}</span>
                </td>
                <td>{v.command ? <code className="ia-mono">{v.command}</code> : "Every command"}</td>
                <td>{viewSummary(v)}</td>
                <td className="ia-act">
                  <RowButton label={`Edit ${v.name}`} onClick={() => setEditing(draftOf(v))}>Edit</RowButton>{" "}
                  <RowButton label={`Remove ${v.name}`} disabled={busy} onClick={() => void remove(v)}>Remove</RowButton>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {editing && data && (
        <OutputViewWizard data={data} initial={editing} onClose={() => setEditing(null)}
          onDone={(said) => { setEditing(null); setNotice(said); void load(); }} />
      )}
    </Row>
  );
}

// ── Add / edit ──────────────────────────────────────────────────────────────

function OutputViewWizard({ data, initial, onClose, onDone }: {
  data: OutputViewList;
  initial: Draft;
  onClose: () => void;
  onDone: (said: string) => void;
}) {
  const [d, setD] = useState<Draft>(initial);
  const [sample, setSample] = useState("");
  const [preview, setPreview] = useState<OutputViewPreview | null>(null);
  const [problems, setProblems] = useState<OutputViewProblem[] | null>(null);
  const [trying, setTrying] = useState(false);
  const [tryErr, setTryErr] = useState("");
  const limits = data.limits;
  const fields = patternFields(d.pattern);
  const set = (patch: Partial<Draft>) => { setD((x) => ({ ...x, ...patch })); setPreview(null); setProblems(null); };
  const doesSomething = d.pattern !== "" || d.hides.some((h) => h.pattern !== "");

  const tryIt = async () => {
    setTrying(true);
    setTryErr("");
    setProblems(null);
    try {
      setPreview(await api.outputViewPreview(writeOf(d), sample));
    } catch (e) {
      const p = problemsOf(e);
      if (p) setProblems(p);
      else setTryErr(operatorError(e, "The view could not be tried."));
      setPreview(null);
    } finally {
      setTrying(false);
    }
  };

  const finish = async () => {
    try {
      if (d.id) await api.outputViewUpdate(d.id, writeOf(d));
      else await api.outputViewCreate(writeOf(d));
    } catch (e) {
      const p = problemsOf(e);
      if (p) setProblems(p);
      throw e;
    }
    onDone(d.id ? "View saved." : "View created.");
  };

  return (
    <Modal title={d.id ? `Edit ${initial.name}` : "Add an output view"} subtitle="Changes how output reads, never what was collected" onClose={onClose}>
      <div className="ia-modal" data-testid="ovw-wizard">
        <HelpLink question="How do I choose how command output reads?" />
        <Wizard
          finishLabel={d.id ? "Save view" : "Create view"}
          errorFallback="The view could not be saved."
          onCancel={onClose}
          onFinish={finish}
          steps={[
            {
              id: "command",
              title: "Command",
              isValid: () => d.name.trim() !== "",
              render: () => (
                <div className="ia-modal">
                  <label className="ia-field">
                    <span>Name</span>
                    <input value={d.name} maxLength={limits.name_bytes} onChange={(e) => set({ name: e.target.value })} placeholder="Port states" />
                  </label>
                  <label className="ia-field">
                    <span>Platform</span>
                    <select value={d.dialect} onChange={(e) => set({ dialect: e.target.value })}>
                      <option value="">Every platform</option>
                      {data.dialects.map((x) => <option key={x.dialect} value={x.dialect}>{x.display}</option>)}
                    </select>
                  </label>
                  <label className="ia-field">
                    <span>Command</span>
                    <input value={d.command} maxLength={limits.command_bytes} onChange={(e) => set({ command: e.target.value })} placeholder="show interfaces" />
                    <span className="ia-field-hint">Leave empty to hide text in every command.</span>
                  </label>
                </div>
              ),
            },
            {
              id: "fields",
              title: "Fields",
              isValid: () => true,
              render: () => (
                <div className="ia-modal">
                  <label className="ia-field">
                    <span>Field pattern (optional)</span>
                    <input className="ia-mono" value={d.pattern} maxLength={limits.pattern_bytes} spellCheck={false}
                      onChange={(e) => set({ pattern: e.target.value })}
                      placeholder="^(?P<port>\S+) is (?P<state>[a-z ]+), line protocol" />
                    <span className="ia-field-hint">Tried on every line. Name each column with (?P&lt;name&gt;…).</span>
                  </label>
                  {fields.map((g) => (
                    <label className="ia-field" key={g}>
                      <span>Call “{g}”</span>
                      <input value={d.labels[g] ?? ""} maxLength={limits.label_bytes} placeholder={g}
                        onChange={(e) => set({ labels: { ...d.labels, [g]: e.target.value } })} />
                    </label>
                  ))}
                </div>
              ),
            },
            {
              id: "hide",
              title: "Hide",
              isValid: () => doesSomething,
              render: () => (
                <div className="ia-modal">
                  <p className="ia-note" style={{ marginTop: 0 }}>Each match shows as {data.mask}, on top of Correlix&apos;s own redaction.</p>
                  {d.hides.map((h, i) => (
                    <div className="ia-field-row" key={`hide-${i}`}>
                      <label className="ia-field">
                        <span>Hide pattern {i + 1}</span>
                        <input className="ia-mono" value={h.pattern} maxLength={limits.pattern_bytes} spellCheck={false}
                          onChange={(e) => set({ hides: d.hides.map((x, k) => (k === i ? { ...x, pattern: e.target.value } : x)) })}
                          placeholder="SN[0-9A-Z]{8}" />
                      </label>
                      <label className="ia-field">
                        <span>What it hides</span>
                        <input value={h.label} maxLength={limits.label_bytes}
                          onChange={(e) => set({ hides: d.hides.map((x, k) => (k === i ? { ...x, label: e.target.value } : x)) })}
                          placeholder="serial numbers" />
                      </label>
                      <RowButton label={`Remove pattern ${i + 1}`} onClick={() => set({ hides: d.hides.filter((_, k) => k !== i) })}>Remove</RowButton>
                    </div>
                  ))}
                  <div>
                    <OutlinedButton icon="plus" disabled={d.hides.length >= limits.redactions}
                      onClick={() => set({ hides: [...d.hides, { pattern: "", label: "" }] })}>Add a hide pattern</OutlinedButton>
                  </div>
                  {!doesSomething && <p className="ia-field-hint">Pick out fields or hide some text to continue.</p>}
                </div>
              ),
            },
            {
              id: "try",
              title: "Try it",
              isValid: () => doesSomething && d.name.trim() !== "",
              render: () => (
                <div className="ia-modal">
                  <label className="ia-field">
                    <span>Paste some output</span>
                    <textarea className="ia-mono" rows={5} value={sample} spellCheck={false}
                      onChange={(e) => { setSample(e.target.value); setPreview(null); }}
                      placeholder={"Ethernet1 is up, line protocol is up\nEthernet2 is administratively down, line protocol is down"} />
                  </label>
                  <div>
                    <button type="button" className="btn" disabled={trying || sample.trim() === ""} onClick={() => void tryIt()}>Try it</button>
                  </div>
                  {tryErr && <p className="ia-alert" role="alert">{tryErr}</p>}
                  {problems && <Problems problems={problems} />}
                  {preview && <PreviewResult preview={preview} />}
                </div>
              ),
            },
          ]}
        />
      </div>
    </Modal>
  );
}

export function Problems({ problems }: { problems: OutputViewProblem[] }) {
  return (
    <div className="ia-alert" role="alert" data-testid="ovw-problems">
      <StatusChip kind="failed" label="Needs fixing" />
      <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
        {problems.map((p, i) => (
          <li key={`p-${i}`}><strong>{CHECK_LABEL[p.check] ?? p.check}</strong> — {p.field}: {p.reason}</li>
        ))}
      </ul>
    </div>
  );
}

export function PreviewResult({ preview }: { preview: OutputViewPreview }) {
  if (preview.withheld) return <p className="ia-text" role="status" data-testid="ovw-preview">{preview.reason}</p>;
  const r = preview.result;
  if (!r) return null;
  return (
    <div data-testid="ovw-preview" className="ia-modal">
      <div>
        {preview.applies
          ? <StatusChip kind="ok" label={`Applies${r.hidden > 0 ? ` · ${r.hidden} hidden` : ""}`} />
          : <StatusChip kind="neutral" label="Does not apply to this command" />}
      </div>
      {r.columns && r.columns.length > 0 && (
        r.rows && r.rows.length > 0 ? (
          <table className="ia-table" data-testid="ovw-preview-table">
            <thead><tr>{r.columns.map((c, i) => <th key={`h-${i}`}>{c}</th>)}</tr></thead>
            <tbody>{r.rows.map((row, ri) => <tr key={`r-${ri}`}>{row.map((cell, ci) => <td key={`c-${ri}-${ci}`}>{cell}</td>)}</tr>)}</tbody>
          </table>
        ) : <p className="ia-empty">No line matched the field pattern.</p>
      )}
      <pre className="ia-pre" data-testid="ovw-preview-text">{r.text}</pre>
      {(r.notes ?? []).length > 0 && <p className="ia-text">{(r.notes ?? []).join(" · ")}</p>}
    </div>
  );
}
