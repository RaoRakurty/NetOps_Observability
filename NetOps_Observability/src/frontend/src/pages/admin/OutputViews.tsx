// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// OutputViews — Administration → Iris → Knowledge, Output views (Iris AI design
// §5.3, "capture, then shape"; internal/outputshape).
//
// How a captured show command's output READS for this workspace — on the
// escalation's collection log and in what Iris is given:
//   1. Pick the command   → name, platform, command (empty = every command)
//   2. Pick out fields    → one pattern with named fields, and what to call each
//   3. Hide text          → patterns hidden on top of Correlix's own redaction
//   4. Try it             → POST /api/tac/output-views/preview (stores nothing)
//   5. Save               → POST /api/tac/output-views, or PUT /{id}
//
// A view never changes what was collected: the TAC bundle carries the output as
// collected. Patterns are checked on the server (four named checks); the page
// only relays the verdict. §3a: every call is the caller's own workspace (from
// the token); the page never sends a tenant. All text renders as text.

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type OutputView,
  type OutputViewList,
  type OutputViewPreview,
  type OutputViewProblem,
  type OutputViewWrite,
} from "../../services/api";
import { httpFailure, operatorError } from "../../lib/errors";
import { OutlinedButton, StatusChip } from "../../components/kit";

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

type Draft = {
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

function summary(v: OutputView): string {
  const parts: string[] = [];
  const n = v.extract ? Math.max(v.extract.fields?.length ?? 0, patternFields(v.extract.pattern).length) : 0;
  if (n > 0) parts.push(`Picks out ${n} ${n === 1 ? "field" : "fields"}`);
  const h = v.redact?.length ?? 0;
  if (h > 0) parts.push(`Hides ${h} ${h === 1 ? "pattern" : "patterns"}`);
  return parts.join(" · ");
}

export default function OutputViews() {
  const [data, setData] = useState<OutputViewList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [problems, setProblems] = useState<OutputViewProblem[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [sample, setSample] = useState("");
  const [preview, setPreview] = useState<OutputViewPreview | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await api.outputViews());
      setError(null);
    } catch (e) {
      setError(operatorError(e, "Output views could not be loaded."));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const limits = data?.limits;
  const fields = useMemo(() => patternFields(draft.pattern), [draft.pattern]);
  const platformName = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of data?.dialects ?? []) m[d.dialect] = d.display;
    return m;
  }, [data]);
  const set = (patch: Partial<Draft>) => {
    setDraft((d) => ({ ...d, ...patch }));
    setPreview(null);
  };

  const run = async (what: () => Promise<unknown>, done: string, after?: () => void) => {
    setBusy(true);
    setNotice(null);
    setProblems(null);
    try {
      await what();
      setNotice(done);
      setError(null);
      after?.();
      await load();
    } catch (e) {
      const p = problemsOf(e);
      if (p) setProblems(p);
      else setError(operatorError(e, "That did not work."));
    } finally {
      setBusy(false);
    }
  };

  const tryIt = async () => {
    setBusy(true);
    setProblems(null);
    setError(null);
    try {
      const r = await api.outputViewPreview(writeOf(draft), sample);
      setPreview(r);
    } catch (e) {
      const p = problemsOf(e);
      if (p) setProblems(p);
      else setError(operatorError(e, "The view could not be tried."));
      setPreview(null);
    } finally {
      setBusy(false);
    }
  };

  const save = () =>
    run(
      () => (draft.id ? api.outputViewUpdate(draft.id, writeOf(draft)) : api.outputViewCreate(writeOf(draft))),
      draft.id ? "View saved." : "View created.",
      () => {
        setDraft(EMPTY);
        setPreview(null);
      },
    );

  const stepOneTitle = draft.id ? "Edit the view" : "Pick the command";
  const canSave = draft.name.trim() !== "" && (draft.pattern !== "" || draft.hides.some((h) => h.pattern !== ""));
  const views = data?.views ?? [];

  return (
    <div className="card disc-card ovw" style={{ marginBottom: 16, fontSize: 14 }}>
      <div className="disc-head">
        <div>
          <h2 className="disc-title">Output views</h2>
          <p className="disc-desc">
            Choose how a command's output reads — on the escalation's collection log and in what Iris is given. Pick
            out the fields you care about, hide more text, and use your own column names.{" "}
            {data?.note ?? "A view never changes what was collected."}
          </p>
        </div>
      </div>
      {error && <div className="disc-refusal" role="alert">{error}</div>}
      {notice && <p className="disc-text" role="status">{notice}</p>}

      <ol className="disc-steps" aria-label="Output view steps">
        <li className="disc-step">
          <span className="disc-step-num" aria-hidden>1</span>
          <div className="disc-step-body">
            <h3 className="disc-step-title">{stepOneTitle}</h3>
            <label className="disc-field">
              <span>Name</span>
              <input value={draft.name} maxLength={limits?.name_bytes} onChange={(e) => set({ name: e.target.value })}
                placeholder="Port states" />
            </label>
            <label className="disc-field">
              <span>Platform</span>
              <select value={draft.dialect} onChange={(e) => set({ dialect: e.target.value })}>
                <option value="">Every platform</option>
                {(data?.dialects ?? []).map((d) => <option key={d.dialect} value={d.dialect}>{d.display}</option>)}
              </select>
            </label>
            <label className="disc-field">
              <span>Command (leave empty to hide text in every command)</span>
              <input value={draft.command} maxLength={limits?.command_bytes} onChange={(e) => set({ command: e.target.value })}
                placeholder="show interfaces" />
            </label>
          </div>
        </li>

        <li className="disc-step">
          <span className="disc-step-num" aria-hidden>2</span>
          <div className="disc-step-body">
            <h3 className="disc-step-title">Pick out fields</h3>
            <p className="disc-text">
              Optional. One pattern, tried on every line. Name each value you want as a column with (?P&lt;name&gt;…).
            </p>
            <label className="disc-field">
              <span>Field pattern</span>
              <input value={draft.pattern} maxLength={limits?.pattern_bytes} spellCheck={false}
                onChange={(e) => set({ pattern: e.target.value })}
                placeholder="^(?P<port>\S+) is (?P<state>[a-z ]+), line protocol" />
            </label>
            {fields.map((g) => (
              <label className="disc-field" key={g}>
                <span>Call “{g}”</span>
                <input value={draft.labels[g] ?? ""} maxLength={limits?.label_bytes} placeholder={g}
                  onChange={(e) => set({ labels: { ...draft.labels, [g]: e.target.value } })} />
              </label>
            ))}
          </div>
        </li>

        <li className="disc-step">
          <span className="disc-step-num" aria-hidden>3</span>
          <div className="disc-step-body">
            <h3 className="disc-step-title">Hide text</h3>
            <p className="disc-text">
              Optional. Each match shows as {data?.mask ?? "[HIDDEN]"}. This is on top of Correlix's own redaction, never instead of it.
            </p>
            {draft.hides.map((h, i) => (
              <div className="ovw-hide" key={`hide-${i}`} style={{ display: "flex", gap: 8, alignItems: "end", flexWrap: "wrap" }}>
                <label className="disc-field" style={{ flex: "2 1 220px" }}>
                  <span>Hide pattern {i + 1}</span>
                  <input value={h.pattern} maxLength={limits?.pattern_bytes} spellCheck={false}
                    onChange={(e) => set({ hides: draft.hides.map((x, k) => (k === i ? { ...x, pattern: e.target.value } : x)) })}
                    placeholder="SN[0-9A-Z]{8}" />
                </label>
                <label className="disc-field" style={{ flex: "1 1 140px" }}>
                  <span>What it hides</span>
                  <input value={h.label} maxLength={limits?.label_bytes}
                    onChange={(e) => set({ hides: draft.hides.map((x, k) => (k === i ? { ...x, label: e.target.value } : x)) })}
                    placeholder="serial numbers" />
                </label>
                <OutlinedButton icon="close" label={`Remove pattern ${i + 1}`}
                  onClick={() => set({ hides: draft.hides.filter((_, k) => k !== i) })} />
              </div>
            ))}
            <OutlinedButton icon="plus" disabled={draft.hides.length >= (limits?.redactions ?? 16)}
              onClick={() => set({ hides: [...draft.hides, { pattern: "", label: "" }] })}>
              Add a hide pattern
            </OutlinedButton>
          </div>
        </li>

        <li className="disc-step">
          <span className="disc-step-num" aria-hidden>4</span>
          <div className="disc-step-body">
            <h3 className="disc-step-title">Try it</h3>
            <label className="disc-field">
              <span>Paste some output</span>
              <textarea rows={5} value={sample} spellCheck={false} onChange={(e) => { setSample(e.target.value); setPreview(null); }}
                placeholder={"Ethernet1 is up, line protocol is up\nEthernet2 is administratively down, line protocol is down"} />
            </label>
            <button className="btn" disabled={busy || !canSave || sample.trim() === ""} onClick={() => void tryIt()}>
              Try it
            </button>
            {problems && <Problems problems={problems} />}
            {preview && <PreviewResult preview={preview} />}
          </div>
        </li>

        <li className="disc-step">
          <span className="disc-step-num" aria-hidden>5</span>
          <div className="disc-step-body">
            <h3 className="disc-step-title">Save</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button className="btn primary" disabled={busy || !canSave} onClick={() => void save()}>
                {draft.id ? "Save view" : "Create view"}
              </button>
              {draft.id && (
                <button className="btn" disabled={busy} onClick={() => { setDraft(EMPTY); setPreview(null); setProblems(null); }}>
                  Cancel
                </button>
              )}
            </div>
          </div>
        </li>
      </ol>

      <h3 className="disc-step-title" style={{ marginTop: 20 }}>Your views</h3>
      {limits && <p className="disc-text">{views.length} of {limits.views} used.</p>}
      {views.length === 0 ? (
        <p className="disc-text">No views yet. Output shows exactly as collected.</p>
      ) : (
        <table className="data-table" data-testid="ovw-list">
          <thead>
            <tr><th scope="col">Name</th><th scope="col">Platform</th><th scope="col">Command</th><th scope="col">What it does</th><th scope="col"><span className="sr-only">Actions</span></th></tr>
          </thead>
          <tbody>
            {views.map((v) => (
              <tr key={v.id} data-testid={`ovw-row-${v.id}`}>
                <td>{v.name}</td>
                <td>{v.dialect ? platformName[v.dialect] ?? v.dialect : "Every platform"}</td>
                <td>{v.command ? <code>{v.command}</code> : "Every command"}</td>
                <td>{summary(v)}</td>
                <td style={{ whiteSpace: "nowrap" }}>
                  <OutlinedButton icon="edit" onClick={() => { setDraft(draftOf(v)); setPreview(null); setProblems(null); }}>Edit</OutlinedButton>{" "}
                  <OutlinedButton icon="close" disabled={busy}
                    onClick={() => void run(() => api.outputViewDelete(v.id), `Deleted “${v.name}”.`)}>Delete</OutlinedButton>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Problems({ problems }: { problems: OutputViewProblem[] }) {
  return (
    <div className="disc-refusal" role="alert" data-testid="ovw-problems">
      <StatusChip kind="failed" label="Needs fixing" />
      <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
        {problems.map((p, i) => (
          <li key={`p-${i}`}>
            <strong>{CHECK_LABEL[p.check] ?? p.check}</strong> — {p.field}: {p.reason}
          </li>
        ))}
      </ul>
    </div>
  );
}

function PreviewResult({ preview }: { preview: OutputViewPreview }) {
  if (preview.withheld) {
    return <p className="disc-text" role="status" data-testid="ovw-preview">{preview.reason}</p>;
  }
  const r = preview.result;
  if (!r) return null;
  return (
    <div data-testid="ovw-preview" style={{ marginTop: 8 }}>
      {preview.applies ? (
        <StatusChip kind="ok" label={`Applies${r.hidden > 0 ? ` · ${r.hidden} hidden` : ""}`} />
      ) : (
        <StatusChip kind="neutral" label="Does not apply to this command" />
      )}
      {r.columns && r.columns.length > 0 && (
        r.rows && r.rows.length > 0 ? (
          <table className="data-table" data-testid="ovw-preview-table" style={{ marginTop: 8 }}>
            <thead><tr>{r.columns.map((c, i) => <th key={`h-${i}`} scope="col">{c}</th>)}</tr></thead>
            <tbody>
              {r.rows.map((row, ri) => <tr key={`r-${ri}`}>{row.map((cell, ci) => <td key={`c-${ri}-${ci}`}>{cell}</td>)}</tr>)}
            </tbody>
          </table>
        ) : (
          <p className="disc-text">No line matched the field pattern.</p>
        )
      )}
      <pre className="nctx-preview" data-testid="ovw-preview-text">{r.text}</pre>
      {(r.notes ?? []).map((n, i) => <p key={`n-${i}`} className="mini-meta">{n}</p>)}
    </div>
  );
}
