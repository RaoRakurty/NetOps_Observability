// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TacOutputRow — one collected command in the escalation's collection log,
// opened to read its output (Iris AI design §5.3, "capture, then shape").
//
// The state endpoint never carries outputs, so the row fetches ONE command when
// it is opened (GET /api/incidents/{id}/tac/output?index=N). It then offers two
// forms of the same output:
//
//   Your view — the workspace's output views applied: extra text hidden, the
//               fields the team picked out as a table, its own column names.
//   Raw       — exactly as collected. This is what the TAC bundle carries.
//
// A view that could not be applied in full is WITHHELD by the server and the
// row says so; it never shows a half-applied view. All output is rendered as
// text.

import { useState } from "react";
import { api, type TacCommandOutput } from "../../services/api";
import { operatorError } from "../../lib/errors";

type Form = "view" | "raw";

export function humanSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export default function TacOutputRow({ incidentId, index, command, bytes, error, extra }: {
  incidentId: string;
  index: number;
  command: string;
  bytes: number;
  error?: string;
  /** Extra words after the size (for example how the command was verified). */
  extra?: string;
}) {
  const [data, setData] = useState<TacCommandOutput | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState<Form>("view");

  const load = () => {
    if (data || loading) return;
    setLoading(true);
    api.tacOutput(incidentId, index)
      .then((d) => {
        setData(d);
        setForm(d.view ? "view" : "raw");
        setLoadErr(null);
      })
      .catch((e) => setLoadErr(operatorError(e, "The output could not be read.")))
      .finally(() => setLoading(false));
  };

  const view = data?.view;
  const showView = form === "view" && !!view;

  return (
    <details className="tac-out" data-testid={`tac-out-${index}`}
      onToggle={(e) => { if ((e.currentTarget as HTMLDetailsElement).open) load(); }}>
      <summary>
        <code className="tac-cmd">{command}</code>{" "}
        <span className="mini-meta">
          {error ? error : humanSize(bytes)}
          {extra ? ` · ${extra}` : ""}
        </span>
      </summary>
      {loading && <p className="fact-line">Reading the output…</p>}
      {loadErr && <p className="tac-bad" role="alert">{loadErr}</p>}
      {data && (
        <div className="tac-out-body" style={{ fontSize: 14 }}>
          <div className="tac-out-tools" style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", margin: "6px 0" }}>
            {view && (
              <div className="seg-mini" role="group" aria-label="Output form">
                <button type="button" className={form === "view" ? "on" : ""} aria-pressed={form === "view"}
                  style={{ fontSize: 14 }} onClick={() => setForm("view")}>Your view</button>
                <button type="button" className={form === "raw" ? "on" : ""} aria-pressed={form === "raw"}
                  style={{ fontSize: 14 }} onClick={() => setForm("raw")}>Raw</button>
              </div>
            )}
            <span className="fact-line" data-testid={`tac-out-form-${index}`}>
              {showView ? viewLine(view) : "Raw — as collected. The TAC bundle carries this."}
            </span>
          </div>

          {data.view_withheld && (
            <p className="fact-line" role="status" data-testid={`tac-out-withheld-${index}`}>{data.view_withheld}</p>
          )}

          {showView && view.columns && view.columns.length > 0 && (
            view.rows && view.rows.length > 0 ? (
              <table className="data-table" data-testid={`tac-out-table-${index}`}>
                <thead>
                  <tr>{view.columns.map((c, i) => <th key={`h-${i}`} scope="col">{c}</th>)}</tr>
                </thead>
                <tbody>
                  {view.rows.map((r, ri) => (
                    <tr key={`r-${ri}`}>{r.map((cell, ci) => <td key={`c-${ri}-${ci}`}>{cell}</td>)}</tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="fact-line">No line matched the fields this view picks out.</p>
            )
          )}

          {(showView ? view.text : data.raw) ? (
            <pre className="tac-pre" data-testid={`tac-out-text-${index}`}>{showView ? view.text : data.raw}</pre>
          ) : (
            <p className="fact-line">{data.output.error || "The device returned nothing for this command."}</p>
          )}

          {footNote(showView ? view.notes ?? [] : [], data) && (
            <p className="mini-meta">{footNote(showView ? view.notes ?? [] : [], data)}</p>
          )}
        </div>
      )}
    </details>
  );
}

/** One note under the output: the view's own notes and the size cut, joined. */
function footNote(notes: string[], data: TacCommandOutput): string {
  const parts = notes.map((n) => n.charAt(0).toUpperCase() + n.slice(1) + ".");
  if (data.output.truncated) {
    parts.push(`Showing the first ${humanSize(256 * 1024)} of ${humanSize(data.output.bytes)}. The full output is in the TAC bundle.`);
  }
  return parts.join(" ");
}

function viewLine(v: NonNullable<TacCommandOutput["view"]>): string {
  const names = v.applied.map((a) => a.name).join(", ");
  const hidden = v.hidden > 0 ? ` · ${v.hidden} hidden` : "";
  return `Your view (${names})${hidden}`;
}
