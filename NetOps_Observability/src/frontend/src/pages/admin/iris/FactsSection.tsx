// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// FactsSection — Knowledge → Facts (tracker 337 N-F1): short facts about the
// workspace's network that Iris reads before every answer, as a table with
// state chips. "Add fact" is a guided dialog (Type → Place → Name and text →
// Send for review or save as a draft); a row opens the fact: edit it (a new
// version, D5), take it back, review it side by side, see its history, restore
// a version or stop using it.
//
// The calls and rules are the ones the old page had (api.orgContext*): every
// call is the caller's own workspace (from the token), a version reaches Iris
// only after a SECOND administrator approves exactly the text on screen (the
// approval carries its hash), and the author is never offered Approve. Approve,
// Decline, Restore and Stop need administration:admin on the server, so they are
// offered only with that permission (D8) — the server still decides. All fact
// text renders as text.

import { useEffect, useMemo, useState } from "react";
import { api, type OrgContextFact, type OrgContextList, type OrgContextVersion } from "../../../services/api";
import { Modal, InfoTip } from "../../../components/ui";
import Wizard from "../../../components/Wizard";
import { OutlinedButton } from "../../../components/kit";
import { fmtDate, fmtDateTime } from "../../../lib/time";
import Icon from "../../../components/Icon";
import AskIris from "../../../components/AskIris";
import { ByteCount, Chips, HelpLink, Refused, Row, RowButton, Tiles } from "./parts";
import {
  FACT_EXAMPLE,
  NAME_OVERLAP,
  SITE_SLUG,
  activeFactVersion,
  factTextProblem,
  openFactVersion,
  placeLabel,
  stateChips,
  utf8Bytes,
} from "./irisAdminModel";

const STATE_LABEL: Record<string, string> = {
  draft: "Draft",
  pending: "In review",
  active: "In use",
  superseded: "Replaced",
  rejected: "Not approved",
  retired: "Stopped",
};

/**
 * Runs one action, then re-reads the lists and says `done` on the page. A
 * failure is returned (never thrown) so the dialog that asked shows it where
 * the administrator is looking.
 */
export type Run = (what: () => Promise<unknown>, done: string) => Promise<{ error: string; cause: unknown } | null>;

export function FactsRow({ data, error, onRetry, canManage, open, setOpen, run, onAddName }: {
  data: OrgContextList | null;
  error: string | null;
  onRetry: () => void;
  canManage: boolean;
  open: { id: string; review?: boolean } | null;
  setOpen: (o: { id: string; review?: boolean } | null) => void;
  run: Run;
  /** Opens "Add name" (offered when a fact type overlaps with Names). */
  onAddName?: () => void;
}) {
  const [adding, setAdding] = useState(false);
  const facts = data?.facts ?? [];
  const inUse = facts.filter((f) => activeFactVersion(f)).length;
  const kindLabel = useMemo(() => Object.fromEntries((data?.kinds ?? []).map((k) => [k.kind, k.label])), [data]);
  const current = open ? facts.find((f) => f.id === open.id) ?? null : null;

  return (
    <Row icon="book" title="Facts" topic="iris.network-fact" testId="iris-row-facts"
      fact={data ? `${inUse} in use of ${data.limits.facts}` : undefined}
      actions={data ? <OutlinedButton icon="plus" onClick={() => setAdding(true)}>Add fact</OutlinedButton> : undefined}>
      {!data && error && <Refused text={error} onRetry={onRetry} />}
      {!data && !error && <p className="ia-empty">Loading…</p>}
      {data && facts.length === 0 && <p className="ia-empty">No facts yet.</p>}
      {data && facts.length > 0 && (
        <table className="ia-table" data-testid="nctx-table">
          <thead><tr><th>Fact</th><th>Place</th><th>State</th><th>Updated</th><th /></tr></thead>
          <tbody>
            {facts.map((f) => (
              <tr key={f.id} className="ia-click" tabIndex={0} onClick={() => setOpen({ id: f.id })}
                onKeyDown={(e) => { if (e.key === "Enter") setOpen({ id: f.id }); }}>
                <td><span className="ia-cell-main">{f.key}</span><span className="ia-cell-sub">{kindLabel[f.kind] ?? f.kind}</span></td>
                <td>{placeLabel(f.scope)}</td>
                <td><Chips chips={stateChips(f.versions)} /></td>
                <td>{fmtDate(f.updated_at)}</td>
                <td className="ia-act"><RowButton chevron label={`Open ${f.key}`}>Open</RowButton></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {adding && data && (
        <AddFactWizard data={data} onClose={() => setAdding(false)} onAddName={onAddName ? () => { setAdding(false); onAddName(); } : undefined}
          onDone={(id) => { setAdding(false); setOpen({ id }); }} run={run} />
      )}
      {current && data && (
        <FactModal fact={current} you={data.you} label={kindLabel[current.kind] ?? current.kind} limit={data.limits.body_bytes}
          canManage={canManage} run={run} onClose={() => setOpen(null)} />
      )}
    </Row>
  );
}

// ── Add fact ────────────────────────────────────────────────────────────────

function AddFactWizard({ data, onClose, onDone, onAddName, run }: {
  data: OrgContextList;
  onClose: () => void;
  onDone: (id: string) => void;
  onAddName?: () => void;
  run: Run;
}) {
  const [kind, setKind] = useState("");
  const [where, setWhere] = useState<"tenant" | "site">("tenant");
  const [site, setSite] = useState("");
  const [sites, setSites] = useState<string[]>([]);
  const [key, setKey] = useState("");
  const [body, setBody] = useState("");
  const [submit, setSubmit] = useState(true);

  useEffect(() => {
    let live = true;
    // Best effort: the list fills the suggestions; a site is still typed and checked by the server.
    api.sites().then((r) => { if (live) setSites((r.sites ?? []).map((s) => s.slug).filter(Boolean)); }).catch(() => undefined);
    return () => { live = false; };
  }, []);

  const siteSlug = site.trim().toLowerCase();
  const siteOK = where === "tenant" || SITE_SLUG.test(siteSlug);
  const keyErr = !key.trim() ? "" : utf8Bytes(key) > data.limits.key_bytes ? `The name is over ${data.limits.key_bytes} bytes.` : /[\r\n]/.test(key) ? "One line only." : factTextProblem("", key);
  const bodyErr = !body.trim() ? "" : utf8Bytes(body) > data.limits.body_bytes ? `The text is over ${data.limits.body_bytes} bytes.` : factTextProblem(kind, body);

  // A draft that was created before a failed submit is not created twice.
  const [created, setCreated] = useState<string | null>(null);
  const finish = async () => {
    const scope = where === "site" ? `site:${siteSlug}` : "tenant";
    let id = created;
    if (!id) {
      id = (await api.orgContextCreate({ scope, kind, key: key.trim(), body })).id;
      setCreated(id);
    }
    if (submit) await api.orgContextAct(id, "submit");
    const made = id;
    await run(async () => undefined, submit ? "Sent for review. Another administrator approves it." : "Draft saved.");
    onDone(made);
  };

  return (
    <div className="ia-wide">
      <Modal title="Add a fact" subtitle="Iris reads it once a second administrator approves it" onClose={onClose}>
        <div className="ia-modal" data-testid="add-fact-wizard">
          <HelpLink question="How do I tell Iris a fact about my network?" />
          <Wizard
            finishLabel={submit ? "Send for review" : "Save draft"}
            errorFallback="The fact could not be saved."
            onCancel={onClose}
            onFinish={finish}
            steps={[
              {
                id: "type",
                title: "Type",
                isValid: () => !!kind,
                render: () => (
                  <div className="ia-modal">
                    <Tiles label="Type of fact" value={kind} onPick={setKind}
                      options={data.kinds.map((k) => ({ id: k.kind, name: k.label, example: FACT_EXAMPLE[k.kind] }))} />
                    {NAME_OVERLAP.has(kind) && (
                      <p className="ia-note" data-testid="fact-or-name">
                        One thing&apos;s other name, like &quot;HQ firewall&quot;? That is a Name.{" "}
                        {onAddName && <button type="button" className="ia-help" style={{ display: "inline" }} onClick={onAddName}>Add a name instead</button>}
                      </p>
                    )}
                  </div>
                ),
              },
              {
                id: "place",
                title: "Place",
                isValid: () => siteOK,
                render: () => (
                  <div className="ia-modal">
                    <Tiles label="Where it applies" value={where} onPick={(w) => setWhere(w as "tenant" | "site")}
                      options={[{ id: "tenant", name: "Whole network" }, { id: "site", name: "One site" }]} />
                    {where === "site" && (
                      <label className="ia-field">
                        <span>Site</span>
                        <input value={site} onChange={(e) => setSite(e.target.value)} list="ia-sites" placeholder="dfw-hq" aria-label="Site" />
                        <datalist id="ia-sites">{sites.map((s) => <option key={s} value={s} />)}</datalist>
                        {site.trim() && !siteOK && <span className="ia-field-error">Use the site&apos;s id: lower-case letters, digits, dots, colons and hyphens.</span>}
                      </label>
                    )}
                  </div>
                ),
              },
              {
                id: "text",
                title: "Name and text",
                isValid: () => !!key.trim() && !!body.trim() && !keyErr && !bodyErr,
                render: () => (
                  <div className="ia-modal">
                    <label className="ia-field">
                      <span>Short name</span>
                      <input value={key} onChange={(e) => setKey(e.target.value)} placeholder="DR site" aria-label="Short name" />
                      {keyErr && <span className="ia-field-error" role="alert">{keyErr}</span>}
                    </label>
                    <label className="ia-field">
                      <span>
                        The fact
                        <InfoTip label="Example">{FACT_EXAMPLE[kind] ?? "core-02 is the DR site."} Plain text: no links, e-mail addresses or Iris tool names.</InfoTip>
                      </span>
                      <textarea rows={4} value={body} onChange={(e) => setBody(e.target.value)} aria-label="The fact" placeholder={FACT_EXAMPLE[kind] ?? ""} />
                      <span className="ia-actions">
                        {bodyErr ? <span className="ia-field-error" role="alert">{bodyErr}</span> : <span />}
                        <span className="ia-spacer" />
                        <ByteCount text={body} limit={data.limits.body_bytes} />
                      </span>
                    </label>
                    <label className="ia-check">
                      <input type="checkbox" checked={submit} onChange={(e) => setSubmit(e.target.checked)} />
                      <span>Send it for review now</span>
                    </label>
                  </div>
                ),
              },
            ]}
          />
        </div>
      </Modal>
    </div>
  );
}

// ── One fact ────────────────────────────────────────────────────────────────

function FactModal({ fact, you, label, limit, canManage, run, onClose }: {
  fact: OrgContextFact;
  you: string;
  label: string;
  limit: number;
  canManage: boolean;
  run: Run;
  onClose: () => void;
}) {
  const open = openFactVersion(fact);
  const current = activeFactVersion(fact);
  const mine = !!open && open.author === you;
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(open?.state === "draft" ? open.body : current?.body ?? "");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");
  useEffect(() => { setText(open?.state === "draft" ? open.body : current?.body ?? ""); setEditing(false); }, [open?.version, open?.state, open?.body, current?.body]);

  const act = async (what: () => Promise<unknown>, said: string) => {
    setBusy(true);
    setErr("");
    setDone("");
    try {
      const failed = await run(what, said);
      if (failed) setErr(failed.error);
      else { setDone(said); setReason(""); }
    } finally {
      setBusy(false);
    }
  };
  const textErr = text.trim() ? (utf8Bytes(text) > limit ? `The text is over ${limit} bytes.` : factTextProblem(fact.kind, text)) : "";
  const versions = [...fact.versions].sort((a, b) => b.version - a.version);

  return (
    <div className="ia-wide">
      <Modal title={fact.key} subtitle={`${label} · ${placeLabel(fact.scope)}`} onClose={onClose}>
        <div className="ia-modal" data-testid="fact-modal">
          <Chips chips={stateChips(fact.versions)} />
          {done && <p className="ia-status" role="status">{done}</p>}
          {err && <p className="ia-alert" role="alert">{err}</p>}

          {open?.state === "pending" && !mine ? (
            <ReviewBlock
              now={current?.body ?? null}
              proposed={open}
              canManage={canManage}
              busy={busy}
              reason={reason}
              setReason={setReason}
              onApprove={() => act(() => api.orgContextAct(fact.id, "approve", { version: open.version, body_sha256: open.body_sha256, reason }), "Approved. Iris reads it from now on.")}
              onDecline={() => act(() => api.orgContextAct(fact.id, "reject", { version: open.version, reason }), "Declined.")}
            />
          ) : (
            <>
              {current && !(open?.state === "draft" && mine) && !editing && (
                <section>
                  <h3 className="ia-section-h">Iris reads</h3>
                  <p className="ia-text" data-testid="fact-current">{current.body}</p>
                </section>
              )}
              {open?.state === "pending" && (
                <section>
                  <h3 className="ia-section-h">In review · version {open.version}</h3>
                  <p className="ia-text">{open.body}</p>
                  <p className="ia-note">{mine ? "Waiting for another administrator to review it." : `Written by ${open.author}. Waiting for an administrator.`}</p>
                  {mine && (
                    <div className="ia-actions" style={{ marginTop: 10 }}>
                      <button type="button" className="btn" disabled={busy} onClick={() => void act(() => api.orgContextAct(fact.id, "withdraw"), "Taken back to draft.")}>Take back to edit</button>
                    </div>
                  )}
                </section>
              )}
              {open?.state === "draft" && !mine && (
                <section>
                  <h3 className="ia-section-h">Draft by {open.author}</h3>
                  <p className="ia-text">{open.body}</p>
                </section>
              )}
              {((open?.state === "draft" && mine) || (!open && editing)) && (
                <section className="ia-modal" style={{ gap: 10 }}>
                  <label className="ia-field">
                    <span>{open ? `Draft · version ${open.version}` : "New version"}</span>
                    <textarea rows={4} value={text} onChange={(e) => setText(e.target.value)} aria-label={`Edit ${fact.key}`} />
                    <span className="ia-actions">
                      {textErr ? <span className="ia-field-error" role="alert">{textErr}</span> : <span />}
                      <span className="ia-spacer" />
                      <ByteCount text={text} limit={limit} />
                    </span>
                  </label>
                  <div className="ia-actions">
                    {open ? (
                      <>
                        <button type="button" className="btn" disabled={busy || text === open.body || !!textErr || !text.trim()}
                          onClick={() => void act(() => api.orgContextDraft(fact.id, text), "Draft saved.")}>Save changes</button>
                        <button type="button" className="btn accent" disabled={busy || text !== open.body}
                          onClick={() => void act(() => api.orgContextAct(fact.id, "submit"), "Sent for review.")}>Send for review</button>
                        <span className="ia-spacer" />
                        <button type="button" className="btn" disabled={busy} onClick={() => void act(() => api.orgContextDiscard(fact.id), "Draft discarded.")}>Discard draft</button>
                      </>
                    ) : (
                      <>
                        <button type="button" className="btn" disabled={busy || !!textErr || !text.trim() || text === current?.body}
                          onClick={() => void act(() => api.orgContextDraft(fact.id, text), "Draft saved. Send it for review when it is ready.")}>Save as draft</button>
                        <button type="button" className="btn accent" disabled={busy || !!textErr || !text.trim() || text === current?.body}
                          onClick={() => void act(async () => { await api.orgContextDraft(fact.id, text); await api.orgContextAct(fact.id, "submit"); }, "Sent for review.")}>Send for review</button>
                        <span className="ia-spacer" />
                        <button type="button" className="btn" disabled={busy} onClick={() => setEditing(false)}>Cancel</button>
                      </>
                    )}
                  </div>
                </section>
              )}
              {!open && !editing && (
                <div className="ia-actions">
                  <button type="button" className="btn accent" onClick={() => setEditing(true)}>{current ? "Edit" : "Write a new version"}</button>
                </div>
              )}
            </>
          )}

          <details className="ia-details" style={{ marginTop: 4 }}>
            <summary><Icon name="chevron-right" size={16} />History · {versions.length} {versions.length === 1 ? "version" : "versions"}</summary>
            <div className="ia-details-body" style={{ paddingLeft: 0 }}>
              {canManage && (
                <label className="ia-field">
                  <span>Reason <span className="ia-field-hint">(needed to restore or stop)</span></span>
                  <input value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason" />
                </label>
              )}
              <HistoryTable versions={versions} canManage={canManage} busy={busy || !reason.trim()}
                onRestore={(v) => void act(() => api.orgContextAct(fact.id, "rollback", { to_version: v.version, reason }), `Version ${v.version} is in use again.`)} />
              {canManage && current && (
                <div className="ia-actions">
                  <button type="button" className="btn" disabled={busy || !reason.trim()}
                    onClick={() => void act(() => api.orgContextAct(fact.id, "retire", { reason }), "Iris no longer reads this fact.")}>Stop using this fact</button>
                </div>
              )}
            </div>
          </details>
        </div>
      </Modal>
    </div>
  );
}

/** Review side by side: what Iris reads now and what is proposed (approve exactly this text). */
export function ReviewBlock({ now, proposed, canManage, busy, reason, setReason, onApprove, onDecline, pre = false, extra }: {
  now: string | null;
  proposed: { author: string; version: number; body?: string; skill_md?: string };
  canManage: boolean;
  busy: boolean;
  reason: string;
  setReason: (s: string) => void;
  onApprove: () => void;
  onDecline: () => void;
  pre?: boolean;
  extra?: React.ReactNode;
}) {
  const text = proposed.body ?? proposed.skill_md ?? "";
  return (
    <section className="ia-modal" data-testid="review-block" style={{ gap: 12 }}>
      <h3 className="ia-section-h">Review · written by {proposed.author}<AskIris topic="iris.two-person-review" label="Review" /></h3>
      <div className="ia-compare">
        <div>
          <h4 className="ia-section-h">Iris reads now</h4>
          {pre ? <pre className="ia-pre">{now ?? "Nothing (new)."}</pre> : <p className="ia-text">{now ?? "Nothing (new)."}</p>}
        </div>
        <div>
          <h4 className="ia-section-h">Proposed</h4>
          {pre ? <pre className="ia-pre">{text}</pre> : <p className="ia-text">{text}</p>}
        </div>
      </div>
      {extra}
      {canManage ? (
        <>
          <label className="ia-field">
            <span>Note <span className="ia-field-hint">(needed to decline)</span></span>
            <input value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Note" />
          </label>
          <div className="ia-actions">
            <button type="button" className="btn accent" disabled={busy} onClick={onApprove}>Approve</button>
            <button type="button" className="btn" disabled={busy || !reason.trim()} onClick={onDecline}>Decline</button>
          </div>
        </>
      ) : <p className="ia-note">Approving needs administrator rights.</p>}
    </section>
  );
}

function HistoryTable({ versions, canManage, busy, onRestore }: {
  versions: (OrgContextVersion | { version: number; state: string; author: string; approver?: string; restored_from?: number; created_at: string; decided_at?: string })[];
  canManage: boolean;
  busy: boolean;
  onRestore: (v: { version: number }) => void;
}) {
  return (
    <table className="ia-table">
      <thead><tr><th>Version</th><th>State</th><th>Written by</th><th>Approved by</th><th>When</th><th /></tr></thead>
      <tbody>
        {versions.map((v) => (
          <tr key={v.version}>
            <td>{v.version}{v.restored_from ? ` (restores ${v.restored_from})` : ""}</td>
            <td>{STATE_LABEL[v.state] ?? v.state}</td>
            <td>{v.author}</td>
            <td>{v.approver ?? "—"}</td>
            <td>{fmtDateTime(v.decided_at ?? v.created_at)}</td>
            <td className="ia-act">
              {canManage && v.approver && v.state !== "active" && (
                <button type="button" className="btn" disabled={busy} onClick={() => onRestore(v)}>Restore</button>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export { HistoryTable };
