// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// NamesSection — Knowledge → Names: what your team calls things ("HQ firewall"
// means device:fw-hq-01). ONE name for this concept everywhere (it was "Names
// and questions", "Names your team uses", "Iris vocabulary" and "Iris alias").
//
// "Add name" is a dialog: the name, its kind, what it points at, and a preview
// of how Iris reads the name today (what used to be "Check a name"). The rules
// are the ones the vocabulary panel had (tracker 337 N-C2/N-C5):
//   · an explicit id ("device:fw-hq-01") is saved as typed — the server checks
//     it is visible to the caller;
//   · a name is resolved first, and anything short of exactly ONE confident
//     match is offered as a choice, never guessed;
//   · an AI-model suggestion is disclosed and only fills the form — saving is
//     still the administrator's click.
// Everything is the caller's own workspace (from the token).
//
// ONE approval rule (owner O12, 2026-12-01): a typed name waits for a second
// administrator, like a learned name and a fact. "Waiting for approval" lists
// them: an administrator who did not propose one sees Approve / Decline; the
// person who proposed it sees "Waiting for a second administrator" and may
// withdraw it. The server enforces all of it; the page only hides what it
// would refuse.

import { useCallback, useEffect, useState } from "react";
import { api, type IrisAlias, type IrisAliasList, type IrisRef, type IrisResolution } from "../../../services/api";
import { Modal, InfoTip } from "../../../components/ui";
import { OutlinedButton, StatusChip } from "../../../components/kit";
import { operatorError } from "../../../lib/errors";
import { ALIAS_TYPES, METHOD_LABEL } from "../../../components/IrisVocabulary";
import { HelpLink, Refused, Row, RowButton } from "./parts";

export const TYPE_LABEL: Record<string, string> = {
  device: "Device", site: "Site", interface: "Interface", circuit: "Circuit", bgp_peer: "BGP peer",
  provider: "Provider", application: "Application", probe_target: "Probe target", incident: "Incident", change: "Change",
};

export function NamesRow({ enabled, note, adding, setAdding }: {
  enabled: boolean;
  note: string;
  adding: boolean;
  setAdding: (b: boolean) => void;
}) {
  const [aliases, setAliases] = useState<IrisAlias[] | null>(null);
  const [list, setList] = useState<IrisAliasList | null>(null);
  const [max, setMax] = useState(0);
  const [loadErr, setLoadErr] = useState("");
  const [err, setErr] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");

  const reload = useCallback(async () => {
    try {
      const r = await api.irisAliases();
      setAliases(r.aliases ?? []);
      setList(r);
      setMax(r.max);
      setLoadErr("");
    } catch (e) {
      setLoadErr(operatorError(e, "Your team's names could not be loaded."));
    }
  }, []);
  useEffect(() => { if (enabled) void reload(); }, [enabled, reload]);

  const remove = async (a: IrisAlias) => {
    setErr("");
    setNotice("");
    try {
      await api.deleteIrisAlias(a.entity_type, a.alias);
      await reload();
    } catch (e) {
      setErr(operatorError(e, "The name could not be removed."));
    }
  };

  const review = async (a: IrisAlias, verb: "approve" | "decline") => {
    setErr("");
    setNotice("");
    setBusy(`${a.entity_type}|${a.alias}`);
    try {
      if (verb === "approve") {
        await api.approveIrisAlias(a.entity_type, a.alias);
        setNotice(`"${a.alias}" is approved. Iris uses it now.`);
      } else {
        await api.declineIrisAlias(a.entity_type, a.alias);
      }
      await reload();
    } catch (e) {
      setErr(operatorError(e, verb === "approve" ? "The name could not be approved." : "The name could not be declined."));
    } finally {
      setBusy("");
    }
  };

  const pending = list?.pending ?? [];

  if (!enabled) {
    return <Row icon="bookmark" title="Names" sub="what your team calls things" topic="iris.team-names" fact={note} testId="iris-row-names" />;
  }
  return (
    <Row icon="bookmark" title="Names" sub="what your team calls things" topic="iris.team-names" testId="iris-row-names"
      fact={aliases ? `${aliases.length} of ${max}${pending.length ? ` · ${pending.length} waiting for approval` : ""}` : undefined}
      actions={aliases ? <OutlinedButton icon="plus" onClick={() => setAdding(true)}>Add name</OutlinedButton> : undefined}>
      {err && <p className="ia-alert" role="alert">{err}</p>}
      {notice && <p className="ia-note" role="status">{notice}</p>}
      {pending.length > 0 && (
        <section data-testid="iris-alias-pending">
          <h3 className="ia-section-h">Waiting for approval</h3>
          <table className="ia-table">
            <thead><tr><th>Name</th><th>Means</th><th>Kind</th><th>Added by</th><th /></tr></thead>
            <tbody>
              {pending.map((a) => {
                const key = `${a.entity_type}|${a.alias}`;
                const mine = !!list?.you && a.created_by === list.you;
                return (
                  <tr key={key} data-testid="iris-alias-pending-row">
                    <td><span className="ia-cell-main">{a.alias}</span></td>
                    <td className="ia-mono">{a.entity_id}</td>
                    <td>{TYPE_LABEL[a.entity_type] ?? a.entity_type}</td>
                    <td>{mine ? "You" : a.created_by || "Not recorded"}</td>
                    <td className="ia-act">
                      {mine ? (
                        <>
                          <StatusChip kind="info" label="Waiting for a second administrator" />
                          <RowButton label={`Withdraw ${a.alias}`} disabled={busy === key} onClick={() => void review(a, "decline")}>Withdraw</RowButton>
                        </>
                      ) : list?.can_approve ? (
                        <>
                          <RowButton label={`Approve ${a.alias}`} disabled={busy === key} onClick={() => void review(a, "approve")}>Approve</RowButton>
                          <RowButton label={`Decline ${a.alias}`} disabled={busy === key} onClick={() => void review(a, "decline")}>Decline</RowButton>
                        </>
                      ) : (
                        <StatusChip kind="info" label="Waiting for an administrator" />
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      )}
      {!aliases && loadErr && <Refused text={loadErr} onRetry={() => void reload()} />}
      {!aliases && !loadErr && <p className="ia-empty">Loading…</p>}
      {aliases && aliases.length === 0 && <p className="ia-empty">No names yet.</p>}
      {aliases && aliases.length > 0 && (
        <table className="ia-table" data-testid="iris-alias-list">
          <thead><tr><th>Name</th><th>Means</th><th>Kind</th><th /></tr></thead>
          <tbody>
            {aliases.map((a) => (
              <tr key={`${a.entity_type}|${a.alias}`}>
                <td><span className="ia-cell-main">{a.alias}</span></td>
                <td className="ia-mono">{a.entity_id}</td>
                <td>{TYPE_LABEL[a.entity_type] ?? a.entity_type}</td>
                <td className="ia-act"><RowButton label={`Remove ${a.alias}`} onClick={() => void remove(a)}>Remove</RowButton></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {adding && (
        <AddNameModal onClose={() => setAdding(false)} onSaved={async (waiting) => {
          setAdding(false);
          setErr("");
          setNotice(waiting ? "Saved. Iris uses the name once a second administrator approves it." : "That name already means this. Nothing to approve.");
          await reload();
        }} />
      )}
    </Row>
  );
}

function RefLine({ r, onUse }: { r: IrisRef; onUse?: (r: IrisRef) => void }) {
  return (
    <li data-testid="iris-ref">
      <span>
        <span className="ia-mono">{r.entity_id}</span>{" "}
        <span className="ia-field-hint">— {METHOD_LABEL[r.resolution_method] ?? r.resolution_method}, {Math.round((r.confidence ?? 0) * 100)}% sure</span>
        {r.model_suggested_text && <span className="ia-field-hint"> — the model read it as &quot;{r.model_suggested_text}&quot;</span>}
      </span>
      {r.needs_confirmation && <StatusChip kind="warn" label="Needs confirmation" />}
      {onUse && <button type="button" className="btn" onClick={() => onUse(r)} aria-label={`Use ${r.entity_id} for ${r.input_text}`}>Use this</button>}
    </li>
  );
}

/** The one line under the preview — the states are exclusive, so at most one shows. */
function previewNote(p: IrisResolution, suggested: boolean, found: number): string {
  if (p.disclosure) return `${p.disclosure} Choosing one only fills in the form.`;
  if (p.set) return "Iris will use all of these.";
  if (p.ambiguous) return "More than one match — Iris would ask which you mean.";
  if (suggested && p.suggestion_error) return "The AI model could not be asked right now.";
  if (suggested && found === 0) return "The AI model had no match you can see.";
  return "";
}

export function AddNameModal({ onClose, onSaved }: { onClose: () => void; onSaved: (waiting: boolean) => void | Promise<void> }) {
  const [alias, setAlias] = useState("");
  const [type, setType] = useState<string>("device");
  const [target, setTarget] = useState("");
  const [candidates, setCandidates] = useState<IrisRef[]>([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<IrisResolution | null>(null);
  const [suggested, setSuggested] = useState(false);

  const save = async (entityID: string) => {
    setBusy(true);
    setErr("");
    try {
      const r = await api.putIrisAlias({ entity_type: type, entity_id: entityID, alias: alias.trim() });
      await onSaved(r?.state !== "active");
    } catch (e) {
      setErr(operatorError(e, "The name could not be saved."));
    } finally {
      setBusy(false);
    }
  };

  const add = async () => {
    const t = target.trim();
    if (!alias.trim() || !t) {
      setErr("Enter both the name and what it means.");
      return;
    }
    if (t.startsWith(type + ":")) {
      await save(t);
      return;
    }
    setBusy(true);
    setErr("");
    try {
      const res = await api.resolveIrisEntity(t, [type]);
      const refs = (res.refs ?? []).filter((r) => r.entity_type === type);
      if (refs.length === 1 && !res.ambiguous && !refs[0].needs_confirmation) {
        setBusy(false);
        await save(refs[0].entity_id);
        return;
      }
      setCandidates(refs);
      if (refs.length === 0) {
        setErr(`No ${TYPE_LABEL[type]?.toLowerCase() ?? type} called "${t}" is visible to you. You can also enter its id, e.g. ${type}:name.`);
      }
    } catch (e) {
      setErr(operatorError(e, "Could not look that up."));
    } finally {
      setBusy(false);
    }
  };

  // How Iris reads the name today — before it is saved.
  const check = async (askModel = false) => {
    setErr("");
    if (!alias.trim()) return;
    try {
      setPreview(await api.resolveIrisEntity(alias.trim(), [], askModel));
      setSuggested(askModel);
    } catch (e) {
      setErr(operatorError(e, askModel ? "Could not ask the AI model." : "Could not check that name."));
    }
  };

  const use = (r: IrisRef) => {
    setType(r.entity_type);
    setTarget(r.entity_id);
    setCandidates([]);
  };

  const refs = preview?.refs ?? [];
  return (
    <Modal title="Add a name" subtitle="Iris uses it once a second administrator approves it" onClose={onClose}>
      <div className="ia-modal" data-testid="add-name-modal">
        <HelpLink question="How do I teach Iris a name my team uses?" />
        <label className="ia-field">
          <span>Name <InfoTip label="Example">What people type: &quot;HQ firewall&quot;, &quot;the ring&quot;, &quot;DR core&quot;.</InfoTip></span>
          <input value={alias} maxLength={128} placeholder="HQ firewall" aria-label="Name your team uses"
            onChange={(e) => { setAlias(e.target.value); setPreview(null); }} onBlur={() => void check()} />
        </label>
        <div className="ia-field-row">
          <label className="ia-field">
            <span>Kind</span>
            <select value={type} aria-label="Kind" onChange={(e) => { setType(e.target.value); setCandidates([]); }}>
              {ALIAS_TYPES.map((t) => <option key={t} value={t}>{TYPE_LABEL[t]}</option>)}
            </select>
          </label>
          <label className="ia-field">
            <span>Means <InfoTip label="Example">Its name as Correlix shows it (fw-hq-01), or its id (device:fw-hq-01).</InfoTip></span>
            <input value={target} maxLength={200} placeholder="fw-hq-01" aria-label="What it refers to" onChange={(e) => setTarget(e.target.value)} />
          </label>
        </div>

        {preview && (
          <section data-testid="iris-check">
            <h3 className="ia-section-h">Today&apos;s reading</h3>
            {refs.length === 0
              ? <p className="ia-empty" data-testid="iris-check-none">Iris does not recognize it yet.</p>
              : <ul className="ia-results">{refs.map((r) => <RefLine key={r.entity_id} r={r} onUse={use} />)}</ul>}
            {previewNote(preview, suggested, refs.length) && (
              <p className="ia-warn-note" data-testid={preview.disclosure ? "iris-model-disclosure" : undefined}>{previewNote(preview, suggested, refs.length)}</p>
            )}
            {!suggested && refs.length === 0 && (
              <button type="button" className="btn" style={{ marginTop: 8 }} onClick={() => void check(true)}>Ask the AI model what it means</button>
            )}
          </section>
        )}

        {candidates.length > 0 && (
          <section data-testid="iris-alias-candidates">
            <h3 className="ia-section-h">Which one?</h3>
            <div className="ia-actions">
              {candidates.map((c) => (
                <button key={c.entity_id} type="button" className="btn" disabled={busy} onClick={() => void save(c.entity_id)}>{c.entity_id}</button>
              ))}
            </div>
          </section>
        )}
        {err && <p className="ia-alert" role="alert">{err}</p>}
        <div className="ia-actions">
          <span className="ia-spacer" />
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="btn accent" onClick={() => void add()} disabled={busy}>Add</button>
        </div>
      </div>
    </Modal>
  );
}
