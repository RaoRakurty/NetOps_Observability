// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// KnowledgeTab — Administration → Iris → Knowledge (owner 2026-11-30: "iris
// Knowledge page is confusing"). What Iris knows about this workspace, as a
// checklist:
//
//   Needs you  — what waits for the caller: others' facts and runbooks to
//                review, the caller's own drafts (from the lists already read)
//   Facts      — network facts Iris reads before every answer
//   Names      — what your team calls things
//   Runbooks   — methods Iris runs and procedures a person follows
//   Output views — how a show command's output reads, on screen and for Iris
//                (Iris AI §5.3; the row reads its own list, OutputViewsSection)
//   Details    — what Iris reads, the source order, the limits (collapsed)
//
// Each list is read once here and handed to its row, so the strip and the rows
// can never disagree. A list that could not be read says so and offers to try
// again — it is never shown as empty (D7).

import { useCallback, useEffect, useState } from "react";
import { api, type OrgContextList, type OrgContextPreview, type RunbookList } from "../../../services/api";
import Icon from "../../../components/Icon";
import AskIris from "../../../components/AskIris";
import { operatorError } from "../../../lib/errors";
import SourceAuthorityPanel from "../SourceAuthorityPanel";
import ErrorBoundary from "../../../components/ErrorBoundary";
import { FactsRow, type Run } from "./FactsSection";
import { NamesRow } from "./NamesSection";
import { RunbooksRow, CASES_BYTES, SKILL_MD_BYTES } from "./RunbooksSection";
import { OutputViewsRow } from "./OutputViewsSection";
import { Refused } from "./parts";
import { canManageFrom, needsYou, openFactVersion, openRunbookVersion } from "./irisAdminModel";
import "./irisAdmin.css";

type Open = { id: string; review?: boolean } | null;

// Server answers are checked for shape before a row reads them (§3: never trust
// upstream): a missing list is empty, a missing limit is the server's default.
function normalFacts(v: OrgContextList): OrgContextList {
  return {
    facts: Array.isArray(v?.facts) ? v.facts.filter((f) => f && Array.isArray(f.versions)) : [],
    kinds: Array.isArray(v?.kinds) ? v.kinds : [],
    you: typeof v?.you === "string" ? v.you : "",
    limits: { body_bytes: 2000, key_bytes: 80, facts: 50, ...((v?.limits ?? {}) as Partial<OrgContextList["limits"]>) },
  };
}
function normalRunbooks(v: RunbookList): RunbookList {
  return {
    ...v,
    runbooks: Array.isArray(v?.runbooks) ? v.runbooks.filter((r) => r && Array.isArray(r.versions)) : [],
    you: typeof v?.you === "string" ? v.you : "",
    limits: { runbooks: 30, versions: 50, cases: 40, links: 20, ...((v?.limits ?? {}) as Partial<RunbookList["limits"]>) },
  };
}

export default function KnowledgeTab({ workspaceTools, workspaceNote }: { workspaceTools: boolean; workspaceNote: string }) {
  const [facts, setFacts] = useState<OrgContextList | null>(null);
  const [factsErr, setFactsErr] = useState<string | null>(null);
  const [preview, setPreview] = useState<OrgContextPreview | null>(null);
  const [previewErr, setPreviewErr] = useState<string | null>(null);
  const [runbooks, setRunbooks] = useState<RunbookList | null>(null);
  const [runbooksErr, setRunbooksErr] = useState<string | null>(null);
  // null = still reading; undefined = could not be read (the server decides).
  const [perms, setPerms] = useState<Record<string, number> | null | undefined>(null);
  const [notice, setNotice] = useState("");
  const [openFact, setOpenFact] = useState<Open>(null);
  const [openRunbook, setOpenRunbook] = useState<Open>(null);
  const [addingName, setAddingName] = useState(false);

  const loadFacts = useCallback(async () => {
    const [list, pv] = await Promise.allSettled([api.orgContext(), api.orgContextPreview()]);
    if (list.status === "fulfilled") { setFacts(normalFacts(list.value)); setFactsErr(null); } else setFactsErr(operatorError(list.reason, "Facts could not be loaded."));
    if (pv.status === "fulfilled") { setPreview(pv.value); setPreviewErr(null); } else setPreviewErr(operatorError(pv.reason, "What Iris reads could not be loaded."));
  }, []);
  const loadRunbooks = useCallback(async () => {
    try {
      setRunbooks(normalRunbooks(await api.runbooks()));
      setRunbooksErr(null);
    } catch (e) {
      setRunbooksErr(operatorError(e, "Runbooks could not be loaded."));
    }
  }, []);

  useEffect(() => {
    void loadFacts();
    void loadRunbooks();
    api.permissions().then((p) => setPerms(p.permissions ?? {})).catch(() => setPerms(undefined));
  }, [loadFacts, loadRunbooks]);

  const run: Run = async (what, done) => {
    try {
      await what();
      setNotice(done);
      await Promise.all([loadFacts(), loadRunbooks()]);
      return null;
    } catch (e) {
      await Promise.all([loadFacts(), loadRunbooks()]);
      return { error: operatorError(e, "That did not work."), cause: e };
    }
  };

  const canManage = perms === null ? false : canManageFrom(perms);
  const you = facts?.you ?? runbooks?.you ?? "";
  const need = needsYou(you, [facts?.facts ?? [], runbooks?.runbooks ?? []], canManage);
  const waiting = [
    ...(facts?.facts ?? []).filter((f) => { const v = openFactVersion(f); return v?.state === "pending" && v.author !== you; })
      .map((f) => ({ kind: "Fact", name: f.key, open: () => setOpenFact({ id: f.id, review: true }) })),
    ...(runbooks?.runbooks ?? []).filter((r) => { const v = openRunbookVersion(r); return v?.state === "pending" && v.author !== you; })
      .map((r) => ({ kind: "Runbook", name: r.name, open: () => setOpenRunbook({ id: r.id, review: true }) })),
  ];
  const drafts = [
    ...(facts?.facts ?? []).filter((f) => { const v = openFactVersion(f); return v?.state === "draft" && v.author === you; })
      .map((f) => ({ kind: "Fact", name: f.key, open: () => setOpenFact({ id: f.id }) })),
    ...(runbooks?.runbooks ?? []).filter((r) => { const v = openRunbookVersion(r); return v?.state === "draft" && v.author === you; })
      .map((r) => ({ kind: "Runbook", name: r.name, open: () => setOpenRunbook({ id: r.id }) })),
  ];

  return (
    <div className="ia" data-testid="iris-knowledge">
      {notice && <p className="ia-status" role="status">{notice}</p>}
      {(need.review > 0 || need.drafts > 0) && (
        <div className="ia-needs" data-testid="iris-needs-you" aria-label="Needs you">
          <span className="ia-needs-label">Needs you</span>
          {canManage && waiting.map((w) => (
            <span key={`r-${w.kind}-${w.name}`} className="ia-needs-item">
              <span>{w.kind} · {w.name}</span>
              <button type="button" onClick={w.open}>Review</button>
            </span>
          ))}
          {drafts.map((d) => (
            <span key={`d-${d.kind}-${d.name}`} className="ia-needs-item">
              <span>Your draft · {d.name}</span>
              <button type="button" onClick={d.open}>Open</button>
            </span>
          ))}
        </div>
      )}
      <ul className="ia-list">
        <ErrorBoundary label="Iris · Facts" route="#/admin/iris/knowledge">
        <FactsRow data={facts} error={factsErr} onRetry={() => void loadFacts()} canManage={canManage}
          open={openFact} setOpen={setOpenFact} run={run} onAddName={workspaceTools ? () => setAddingName(true) : undefined} />
        </ErrorBoundary>
        <ErrorBoundary label="Iris · Names" route="#/admin/iris/knowledge">
        <NamesRow enabled={workspaceTools} note={workspaceNote} adding={addingName} setAdding={setAddingName} />
        </ErrorBoundary>
        <ErrorBoundary label="Iris · Runbooks" route="#/admin/iris/knowledge">
        <RunbooksRow data={runbooks} error={runbooksErr} onRetry={() => void loadRunbooks()} canManage={canManage}
          open={openRunbook} setOpen={setOpenRunbook} run={run} />
        </ErrorBoundary>
        <ErrorBoundary label="Iris · Output views" route="#/admin/iris/knowledge">
        <OutputViewsRow />
        </ErrorBoundary>
      </ul>

      <details className="ia-details">
        <summary><Icon name="chevron-right" size={16} />Details</summary>
        <div className="ia-details-body">
          <section className="ia-details-block">
            <h3>What Iris reads</h3>
            {!preview && previewErr && <Refused text={previewErr} onRetry={() => void loadFacts()} />}
            {preview && preview.facts === 0 && <p className="ia-empty">No approved facts yet.</p>}
            {preview && preview.facts > 0 && (
              <>
                <p className="ia-note" style={{ marginTop: 0 }}>
                  {preview.facts} {preview.facts === 1 ? "fact" : "facts"}{preview.omitted > 0 ? `; ${preview.omitted} left out to keep it short` : ""}.
                </p>
                <pre className="ia-pre" data-testid="nctx-preview">{preview.block}</pre>
              </>
            )}
          </section>
          <section className="ia-details-block">
            <h3>Source order<AskIris topic="iris.source-order" label="Source order" /></h3>
            <ErrorBoundary label="Iris · Source order" route="#/admin/iris/knowledge"><SourceAuthorityPanel /></ErrorBoundary>
          </section>
          <section className="ia-details-block">
            <h3>Limits</h3>
            <dl className="ia-kv">
              <dt>Fact</dt><dd>{facts ? `${facts.limits.body_bytes} bytes of text, a ${facts.limits.key_bytes}-byte name, ${facts.limits.facts} facts` : "—"}</dd>
              <dt>Output view</dt><dd>100 views, 16 hide patterns and 12 fields each, 256-character patterns</dd>
              <dt>Runbook</dt><dd>{`${SKILL_MD_BYTES / 1024} KB method, ${CASES_BYTES / 1024} KB cases`}{runbooks ? `, ${runbooks.limits.cases} cases, ${runbooks.limits.runbooks} runbooks` : ""}</dd>
            </dl>
          </section>
        </div>
      </details>
    </div>
  );
}
