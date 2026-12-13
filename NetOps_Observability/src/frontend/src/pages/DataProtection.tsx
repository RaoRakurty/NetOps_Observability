// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DataProtection.tsx — Platform → Security → Data Protection.
//
// REBUILT 2026-12-09 (owner: "Page has lots of drill failed and red text. Not
// sure how to read. It looks so raw. It should be aligned with an enhanced UI
// and make sure all the items make sense."). The page is now a STATUS PAGE:
//
//   1. HEADLINE   — Protected / At risk / Not protected / Off by choice, in one
//                   sentence, with ONE primary button.
//   2. SETUP      — while the appliance has never been backed up, three
//                   numbered steps: destination, daily backup, test restore.
//   3. STATUS     — three rows, not seven: the appliance backup (settings,
//                   flows, metrics and secrets travel in it, shown as chips),
//                   log & event search copies, and device configurations.
//                   Columns: last good copy · age against its target · last
//                   test restore · where it is kept · the next step.
//   4. SETTINGS   — the three switches, each one line with an Edit button.
//   5. RESTORE… and ACTIVITY — behind disclosures; repeated attempts of the
//                   same thing read as one entry.
//
// THE STATES ARE THE SERVER'S, THE WORDS ARE OURS. Every cell comes from a
// closed code the api decides (copy_state, verify_state, schedule_state,
// where); dataProtection.model.ts maps each code to one fixed word and colour.
// Red means exactly one thing — something failed — and a test restore that
// could not run, or had nothing fair to compare with, is amber, never red.
//
// Storage (bytes on disk) moved to Platform → Tools → Stack Health (owner
// decision D2). Every route behind this page is platform-global and
// requirePlatformAdmin on the server, and the page is only reachable from the
// platform menu.

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  api,
  type BackupConfig,
  type BackupCoverageView,
  type BackupOperation,
  type SnapshotListView,
  type SnapshotPolicy,
  type SnapshotRestoreRequest,
  type SnapshotView,
} from "../services/api";
import { useAuth } from "../hooks/useAuth";
import Icon from "../components/Icon";
import DataTable, { type Column } from "../components/DataTable";
import { Modal } from "../components/ui";
import Wizard, { type WizardStep } from "../components/Wizard";
import { operatorError } from "../lib/errors";
import AskIris from "../components/AskIris";
import { PageHeader } from "../components/kit";
import {
  BACKUP_DOC,
  DEFAULT_RESTORE_PREFIX,
  actorLabel,
  confirmMatches,
  fmtAgoWords,
  fmtDuration,
  fmtUntil,
  groupActivity,
  headline,
  headlineLabel,
  headlineTone,
  isRestorable,
  isRestoreTest,
  lossWindow,
  lossWindowText,
  measured,
  notMeasuredText,
  offByChoiceSentence,
  operationLabel,
  operationStatus,
  parseRetention,
  policyRetentionWords,
  prefixUsable,
  protectionRows,
  repositoryAdvice,
  repositoryStateFrom,
  restorePreview,
  retentionHint,
  scheduleStateWord,
  scheduleWords,
  setupSteps,
  shardSummary,
  snapshotStateLabel,
  snapshotTone,
  snapshotVerifyState,
  verifyEvidence,
  verifyStatus,
  type NextStep,
  type NextStepKind,
  type ProtectionRow,
  type Status,
  type Tone,
} from "./dataProtection.model";

/** How often a running operation's progress is re-read. */
const OP_POLL_MS = 2000;
/** Rows shown before the operator asks for the rest. */
const ACTIVITY_CAP = 8;
const INDEX_CAP = 12;

// ── panel plumbing ──────────────────────────────────────────────────────────

type Panel<T> = { data: T | null; error: string | null; loading: boolean };

/**
 * One independent read. Each panel owns its own failure so a dead activity feed
 * never blanks the status table, and the failure is an operator sentence.
 */
function usePanel<T>(read: () => Promise<T>, fallback: string, key = ""): [Panel<T>, () => void] {
  const [state, setState] = useState<Panel<T>>({ data: null, error: null, loading: true });
  const readRef = useRef(read);
  readRef.current = read;
  const reload = useCallback(() => {
    setState((p) => ({ ...p, loading: true }));
    readRef
      .current()
      .then((data) => setState({ data, error: null, loading: false }))
      .catch((e: unknown) => setState({ data: null, error: operatorError(e, fallback), loading: false }));
  }, [fallback, key]);
  useEffect(() => { reload(); }, [reload]);
  return [state, reload];
}

// ── presentation primitives ─────────────────────────────────────────────────

function Pill({ tone, children, title }: { tone: Tone; children: ReactNode; title?: string }) {
  return <span className={`dp-pill dp-${tone}`} title={title}>{children}</span>;
}

/** A status cell: one fixed word in one fixed colour. */
function StatusPill({ s, title }: { s: Status; title?: string }) {
  return <Pill tone={s.tone} title={title}>{s.word}</Pill>;
}

/** An honest note: what is wrong and the next action. */
function Note({ tone, headline: head, children, doc }: {
  tone: Tone; headline: string; children?: ReactNode; doc?: string;
}) {
  return (
    <div className={`dp-honest dp-${tone}`} role="note">
      <strong>{head}</strong>
      {children && <span>{children}</span>}
      {doc && (
        <a className="dp-doclink" href={doc} target="_blank" rel="noopener noreferrer">
          Backup and restore guide <Icon name="external" size={14} />
        </a>
      )}
    </div>
  );
}

function Loading({ what }: { what: string }) {
  return <div className="dp-loading">Reading {what}…</div>;
}

function PanelError({ text, onRetry }: { text: string; onRetry: () => void }) {
  return (
    <div className="dp-honest dp-bad" role="alert">
      <strong>{text}</strong>
      <button type="button" className="dp-more" onClick={onRetry}>Read it again</button>
    </div>
  );
}

/** A section: a landmark, a stable id, a heading and its actions. */
function Section({ id, title, topic, actions, children }: {
  id: string; title: string; topic?: string; actions?: ReactNode; children: ReactNode;
}) {
  return (
    <section className="dp-sec" data-section={id} role="region" aria-label={title}>
      <div className="dp-sec-hd">
        <h2>{title}</h2>
        {topic && <AskIris topic={topic} label={title} />}
        <span className="dp-sp" />
        {actions}
      </div>
      <div className="dp-sec-bd">{children}</div>
    </section>
  );
}

// ── 1 · headline ────────────────────────────────────────────────────────────

function HeadlineCard({ rows, coverageRead, coverage, repo, onAct, canAct, busy }: {
  rows: ProtectionRow[];
  coverageRead: boolean;
  coverage: BackupCoverageView | null;
  repo: ReturnType<typeof repositoryStateFrom>;
  onAct: (s: NextStep) => void;
  canAct: boolean;
  busy: boolean;
}) {
  const head = headline(rows, coverageRead, repo);
  const lose = lossWindow(coverage);
  return (
    <section className={`dp-answer dp-${headlineTone(head.state)}`} data-section="headline" role="region" aria-label="Protection status">
      <div className="dp-answer-hd">
        <span className="dp-answer-v" data-state={head.state}>{headlineLabel(head.state)}</span>
        <AskIris topic="backup.posture" label="Protection status" />
        <span className="dp-sp" />
        {canAct && head.action && (
          <button type="button" className="btn accent dp-do" onClick={() => onAct(head.action as NextStep)} disabled={busy}>
            {busy ? "Working…" : head.action.label}
          </button>
        )}
      </div>
      <p className="dp-answer-why">{head.reason}</p>
      {lose.measured && (
        <p className="dp-answer-loss">
          If this host were lost now, you would lose: <strong>{lossWindowText(lose.value)}</strong>
          <AskIris topic="backup.loss-window" label="Would lose" />
        </p>
      )}
    </section>
  );
}

// ── 2 · first-time setup ────────────────────────────────────────────────────

function SetupCard({ rows, cfg, onStep, canAct }: {
  rows: ProtectionRow[]; cfg: BackupConfig | null | undefined;
  onStep: (s: NextStep) => void; canAct: boolean;
}) {
  const steps = setupSteps(rows, cfg);
  if (!steps) return null;
  const firstOpen = steps.find((s) => !s.done)?.n;
  return (
    <section className="dp-sec dp-setup" data-section="setup" role="region" aria-label="Set up backups">
      <div className="dp-sec-hd"><h2>Set up backups</h2></div>
      <ol className="dp-steps">
        {steps.map((s) => (
          <li key={s.n} className={s.done ? "is-done" : s.n === firstOpen ? "is-next" : undefined}>
            <span className="dp-step-n" aria-hidden="true">{s.done ? <Icon name="badge-check" size={16} /> : s.n}</span>
            <span className="dp-step-t">{s.title}</span>
            {s.done ? (
              <span className="dp-step-done">Done</span>
            ) : canAct && s.n === firstOpen ? (
              <button type="button" className="btn sm accent" onClick={() => onStep(s.action)}>{s.action.label}</button>
            ) : null}
          </li>
        ))}
      </ol>
    </section>
  );
}

// ── 3 · status ──────────────────────────────────────────────────────────────

function StatusTable({ rows, onStep, canAct }: {
  rows: ProtectionRow[]; onStep: (s: NextStep) => void; canAct: boolean;
}) {
  if (rows.length === 0) {
    return <Note tone="warn" headline="Nothing was reported to protect.">Read the page again; if it stays empty, the backup service is not answering.</Note>;
  }
  return (
    <div className="dp-tblwrap">
      <table className="dp-tbl dp-status" aria-label="What is protected">
        <thead>
          <tr>
            <th scope="col">What</th>
            <th scope="col">Last good copy</th>
            <th scope="col">Age against target</th>
            <th scope="col">Last test restore</th>
            <th scope="col">Where kept</th>
            <th scope="col">Next step</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} data-row={r.id}>
              <th scope="row">
                <span className="dp-row-name">{r.label}</span>
                {r.chips.length > 0 && (
                  <span className="dp-chips" aria-label="What this backup holds">
                    {r.chips.map((c) => (
                      <span key={c.id} className={`dp-chip dp-${c.status.tone}`} title={`${c.label}: ${c.status.word}`}>
                        {c.label}{c.status.tone === "warn" || c.status.tone === "bad" ? ` · ${c.status.word}` : ""}
                      </span>
                    ))}
                  </span>
                )}
                {r.offByChoice && (
                  <span className="dp-row-sub">Off by choice</span>
                )}
                {r.note && <span className="dp-row-sub">{r.note}</span>}
              </th>
              <td><StatusPill s={r.copy} /></td>
              <td><span className={`dp-age dp-${r.age.tone}`}>{r.age.word}</span></td>
              <td><StatusPill s={r.test} /></td>
              <td><StatusPill s={r.where} /></td>
              <td>
                {r.next.kind === "none" || !canAct ? (
                  <span className="dp-fine">{r.next.kind === "none" ? r.next.label : "—"}</span>
                ) : (
                  <button type="button" className="btn sm" onClick={() => onStep(r.next)}>{r.next.label}</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── 4 · settings ────────────────────────────────────────────────────────────

function SettingLine({ label, topic, value, onEdit, canEdit }: {
  label: string; topic?: string; value: ReactNode; onEdit: () => void; canEdit: boolean;
}) {
  return (
    <div className="dp-line">
      <span className="dp-fact-k">
        {label}
        {topic && <AskIris topic={topic} label={label} />}
      </span>
      <span className="dp-fact-v">{value}</span>
      {canEdit && <button type="button" className="btn sm" onClick={onEdit}>Edit</button>}
    </div>
  );
}

// ── host-side help ──────────────────────────────────────────────────────────

const HOST_HELP: Partial<Record<NextStepKind, { title: string; body: string[] }>> = {
  install_applier: {
    title: "Let the host run the daily backup",
    body: [
      "The daily backup is switched on here, but nothing on the host is putting it into effect.",
      "Re-run the installer on the host and answer yes when it offers to run the daily backup. This page shows it as running within a few minutes.",
    ],
  },
  check_applier: {
    title: "The host could not apply the backup settings",
    body: [
      "The host tried to put the daily backup into effect and could not.",
      "Check that the destination is reachable from the host and that the installer's folder is writable, then save the settings here again.",
    ],
  },
  host_test: {
    title: "Run a test restore of the appliance backup",
    body: [
      "A test restore of the appliance backup runs on the host: it restores the newest backup into throwaway copies of each store and checks every one.",
      "The backup guide has the one command to run. The result appears on this page when it finishes.",
    ],
  },
  see_failure: {
    title: "The last appliance backup failed",
    body: [
      "The backup log on the host says which part failed and why. The backup guide lists the usual causes.",
      "Once fixed, the next scheduled backup clears this.",
    ],
  },
  check_logins: {
    title: "Some device configurations are not being captured",
    body: [
      "The newest capture failed for some devices — usually a device login that no longer works.",
      "Open Infrastructure → Devices: each device shows why its last capture failed.",
    ],
  },
};

// ── 5 · restore and activity ────────────────────────────────────────────────

/** The live state of one long-running action, polled until it settles. */
function OperationProgress({ op, now, onDismiss }: { op: BackupOperation; now: number; onDismiss: () => void }) {
  const settled = op.state !== "running";
  const st = operationStatus(op, now);
  const evidence = verifyEvidence(op);
  return (
    <div className={`dp-op dp-${st.tone}`} role="status" aria-live="polite">
      <strong>{operationLabel(op.kind)} · {settled ? st.word : "running"}</strong>
      {!settled && <span className="dp-op-bar"><progress aria-label="Progress" /></span>}
      {evidence && <span>{evidence}</span>}
      {settled && op.error && !evidence && <span className="dp-fine" title={op.error}>It stopped before it finished.</span>}
      {settled && <button type="button" className="dp-more" onClick={onDismiss}>Dismiss</button>}
    </div>
  );
}

type RestoreDraft = {
  snap: SnapshotView;
  indices: string[];        // [] = every index in the copy
  prefix: string;
  inPlace: boolean;
  confirm: string;
};

function RestoreWizard({ draft, setDraft, onCancel, onFinish }: {
  draft: RestoreDraft;
  setDraft: (d: RestoreDraft) => void;
  onCancel: () => void;
  onFinish: () => Promise<void>;
}) {
  const all = draft.snap.indices ?? [];
  const chosen = draft.indices.length ? draft.indices : all;
  const [showAll, setShowAll] = useState(false);
  const shown = showAll ? all : all.slice(0, INDEX_CAP);
  const usable = prefixUsable(chosen, draft.prefix);

  const steps: WizardStep[] = [
    {
      id: "scope",
      title: "Scope",
      hint: "Restore the whole copy, or only the parts you name.",
      isValid: () => true,
      render: () => (
        <div className="dp-form">
          <label className="dp-check">
            <input
              type="checkbox"
              checked={draft.indices.length === 0}
              onChange={(ev) => setDraft({ ...draft, indices: ev.target.checked ? [] : [...all] })}
            />
            Whole copy ({all.length} indices)
          </label>
          {draft.indices.length > 0 && (
            <fieldset className="dp-fieldset">
              <legend>Indices to restore</legend>
              {shown.map((n) => (
                <label key={n} className="dp-check">
                  <input
                    type="checkbox"
                    checked={draft.indices.includes(n)}
                    onChange={(ev) =>
                      setDraft({
                        ...draft,
                        indices: ev.target.checked ? [...draft.indices, n] : draft.indices.filter((x) => x !== n),
                      })
                    }
                  />
                  <span className="mono">{n}</span>
                </label>
              ))}
              {all.length > INDEX_CAP && (
                <button type="button" className="dp-more" onClick={() => setShowAll((v) => !v)}>
                  {showAll ? "Show fewer indices" : `Show all ${all.length} indices`}
                </button>
              )}
            </fieldset>
          )}
        </div>
      ),
    },
    {
      id: "destination",
      title: "Destination",
      hint: "By default the data lands beside the live data under a new name. Nothing live is touched.",
      isValid: () => (draft.inPlace ? true : usable),
      render: () => (
        <div className="dp-form">
          <label className="dp-check">
            <input
              type="radio" name="dp-restore-target"
              checked={!draft.inPlace}
              onChange={() => setDraft({ ...draft, inPlace: false, confirm: "" })}
            />
            Restore alongside, under a new name (recommended)
          </label>
          <label className="dp-field">
            <span>Name prefix</span>
            <input
              className="dp-input mono" aria-label="Name prefix for the restored indices"
              value={draft.prefix} disabled={draft.inPlace}
              onChange={(ev) => setDraft({ ...draft, prefix: ev.target.value })}
            />
          </label>
          {!draft.inPlace && (
            <div className="dp-preview">
              <span className="dp-fine">New names</span>
              <ul>
                {chosen.slice(0, 5).map((n) => {
                  const to = restorePreview(n, draft.prefix);
                  return (
                    <li key={n} className="mono">
                      {n} → {to ?? <span className="dp-unmeasured">this prefix is not a usable index name</span>}
                    </li>
                  );
                })}
              </ul>
              {!usable && (
                <p className="dp-bad-text">
                  An empty or illegal prefix would put the restored data back on the live names.
                  That is an overwrite, not a rename — give a usable prefix, or choose the in-place
                  path below and confirm it.
                </p>
              )}
            </div>
          )}
          <label className="dp-check dp-danger">
            <input
              type="radio" name="dp-restore-target"
              checked={draft.inPlace}
              onChange={() => setDraft({ ...draft, inPlace: true })}
            />
            Restore in place, overwriting the live data
          </label>
        </div>
      ),
    },
    ...(draft.inPlace
      ? [{
          id: "in-place",
          title: "Confirm overwrite",
          hint: "This is the destructive path. Read the consequence, then type the confirmation.",
          isValid: () => confirmMatches(draft.confirm, draft.snap.name),
          render: () => (
            <div className="dp-form">
              <div className="dp-honest dp-bad" role="note">
                <strong>An in-place restore closes and overwrites the live indices.</strong>
                <span>
                  Everything written to {chosen.length} index(es) since{" "}
                  {draft.snap.ended_at || draft.snap.started_at || draft.snap.name} is lost and cannot be
                  recovered from this restore point. Search is unavailable for those indices while it runs.
                </span>
              </div>
              <label className="dp-field">
                <span>Type the restore point name <span className="mono">{draft.snap.name}</span> to authorize it</span>
                <input
                  className="dp-input mono"
                  aria-label={`Type ${draft.snap.name} to authorize the in-place restore`}
                  value={draft.confirm}
                  onChange={(ev) => setDraft({ ...draft, confirm: ev.target.value })}
                />
              </label>
            </div>
          ),
        } as WizardStep]
      : []),
    {
      id: "review",
      title: "Review",
      isValid: () => true,
      render: () => (
        <dl className="dp-review">
          <div><dt>Copy</dt><dd className="mono">{draft.snap.name}</dd></div>
          <div><dt>Taken</dt><dd className="mono">{draft.snap.ended_at || draft.snap.started_at || "start time not reported"}</dd></div>
          <div><dt>Indices</dt><dd>{draft.indices.length === 0 ? `whole copy (${all.length})` : `${draft.indices.length} selected`}</dd></div>
          <div>
            <dt>Destination</dt>
            <dd>{draft.inPlace ? "In place — the live indices are closed and replaced" : `Alongside, under the prefix ${draft.prefix}`}</dd>
          </div>
        </dl>
      ),
    },
  ];

  return <Wizard steps={steps} onFinish={onFinish} onCancel={onCancel} finishLabel="Start restore" />;
}

function DeleteConfirm({ snap, onCancel, onConfirm }: {
  snap: SnapshotView; onCancel: () => void; onConfirm: (typed: string) => Promise<void>;
}) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const ok = confirmMatches(typed, snap.name);
  return (
    <div className="dp-form">
      <div className="dp-honest dp-bad" role="note">
        <strong>Deleting a restore point cannot be undone.</strong>
        <span>
          Everything only this copy holds becomes unrecoverable. If it is the newest good copy, the
          achieved recovery point moves back to the one before it from the moment it is gone.
        </span>
      </div>
      <label className="dp-field">
        <span>Type the restore point name <span className="mono">{snap.name}</span> to confirm</span>
        <input
          className="dp-input mono"
          aria-label={`Type ${snap.name} to confirm deletion`}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
      </label>
      <div className="dp-actions">
        <button type="button" className="btn" onClick={onCancel} disabled={busy}>Cancel</button>
        <button
          type="button" className="btn danger" disabled={!ok || busy}
          onClick={async () => { setBusy(true); try { await onConfirm(typed); } finally { setBusy(false); } }}
        >
          {busy ? "Deleting…" : "Delete restore point"}
        </button>
      </div>
    </div>
  );
}

// ── the page ────────────────────────────────────────────────────────────────

export default function DataProtection() {
  const { user } = useAuth();
  const platformAdmin = !!user?.platform_admin;
  const [now, setNow] = useState(() => Date.now());

  const [coverage, reloadCoverage] = usePanel<BackupCoverageView>(
    () => api.backupCoverage(), "The protection status could not be read.",
  );
  const [list, reloadList] = usePanel<SnapshotListView>(
    () => api.snapshotList({ sizes: false }), "The restore points could not be read.",
  );
  const [policy, reloadPolicy] = usePanel<SnapshotPolicy>(
    () => api.snapshotPolicy(), "The search copy schedule could not be read.",
  );
  const [bundle, reloadBundle] = usePanel(
    () => api.backupConfig(), "The appliance backup settings could not be read.",
  );
  const [ops, reloadOps] = usePanel(
    () => api.backupOperations(), "The activity could not be read.",
  );

  const [op, setOp] = useState<BackupOperation | null>(null);
  const [opError, setOpError] = useState<string | null>(null);
  const [restore, setRestore] = useState<RestoreDraft | null>(null);
  const [toDelete, setToDelete] = useState<SnapshotView | null>(null);
  const [editing, setEditing] = useState<null | "appliance" | "search">(null);
  const [help, setHelp] = useState<NextStepKind | null>(null);
  const [filter, setFilter] = useState("");
  const [showAllActivity, setShowAllActivity] = useState(false);

  const refreshAll = useCallback(() => {
    setNow(Date.now());
    reloadCoverage();
    reloadList();
    reloadOps();
    reloadBundle();
    reloadPolicy();
  }, [reloadCoverage, reloadList, reloadOps, reloadBundle, reloadPolicy]);

  // Poll one operation to completion; the first read happens immediately.
  const opId = op?.id ?? null;
  const opRunning = op?.state === "running";
  useEffect(() => {
    if (!opId || !opRunning) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = () => {
      api.backupOperation(opId)
        .then((next) => {
          if (!live) return;
          setOp(next);
          if (next.state !== "running") { refreshAll(); return; }
          timer = setTimeout(tick, OP_POLL_MS);
        })
        .catch((e: unknown) => {
          if (!live) return;
          setOpError(operatorError(e, "The action was started, but its progress could not be read."));
        });
    };
    timer = setTimeout(tick, 0);
    return () => { live = false; if (timer) clearTimeout(timer); };
  }, [opId, opRunning, refreshAll]);

  const start = useCallback(async (run: () => Promise<BackupOperation>) => {
    setOpError(null);
    try {
      const accepted = await run();
      setOp(accepted);
      if (accepted.state !== "running") refreshAll();
    } catch (e: unknown) {
      setOpError(operatorError(e, "The action was not accepted."));
    }
  }, [refreshAll]);

  const cfg = bundle.data?.config ?? null;
  const repoState = repositoryStateFrom(list.data?.repository, policy.data?.repository, !!list.error);
  const advice = repositoryAdvice(repoState);
  const rows = useMemo(() => protectionRows(coverage.data, cfg, repoState, now), [coverage.data, cfg, repoState, now]);
  const adviceRef = useRef<HTMLDivElement | null>(null);

  const doStep = useCallback((s: NextStep) => {
    switch (s.kind) {
      case "set_destination":
      case "turn_on":
        setEditing("appliance");
        return;
      case "turn_on_search":
        setEditing("search");
        return;
      case "run_test":
        if (platformAdmin) start(() => api.verifySnapshot());
        return;
      case "take_copy":
        if (platformAdmin) start(() => api.createSnapshot());
        return;
      case "features":
        window.location.hash = "#/platform/features";
        return;
      case "fix_store":
        adviceRef.current?.scrollIntoView({ block: "center" });
        return;
      case "none":
        return;
      default:
        setHelp(s.kind);
    }
  }, [platformAdmin, start]);

  const snapshots = list.data?.snapshots ?? [];
  const activity = useMemo(() => groupActivity(ops.data?.operations ?? [], now), [ops.data, now]);
  const activityRows = showAllActivity ? activity : activity.slice(0, ACTIVITY_CAP);
  const appRow = rows.find((r) => r.id === "appliance");
  const searchRow = rows.find((r) => r.id === "search");
  const bundleEngine = coverage.data?.engines.find((e) => e.id === "system_bundle");

  const columns: Column<SnapshotView>[] = useMemo(() => [
    {
      key: "taken", header: "Taken", width: 170, sortable: true,
      sortValue: (r) => r.started_at ?? "",
      text: (r) => r.name,
      render: (r) => (
        <span title={r.name}>
          {fmtAgoWords(r.ended_at || r.started_at, now) ?? <span className="dp-unmeasured">time not reported</span>}
        </span>
      ),
    },
    {
      key: "state", header: "Copy", width: 150, sortable: true,
      text: (r) => r.state,
      render: (r) => {
        const parts = shardSummary(r);
        return <Pill tone={snapshotTone(r.state)} title={parts ?? undefined}>{snapshotStateLabel(r.state)}</Pill>;
      },
    },
    {
      key: "test", header: "Test restore", width: 190,
      text: (r) => snapshotVerifyState(r),
      render: (r) => <StatusPill s={verifyStatus(snapshotVerifyState(r), r.restorable_verified_at, now)} />,
    },
    {
      key: "size", header: "Indices", width: 90, align: "right", sortable: true,
      sortValue: (r) => r.index_count,
      render: (r) => String(r.index_count),
    },
    {
      key: "name", header: "Name", width: "1fr",
      text: (r) => r.name,
      render: (r) => <span className="mono dp-nowrap dp-fine" title={r.name}>{r.name}</span>,
    },
  ], [now]);

  const rowActions = useCallback((r: SnapshotView) => {
    if (!platformAdmin) return null;
    return (
      <span className="dp-rowacts">
        <button
          type="button" className="btn sm" disabled={!isRestorable(r)}
          title={isRestorable(r) ? "Restore from this copy" : "Only a completed copy can be restored"}
          onClick={() => setRestore({ snap: r, indices: [], prefix: DEFAULT_RESTORE_PREFIX, inPlace: false, confirm: "" })}
        >
          Restore…
        </button>
        <button type="button" className="btn sm" disabled={!isRestorable(r)} onClick={() => start(() => api.verifySnapshot(r.name))}>
          Test restore
        </button>
        <button type="button" className="btn sm danger" onClick={() => setToDelete(r)}>Delete…</button>
      </span>
    );
  }, [platformAdmin, start]);

  const searchSchedule = policy.data
    ? (policy.data.enabled ? (scheduleWords(policy.data.schedule_cron) ?? policy.data.schedule_cron) : "Off")
    : null;
  const nextRun = measured(
    policy.data?.enabled ? policy.data.next_run || null : null,
    policy.data ? (policy.data.enabled ? "the schedule did not report its next run" : "the schedule is off") : "the schedule could not be read",
  );
  const applianceSchedule = scheduleStateWord(
    bundleEngine?.schedule_state ?? (cfg?.schedule_enabled ? "on" : "off"),
    scheduleWords(cfg?.schedule_cron, "host time"),
  );
  const helpText = help ? HOST_HELP[help] : undefined;

  return (
    <div className="dp-page">
      <PageHeader icon="lock" title="Data Protection" />

      {coverage.error ? (
        <section className="dp-answer dp-bad" data-section="headline" role="region" aria-label="Protection status">
          <PanelError text={coverage.error} onRetry={reloadCoverage} />
        </section>
      ) : coverage.loading && !coverage.data ? (
        <section className="dp-answer dp-muted" data-section="headline" role="region" aria-label="Protection status">
          <Loading what="the protection status" />
        </section>
      ) : (
        <HeadlineCard
          rows={rows} coverageRead={!!coverage.data} coverage={coverage.data} repo={repoState}
          onAct={doStep} canAct={platformAdmin} busy={op?.state === "running"}
        />
      )}

      {opError && <Note tone="bad" headline="The action did not complete.">{opError}</Note>}
      {op && <OperationProgress op={op} now={now} onDismiss={() => setOp(null)} />}
      {advice && (
        <div ref={adviceRef} className="dp-wide">
          <Note tone={advice.tone} headline={advice.headline} doc={advice.doc}>{advice.remedy}</Note>
        </div>
      )}

      {coverage.data && <SetupCard rows={rows} cfg={cfg} onStep={doStep} canAct={platformAdmin} />}

      <Section
        id="status" title="What is protected" topic="backup.recoverable"
        actions={
          <button type="button" className="btn sm" onClick={refreshAll}>
            <Icon name="refresh" size={14} /> Refresh
          </button>
        }
      >
        {coverage.data ? (
          <StatusTable rows={rows} onStep={doStep} canAct={platformAdmin} />
        ) : coverage.error ? null : <Loading what="what is protected" />}
      </Section>

      <Section id="settings" title="Settings">
        <div className="dp-lines">
          <SettingLine
            label="Daily appliance backup" canEdit={platformAdmin} onEdit={() => setEditing("appliance")}
            value={
              bundle.error ? <span className="dp-bad-text">{bundle.error}</span>
              : !cfg ? <span className="dp-fine">Reading…</span>
              : (
                <>
                  <StatusPill s={applianceSchedule} />
                  {appRow?.offByChoice && <span className="dp-fine"> {offByChoiceSentence(appRow.offByChoice)}</span>}
                </>
              )
            }
          />
          <SettingLine
            label="Off-host destination" topic="backup.off-host" canEdit={platformAdmin} onEdit={() => setEditing("appliance")}
            value={
              bundle.error ? <span className="dp-bad-text">{bundle.error}</span>
              : !cfg ? <span className="dp-fine">Reading…</span>
              : cfg.remote_url ? <span className="mono">{cfg.remote_url}</span>
              : <span className="dp-fine">Not set — every copy stays on this host.</span>
            }
          />
          <SettingLine
            label="Search copies" topic="backup.kept-for" canEdit={platformAdmin} onEdit={() => setEditing("search")}
            value={
              policy.error ? <span className="dp-bad-text">{policy.error}</span>
              : !policy.data ? <span className="dp-fine">Reading…</span>
              : (
                <>
                  <span>{searchSchedule}</span>
                  <Value m={nextRun} render={(v) => <span className="dp-fine"> · next {fmtUntil(v, now) ?? v}</span>} />
                  <span className="dp-fine"> · {policyRetentionWords(policy.data.retention_max_count, policy.data.retention_max_age_days)}</span>
                  {searchRow?.offByChoice && <span className="dp-fine"> · {offByChoiceSentence(searchRow.offByChoice)}</span>}
                </>
              )
            }
          />
        </div>
      </Section>

      <details className="dp-details dp-wide" data-section="restore">
        <summary>Restore… · {list.data?.total ?? snapshots.length} search copies</summary>
        <div className="dp-rowhead">
          <input
            className="dp-input dp-filter" placeholder="Filter copies" aria-label="Filter copies"
            value={filter} onChange={(e) => setFilter(e.target.value)}
          />
          {platformAdmin && (
            <button type="button" className="btn sm" onClick={() => start(() => api.createSnapshot())}>Take a copy now</button>
          )}
        </div>
        {list.error ? (
          <PanelError text={list.error} onRetry={reloadList} />
        ) : list.loading && !list.data ? (
          <Loading what="the copies" />
        ) : snapshots.length === 0 ? (
          <Note tone="muted" headline="No search copy exists yet." doc={BACKUP_DOC}>Take a copy, then run a test restore.</Note>
        ) : (
          <DataTable
            rows={snapshots} columns={columns} rowKey={(r) => r.name} filter={filter} height={360}
            rowActions={rowActions} ariaLabel="Copies"
            empty={<span className="dp-fine">No copy matches that filter.</span>}
          />
        )}
      </details>

      <details className="dp-details dp-wide" data-section="activity">
        <summary>Activity · {activity.length}</summary>
        {ops.error ? (
          <PanelError text={ops.error} onRetry={reloadOps} />
        ) : ops.loading && !ops.data ? (
          <Loading what="the activity" />
        ) : activity.length === 0 ? (
          <p className="dp-fine">Nothing has run yet.</p>
        ) : (
          <>
            <ul className="dp-feed">
              {activityRows.map((a) => (
                <li key={a.op.id}>
                  <Pill tone={a.tone}>{a.word}</Pill>
                  <span className="dp-feed-a">{operationLabel(a.op.kind)}</span>
                  {a.count > 1 && <span className="dp-fine">{a.count} attempts</span>}
                  <span className="dp-fine">{actorLabel(a.op.actor)} · {fmtAgoWords(a.op.started_at, now) ?? a.op.started_at}</span>
                  {isRestoreTest(a.op.kind) && verifyEvidence(a.op) && <span className="dp-fine">{verifyEvidence(a.op)}</span>}
                  {a.op.target?.snapshot && <span className="dp-fine mono" title={a.op.error || undefined}>{a.op.target.snapshot}</span>}
                </li>
              ))}
            </ul>
            {activity.length > ACTIVITY_CAP && (
              <button type="button" className="dp-more" onClick={() => setShowAllActivity((v) => !v)}>
                {showAllActivity ? "Show fewer entries" : `Show all ${activity.length} entries`}
              </button>
            )}
          </>
        )}
      </details>

      {/* ── modals ── */}
      {editing === "appliance" && (
        <Modal title="Appliance backup" onClose={() => setEditing(null)} wide>
          <BundlePolicyForm panel={bundle} onReload={reloadBundle} canEdit={platformAdmin} onSaved={refreshAll} />
        </Modal>
      )}
      {editing === "search" && (
        <Modal title="Search copies" onClose={() => setEditing(null)} wide>
          <SnapshotPolicyForm panel={policy} onReload={reloadPolicy} canEdit={platformAdmin} onSaved={refreshAll} />
        </Modal>
      )}
      {helpText && (
        <Modal title={helpText.title} onClose={() => setHelp(null)}>
          <div className="dp-form">
            {helpText.body.map((p) => <p key={p} className="dp-help-p">{p}</p>)}
            <a className="dp-doclink" href={BACKUP_DOC} target="_blank" rel="noopener noreferrer">
              Backup and restore guide <Icon name="external" size={14} />
            </a>
            <div className="dp-actions">
              <button type="button" className="btn" onClick={() => setHelp(null)}>Close</button>
            </div>
          </div>
        </Modal>
      )}
      {restore && (
        <Modal
          title={`Restore from ${restore.snap.name}`}
          subtitle="Nothing is written until the last step is confirmed."
          onClose={() => setRestore(null)}
          wide
        >
          <RestoreWizard
            draft={restore}
            setDraft={setRestore}
            onCancel={() => setRestore(null)}
            onFinish={async () => {
              const req: SnapshotRestoreRequest = restore.inPlace
                ? { snapshot: restore.snap.name, indices: restore.indices, mode: "in_place", confirm: restore.confirm }
                : { snapshot: restore.snap.name, indices: restore.indices, mode: "renamed", rename_prefix: restore.prefix };
              setRestore(null);
              await start(() => api.restoreSnapshot(req));
            }}
          />
        </Modal>
      )}
      {toDelete && (
        <Modal title={`Delete ${toDelete.name}`} onClose={() => setToDelete(null)}>
          <DeleteConfirm
            snap={toDelete}
            onCancel={() => setToDelete(null)}
            onConfirm={async (typed) => {
              const name = toDelete.name;
              setToDelete(null);
              await start(() => api.deleteSnapshot(name, typed));
            }}
          />
        </Modal>
      )}
    </div>
  );
}

/** A measured value, or the reason it is absent — never a fabricated zero. */
function Value<T>({ m, render }: { m: ReturnType<typeof measured<T>>; render: (v: T) => ReactNode }) {
  if (!m.measured) return <span className="dp-unmeasured">{notMeasuredText(m.reason)}</span>;
  return <>{render(m.value)}</>;
}

// ── search copy schedule and retention (modal) ──────────────────────────────

function SnapshotPolicyForm({ panel, onReload, canEdit, onSaved }: {
  panel: Panel<SnapshotPolicy>; onReload: () => void; canEdit: boolean; onSaved: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: Tone; text: string } | null>(null);
  // Turning the schedule OFF records who and why, so a stopped schedule reads
  // "Off by choice" — never as an accident. The reason is asked BEFORE the write.
  const [disableReason, setDisableReason] = useState<string | null>(null);
  const snap = panel.data;

  const save = async (upd: Parameters<typeof api.setSnapshotPolicy>[0]) => {
    setBusy(true); setMsg(null);
    try {
      await api.setSnapshotPolicy(upd);
      setMsg({ tone: "good", text: "Saved." });
      onReload();
      onSaved();
    } catch (e: unknown) {
      setMsg({ tone: "bad", text: operatorError(e, "The change could not be saved.") });
    } finally { setBusy(false); }
  };

  if (panel.error) return <PanelError text={panel.error} onRetry={onReload} />;
  if (!snap) return <Loading what="the schedule" />;

  return (
    <div className="dp-policy">
      <label className="dp-check">
        <input
          type="checkbox" checked={snap.enabled} disabled={busy || !canEdit}
          onChange={(e) => {
            if (e.target.checked) { setDisableReason(null); save({ enabled: true }); return; }
            setDisableReason("");
          }}
        />
        Take a search copy on this schedule
      </label>

      {disableReason !== null && (
        <div className="dp-honest dp-warn" role="note">
          <strong>Turning this off stops new search copies.</strong>
          <span>Say why — the page shows it, so whoever finds it off knows it was deliberate.</span>
          <label className="dp-field">
            <span>Reason</span>
            <input
              className="dp-input" aria-label="Reason for turning the schedule off" maxLength={200}
              value={disableReason} onChange={(e) => setDisableReason(e.target.value)}
            />
          </label>
          <div className="dp-actions">
            <button type="button" className="btn" onClick={() => setDisableReason(null)}>Keep it on</button>
            <button
              type="button" className="btn danger" disabled={busy || !disableReason.trim()}
              onClick={async () => { const reason = disableReason.trim(); setDisableReason(null); await save({ enabled: false, reason }); }}
            >
              Turn it off
            </button>
          </div>
        </div>
      )}

      {!snap.enabled && (
        <Note tone="muted" headline="The schedule is off.">
          {snap.disabled_reason
            ? `Turned off by ${snap.disabled_by || "an administrator"}${snap.disabled_at ? ` on ${snap.disabled_at.slice(0, 10)}` : ""}: “${snap.disabled_reason}”`
            : "No reason was recorded, so this may not have been deliberate."}
        </Note>
      )}
      {snap.managed_by && snap.managed_by !== "gui" && (
        <Note tone="warn" headline="This switch is not the only one.">
          Something else also sets this schedule, so a change made here can be overwritten.
        </Note>
      )}

      <div className="dp-grid3">
        <label className="dp-field">
          <span>Time of day (cron, UTC)</span>
          <input
            className="dp-input mono" defaultValue={snap.schedule_cron} disabled={busy || !canEdit}
            aria-label="Copy window, cron in UTC"
            onBlur={(e) => { if (e.target.value !== snap.schedule_cron) save({ schedule_cron: e.target.value }); }}
          />
        </label>
        <label className="dp-field">
          <span>Keep newest</span>
          <input
            className="dp-input" type="number" min={1} max={365} defaultValue={snap.retention_max_count}
            disabled={busy || !canEdit} aria-label="Retention, keep newest count"
            onBlur={(e) => { const n = parseInt(e.target.value, 10); if (n && n !== snap.retention_max_count) save({ retention_max_count: n }); }}
          />
        </label>
        <label className="dp-field">
          <span>Maximum age (days)</span>
          <input
            className="dp-input" type="number" min={0} max={3650} placeholder="no age limit"
            defaultValue={snap.retention_max_age_days || ""} disabled={busy || !canEdit}
            aria-label="Retention, maximum age in days"
            onBlur={(e) => {
              const n = e.target.value === "" ? 0 : parseInt(e.target.value, 10);
              if (!Number.isNaN(n) && n !== snap.retention_max_age_days) save({ retention_max_age_days: n });
            }}
          />
        </label>
      </div>

      <ul className="dp-kv">
        <li>
          <span>Last run</span>
          {snap.last_run ? (
            <>
              <Pill tone={snap.last_run.status === "SUCCESS" ? "good" : "bad"}>{snapshotStateLabel(snap.last_run.status)}</Pill>
              <span className="mono">
                {snap.last_run.time ?? "end time not reported"}
                {snap.last_run.duration_seconds ? ` · ${fmtDuration(snap.last_run.duration_seconds)}` : ""}
              </span>
            </>
          ) : (
            <span className="dp-fine">Not run yet</span>
          )}
        </li>
      </ul>

      {msg && <p className={`dp-msg dp-${msg.tone}`} role="status">{msg.text}</p>}
      {!canEdit && <p className="dp-fine">Changing this needs a platform administrator.</p>}
    </div>
  );
}

// ── appliance backup: destination, daily schedule, retention (modal) ────────

function BundlePolicyForm({ panel, onReload, canEdit, onSaved }: {
  panel: Panel<{ config: BackupConfig }>; onReload: () => void; canEdit: boolean; onSaved: () => void;
}) {
  const [cfg, setCfg] = useState<BackupConfig | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: Tone; text: string } | null>(null);

  useEffect(() => { if (panel.data) setCfg(panel.data.config); }, [panel.data]);

  if (panel.error) return <PanelError text={panel.error} onRetry={onReload} />;
  if (!cfg) return <Loading what="the appliance backup settings" />;

  const stored = panel.data?.config;
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      // The reason travels only with an OFF schedule; who and when are stamped
      // by the server from the session, never sent from here.
      const body: BackupConfig = {
        ...cfg,
        schedule_disabled_reason: cfg.schedule_enabled ? "" : (cfg.schedule_disabled_reason ?? "").trim(),
      };
      const r = await api.setBackupConfig(body);
      setCfg(r.config);
      onReload();
      onSaved();
      setMsg({ tone: "good", text: "Saved. The host picks it up within a few minutes." });
    } catch (e: unknown) {
      setMsg({ tone: "bad", text: operatorError(e, "The change could not be saved.") });
    } finally { setBusy(false); }
  };

  return (
    <div className="dp-policy">
      <ol className="dp-steps dp-steps-form">
        <li>
          <span className="dp-step-n" aria-hidden="true">1</span>
          <label className="dp-field dp-grow">
            <span>Off-host destination</span>
            <input
              className="dp-input" aria-label="Off-host destination" disabled={!canEdit}
              placeholder="rsync://host/correlix/ · s3://bucket/ · /mnt/nas/correlix/"
              value={cfg.remote_url} onChange={(e) => setCfg({ ...cfg, remote_url: e.target.value })}
            />
          </label>
        </li>
        <li>
          <span className="dp-step-n" aria-hidden="true">2</span>
          <div className="dp-field dp-grow">
            <label className="dp-check">
              <input
                type="checkbox" checked={cfg.schedule_enabled} disabled={!canEdit}
                onChange={(e) => setCfg({ ...cfg, schedule_enabled: e.target.checked })}
              />
              Back up the appliance every day
            </label>
            {!cfg.remote_url.trim() && cfg.schedule_enabled && (
              <span className="dp-bad-text">Set a destination first: a backup kept only on this host fills the disk it protects.</span>
            )}
          </div>
        </li>
      </ol>

      {!cfg.schedule_enabled && (
        <label className="dp-field">
          <span>Why is it off? (shown on the page as “off by choice”)</span>
          <input
            className="dp-input" aria-label="Reason the daily backup is off" disabled={!canEdit} maxLength={200}
            placeholder="e.g. development lab — scheduled backups not required"
            value={cfg.schedule_disabled_reason ?? ""}
            onChange={(e) => setCfg({ ...cfg, schedule_disabled_reason: e.target.value })}
          />
        </label>
      )}

      <details className="dp-details">
        <summary>More settings</summary>
        <div className="dp-grid3">
          <label className="dp-field">
            <span>Time of day (cron, host time)</span>
            <input
              className="dp-input mono" aria-label="Off-host schedule, cron" disabled={!canEdit}
              placeholder="30 2 * * *  (02:30 daily)"
              value={cfg.schedule_cron ?? ""} onChange={(e) => setCfg({ ...cfg, schedule_cron: e.target.value })}
            />
          </label>
          <label className="dp-field">
            <span>Copies kept<AskIris topic="backup.copies-kept" label="Copies kept" /></span>
            <input
              className="dp-input" type="number" min={0} max={365} step={1} inputMode="numeric"
              aria-label="Off-host copies kept" disabled={!canEdit} placeholder="unset"
              value={cfg.retain_count ?? ""}
              onChange={(e) => {
                const r = parseRetention(e.target.value);
                if (r.ok) setCfg({ ...cfg, retain_count: r.value });
              }}
            />
          </label>
          <label className="dp-field">
            <span>Transfer command</span>
            <input
              className="dp-input mono" aria-label="Push command" disabled={!canEdit}
              placeholder="rsync -a (default) · rclone copy"
              value={cfg.push_command ?? ""} onChange={(e) => setCfg({ ...cfg, push_command: e.target.value })}
            />
          </label>
        </div>
        <p className="dp-fine">{retentionHint(cfg.retain_count, stored?.retain_count)}</p>
      </details>

      {msg && <p className={`dp-msg dp-${msg.tone}`} role="status">{msg.text}</p>}
      {canEdit && (
        <div className="dp-actions">
          <button type="button" className="btn accent" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save"}</button>
        </div>
      )}
    </div>
  );
}
