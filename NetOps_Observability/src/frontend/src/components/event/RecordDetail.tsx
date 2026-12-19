// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// RecordPanel — the side panel of one RECORD (an alert, an incident, a problem), in the
// look of the Logs event view (owner, 2026-12-14): the same header, tabs, cards and
// timeline, from the same parts (EventSections). A page supplies its facts and its
// actions; nothing here decides what a record means.

import { ReactNode, useId, useState } from "react";
import { DASH, type EvIconName, type Tone, type ViewRow } from "../../lib/eventModel";
import { fmtDateTime } from "../../lib/time";
import type { SeverityKey } from "../../theme/severity";
import EvIcon from "./EvIcon";
import SidePanel from "./SidePanel";
import { Card, DetailHeader, DetailTabs, toneClass, type HeaderChip } from "./EventSections";

export interface RecordTab { id: string; icon: EvIconName; content: ReactNode }

export function RecordPanel({ testId, tone, severity, title, note, chips, actions, message, tabs, onClose }: {
  /** "alert-panel", "incident-panel", "problem-panel". */
  testId: string;
  tone: SeverityKey;
  severity: string;
  title: string;
  /** One line under the title, when something changes how to read the record. */
  note?: string;
  chips: HeaderChip[];
  actions: ReactNode;
  /** A failed action, said where the actions are. */
  message?: string;
  tabs: RecordTab[];
  onClose: () => void;
}) {
  const uid = useId();
  const [tab, setTab] = useState(tabs[0].id);
  const shown = tabs.find((t) => t.id === tab) ?? tabs[0];
  return (
    <SidePanel onClose={onClose} labelledBy={`${uid}-title`} testId={testId} overlayTestId={`${testId}-overlay`}>
      <div className={`evd evd-mode-panel ${toneClass(tone)}`}>
        <DetailHeader
          tone={tone} severity={severity} title={title} note={note} chips={chips} chipsLabel="At a glance" actions={actions}
          titleId={`${uid}-title`} testId={testId}
          close={(
            <button type="button" className="evd-icon-btn evd-close" onClick={onClose} aria-label="Close" title="Close (Esc)">
              <EvIcon name="close" size={20} />
            </button>
          )}
        />
        {message && <p className="evd-action-msg evd-action-err" role="alert">{message}</p>}
        <DetailTabs tabs={tabs} tab={shown.id} onTab={setTab} uid={uid} label="Details" />
        <div className="evd-tabpanel" role="tabpanel" id={`${uid}-panel`} aria-labelledby={`${uid}-tab-${shown.id.replace(/\s/g, "")}`} tabIndex={0}>
          <div className="evd-stack">{shown.content}</div>
        </div>
      </div>
    </SidePanel>
  );
}

/** One label and value; an absent value is an honest dash. */
export function fact(key: string, label: string, value: string | number | undefined | null, extra: Partial<ViewRow> = {}): ViewRow {
  const v = value === undefined || value === null || value === "" ? DASH : String(value);
  return { key, label, value: v, ...(v === DASH ? {} : extra) };
}

export const when = (iso?: string): string => (iso ? fmtDateTime(iso) : "");

/** Names for account ids, as the server resolved them for this reader. */
export type People = Record<string, string>;

const SYSTEM_ACTOR = /^(alert-engine|system|broker)(:|$)/;

/** Who did it, in words. An id the reader may not resolve is never printed. */
export function personName(id: string | undefined, people: People | undefined): string {
  if (!id) return "";
  if (SYSTEM_ACTOR.test(id)) return "Correlix";
  if (id.startsWith("itsm:") || id.startsWith("servicenow")) return "Ticket system";
  return people?.[id] ?? "A team member";
}

export interface RecordEntry { key: string; at: string; pill: string; text: string; who?: string; tone?: Tone; detail?: string }

/** A record's history, newest first. `entries` null = still reading. */
export function HistoryCard({ title = "Timeline", entries, error, aside }: {
  title?: string; entries: RecordEntry[] | null; error?: string; aside?: ReactNode;
}) {
  return (
    <Card icon="clock" title={title} aside={aside} testId="record-timeline">
      {error ? <p className="evd-muted" role="alert">{error}</p>
        : entries === null ? <p className="evd-muted">Reading the timeline…</p>
        : entries.length === 0 ? <p className="evd-muted">Nothing recorded yet.</p>
        : (
          <ol className="evd-tl">
            {entries.map((e) => (
              <li key={e.key} className={`evd-tl-item evd-tone-${e.tone && e.tone !== "neutral" ? e.tone : "none"}`}>
                <span className="evd-tl-dot" aria-hidden="true" />
                <div className="evd-tl-body">
                  <div className="evd-tl-line">
                    <span className="evd-tl-pill">{e.pill}</span>
                    {e.text && <span className="evd-tl-text rec-text">{e.text}</span>}
                  </div>
                  <div className="evd-tl-time">{[when(e.at), e.who, e.detail].filter(Boolean).join(" · ")}</div>
                </div>
              </li>
            ))}
          </ol>
        )}
    </Card>
  );
}

export const newestFirst = (entries: RecordEntry[]): RecordEntry[] =>
  [...entries].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));

/** One input and its button, the shape every triage form on a record uses. */
export function TextAction({ label, placeholder, button, value, onChange, onSubmit, disabled, maxLength }: {
  label: string; placeholder: string; button: string; value: string; onChange: (v: string) => void;
  onSubmit: () => void; disabled: boolean; maxLength: number;
}) {
  return (
    <form className="rec-form" onSubmit={(e) => { e.preventDefault(); if (!disabled) onSubmit(); }}>
      <input className="form-input" aria-label={label} placeholder={placeholder} value={value} maxLength={maxLength} onChange={(e) => onChange(e.target.value)} />
      <button type="submit" className="evd-btn" disabled={disabled}>{button}</button>
    </form>
  );
}
