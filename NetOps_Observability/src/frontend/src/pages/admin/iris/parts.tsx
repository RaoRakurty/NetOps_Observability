// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// parts — the pieces every Administration → Iris row and dialog shares: the
// checklist row (icon · title with its Ask-Iris (i) · one-line fact · chips ·
// one action), state chips, the "How do I…" link a wizard opens with, the
// refused-load line, and the byte counter.

import type { ReactNode } from "react";
import Icon from "../../../components/Icon";
import AskIris, { askIrisAbout } from "../../../components/AskIris";
import { StatusChip } from "../../../components/kit";
import { utf8Bytes, type Chip } from "./irisAdminModel";
import "./irisAdmin.css";

export function Row({ icon, title, sub, topic, fact, chips, actions, children, testId }: {
  icon: string;
  title: string;
  /** A quiet second name beside the title ("what your team calls things"). */
  sub?: string;
  /** The authored explanation behind the (i) (ai/skills/explain/<topic>.md). */
  topic?: string;
  fact?: ReactNode;
  chips?: Chip[];
  actions?: ReactNode;
  children?: ReactNode;
  testId?: string;
}) {
  return (
    <li className="ia-row" data-testid={testId}>
      <span className="ia-row-icon" aria-hidden><Icon name={icon} size={18} /></span>
      <div className="ia-row-main">
        <h3 className="ia-row-title">
          {title}
          {sub && <span className="ia-row-sub">{sub}</span>}
          {topic && <AskIris topic={topic} label={title} />}
        </h3>
        {fact != null && <p className="ia-row-fact">{fact}</p>}
      </div>
      <div className="ia-row-chips">{(chips ?? []).map((c) => <StatusChip key={c.label} kind={c.kind} label={c.label} />)}</div>
      <div className="ia-row-actions">{actions}</div>
      {children != null && children !== false && <div className="ia-row-body">{children}</div>}
    </li>
  );
}

export function Chips({ chips }: { chips: Chip[] }) {
  return <span className="ia-chips">{chips.map((c) => <StatusChip key={c.label} kind={c.kind} label={c.label} />)}</span>;
}

/** "How do I …?" — asks Iris the question, so the answer comes from the docs it cites. */
export function HelpLink({ question }: { question: string }) {
  return (
    <button type="button" className="ia-help" onClick={() => askIrisAbout(question)}>
      <Icon name="help" size={16} />
      {question}
    </button>
  );
}

/** A refused or failed load. Never shown as "nothing here" (D7). */
export function Refused({ text, onRetry }: { text: string; onRetry?: () => void }) {
  return (
    <p className="ia-refused" role="alert">
      <span>{text}</span>
      {onRetry && <button type="button" className="btn" onClick={onRetry}>Try again</button>}
    </p>
  );
}

export function ByteCount({ text, limit }: { text: string; limit: number }) {
  const n = utf8Bytes(text);
  return (
    <span className={`ia-count${n > limit ? " over" : ""}`} aria-live="polite">
      {n} / {limit} bytes
    </span>
  );
}

/** One choice of several, as tiles (role=radio). */
export function Tiles<T extends string>({ label, value, options, onPick }: {
  label: string;
  value: T | "";
  options: { id: T; name: string; example?: string }[];
  onPick: (id: T) => void;
}) {
  return (
    <div className="ia-tiles" role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <button key={o.id} type="button" role="radio" aria-checked={value === o.id} className="ia-tile" onClick={() => onPick(o.id)}>
          <span className="ia-tile-name">{o.name}</span>
          {o.example && <span className="ia-tile-ex">{o.example}</span>}
        </button>
      ))}
    </div>
  );
}

/**
 * A row action in a table ("Edit", "Remove", "Open ›"): the kit's outlined
 * button, with an accessible name that says WHICH row ("Remove HQ firewall"),
 * so a column of identical buttons is still told apart by a screen reader.
 */
export function RowButton({ children, label, onClick, chevron, testId, disabled }: {
  children: string;
  label: string;
  onClick?: () => void;
  chevron?: boolean;
  testId?: string;
  disabled?: boolean;
}) {
  return (
    <button type="button" className="kit-obtn" aria-label={label} title={label} onClick={onClick} data-testid={testId} disabled={disabled}>
      {children}
      {chevron && <Icon name="chevron-right" size={14} />}
    </button>
  );
}
