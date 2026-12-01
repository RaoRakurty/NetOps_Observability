// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Small building blocks shared by the RCA Tickets sections. Visual language
// (docs/design/visual-language.md): sections are separated by a divider and
// whitespace, not boxes; a collapsible section has its chevron on the LEFT;
// secondary values sit right-aligned and quiet; ≥ 14 px everywhere.

import { useEffect, useId, useState, type ReactNode } from "react";
import Icon from "../../../components/Icon";
import "./rcaTickets.css";

/** A flat, divider-separated section with a left chevron. `focus` opens it
 *  (a deep link landed here). The body stays mounted only while open. */
export function Section({ id, icon, title, meta, open: openProp, defaultOpen = true, focus, children, testId, keepMounted, order }: {
  id: string;
  icon?: string;
  title: string;
  /** Right-aligned, quiet: a state or a count. */
  meta?: ReactNode;
  /** Controlled open state (optional). */
  open?: boolean;
  defaultOpen?: boolean;
  /** Bump to open the section (a deep link landed here). */
  focus?: number;
  children: ReactNode;
  testId?: string;
  /** Keep the body mounted while folded (it reports state to the page). */
  keepMounted?: boolean;
  /** Visual order in the page's flex column (moves without remounting). */
  order?: number;
}) {
  const [own, setOwn] = useState(defaultOpen);
  const open = openProp ?? own;
  const bodyId = useId();
  useEffect(() => { if (focus) setOwn(true); }, [focus]);
  return (
    <section className={`rct-sec${open ? " open" : ""}`} data-section={id} data-testid={testId ?? `rct-sec-${id}`} style={order !== undefined ? { order } : undefined}>
      <h2 className="rct-sec-h">
        <button type="button" className="rct-sec-toggle" aria-expanded={open} aria-controls={bodyId} onClick={() => setOwn(!open)}>
          <Icon name={open ? "chevron-down" : "chevron-right"} size={16} className="rct-sec-chev" />
          {icon && <Icon name={icon} size={16} className="rct-sec-icon" />}
          <span className="rct-sec-title">{title}</span>
        </button>
        {meta !== undefined && <span className="rct-sec-meta">{meta}</span>}
      </h2>
      {(open || keepMounted) && <div className="rct-sec-body" id={bodyId} hidden={!open}>{children}</div>}
    </section>
  );
}

/** A labelled form row: label on the left, control on the right, an optional
 *  one-line hint under the control. */
export function Field({ label, hint, htmlFor, children }: { label: string; hint?: ReactNode; htmlFor?: string; children: ReactNode }) {
  return (
    <div className="rct-field">
      <label className="rct-field-label" htmlFor={htmlFor}>{label}</label>
      <div className="rct-field-ctl">
        {children}
        {hint && <p className="rct-field-hint">{hint}</p>}
      </div>
    </div>
  );
}

/** A switch row: a native checkbox (keyboard + screen readers for free),
 *  dressed as a switch, with a short label and an optional example line. */
export function Toggle({ label, hint, checked, onChange, disabled, testId }: {
  label: string; hint?: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; testId?: string;
}) {
  return (
    <label className={`rct-toggle${disabled ? " disabled" : ""}`}>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} data-testid={testId} />
      <span className="rct-switch" aria-hidden />
      <span className="rct-toggle-text">
        <span>{label}</span>
        {hint && <span className="rct-toggle-hint">{hint}</span>}
      </span>
    </label>
  );
}

/** A quiet inline note — the one sentence a screen needs, never a paragraph. */
export function Note({ children, tone, role }: { children: ReactNode; tone?: "bad" | "warn"; role?: "alert" | "status" }) {
  return <p className={`rct-note${tone ? ` ${tone}` : ""}`} role={role}>{children}</p>;
}
