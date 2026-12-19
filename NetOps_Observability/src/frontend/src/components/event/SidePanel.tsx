// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// SidePanel — the right-hand detail panel the Logs redesign introduced, made
// generic so Active Alerts, Incidents and Problems open their rows the same way
// (owner, 2026-11-22 and 2026-12-14). A modal dialog: focus moves into it, Tab stays inside it, Esc
// closes it and focus returns to what opened it. Under 900px it is full screen
// (the .evd-* styles).
//
// The children bring their own header and close button (DetailHeader).

import { useEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import "./event.css";

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

export default function SidePanel({
  onClose,
  children,
  labelledBy,
  testId = "side-panel",
  overlayTestId = "side-panel-overlay",
}: {
  onClose: () => void;
  children: ReactNode;
  /** The id of the heading inside `children` that names the dialog. */
  labelledBy: string;
  testId?: string;
  overlayTestId?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  // Remember what had focus, move focus in, and give it back on close.
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    // The dialog itself takes focus, not its first button: the Enter that opened
    // the panel from a row would otherwise land on that button and close it again.
    ref.current?.focus();
    return () => {
      if (opener && document.contains(opener)) opener.focus();
    };
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const panel = ref.current;
      if (!panel) return;
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        closeRef.current();
        return;
      }
      if (e.key !== "Tab") return;
      const items = [...panel.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (items.length === 0) {
        e.preventDefault();
        panel.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (e.shiftKey && (active === first || !panel.contains(active))) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && (active === last || !panel.contains(active))) {
        e.preventDefault();
        first.focus();
      }
    };
    // Capture: the panel answers Esc before the shell's own Esc handlers do.
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, []);

  return createPortal(
    <div className="evd-overlay" data-testid={overlayTestId}>
      <div className="evd-scrim" onClick={() => closeRef.current()} aria-hidden="true" />
      <div
        ref={ref}
        className="evd-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        tabIndex={-1}
        data-testid={testId}
      >
        {children}
      </div>
    </div>,
    document.body,
  );
}
