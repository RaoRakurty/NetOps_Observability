// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useShell } from "../context/shell";
import { IRIS_LAUNCHER_ID, IRIS_PANEL_ID } from "../iris/panel/irisPanelState";
import { markNoticeSeen, useIrisNotice } from "../iris/notice";
import { askIrisAbout } from "./AskIris";
import { useAIEntitlements } from "../lib/aiEntitlements";
import Icon from "./Icon";

// IrisLauncher — the `✦ Iris` control in the upper right of the global header
// (design of record docs/design/IRIS_PANEL_DESIGN_2026-10-05.md §1). It is the
// primary way in; the rail item, the sidebar, the command palette, the
// investigation page and every `(i)` open the SAME panel (components/IrisPanel.tsx)
// through the shell's open state, so this button and they never disagree.
//
// The glyph is the Iris sparkle, never the standalone eye: the BLOGO5 wordmark
// on the left of this header stays the shell's only brand mark. Quiet by
// default — no badge, no animation. A press scales it very slightly (design
// §10); while Iris is working on a question the panel marks it data-thinking
// and the sparkle breathes slowly (§1) — never when idle, never under
// prefers-reduced-motion (styles.css, "✦ Iris").
//
// "Iris noticed something" (tracker 386, design §11): while Iris is closed and
// the incident or device on screen has an open problem in the correlation
// engine (iris/notice.ts — real signals only, no detection of its own), a small
// amber dot sits on the sparkle and the control's name and tooltip say what was
// noticed. One click opens Iris on that subject and asks about it (the Peek
// card stays unbuilt, owner decision: one click to an answer). Nothing pops
// up and nothing opens by itself.
export default function IrisLauncher() {
  const { copilotOpen, setCopilotOpen } = useShell();
  // No dot (and no read) for a caller who cannot ask Iris: the click would
  // lead nowhere. Until the entitlements answer, nothing shows.
  const ent = useAIEntitlements();
  const notice = useIrisNotice(copilotOpen || !ent.has("ai.chat"));
  const onClick = () => {
    if (notice && !copilotOpen) {
      markNoticeSeen(notice);
      askIrisAbout(notice.question); // opens the panel; the subject on screen is bound
      return;
    }
    setCopilotOpen(!copilotOpen);
  };
  return (
    <button
      type="button"
      id={IRIS_LAUNCHER_ID}
      className={`iris-launch${copilotOpen ? " on" : ""}`}
      aria-expanded={copilotOpen}
      aria-controls={IRIS_PANEL_ID}
      aria-label={notice ? notice.label : undefined}
      title={copilotOpen ? "Close Iris (Esc)" : notice ? notice.label : "Open Iris"}
      data-noticed={notice ? "" : undefined}
      onClick={onClick}
    >
      <span className="iris-launch-mark">
        <Icon name="copilot" size={15} />
        {notice && <span className="iris-notice-dot" data-testid="iris-notice-dot" aria-hidden="true" />}
      </span>
      <span className="iris-launch-label">Iris</span>
    </button>
  );
}
