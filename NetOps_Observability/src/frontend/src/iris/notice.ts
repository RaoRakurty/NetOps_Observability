// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

import { useEffect, useState } from "react";
import { api, type CorrObject } from "../services/api";
import { httpFailure } from "../lib/errors";
import { hasAIEntitlement } from "../lib/aiEntitlements";
import { affectedDeviceKeys, isActionableCorr, parseAffected } from "../pages/commandCenter.model";
import { friendlyProblemId } from "../components/rca/labels";
import { useCurrentIrisView, validView, type IrisView } from "./viewContext";

// notice.ts — "Iris noticed something" (tracker 386; design of record
// docs/design/IRIS_PANEL_DESIGN_2026-10-05.md §11): a small dot on the closed
// `✦ Iris` control when the incident or device on screen has an OPEN problem.
//
// ONLY REAL SIGNALS. Nothing here detects anything: the signal is the
// correlation engine's own open RCA objects, read through the existing
// tenant-scoped list (GET /api/correlations?state=open — the read the Overview,
// Action Queue and Protocols pages already make; the server scopes it to the
// caller's workspace). The incident in view is noticed when it is still open;
// the device in view when an open problem names it (its id, or the name the
// page registered).
//
// CHEAP. One read when a device or incident page comes into view, then at most
// one a minute — only while that page is in view, Iris is closed and the tab is
// visible, and only for a caller who may ask Iris (ai.chat). A refusal (no
// permission to read RCA objects) stops it until the
// subject changes; any other failure shows no dot (absence is never a claim).

/** What Iris noticed about the subject on screen. */
export interface IrisNotice {
  /** Stable key of the signal: the subject and the open problems behind it. */
  key: string;
  /** The accessible name and tooltip: what was noticed, in words. */
  label: string;
  /** The question the click asks Iris about it (bound to the same subject). */
  question: string;
}

/** The poll period (≤ 1/min, tracker 386). */
export const NOTICE_POLL_MS = 60_000;
/** How many open problems one read looks at (the newest first). */
export const NOTICE_READ_LIMIT = 200;
/** The window the read covers (the same 30 days the Overview reads). */
export const NOTICE_WINDOW_S = 2_592_000;

/** The open problems that concern v, from the engine's open RCA objects. */
export function openProblemsFor(v: IrisView | null, corrs: readonly CorrObject[]): CorrObject[] {
  const ok = validView(v);
  if (!ok) return [];
  const live = corrs.filter((c) => c && c.state === "open" && isActionableCorr(c));
  if (ok.kind === "incident") return live.filter((c) => c.correlation_id === ok.id);
  const names = new Set([ok.id, (ok.label || "").trim()].filter(Boolean).map((s) => s.toLowerCase()));
  return live.filter((c) => affectedDeviceKeys(parseAffected(c.affected)).some((k) => names.has(k.toLowerCase())));
}

/** The notice for v, or null when nothing open concerns it. */
export function noticeFor(v: IrisView | null, corrs: readonly CorrObject[]): IrisNotice | null {
  const ok = validView(v);
  const open = openProblemsFor(ok, corrs);
  if (!ok || open.length === 0) return null;
  const key = `${ok.kind}:${ok.id}:${open.map((c) => c.correlation_id).sort().join(",")}`;
  if (ok.kind === "incident") {
    const handle = friendlyProblemId(ok.id);
    return {
      key,
      label: `Iris noticed: incident ${handle} is still open. Open Iris to ask about it.`,
      question: "Explain this incident: what is the cause, and why is it still open?",
    };
  }
  const name = (ok.label || "").trim() || ok.id;
  const n = open.length;
  return {
    key,
    label: `Iris noticed ${n === 1 ? "an open problem" : `${n} open problems`} on ${name}. Open Iris to ask about ${n === 1 ? "it" : "them"}.`,
    question: "Is this device healthy right now, and is anything wrong with it?",
  };
}

// Signals the operator already asked about (or dismissed by opening Iris on
// them): the dot stays away until the signal itself changes (a new problem, a
// different subject). In memory: a reload shows a still-open problem again.
const seen = new Set<string>();

/** Mark a notice as seen (the operator opened Iris on it). */
export function markNoticeSeen(n: IrisNotice | null): void {
  if (n) seen.add(n.key);
}

// Whether this caller may ask Iris at all (ai.chat): no dot, and no RCA read,
// for one who cannot — the click would lead nowhere. Asked once per page load,
// and only when a subject first comes into view (the header itself makes no
// request); a failed answer counts as "cannot".
let chatAllowed: Promise<boolean> | null = null;
function mayAskIris(): Promise<boolean> {
  chatAllowed ??= Promise.resolve()
    .then(() => api.features())
    .then((f) => hasAIEntitlement(f, "ai.chat"))
    .catch(() => false);
  return chatAllowed;
}

/** Test seam: forget what was seen and the entitlement answer. */
export function resetNoticesForTest(): void {
  seen.clear();
  chatAllowed = null;
}

/**
 * The notice for the subject on screen while Iris is closed (null = no dot).
 * `irisOpen` stops the reads: the cue is for the closed control only. A caller
 * without the ai.chat entitlement gets no dot and no RCA read.
 */
export function useIrisNotice(irisOpen: boolean): IrisNotice | null {
  const view = useCurrentIrisView();
  const kind = view?.kind;
  const id = view?.id;
  const label = view?.label;
  const [state, setState] = useState<{ subject: string; notice: IrisNotice | null }>({ subject: "", notice: null });
  const subject = kind && id ? `${kind}:${id}:${label ?? ""}` : "";

  useEffect(() => {
    if (!subject || irisOpen) return undefined;
    const v = validView({ kind, id, label: label ?? "" } as IrisView);
    if (!v) return undefined;
    let alive = true;
    let refused = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const visible = () => typeof document === "undefined" || document.visibilityState !== "hidden";
    const schedule = () => {
      if (alive && !refused) timer = setTimeout(tick, NOTICE_POLL_MS);
    };
    const tick = async () => {
      if (!alive) return;
      if (!visible()) { schedule(); return; } // a hidden tab reads nothing
      if (!(await mayAskIris())) {
        refused = true; // this caller cannot ask Iris: no dot, no reads
        return;
      }
      if (!alive) return;
      try {
        const r = await api.correlations(NOTICE_READ_LIMIT, NOTICE_WINDOW_S, "open");
        if (!alive) return;
        const rows = Array.isArray(r?.data) ? r.data : [];
        setState({ subject, notice: noticeFor(v, rows) });
      } catch (e) {
        if (!alive) return;
        const st = httpFailure(e)?.status;
        if (st === 401 || st === 403) refused = true; // not this caller's to read: stop
        setState({ subject, notice: null });
      }
      schedule();
    };
    void tick();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
  }, [subject, irisOpen, kind, id, label]);

  if (irisOpen || !subject || state.subject !== subject || !state.notice) return null;
  return seen.has(state.notice.key) ? null : state.notice;
}
