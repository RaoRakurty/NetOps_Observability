// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// backupNow.ts — "Back up now", start to finish.
//
// The backend accepts a capture with 202 and runs it in the background. The
// buttons used to stop there: they cleared themselves and, if anything, said
// "queued", so a capture that then FAILED (no login, wrong password, device
// unreachable) failed where nobody could see it (owner report 2026-11-30:
// "Backup now doesn't work"). This helper follows the capture to its end by
// polling the device's status until `capturing` is false, and returns what
// happened: a new backup, or the reason it failed.
//
// Every dependency is injected so the polling is unit-testable with no timers
// and no network. Bounded (§9): at most maxPolls status reads.

import type { ConfigStatus } from "../../services/api";
import { operatorError } from "../../lib/errors";
import { actionErrorMessage, classifyError, isLoginMissing } from "./configModel";

export type BackupOutcome =
  | { kind: "done"; status: ConfigStatus }
  | { kind: "failed"; message: string; loginMissing: boolean }
  | { kind: "pending"; message: string };

export type BackupDeps = {
  start: (deviceId: string) => Promise<unknown>;
  status: (deviceId: string) => Promise<ConfigStatus>;
  sleep?: (ms: number) => Promise<void>;
  intervalMs?: number;
  /** Status reads before giving up waiting (default 40 × 2 s, past the 70 s capture budget). */
  maxPolls?: number;
};

export const BACKUP_PENDING_MESSAGE =
  "The backup is still running. Its result will show here once it finishes.";

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** The operator-facing sentence for a refused start. */
export function startErrorMessage(e: unknown): string {
  const kind = classifyError(e);
  if (kind !== "other") return actionErrorMessage(e);
  return operatorError(e, "The backup could not be started.");
}

export async function runBackupNow(deviceId: string, deps: BackupDeps): Promise<BackupOutcome> {
  const sleep = deps.sleep ?? defaultSleep;
  const interval = deps.intervalMs ?? 2000;
  const maxPolls = Math.max(1, Math.min(deps.maxPolls ?? 40, 200));
  try {
    await deps.start(deviceId);
  } catch (e) {
    return { kind: "failed", message: startErrorMessage(e), loginMissing: isLoginMissing(e) };
  }
  for (let i = 0; i < maxPolls; i++) {
    await sleep(interval);
    let st: ConfigStatus;
    try {
      st = await deps.status(deviceId);
    } catch {
      continue; // a missed read is retried on the next tick, within the bound
    }
    if (st.capturing) continue;
    const err = String(st.last_error ?? "").trim();
    if (err) return { kind: "failed", message: err, loginMissing: false };
    return { kind: "done", status: st };
  }
  return { kind: "pending", message: BACKUP_PENDING_MESSAGE };
}
