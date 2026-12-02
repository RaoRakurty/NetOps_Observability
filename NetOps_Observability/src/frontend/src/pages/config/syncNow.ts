// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// syncNow.ts — "Sync now", start to finish (the backupNow.ts pattern).
//
// A sync check compares the device's running configuration with its golden
// baseline, read-only — nothing is stored (owner 2026-12-02). The backend
// accepts it with 202 and runs it in the background; this helper follows it to
// its end by polling the device's status until `checking` is false, and returns
// the verdict, or the reason the check could not start or could not compare.
//
// Every dependency is injected so the polling is unit-testable with no timers
// and no network. Bounded (§9): at most maxPolls status reads.

import type { ConfigStatus } from "../../services/api";
import { operatorError } from "../../lib/errors";
import { classifyError, isLoginMissing, NO_PERMISSION_MESSAGE, syncOf } from "./configModel";

export type SyncOutcome =
  | { kind: "done"; status: ConfigStatus }
  | { kind: "failed"; message: string; loginMissing: boolean }
  | { kind: "pending"; message: string };

export type SyncDeps = {
  start: (deviceId: string) => Promise<unknown>;
  status: (deviceId: string) => Promise<ConfigStatus>;
  sleep?: (ms: number) => Promise<void>;
  intervalMs?: number;
  /** Status reads before giving up waiting (default 40 × 2 s, past the check budget). */
  maxPolls?: number;
};

export const SYNC_PENDING_MESSAGE = "The check is still running. Its result will show here once it finishes.";
export const SYNC_BUSY_MESSAGE = "A check or backup is already running for this device.";
export const SYNC_OFF_MESSAGE = "Configuration sync is not available on this deployment.";

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** The operator-facing sentence for a refused start. */
export function syncStartErrorMessage(e: unknown): string {
  switch (classifyError(e)) {
    case "off": return SYNC_OFF_MESSAGE;
    case "forbidden": return NO_PERMISSION_MESSAGE;
    case "busy": return SYNC_BUSY_MESSAGE;
    default: return operatorError(e, "The check could not be started.");
  }
}

export async function runSyncNow(deviceId: string, deps: SyncDeps): Promise<SyncOutcome> {
  const sleep = deps.sleep ?? defaultSleep;
  const interval = deps.intervalMs ?? 2000;
  const maxPolls = Math.max(1, Math.min(deps.maxPolls ?? 40, 200));
  try {
    await deps.start(deviceId);
  } catch (e) {
    return { kind: "failed", message: syncStartErrorMessage(e), loginMissing: isLoginMissing(e) };
  }
  for (let i = 0; i < maxPolls; i++) {
    await sleep(interval);
    let st: ConfigStatus;
    try {
      st = await deps.status(deviceId);
    } catch {
      continue; // a missed read is retried on the next tick, within the bound
    }
    if (st.checking) continue;
    const reason = String(st.last_error ?? "").trim();
    if (syncOf(st.state) === "unknown" && reason) return { kind: "failed", message: reason, loginMissing: false };
    return { kind: "done", status: st };
  }
  return { kind: "pending", message: SYNC_PENDING_MESSAGE };
}

/** The one-line result of a finished check, for the notice under the button. */
export function syncDoneMessage(st: ConfigStatus): string {
  switch (syncOf(st.state)) {
    case "in_sync": return "In sync with the golden baseline.";
    case "drifted": return "Drifted from the golden baseline.";
    case "no_baseline": return "No golden baseline is set, so nothing was compared.";
    default: return "The check finished without a verdict.";
  }
}
