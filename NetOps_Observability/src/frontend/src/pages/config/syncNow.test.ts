// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// syncNow.test.ts — "Sync now" is followed to the check's verdict (the
// backupNow pattern): the operator learns in sync / drifted / no baseline, or
// the reason it could not compare.

import { describe, it, expect, vi } from "vitest";
import type { ConfigStatus } from "../../services/api";
import { SYNC_BUSY_MESSAGE, SYNC_OFF_MESSAGE, SYNC_PENDING_MESSAGE, runSyncNow, syncDoneMessage } from "./syncNow";

const noSleep = () => Promise.resolve();
const st = (o: Partial<ConfigStatus>): ConfigStatus => ({ device_id: "d1", state: "unknown", ...o }) as ConfigStatus;

describe("runSyncNow", () => {
  it("polls until the check is no longer running and reports the verdict", async () => {
    const status = vi.fn()
      .mockResolvedValueOnce(st({ checking: true }))
      .mockRejectedValueOnce(new Error("network blip"))
      .mockResolvedValueOnce(st({ checking: false, state: "drifted", drift_since: "2026-12-02T10:00:00Z" }));
    const out = await runSyncNow("d1", { start: vi.fn().mockResolvedValue({}), status, sleep: noSleep });
    expect(out).toMatchObject({ kind: "done", status: { state: "drifted" } });
    expect(status).toHaveBeenCalledTimes(3);
    if (out.kind === "done") expect(syncDoneMessage(out.status)).toBe("Drifted from the golden baseline.");
  });

  it("reports the reason when the check could not compare", async () => {
    const out = await runSyncNow("d1", {
      start: vi.fn().mockResolvedValue({}),
      status: vi.fn().mockResolvedValue(st({ checking: false, state: "unknown", last_error: "The device rejected the backup login." })),
      sleep: noSleep,
    });
    expect(out).toEqual({ kind: "failed", message: "The device rejected the backup login.", loginMissing: false });
  });

  it("a backup that is still capturing does not keep the check waiting", async () => {
    const out = await runSyncNow("d1", {
      start: vi.fn().mockResolvedValue({}),
      status: vi.fn().mockResolvedValue(st({ capturing: true, checking: false, state: "in_sync" })),
      sleep: noSleep,
    });
    expect(out.kind).toBe("done");
  });

  it("says no baseline plainly — nothing was compared, nothing stored", () => {
    expect(syncDoneMessage(st({ state: "no_baseline" }))).toMatch(/No golden baseline/);
    expect(syncDoneMessage(st({ state: "in_sync" }))).toMatch(/In sync/);
    expect(syncDoneMessage(st({ state: "changed" }))).toMatch(/without a verdict/);
  });

  it("maps the refused starts to their sentences", async () => {
    const run = (e: Error) => runSyncNow("d1", { start: vi.fn().mockRejectedValue(e), status: vi.fn(), sleep: noSleep });
    expect(await run(new Error("429 Too Many Requests: {}"))).toMatchObject({ kind: "failed", message: SYNC_BUSY_MESSAGE });
    expect(await run(new Error("404 Not Found: x"))).toMatchObject({ kind: "failed", message: SYNC_OFF_MESSAGE });
    const off = await run(new Error('409 Conflict: {"error":"Configuration sync is turned off. A platform administrator can turn it on under Platform → Features."}'));
    expect(off.kind === "failed" && off.message).toMatch(/turned off/);
    const login = await run(new Error('409 Conflict: {"code":"backup_login_missing","error":"No SSH login is set for configuration backup."}'));
    expect(login).toMatchObject({ kind: "failed", loginMissing: true });
  });

  it("stops waiting at the bound and says the check is still running", async () => {
    const status = vi.fn().mockResolvedValue(st({ checking: true }));
    const out = await runSyncNow("d1", { start: vi.fn().mockResolvedValue({}), status, sleep: noSleep, maxPolls: 3 });
    expect(out).toEqual({ kind: "pending", message: SYNC_PENDING_MESSAGE });
    expect(status).toHaveBeenCalledTimes(3);
  });
});
