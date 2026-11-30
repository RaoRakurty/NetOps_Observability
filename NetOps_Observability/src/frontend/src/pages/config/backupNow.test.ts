// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// backupNow.test.ts — "Back up now" is followed to the capture's end: the
// operator learns the result (owner report 2026-11-30: the 202 used to be the
// last thing anyone saw).

import { describe, it, expect, vi } from "vitest";
import type { ConfigStatus } from "../../services/api";
import { BACKUP_PENDING_MESSAGE, runBackupNow } from "./backupNow";

const noSleep = () => Promise.resolve();
const st = (o: Partial<ConfigStatus>): ConfigStatus => ({ device_id: "d1", state: "unknown", ...o }) as ConfigStatus;

describe("runBackupNow", () => {
  it("polls until the capture is no longer running and reports the new version", async () => {
    const status = vi.fn()
      .mockResolvedValueOnce(st({ capturing: true }))
      .mockRejectedValueOnce(new Error("network blip")) // a missed read is retried
      .mockResolvedValueOnce(st({ capturing: false, state: "changed", last_capture_at: "2026-11-30T12:00:00Z", last_sha: "abc" }));
    const out = await runBackupNow("d1", { start: vi.fn().mockResolvedValue({}), status, sleep: noSleep });
    expect(out).toMatchObject({ kind: "done", status: { last_sha: "abc" } });
    expect(status).toHaveBeenCalledTimes(3);
  });

  it("reports the reason when the accepted capture failed", async () => {
    const out = await runBackupNow("d1", {
      start: vi.fn().mockResolvedValue({}),
      status: vi.fn().mockResolvedValue(st({ capturing: false, last_error: "The device rejected the backup login." })),
      sleep: noSleep,
    });
    expect(out).toEqual({ kind: "failed", message: "The device rejected the backup login.", loginMissing: false });
  });

  it("turns a 409 backup_login_missing into the plain sentence and flags it", async () => {
    const start = vi.fn().mockRejectedValue(new Error(
      '409 Conflict: {"code":"backup_login_missing","error":"No SSH login is set for configuration backup. Set one."}'));
    const status = vi.fn();
    const out = await runBackupNow("d1", { start, status, sleep: noSleep });
    expect(out.kind).toBe("failed");
    if (out.kind !== "failed") return;
    expect(out.loginMissing).toBe(true);
    expect(out.message).toContain("No SSH login is set for configuration backup");
    expect(status).not.toHaveBeenCalled();
  });

  it("maps 429 and 403 to their fixed sentences", async () => {
    const busy = await runBackupNow("d1", { start: vi.fn().mockRejectedValue(new Error("429 Too Many Requests: {}")), status: vi.fn(), sleep: noSleep });
    expect(busy).toMatchObject({ kind: "failed", message: "A backup is already running for this device.", loginMissing: false });
    const denied = await runBackupNow("d1", { start: vi.fn().mockRejectedValue(new Error("403 Forbidden: x")), status: vi.fn(), sleep: noSleep });
    expect(denied.kind === "failed" && denied.message).toMatch(/permission/);
  });

  it("stops waiting at the bound and says the backup is still running", async () => {
    const status = vi.fn().mockResolvedValue(st({ capturing: true }));
    const out = await runBackupNow("d1", { start: vi.fn().mockResolvedValue({}), status, sleep: noSleep, maxPolls: 3 });
    expect(out).toEqual({ kind: "pending", message: BACKUP_PENDING_MESSAGE });
    expect(status).toHaveBeenCalledTimes(3);
  });
});
