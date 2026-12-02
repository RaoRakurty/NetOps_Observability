// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// configModel.test.ts — the honesty rules of the configuration-backup surfaces,
// pinned as unit tests so no component can quietly re-invent them:
//  · an unrecognised or missing state collapses to "unknown", never to a pass
//  · "never captured" and "capture failed" are their own states
//  · the unified diff is turned into TAGGED LINE DATA — never markup
//  · a 404/501 is the feature-off product state, a 403/429 are their own

import { describe, it, expect } from "vitest";
import {
  BACKUP_BUSY_MESSAGE,
  DRIFT_LABEL,
  FEATURE_OFF_MESSAGE,
  NO_PERMISSION_MESSAGE,
  actionErrorMessage,
  classifyError,
  diffLines,
  driftOf,
  driftTone,
  fmtBytes,
  fmtChurn,
  shortSha,
  SYNC_FILTERS,
  SYNC_HELP,
  SYNC_KIND,
  ageShort,
  checkedLine,
  syncBadge,
  syncOf,
  isLoginMissing,
  isAutoBaseline,
} from "./configModel";

import type { ConfigStatus } from "../../services/api";

const status = (o: Partial<ConfigStatus>): ConfigStatus =>
  ({ device_id: "leaf1", state: "unknown", ...o }) as ConfigStatus;

describe("driftOf — untrusted wire values collapse to unknown", () => {
  it("passes the four contracted verdicts through", () => {
    expect(driftOf("in_sync")).toBe("in_sync");
    expect(driftOf("changed")).toBe("changed");
    expect(driftOf("drifted")).toBe("drifted");
    expect(driftOf("unknown")).toBe("unknown");
  });

  it("collapses anything else — including a hostile or absent value — to unknown", () => {
    expect(driftOf("compliant")).toBe("unknown");
    expect(driftOf("<script>")).toBe("unknown");
    expect(driftOf(undefined)).toBe("unknown");
    expect(driftOf(null)).toBe("unknown");
    expect(driftOf(7)).toBe("unknown");
  });

  it("never colors an unknown verdict green", () => {
    expect(driftTone("unknown")).toBe("");
    expect(driftTone("in_sync")).toBe("good");
    expect(driftTone("changed")).toBe("warn");
    expect(driftTone("drifted")).toBe("bad");
  });
});

describe("syncBadge — the SYNC verdict compares with golden only (owner 2026-12-02)", () => {
  it("passes the four sync verdicts through with their own chip kind", () => {
    expect(syncBadge(status({ state: "in_sync" }))).toMatchObject({ state: "in_sync", label: "In sync", kind: "in-sync" });
    expect(syncBadge(status({ state: "drifted" }))).toMatchObject({ state: "drifted", label: "Drifted", kind: "bad" });
    expect(syncBadge(status({ state: "no_baseline" }))).toMatchObject({ state: "no_baseline", label: "No baseline", kind: "neutral" });
    expect(syncBadge(status({ state: "unknown" }))).toMatchObject({ state: "unknown", label: "Unknown", kind: "unknown" });
  });

  it("never reads `changed` (a timeline word) or a hostile value as a sync verdict", () => {
    for (const v of ["changed", "totally-fine", "<script>", undefined, null, 7]) {
      expect(syncOf(v)).toBe("unknown");
    }
    expect(syncBadge(null).label).toBe("Unknown");
    expect(SYNC_KIND.unknown).not.toBe("in-sync");
  });

  it("carries the REASON when the verdict is unknown (owner report 2026-11-30)", () => {
    const b = syncBadge(status({ state: "unknown", last_error: "No SSH login is set for configuration backup." }));
    expect(b.help).toContain("No SSH login");
    expect(syncBadge(status({ state: "unknown", last_error: "  " })).help).toBe(SYNC_HELP.unknown);
  });

  it("says when and how the verdict was made", () => {
    const now = Date.parse("2026-12-02T12:00:00Z");
    expect(checkedLine(null, now)).toBe("Not checked yet");
    expect(checkedLine(status({ last_checked_at: "2026-12-02T11:57:00Z", last_verified_at: "2026-12-02T11:00:00Z" }), now))
      .toBe("Checked 3m ago · verified 1h ago");
    expect(checkedLine(status({ last_checked_at: "2026-12-02T11:59:30Z", check_method: "backup" }), now))
      .toBe("Checked 30s ago by a backup");
    expect(ageShort("not a date", now)).toBe("");
    expect(ageShort("2026-11-29T12:00:00Z", now)).toBe("3d");
  });

  it("recognises only the 409 backup_login_missing refusal as the no-login case", () => {
    expect(isLoginMissing(new Error('409 Conflict: {"code":"backup_login_missing","error":"x"}'))).toBe(true);
    expect(isLoginMissing(new Error('409 Conflict: {"error":"no command"}'))).toBe(false);
    expect(isLoginMissing(new Error('500 Internal: backup_login_missing'))).toBe(false);
  });

  it("offers All plus the four sync verdicts as filter chips — never `changed`", () => {
    expect(SYNC_FILTERS.map((f) => f.value)).toEqual(["", "in_sync", "drifted", "no_baseline", "unknown"]);
  });
});

describe("diffLines — tagged data, never markup", () => {
  it("tags +/- / hunk / meta / context lines", () => {
    const unified = [
      "--- golden",
      "+++ current",
      "@@ -1,3 +1,3 @@",
      " hostname leaf1",
      "-ntp server 10.0.0.1",
      "+ntp server 10.0.0.2",
    ].join("\n");
    expect(diffLines(unified).map((l) => l.kind)).toEqual(["meta", "meta", "hunk", "ctx", "del", "add"]);
  });

  it("returns raw text so the renderer can escape it — it never produces HTML", () => {
    const lines = diffLines("+<script>alert(1)</script>");
    expect(lines).toEqual([{ kind: "add", text: "+<script>alert(1)</script>" }]);
  });

  it("normalises CRLF and drops the trailing empty line", () => {
    expect(diffLines("+a\r\n-b\r\n").map((l) => l.text)).toEqual(["+a", "-b"]);
  });

  it("treats an empty or absent diff as no lines", () => {
    expect(diffLines("")).toEqual([]);
    expect(diffLines(null)).toEqual([]);
    expect(diffLines(undefined)).toEqual([]);
  });
});

describe("formatting", () => {
  it("shortens a sha but never lengthens a short one", () => {
    expect(shortSha("0123456789abcdef0123")).toBe("0123456789ab");
    expect(shortSha("abc")).toBe("abc");
    expect(shortSha(null)).toBe("");
  });

  it("formats sizes and refuses to invent one", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(2048)).toBe("2.0 KB");
    expect(fmtBytes(undefined)).toBe("—");
  });

  it("shows churn only when the backend reported it", () => {
    expect(fmtChurn(3, 1)).toContain("+3");
    expect(fmtChurn(3, 1)).toContain("1");
    expect(fmtChurn(undefined, undefined)).toBe("—");
    expect(fmtChurn(4, undefined)).toContain("+4");
  });
});

describe("classifyError — which failures are product states", () => {
  it("treats 404 and 501 as 'the feature is off'", () => {
    expect(classifyError(new Error("404 Not Found: "))).toBe("off");
    expect(classifyError(new Error("501 Not Implemented: disabled"))).toBe("off");
    expect(actionErrorMessage(new Error("404 Not Found: "))).toContain(FEATURE_OFF_MESSAGE);
  });

  it("treats 403 as a permission answer and 429 as an overlapping backup", () => {
    expect(classifyError(new Error("403 Forbidden: "))).toBe("forbidden");
    expect(actionErrorMessage(new Error("403 Forbidden: "))).toBe(NO_PERMISSION_MESSAGE);
    expect(classifyError(new Error('429 Too Many Requests: {"error":"in progress"}'))).toBe("busy");
    expect(actionErrorMessage(new Error("429 Too Many Requests: "))).toBe(BACKUP_BUSY_MESSAGE);
  });

  it("passes anything else through as itself", () => {
    expect(classifyError(new Error("500 Internal Server Error: boom"))).toBe("other");
    expect(actionErrorMessage(new Error("500 Internal Server Error: boom"))).toContain("boom");
  });
});

describe("isAutoBaseline", () => {
  it("is true only for a golden version whose mark was set automatically", () => {
    expect(isAutoBaseline({ golden: true, golden_auto: true })).toBe(true);
    expect(isAutoBaseline({ golden: true, golden_auto: false })).toBe(false);
    expect(isAutoBaseline({ golden: true })).toBe(false);
    // A stray flag on a non-golden row is not a baseline.
    expect(isAutoBaseline({ golden: false, golden_auto: true })).toBe(false);
    // Untrusted payload: truthy is not true.
    expect(isAutoBaseline({ golden: "true", golden_auto: 1 })).toBe(false);
    expect(isAutoBaseline(null)).toBe(false);
    expect(isAutoBaseline(undefined)).toBe(false);
  });
});
