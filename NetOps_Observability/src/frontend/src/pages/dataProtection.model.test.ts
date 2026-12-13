// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// dataProtection.model.test.ts — the RULES behind the Data Protection page.
//
// Since the 2026-12-09 rebuild (owner: "lots of drill failed and red text …
// make sure all the items make sense") the server sends closed state codes and
// this model owns ONE word and ONE colour per code. What is pinned here:
//
//   1. RED MEANS FAILED, AND ONLY THAT. A restore test that could not run, or
//      had nothing fair to compare with, is amber — never "Failed".
//   2. THE HEADLINE IS THE WORST TRUE STATEMENT, and a deliberate decision
//      (off by choice) reads neutrally, with who and why.
//   3. THE LOSS WINDOW NAMES A STORE THAT WAS NEVER COPIED instead of skipping it.
//   4. RETRIES ARE ONE ENTRY. Three scheduled attempts that could not run read
//      as one line, not three alarms.
//   5. Absence stays absence: "not measured" is never a zero or a tick.

import { describe, it, expect } from "vitest";
import type {
  BackupConfig, BackupCoverageView, BackupOperation, EngineCoverage, SnapshotRepositoryView, SnapshotView,
} from "../services/api";
import {
  DEFAULT_RESTORE_PREFIX,
  NOT_MEASURED_FALLBACK,
  SCOPE_PLATFORM,
  SCOPE_UNTAGGED,
  actorLabel,
  ageSeconds,
  ageVsTarget,
  componentLabel,
  componentStatus,
  compressionRatio,
  confirmMatches,
  copyStatus,
  engineLabel,
  fmtAgeWords,
  fmtAgo,
  fmtBytes,
  fmtDuration,
  fmtHours,
  fmtRatio,
  fmtUntil,
  groupActivity,
  headline,
  headlineLabel,
  headlineTone,
  headroom,
  keptForText,
  lossWindow,
  lossWindowText,
  measured,
  measuredTotalLabel,
  notMeasuredText,
  operationLabel,
  parseRetention,
  prefixUsable,
  protectionRows,
  repositoryAdvice,
  repositoryState,
  repositoryStateFrom,
  restorePreview,
  restoreTestOutcome,
  restoreTestStatus,
  retentionHint,
  retentionSentence,
  scheduleStateWord,
  scheduleWords,
  scopeLabel,
  setupSteps,
  snapshotStateLabel,
  snapshotVerifyState,
  storeLabel,
  unmeasuredBytesText,
  verifyEvidence,
  verifyStatus,
  whereStatus,
} from "./dataProtection.model";

const NOW = Date.parse("2026-12-09T12:00:00Z");
const HOURS_AGO = (h: number) => new Date(NOW - h * 3600_000).toISOString();

function engine(over: Partial<EngineCoverage> = {}): EngineCoverage {
  return {
    id: "opensearch", name: "Search snapshots",
    covered: "yes", covered_reason: "the daily policy has produced a successful copy",
    schedule: { enabled: true, cron: "30 1 * * *", governed_by_gui: true, detail: "" },
    last_attempt: { at: HOURS_AGO(10), result: "success" },
    last_success_at: HOURS_AGO(10),
    last_verified: { at: HOURS_AGO(8), result: "pass" },
    size_bytes: null, size_detail: "",
    retention: { max_count: 14, max_age_days: null, detail: "" },
    target: { kind: "local", immutable: false, immutable_detail: "", encrypted: false, encrypted_detail: "" },
    rpo_hours: 10, rpo_detail: "", rpo_target_hours: 24, rpo_objective_hours: 24,
    copy_state: "ok", verify_state: "pass", verify_at: HOURS_AGO(8),
    schedule_state: "on", where: "this_host",
    ...over,
  };
}

/** A healthy, fully set-up installation. Each test bends one fact. */
function healthy(): EngineCoverage[] {
  return [
    engine({
      id: "system_bundle", where: "off_host_verified",
      components: [
        { id: "postgres", state: "ok" }, { id: "clickhouse", state: "ok" },
        { id: "victoriametrics", state: "ok" }, { id: "secrets_tls", state: "ok" },
      ],
    }),
    engine({ id: "postgres" }), engine({ id: "clickhouse" }), engine({ id: "victoriametrics" }),
    engine({ id: "secrets_tls", rpo_hours: 0, rpo_target_hours: null, rpo_objective_hours: 0 }),
    engine({ id: "opensearch" }),
    engine({ id: "device_configs", verify_state: "not_applicable", devices: 5, devices_failing: 0 }),
  ];
}

function cov(engines: EngineCoverage[]): BackupCoverageView {
  return { generated_at: new Date(NOW).toISOString(), engines, external: [] };
}

function bend(engines: EngineCoverage[], id: string, over: Partial<EngineCoverage>): EngineCoverage[] {
  return engines.map((e) => (e.id === id ? { ...e, ...over } : e));
}

const CFG: BackupConfig = { remote_url: "rsync://nas/correlix/", schedule_enabled: true };

function rows(engines: EngineCoverage[], cfg: BackupConfig | null = CFG, repo: ReturnType<typeof repositoryState> = "ok") {
  return protectionRows(cov(engines), cfg, repo, NOW);
}

function op(over: Partial<BackupOperation> = {}): BackupOperation {
  return {
    id: "op-0000000000000001", kind: "snapshot_verify", state: "failed", actor: "system:snapshot-probe",
    started_at: HOURS_AGO(1), ended_at: HOURS_AGO(1), target: { snapshot: "netops-daily-1" },
    ...over,
  };
}

function snapshot(over: Partial<SnapshotView> = {}): SnapshotView {
  return {
    name: "netops-daily-20261209", state: "SUCCESS",
    indices: ["netops-syslog-2026.12.08"], index_count: 1,
    started_at: HOURS_AGO(10), ended_at: HOURS_AGO(10), duration_seconds: 180,
    shards: { total: 6, successful: 6, failed: 0 }, failures: [], failures_trimmed: 0,
    size_bytes: null, size_detail: "", restorable_verified: null, restorable_detail: "",
    ...over,
  };
}

function repo(over: Partial<SnapshotRepositoryView> = {}): SnapshotRepositoryView {
  return { name: "netops-fs", registered: true, verified: true, verified_detail: "", ...over };
}

// ── 1. red means failed ─────────────────────────────────────────────────────

describe("restore test outcome → word: could_not_run is NEVER 'Failed'", () => {
  it("maps every verify state to its one fixed word and colour", () => {
    expect(verifyStatus("pass", HOURS_AGO(72), NOW)).toEqual({ word: "Passed 3 days ago", tone: "good" });
    expect(verifyStatus("fail", HOURS_AGO(1), NOW)).toEqual({ word: "Failed", tone: "bad" });
    expect(verifyStatus("could_not_run", HOURS_AGO(1), NOW)).toEqual({ word: "Couldn't run", tone: "warn" });
    expect(verifyStatus("not_comparable", HOURS_AGO(1), NOW)).toEqual({ word: "Not comparable", tone: "warn" });
    expect(verifyStatus("never", null, NOW)).toEqual({ word: "Never run", tone: "muted" });
    expect(verifyStatus(undefined, null, NOW)).toEqual({ word: "Never run", tone: "muted" });
    expect(verifyStatus("not_applicable", null, NOW).tone).toBe("muted");
  });

  it("reads an operation's outcome from the server first", () => {
    for (const [outcome, word, tone] of [
      ["pass", "Passed 1 hour ago", "good"],
      ["mismatch", "Failed", "bad"],
      ["could_not_run", "Couldn't run", "warn"],
      ["not_comparable", "Not comparable", "warn"],
    ] as const) {
      const o = op({
        state: outcome === "pass" || outcome === "not_comparable" ? "succeeded" : "failed",
        verify: { snapshot: "s", index: "i", temp_index: "t", source_docs: 1, restored_docs: 1, match: outcome === "pass", outcome, temp_deleted: true, duration_seconds: 1 },
      });
      expect(restoreTestStatus(o, NOW)).toEqual({ word, tone });
    }
  });

  it("a failed operation with no result could not run — it did not fail a restore", () => {
    const o = op({ state: "failed", error: "opensearch 502 Bad Gateway on /_snapshot/netops-fs/_all" });
    expect(restoreTestOutcome(o)).toBe("could_not_run");
    expect(restoreTestStatus(o, NOW).word).not.toMatch(/fail/i);
  });

  it("an older server's result (no outcome) still never says failed for an unrun probe", () => {
    const base = { snapshot: "s", index: "i", temp_index: "t", temp_deleted: true, duration_seconds: 1 };
    expect(restoreTestOutcome(op({ verify: { ...base, source_docs: -1, restored_docs: -1, match: false }, error: "restore failed: 500" }))).toBe("could_not_run");
    expect(restoreTestOutcome(op({ verify: { ...base, source_docs: -1, restored_docs: 40, match: false } }))).toBe("not_comparable");
    expect(restoreTestOutcome(op({ verify: { ...base, source_docs: 42, restored_docs: 41, match: false }, error: "restorability probe did NOT match: …" }))).toBe("mismatch");
    expect(restoreTestOutcome(op({ state: "running" }))).toBe("running");
  });

  it("evidence is counts for a pass or a mismatch, plain words otherwise", () => {
    const v = { snapshot: "s", index: "i", temp_index: "t", temp_deleted: true, duration_seconds: 1 };
    expect(verifyEvidence(op({ state: "succeeded", verify: { ...v, source_docs: 42, restored_docs: 42, match: true, outcome: "pass" } }))).toBe("42 of 42 records matched");
    expect(verifyEvidence(op({ verify: { ...v, source_docs: 42, restored_docs: 41, match: false, outcome: "mismatch" } }))).toMatch(/do not match/);
    expect(verifyEvidence(op({ state: "succeeded", verify: { ...v, source_docs: -1, restored_docs: 7, match: false, outcome: "not_comparable" } }))).toMatch(/could be compared fairly/);
    expect(verifyEvidence(op())).toBeNull();
  });

  it("a restore point's test state uses its outcome, and could_not_run is not a failure", () => {
    expect(snapshotVerifyState(snapshot({ restorable_outcome: "could_not_run" }))).toBe("could_not_run");
    expect(snapshotVerifyState(snapshot({ restorable_outcome: "mismatch", restorable_verified: false }))).toBe("fail");
    expect(snapshotVerifyState(snapshot({ restorable_outcome: "never" }))).toBe("never");
    expect(snapshotVerifyState(snapshot({ restorable_verified: true }))).toBe("pass");
    expect(snapshotVerifyState(snapshot())).toBe("never");
  });
});

describe("copy, age, where and chips — fixed words per state", () => {
  it("copy_state words", () => {
    expect(copyStatus(engine(), NOW)).toEqual({ word: "10 hours ago", tone: "good" });
    expect(copyStatus(engine({ copy_state: "stale", last_success_at: HOURS_AGO(72) }), NOW)).toEqual({ word: "Stale · 3 days ago", tone: "warn" });
    expect(copyStatus(engine({ copy_state: "partial" }), NOW).tone).toBe("warn");
    expect(copyStatus(engine({ copy_state: "failed" }), NOW)).toEqual({ word: "Failed", tone: "bad" });
    expect(copyStatus(engine({ copy_state: "never", last_success_at: undefined }), NOW)).toEqual({ word: "Never run", tone: "muted" });
    expect(copyStatus(engine({ copy_state: "not_applicable" }), NOW)).toEqual({ word: "Turned off", tone: "muted" });
  });

  it("age is judged against the row's own target", () => {
    expect(ageVsTarget(engine(), NOW)).toEqual({ word: "10 hours · within 24 h", tone: "good" });
    expect(ageVsTarget(engine({ last_success_at: HOURS_AGO(50) }), NOW)).toEqual({ word: "2 days · over 24 h", tone: "warn" });
    expect(ageVsTarget(engine({ last_success_at: undefined }), NOW)).toEqual({ word: "No copy · target 24 h", tone: "muted" });
    expect(ageVsTarget(engine({ rpo_target_hours: 6, last_success_at: HOURS_AGO(7) }), NOW).word).toBe("7 hours · over 6 h");
  });

  it("where: only a verified off-host copy is green", () => {
    expect(whereStatus("off_host_verified").tone).toBe("good");
    for (const w of ["this_host", "second_disk", "off_host_pending", "off_host"] as const) {
      expect(whereStatus(w).tone).toBe("warn");
    }
    expect(whereStatus("none")).toEqual({ word: "Nowhere yet", tone: "muted" });
  });

  it("chips name the data, and schema-only ClickHouse reads Partial", () => {
    expect(["postgres", "clickhouse", "victoriametrics", "secrets_tls"].map(componentLabel))
      .toEqual(["Settings", "Flows", "Metrics", "Secrets"]);
    expect(componentStatus("partial")).toEqual({ word: "Partial", tone: "warn" });
    expect(componentStatus("failed").tone).toBe("bad");
    expect(componentStatus("never").tone).toBe("muted");
  });
});

// ── 2. the three rows and the headline ──────────────────────────────────────

describe("three rows, not seven", () => {
  it("folds the bundle's stores into chips on one appliance row", () => {
    const r = rows(healthy());
    expect(r.map((x) => x.id)).toEqual(["appliance", "search", "devices"]);
    expect(r[0].label).toBe("Appliance backup");
    expect(r[0].chips.map((c) => c.label)).toEqual(["Settings", "Flows", "Metrics", "Secrets"]);
  });

  it("device configurations carry 'n of m failing' and a logins next step", () => {
    const r = rows(bend(healthy(), "device_configs", { copy_state: "partial", devices: 7, devices_failing: 5 }));
    const d = r.find((x) => x.id === "devices")!;
    expect(d.note).toBe("5 of 7 devices failing");
    expect(d.next.kind).toBe("check_logins");
  });

  it("device configuration backup off → 'Turn on in Features', not red", () => {
    const d = rows(bend(healthy(), "device_configs", { copy_state: "not_applicable", covered: "not_applicable" })).find((x) => x.id === "devices")!;
    expect(d.copy.tone).toBe("muted");
    expect(d.next).toEqual({ kind: "features", label: "Turn on in Features" });
  });
});

describe("headline — the worst true statement wins", () => {
  it("Protected needs recent copies, a verified off-host appliance copy and passed tests", () => {
    const h = headline(rows(healthy()), true, "ok");
    expect(h.state).toBe("protected");
    expect([headlineLabel(h.state), headlineTone(h.state)]).toEqual(["Protected", "good"]);
  });

  it("Unknown when the status could not be read — never green from nothing", () => {
    expect(headline([], false, "ok").state).toBe("unknown");
  });

  it("Off by choice is neutral and says who and why", () => {
    const engines = healthy().map((e) =>
      ["system_bundle", "postgres", "clickhouse", "victoriametrics", "secrets_tls"].includes(e.id)
        ? { ...e, schedule_state: "off_by_choice" as const, schedule_off_by: "rao", schedule_off_at: "2026-09-04T10:00:00Z",
            schedule_off_reason: "development lab — scheduled off-host backups not required",
            copy_state: "never" as const, last_success_at: undefined, verify_state: "never" as const }
        : e);
    const h = headline(rows(engines, { remote_url: "", schedule_enabled: false }), true, "ok");
    expect(h.state).toBe("off_by_choice");
    expect(headlineTone(h.state)).toBe("muted");
    expect(h.reason).toMatch(/turned off by rao on 4 Sept? 2026: “development lab/);
    expect(setupSteps(rows(engines, { remote_url: "", schedule_enabled: false }), { remote_url: "", schedule_enabled: false })).toBeNull();
  });

  it("never set up → Not protected, with three numbered steps", () => {
    const engines = healthy().map((e) =>
      ["system_bundle", "postgres", "clickhouse", "victoriametrics", "secrets_tls"].includes(e.id)
        ? { ...e, schedule_state: "off" as const, schedule: { enabled: false, governed_by_gui: true, detail: "" },
            copy_state: "never" as const, last_success_at: undefined, verify_state: "never" as const, where: "none" as const }
        : e);
    const cfg: BackupConfig = { remote_url: "", schedule_enabled: false };
    const r = rows(engines, cfg);
    const h = headline(r, true, "ok");
    expect(h.state).toBe("not_protected");
    expect(h.action).toEqual({ kind: "set_destination", label: "Set the off-host destination" });
    const steps = setupSteps(r, cfg)!;
    expect(steps.map((s) => [s.n, s.title, s.done])).toEqual([
      [1, "Set the off-host destination", false],
      [2, "Turn on the daily backup", false],
      [3, "Run a test restore", false],
    ]);
    // Step 1 done → the action moves to step 2.
    const r2 = rows(engines, { remote_url: "/mnt/nas", schedule_enabled: false });
    expect(headline(r2, true, "ok").action?.kind).toBe("turn_on");
    expect(setupSteps(r2, { remote_url: "/mnt/nas", schedule_enabled: false })![0].done).toBe(true);
  });

  it("schedule on but nothing on the host runs it → At risk", () => {
    const h = headline(rows(bend(healthy(), "system_bundle", { schedule_state: "not_applied" })), true, "ok");
    expect(h.state).toBe("at_risk");
    expect(h.action?.kind).toBe("install_applier");
  });

  it("a test restore that could not run is At risk — never Not protected", () => {
    const h = headline(rows(bend(healthy(), "opensearch", { verify_state: "could_not_run" })), true, "ok");
    expect(h.state).toBe("at_risk");
    expect(h.reason).toMatch(/couldn't run/);
    expect(h.action).toEqual({ kind: "run_test", label: "Run a test restore" });
  });

  it("a real failure is Not protected", () => {
    expect(headline(rows(bend(healthy(), "opensearch", { verify_state: "fail" })), true, "ok").state).toBe("not_protected");
    expect(headline(rows(bend(healthy(), "system_bundle", { copy_state: "failed" })), true, "ok").state).toBe("not_protected");
    expect(headline(rows(healthy(), CFG, "unregistered"), true, "unregistered").state).toBe("not_protected");
  });

  it("an appliance copy kept only on this host is At risk", () => {
    const h = headline(rows(bend(healthy(), "system_bundle", { where: "this_host" })), true, "ok");
    expect(h.state).toBe("at_risk");
    expect(h.action?.kind).toBe("set_destination");
  });
});

// ── 3. the loss window ──────────────────────────────────────────────────────

describe("lossWindow — a store with no copy is named, never skipped", () => {
  it("reports the worst measured age when everything has a copy", () => {
    const lw = lossWindow(cov(healthy()));
    expect(lw).toEqual({ measured: true, value: { hours: 10, engine: "Application settings", partial: false, uncopied: [] } });
    expect(lossWindowText((lw as { value: Parameters<typeof lossWindowText>[0] }).value)).toBe("up to 10h 00m");
  });

  it("an uncopied store makes the loss 'everything in it'", () => {
    const lw = lossWindow(cov(bend(healthy(), "victoriametrics", { copy_state: "never", last_success_at: undefined, rpo_hours: null })));
    expect(lw.measured).toBe(true);
    const v = (lw as { value: Parameters<typeof lossWindowText>[0] }).value;
    expect(v.uncopied).toEqual(["Metrics history"]);
    expect(lossWindowText(v)).toBe("Everything in Metrics history — never copied");
  });

  it("many uncopied stores are counted rather than listed", () => {
    const engines = healthy().map((e) => ({ ...e, copy_state: "never" as const, last_success_at: undefined, rpo_hours: null }));
    const v = (lossWindow(cov(engines)) as { value: Parameters<typeof lossWindowText>[0] }).value;
    expect(lossWindowText(v)).toBe("Everything in 6 stores — never copied");
  });

  it("a store turned off is not counted, and an unreadable table is not measured", () => {
    const lw = lossWindow(cov(bend(healthy(), "device_configs", { copy_state: "not_applicable", last_success_at: undefined })));
    expect((lw as { value: { uncopied: string[] } }).value.uncopied).toEqual([]);
    expect(lossWindow(null).measured).toBe(false);
  });
});

// ── 4. activity ─────────────────────────────────────────────────────────────

describe("groupActivity — retries read as one entry", () => {
  it("collapses consecutive identical attempts and keeps the newest", () => {
    const ops = [
      op({ id: "op-0000000000000003", started_at: HOURS_AGO(1) }),
      op({ id: "op-0000000000000002", started_at: HOURS_AGO(1.2) }),
      op({ id: "op-0000000000000001", started_at: HOURS_AGO(1.4) }),
    ];
    const g = groupActivity(ops, NOW);
    expect(g).toHaveLength(1);
    expect(g[0]).toMatchObject({ count: 3, word: "Couldn't run", tone: "warn" });
    expect(g[0].op.id).toBe("op-0000000000000003");
  });

  it("a changed outcome starts a new entry — the change is the news", () => {
    const pass = { snapshot: "s", index: "i", temp_index: "t", source_docs: 1, restored_docs: 1, match: true, outcome: "pass" as const, temp_deleted: true, duration_seconds: 1 };
    const g = groupActivity([
      op({ id: "op-0000000000000003", state: "succeeded", verify: pass }),
      op({ id: "op-0000000000000002" }),
      op({ id: "op-0000000000000001" }),
    ], NOW);
    expect(g.map((e) => [e.word.startsWith("Passed"), e.count])).toEqual([[true, 1], [false, 2]]);
  });

  it("words: who started it, and what each kind is called", () => {
    expect(actorLabel("system:snapshot-probe")).toBe("Scheduled");
    expect(actorLabel("rao")).toBe("rao");
    expect(operationLabel("snapshot_verify")).toBe("Test restore");
    expect(operationLabel("snapshot_create")).toBe("Search copy");
  });
});

// ── 5. the surviving rules ──────────────────────────────────────────────────

describe("measured — absence never becomes a number", () => {
  it("treats null and undefined as absent, carrying the server's detail", () => {
    expect(measured(null, "the volume is not mounted")).toEqual({ measured: false, reason: "the volume is not mounted" });
    expect(measured(undefined)).toEqual({ measured: false, reason: NOT_MEASURED_FALLBACK });
  });
  it("keeps a real ZERO and a real FALSE as measured values", () => {
    expect(measured(0, "unused")).toEqual({ measured: true, value: 0 });
    expect(measured(false, "unused")).toEqual({ measured: true, value: false });
  });
  it("renders absence as a sentence that names the reason", () => {
    expect(notMeasuredText("no probe has run")).toBe("not measured — no probe has run");
  });
});

describe("formatting", () => {
  it("sizes, durations, ages and countdowns", () => {
    expect(fmtBytes(1536)).toBe("1.5 KiB");
    expect(fmtDuration(134)).toBe("2m 14s");
    expect(fmtHours(10.5)).toBe("10h 30m");
    expect(ageSeconds(HOURS_AGO(1), NOW)).toBe(3600);
    expect(fmtAgo(HOURS_AGO(1), NOW)).toBe("1h 00m ago");
    expect(fmtUntil(new Date(NOW + 9000_000).toISOString(), NOW)).toBe("in 2h 30m");
    expect(ageSeconds("not-a-time", NOW)).toBeNull();
  });
  it("ages in words an operator says out loud", () => {
    expect(fmtAgeWords(30)).toBe("just now");
    expect(fmtAgeWords(600)).toBe("10 minutes");
    expect(fmtAgeWords(3600)).toBe("1 hour");
    expect(fmtAgeWords(5 * 3600)).toBe("5 hours");
    expect(fmtAgeWords(3 * 86400)).toBe("3 days");
  });
});

describe("vocabulary — named for the data, never the engine", () => {
  it("maps every shipped id to an operator label", () => {
    const labels = ["opensearch", "system_bundle", "clickhouse", "postgres", "victoriametrics", "secrets_tls", "device_configs"]
      .map((id) => engineLabel({ id }));
    for (const l of labels) expect(l).not.toMatch(/ClickHouse|VictoriaMetrics|Postgre|OpenSearch|Lucene/i);
    expect(engineLabel({ id: "future_store", name: "Ledger archive" })).toBe("Ledger archive");
  });
  it("store and scope labels for the Stack Health footprint", () => {
    expect(storeLabel("kafka")).toBe("Events queued on the bus");
    expect(storeLabel("future_store")).toBe("future_store");
    expect(scopeLabel(SCOPE_PLATFORM)).toBe("Platform");
    expect(scopeLabel(SCOPE_UNTAGGED)).toBe("Untagged (shared)");
  });
  it("a null byte count renders the reason, never 0 B", () => {
    const d = "not measured — the event bus does not expose its log directory";
    expect(unmeasuredBytesText(d)).toBe(d);
    expect(unmeasuredBytesText("refused: 403")).toBe("not measured — refused: 403");
    expect(compressionRatio({ bytes_on_disk: 1024, uncompressed_bytes: null })).toBeNull();
    expect(fmtRatio(compressionRatio({ bytes_on_disk: 1000, uncompressed_bytes: 4900 }) as number)).toBe("4.9×");
    expect(measuredTotalLabel(["kafka"])).toBe("measured total (lower bound)");
  });
  it("snapshot states read as sentences", () => {
    expect(snapshotStateLabel("SUCCESS")).toBe("Complete");
    expect(snapshotStateLabel("IN_PROGRESS")).toBe("In progress");
    expect(snapshotStateLabel("")).toBe("State not reported");
  });
  it("schedule state words: off by choice is neutral, not running is amber", () => {
    expect(scheduleStateWord("off_by_choice", null).tone).toBe("muted");
    expect(scheduleStateWord("not_applied", null).tone).toBe("warn");
    expect(scheduleStateWord("on", "Daily at 02:30 host time")).toEqual({ word: "Daily at 02:30 host time", tone: "good" });
  });
});

describe("repository state", () => {
  it("derives the state and prefers the more actionable fact", () => {
    expect(repositoryState(repo(), false)).toBe("ok");
    expect(repositoryState(repo({ registered: false }), false)).toBe("unregistered");
    expect(repositoryState(repo({ verified: false }), false)).toBe("damaged");
    expect(repositoryState(repo(), true)).toBe("unreachable");
    expect(repositoryStateFrom(null, repo({ registered: false }), true)).toBe("unregistered");
  });
  it("advice names no file path and no environment variable", () => {
    for (const s of ["unregistered", "unreachable", "damaged"] as const) {
      const a = repositoryAdvice(s)!;
      expect(a.remedy).not.toMatch(/scripts\/|\.sh\b|[A-Z]{3,}_[A-Z]/);
    }
    expect(repositoryAdvice("ok")).toBeNull();
    expect(repositoryAdvice("unverified")).toBeNull();
  });
});

describe("restore wizard rules (unchanged)", () => {
  it("defaults beside the live data and refuses an overwrite in disguise", () => {
    expect(restorePreview("netops-syslog-2026.09.01", DEFAULT_RESTORE_PREFIX)).toBe("restored-netops-syslog-2026.09.01");
    expect(restorePreview("abc", "")).toBeNull();
    for (const bad of ["a b", "a/b", "a*b", "_x", "-x", "+x"]) expect(restorePreview("idx", bad), bad).toBeNull();
    expect(prefixUsable([], "restored-")).toBe(false);
  });
  it("type-to-confirm is exact after trimming", () => {
    expect(confirmMatches("  netops-daily-01  ", "netops-daily-01")).toBe(true);
    expect(confirmMatches("NETOPS-DAILY-01", "netops-daily-01")).toBe(false);
    expect(confirmMatches("", "")).toBe(false);
  });
});

describe("retention and schedule words (unchanged)", () => {
  it("three retention states, never two", () => {
    expect(retentionSentence(null)).toBe("Not set. The host keeps 7.");
    expect(retentionSentence(0)).toBe("Pruning off. Every copy kept.");
    expect(retentionSentence(30)).toBe("The host keeps the 30 newest copies.");
    expect(parseRetention("")).toEqual({ ok: true, value: null });
    expect(parseRetention("366")).toEqual({ ok: false });
    expect(retentionHint(null, 21)).toBe("Clearing is not a change. Saving keeps 21.");
  });
  it("cron as a sentence, or null", () => {
    expect(scheduleWords("30 1 * * *")).toBe("Daily at 01:30 UTC");
    expect(scheduleWords("*/15 * * * *")).toBeNull();
  });
  it("kept-for and headroom stay honest", () => {
    expect(keptForText({ max_count: 14, max_age_days: 30, detail: "" })).toEqual({ measured: true, value: "14 copies · 30 days" });
    expect(keptForText(null).measured).toBe(false);
    expect(headroom(repo({ disk_free_bytes: 0, disk_total_bytes: 100 }))).toEqual({ measured: true, value: { free: 0, total: 100, freePct: 0 } });
    expect(headroom(repo({ disk_free_bytes: 0, disk_total_bytes: 0 })).measured).toBe(false);
  });
});
