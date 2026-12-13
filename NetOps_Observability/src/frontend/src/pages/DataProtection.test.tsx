// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DataProtection.test.tsx — Platform → Security → Data Protection.
//
// Rebuilt 2026-12-09 (owner: "Page has lots of drill failed and red text. Not
// sure how to read. It looks so raw."). What these tests hold down:
//
//   1. ONE HEADLINE, ONE BUTTON. Protected / At risk / Not protected / Off by
//      choice, each with its reason in one sentence; off by choice is neutral
//      and names who and why.
//   2. RED MEANS FAILED. A test restore that could not run is "Couldn't run"
//      (amber); the word "Failed" appears only for a real failure.
//   3. THREE ROWS, NOT SEVEN. The appliance backup carries its stores as
//      chips; schema-only flows read "Partial".
//   4. FIRST-TIME SETUP IS THREE NUMBERED STEPS.
//   5. RETRIES ARE ONE ACTIVITY ENTRY.
//   6. GONE FOR GOOD: the storage section (now on Stack Health), the
//      tenant read-only banner (the page is platform-only), the outside-jobs
//      list and every font under 14px.
//   7. The destructive paths (in-place restore, delete) stay type-to-confirm,
//      with their consequence text in full — unchanged by the rebuild.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { scanCopy } from "../copyVoice.test";
import { scanForEngineVocabulary } from "../components/rca/vocabulary.test";
import type {
  BackupConfig, BackupCoverageView, BackupOperation, EngineCoverage, OperationListView,
  SnapshotListView, SnapshotPolicy, SnapshotRepositoryView, SnapshotView,
} from "../services/api";

const mockApi = vi.hoisted(() => ({
  backupCoverage: vi.fn(),
  snapshotList: vi.fn(),
  snapshotPolicy: vi.fn(),
  setSnapshotPolicy: vi.fn(),
  backupConfig: vi.fn(),
  setBackupConfig: vi.fn(),
  backupOperations: vi.fn(),
  storageMeasured: vi.fn(),
  backupOperation: vi.fn(),
  createSnapshot: vi.fn(),
  deleteSnapshot: vi.fn(),
  restoreSnapshot: vi.fn(),
  verifySnapshot: vi.fn(),
}));
const mockUseAuth = vi.hoisted(() => vi.fn());

vi.mock("../services/api", () => ({ api: mockApi }));
vi.mock("../hooks/useAuth", () => ({ useAuth: mockUseAuth }));
vi.mock("../components/Icon", () => ({ default: () => <span /> }));

import DataProtection from "./DataProtection";

const NOW = Date.parse("2026-12-09T12:00:00Z");
const HOURS_AGO = (h: number) => new Date(NOW - h * 3600_000).toISOString();

// ── fixtures (the wire shapes from internal/dataprotect/contract.go) ─────────

function engine(over: Partial<EngineCoverage> = {}): EngineCoverage {
  return {
    id: "opensearch", name: "Search snapshots",
    covered: "yes", covered_reason: "fine",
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

const BUNDLE_IDS = ["system_bundle", "postgres", "clickhouse", "victoriametrics", "secrets_tls"];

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
    engine({ id: "secrets_tls", rpo_hours: 0 }),
    engine({ id: "opensearch" }),
    engine({ id: "device_configs", verify_state: "not_applicable", devices: 5, devices_failing: 0 }),
  ];
}

/** The appliance backup never set up: schedule off, nothing copied, by nobody's choice. */
function neverSetUp(): EngineCoverage[] {
  return healthy().map((e) => (BUNDLE_IDS.includes(e.id)
    ? { ...e, schedule_state: "off" as const, schedule: { enabled: false, governed_by_gui: true, detail: "" },
        copy_state: "never" as const, last_success_at: undefined, rpo_hours: null, verify_state: "never" as const,
        last_verified: null, where: "none" as const,
        components: e.components?.map((c) => ({ ...c, state: "never" as const })) }
    : e));
}

function offByChoice(): EngineCoverage[] {
  return neverSetUp().map((e) => (BUNDLE_IDS.includes(e.id)
    ? { ...e, schedule_state: "off_by_choice" as const, schedule_off_by: "rao",
        schedule_off_at: "2026-09-04T10:00:00Z", schedule_off_reason: "development lab" }
    : e));
}

function bend(engines: EngineCoverage[], id: string, over: Partial<EngineCoverage>): EngineCoverage[] {
  return engines.map((e) => (e.id === id ? { ...e, ...over } : e));
}

function coverage(engines = healthy()): BackupCoverageView {
  return { generated_at: new Date(NOW).toISOString(), engines, external: [] };
}

function repo(over: Partial<SnapshotRepositoryView> = {}): SnapshotRepositoryView {
  return { name: "netops-fs", registered: true, verified: true, verified_detail: "", ...over };
}

function snapshot(over: Partial<SnapshotView> = {}): SnapshotView {
  return {
    name: "netops-daily-20261209", state: "SUCCESS",
    indices: ["netops-syslog-2026.12.08", "netops-traps-2026.12.08"], index_count: 2,
    started_at: HOURS_AGO(10), ended_at: HOURS_AGO(10), duration_seconds: 180,
    shards: { total: 6, successful: 6, failed: 0 }, failures: [], failures_trimmed: 0,
    size_bytes: null, size_detail: "",
    restorable_verified: true, restorable_verified_at: HOURS_AGO(8), restorable_detail: "", restorable_outcome: "pass",
    ...over,
  };
}

function list(snaps: SnapshotView[] = [snapshot()]): SnapshotListView {
  return { repository: repo(), snapshots: snaps, total: snaps.length };
}

const POLICY: SnapshotPolicy = {
  enabled: true, schedule_cron: "30 1 * * *", retention_max_count: 14, retention_max_age_days: 0,
  last_run: { status: "SUCCESS", time: HOURS_AGO(10), duration_seconds: 180 },
  next_run: new Date(NOW + 13 * 3600_000).toISOString(),
  managed_by: "gui",
};

const CFG: BackupConfig = { remote_url: "rsync://nas/correlix/", schedule_enabled: true, schedule_cron: "30 2 * * *" };

function op(over: Partial<BackupOperation> = {}): BackupOperation {
  return {
    id: "op-00112233445566aa", kind: "snapshot_create", state: "running", actor: "root",
    started_at: HOURS_AGO(0.1), ended_at: null, target: {},
    ...over,
  };
}

function setup(over: {
  coverage?: BackupCoverageView | Error;
  list?: SnapshotListView | Error;
  ops?: OperationListView;
  cfg?: BackupConfig;
} = {}) {
  const resolve = <T,>(v: T | Error) => (v instanceof Error ? Promise.reject(v) : Promise.resolve(v));
  mockApi.backupCoverage.mockReturnValue(resolve(over.coverage ?? coverage()));
  mockApi.snapshotList.mockReturnValue(resolve(over.list ?? list()));
  mockApi.snapshotPolicy.mockResolvedValue(POLICY);
  mockApi.backupConfig.mockResolvedValue({ config: over.cfg ?? CFG, status: {} });
  mockApi.backupOperations.mockResolvedValue(over.ops ?? { capacity: 500, operations: [] });
  mockUseAuth.mockReturnValue({ user: { username: "root", platform_admin: true }, loading: false });
}

async function headlineCard(): Promise<HTMLElement> {
  // The settled card carries its verdict on data-state; the loading
  // placeholder has the same landmark name (no layout shift) and no verdict.
  await waitFor(() => expect(document.querySelector(".dp-answer-v[data-state]")).not.toBeNull());
  return screen.getByRole("region", { name: "Protection status" });
}

function expand(summary: RegExp): HTMLDetailsElement {
  const el = screen.getByText(summary, { selector: "summary" });
  const details = el.closest("details") as HTMLDetailsElement;
  details.open = true;
  fireEvent(details, new Event("toggle", { bubbles: false }));
  return details;
}

beforeEach(() => { vi.setSystemTime(new Date(NOW)); });
afterEach(() => { cleanup(); vi.clearAllMocks(); vi.useRealTimers(); });

// ── 1 · the headline ────────────────────────────────────────────────────────

describe("the headline", () => {
  it("Protected, with one sentence and one button", async () => {
    setup();
    render(<DataProtection />);
    const card = await headlineCard();
    expect(within(card).getByText("Protected").getAttribute("data-state")).toBe("protected");
    expect(within(card).getByText(/test restores pass/)).toBeTruthy();
    expect(within(card).getAllByRole("button").filter((b) => b.classList.contains("btn"))).toHaveLength(1);
    expect(within(card).getByRole("button", { name: "Run a test restore" })).toBeTruthy();
  });

  it("Off by choice is neutral and names who and why", async () => {
    setup({ coverage: coverage(offByChoice()), cfg: { remote_url: "", schedule_enabled: false } });
    render(<DataProtection />);
    const card = await headlineCard();
    expect(card.className).toContain("dp-muted");
    expect(within(card).getByText(/turned off by rao on 4 Sept? 2026: “development lab”/)).toBeTruthy();
    // A decision is not a setup task: no numbered steps.
    expect(screen.queryByRole("region", { name: "Set up backups" })).toBeNull();
  });

  it("Unknown — never green from nothing — when the status could not be read", async () => {
    setup({ coverage: new Error("502 Bad Gateway") });
    render(<DataProtection />);
    const card = await screen.findByRole("region", { name: "Protection status" });
    await within(card).findByRole("alert");
    expect(within(card).queryByText("Protected")).toBeNull();
  });

  it("names what would be lost, including a store that was never copied", async () => {
    setup({ coverage: coverage(bend(healthy(), "victoriametrics", { copy_state: "never", last_success_at: undefined, rpo_hours: null })) });
    render(<DataProtection />);
    const card = await headlineCard();
    expect(within(card).getByText("Everything in Metrics history — never copied")).toBeTruthy();
  });
});

// ── 2 · first-time setup ────────────────────────────────────────────────────

describe("first-time setup", () => {
  it("is three numbered steps, and the first one opens the destination form", async () => {
    setup({ coverage: coverage(neverSetUp()), cfg: { remote_url: "", schedule_enabled: false } });
    render(<DataProtection />);
    const card = await headlineCard();
    expect(within(card).getByText("Not protected")).toBeTruthy();
    const steps = await screen.findByRole("region", { name: "Set up backups" });
    const items = within(steps).getAllByRole("listitem").map((li) => li.textContent);
    expect(items[0]).toMatch(/^1Set the off-host destination/);
    expect(items[1]).toMatch(/^2Turn on the daily backup/);
    expect(items[2]).toMatch(/^3Run a test restore/);
    fireEvent.click(within(steps).getByRole("button", { name: "Set destination" }));
    expect(await screen.findByRole("dialog", { name: "Appliance backup" })).toBeTruthy();
  });

  it("turning the daily backup off with a reason sends the reason, never who or when", async () => {
    setup({ coverage: coverage(neverSetUp()), cfg: { remote_url: "/mnt/nas", schedule_enabled: true } });
    mockApi.setBackupConfig.mockResolvedValue({ config: { remote_url: "/mnt/nas", schedule_enabled: false }, status: {} });
    render(<DataProtection />);
    await headlineCard();
    fireEvent.click(screen.getAllByRole("button", { name: "Edit" })[0]);
    const dlg = await screen.findByRole("dialog", { name: "Appliance backup" });
    fireEvent.click(within(dlg).getByLabelText("Back up the appliance every day"));
    fireEvent.change(within(dlg).getByLabelText("Reason the daily backup is off"), { target: { value: "  development lab  " } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(mockApi.setBackupConfig).toHaveBeenCalled());
    const body = mockApi.setBackupConfig.mock.calls[0][0];
    expect(body).toMatchObject({ schedule_enabled: false, schedule_disabled_reason: "development lab" });
    expect(body.schedule_disabled_by).toBeUndefined();
  });
});

// ── 3 · the status table ────────────────────────────────────────────────────

describe("what is protected", () => {
  it("is three rows with five plain columns", async () => {
    setup();
    render(<DataProtection />);
    const table = await screen.findByRole("table", { name: "What is protected" });
    const headers = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual(["What", "Last good copy", "Age against target", "Last test restore", "Where kept", "Next step"]);
    const names = within(table).getAllByRole("rowheader").map((r) => r.querySelector(".dp-row-name")?.textContent);
    expect(names).toEqual(["Appliance backup", "Log & event search copies", "Device configurations"]);
  });

  it("shows the appliance's stores as chips, and schema-only flows as Partial", async () => {
    const engines = bend(healthy(), "system_bundle", {
      copy_state: "partial",
      components: [
        { id: "postgres", state: "ok" }, { id: "clickhouse", state: "partial" },
        { id: "victoriametrics", state: "ok" }, { id: "secrets_tls", state: "ok" },
      ],
    });
    setup({ coverage: coverage(engines) });
    render(<DataProtection />);
    const table = await screen.findByRole("table", { name: "What is protected" });
    const row = within(table).getAllByRole("row").find((r) => r.getAttribute("data-row") === "appliance")!;
    for (const chip of ["Settings", "Metrics", "Secrets"]) expect(within(row).getByText(chip)).toBeTruthy();
    expect(within(row).getByText("Flows · Partial")).toBeTruthy();
  });

  it("a test restore that could not run reads Couldn't run — the word Failed is nowhere", async () => {
    setup({ coverage: coverage(bend(healthy(), "opensearch", { verify_state: "could_not_run" })) });
    render(<DataProtection />);
    const table = await screen.findByRole("table", { name: "What is protected" });
    expect(within(table).getByText("Couldn't run")).toBeTruthy();
    expect(screen.queryByText(/failed/i)).toBeNull();
    const card = await headlineCard();
    expect(within(card).getByText("At risk")).toBeTruthy();
  });

  it("the row's next step runs a test restore against the newest copy", async () => {
    setup({ coverage: coverage(bend(healthy(), "opensearch", { verify_state: "never", last_verified: null })) });
    mockApi.verifySnapshot.mockResolvedValue(op({ kind: "snapshot_verify", state: "succeeded", ended_at: HOURS_AGO(0) }));
    render(<DataProtection />);
    const table = await screen.findByRole("table", { name: "What is protected" });
    fireEvent.click(within(table).getByRole("button", { name: "Run a test restore" }));
    await waitFor(() => expect(mockApi.verifySnapshot).toHaveBeenCalledWith());
  });

  it("schedule on but nothing on the host runs it: amber, with the host step explained", async () => {
    setup({ coverage: coverage(bend(healthy(), "system_bundle", { schedule_state: "not_applied" })) });
    render(<DataProtection />);
    const card = await headlineCard();
    expect(within(card).getByText("At risk")).toBeTruthy();
    fireEvent.click(within(card).getByRole("button", { name: "Let the host run the daily backup" }));
    const dlg = await screen.findByRole("dialog", { name: "Let the host run the daily backup" });
    expect(within(dlg).getByText(/Re-run the installer on the host/)).toBeTruthy();
  });
});

// ── 4 · activity and restore ────────────────────────────────────────────────

describe("activity", () => {
  it("groups repeated attempts into one entry, and never calls an unrun probe failed", async () => {
    const probe = (id: string, h: number): BackupOperation => op({
      id, kind: "snapshot_verify", state: "failed", actor: "system:snapshot-probe",
      started_at: HOURS_AGO(h), ended_at: HOURS_AGO(h), target: { snapshot: "netops-daily-20261209" },
      error: "opensearch 502 Bad Gateway",
    });
    setup({ ops: { capacity: 500, operations: [probe("op-0000000000000003", 1), probe("op-0000000000000002", 1.2), probe("op-0000000000000001", 1.4)] } });
    render(<DataProtection />);
    await screen.findByText(/^Activity · 1$/, { selector: "summary" });
    const d = expand(/^Activity · 1$/);
    expect(within(d).getByText("3 attempts")).toBeTruthy();
    expect(within(d).getByText("Couldn't run")).toBeTruthy();
    expect(within(d).queryByText(/fail/i)).toBeNull();
    expect(within(d).getByText(/Scheduled/)).toBeTruthy();
  });
});

async function openRestore() {
  await screen.findByText(/^Restore… · 1 search copies$/, { selector: "summary" });
  expand(/^Restore… · 1 search copies$/);
  fireEvent.click(screen.getAllByRole("button", { name: "Restore…" })[0]);
  return screen.findByRole("dialog", { name: /Restore from netops-daily-20261209/ });
}

describe("restore (unchanged destructive path)", () => {
  it("defaults to the SAFE path: restored alongside under a new name", async () => {
    setup();
    mockApi.restoreSnapshot.mockResolvedValue(op({ kind: "snapshot_restore", state: "succeeded", ended_at: HOURS_AGO(0) }));
    render(<DataProtection />);
    const dlg = await openRestore();
    fireEvent.click(within(dlg).getByRole("button", { name: "Next" }));
    expect(within(dlg).getByText(/netops-syslog-2026.12.08 → restored-netops-syslog-2026.12.08/)).toBeTruthy();
    fireEvent.click(within(dlg).getByRole("button", { name: "Next" }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Start restore" }));
    await waitFor(() => expect(mockApi.restoreSnapshot).toHaveBeenCalledWith({
      snapshot: "netops-daily-20261209", indices: [], mode: "renamed", rename_prefix: "restored-",
    }));
  });

  it("the in-place path needs the name typed exactly", async () => {
    setup();
    mockApi.restoreSnapshot.mockResolvedValue(op({ kind: "snapshot_restore", state: "running" }));
    mockApi.backupOperation.mockResolvedValue(op({ kind: "snapshot_restore", state: "running" }));
    render(<DataProtection />);
    const dlg = await openRestore();
    fireEvent.click(within(dlg).getByRole("button", { name: "Next" }));
    fireEvent.click(within(dlg).getByLabelText(/Restore in place, overwriting the live data/));
    fireEvent.click(within(dlg).getByRole("button", { name: "Next" }));
    expect(within(dlg).getByText("An in-place restore closes and overwrites the live indices.")).toBeTruthy();
    const confirm = within(dlg).getByLabelText(/Type netops-daily-20261209 to authorize the in-place restore/) as HTMLInputElement;
    fireEvent.change(confirm, { target: { value: "netops-daily-2026120" } });
    expect((within(dlg).getByRole("button", { name: "Next" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(confirm, { target: { value: "netops-daily-20261209" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Next" }));
    fireEvent.click(within(dlg).getByRole("button", { name: "Start restore" }));
    await waitFor(() => expect(mockApi.restoreSnapshot).toHaveBeenCalledWith({
      snapshot: "netops-daily-20261209", indices: [], mode: "in_place", confirm: "netops-daily-20261209",
    }));
  });

  it("deleting a copy stays disabled until the name is typed exactly", async () => {
    setup();
    mockApi.deleteSnapshot.mockResolvedValue(op({ kind: "snapshot_delete", state: "succeeded", ended_at: HOURS_AGO(0) }));
    render(<DataProtection />);
    await screen.findByText(/^Restore… · 1 search copies$/, { selector: "summary" });
    expand(/^Restore… · 1 search copies$/);
    fireEvent.click(screen.getAllByRole("button", { name: "Delete…" })[0]);
    const dlg = await screen.findByRole("dialog", { name: /Delete netops-daily-20261209/ });
    expect(within(dlg).getByText("Deleting a restore point cannot be undone.")).toBeTruthy();
    const btn = within(dlg).getByRole("button", { name: "Delete restore point" }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.change(within(dlg).getByLabelText(/Type netops-daily-20261209 to confirm deletion/), { target: { value: "netops-daily-20261209" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Delete restore point" }));
    await waitFor(() => expect(mockApi.deleteSnapshot).toHaveBeenCalledWith("netops-daily-20261209", "netops-daily-20261209"));
  });

  it("a restore point whose test could not run reads Couldn't run", async () => {
    setup({ list: list([snapshot({ restorable_outcome: "could_not_run", restorable_verified: null })]) });
    render(<DataProtection />);
    await screen.findByText(/^Restore… · 1 search copies$/, { selector: "summary" });
    const d = expand(/^Restore… · 1 search copies$/);
    expect(await within(d).findByText("Couldn't run")).toBeTruthy();
  });
});

// ── 5 · gone for good, and the copy guards ──────────────────────────────────

describe("what the rebuild removed", () => {
  it("no storage section, no tenant banner, no outside-jobs list", async () => {
    setup();
    render(<DataProtection />);
    await headlineCard();
    expect(screen.queryByRole("region", { name: "Storage" })).toBeNull();
    expect(screen.queryByText(/read-only for you/)).toBeNull();
    expect(screen.queryByText(/Outside jobs/)).toBeNull();
    expect(mockApi.storageMeasured).not.toHaveBeenCalled();
  });

  it("the page's section order is headline, status, settings, then the two disclosures", async () => {
    setup();
    render(<DataProtection />);
    await headlineCard();
    const order = [...document.querySelectorAll("[data-section]")].map((el) => el.getAttribute("data-section"));
    expect(order).toEqual(["headline", "status", "settings", "restore", "activity"]);
    for (const d of document.querySelectorAll("details[data-section]")) expect((d as HTMLDetailsElement).open).toBe(false);
  });
});

describe("copy and type-size guards on this page's own sources", () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const files = ["DataProtection.tsx", "dataProtection.model.ts"];

  it("shows no denied developer-speak", () => {
    const hits = files.flatMap((f) => scanCopy(readFileSync(join(here, f), "utf-8"), `pages/${f}`));
    expect(hits, hits.join("\n")).toEqual([]);
  });

  it("never puts the engine word on screen", () => {
    const hits = files.flatMap((f) => scanForEngineVocabulary(readFileSync(join(here, f), "utf-8"), `pages/${f}`));
    expect(hits, hits.join("\n")).toEqual([]);
  });

  it("no operator sentence names a file path or an environment variable", () => {
    const src = readFileSync(join(here, "DataProtection.tsx"), "utf-8");
    // Quoted strings and JSX text only; comments are stripped.
    const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    expect(code).not.toMatch(/["'>][^"'<]*\bscripts\/[a-z-]+\.sh/);
    expect(code).not.toMatch(/["'>][^"'<]*\b(BACKUP|SNAPSHOT|FEATURE|CONFIG)_(?!DOC\b)[A-Z_]+/);
  });

  it("nothing in the Data Protection styles is smaller than 14px", () => {
    const css = readFileSync(join(here, "..", "styles.css"), "utf-8");
    const start = css.indexOf("/* ── Data Protection (pages/DataProtection.tsx)");
    const end = css.indexOf("/* ── Licence (pages/Licence");
    expect(start).toBeGreaterThan(0);
    const block = css.slice(start, end);
    const sizes = [...block.matchAll(/font-size:\s*([\d.]+)px/g)].map((m) => Number(m[1]));
    expect(sizes.length).toBeGreaterThan(10);
    expect(sizes.filter((s) => s < 14)).toEqual([]);
  });
});
