// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Licence.test.tsx — the platform Licence page.
//
// What matters most here: a refused license is said word for word; a hard limit
// says devices are not monitored and a soft one says they are; a limit nobody
// counted is never a zero; choosing a file never installs it; and a tenant sees
// only what is theirs, following the SERVER's scope.

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { scanCopy } from "../copyVoice.test";
import { scanForEngineVocabulary } from "../components/rca/vocabulary.test";
import type {
  LicenceCeiling, LicenceFeature, LicenceKey, LicenceOverage, LicenceState,
  LicenceUsageView, LicenceView, MeterValue,
} from "../services/api";

const mockApi = vi.hoisted(() => ({
  getLicence: vi.fn(),
  putLicence: vi.fn(),
  deleteLicence: vi.fn(),
  // The Usage section is a SECOND contract (internal/metering) on the same
  // page, so it is a second mock. A page that called it and got `undefined`
  // would throw before any of the licence assertions below ran.
  licenceUsage: vi.fn(),
  downloadLicenceUsageReport: vi.fn(),
}));
const mockUseAuth = vi.hoisted(() => vi.fn());

vi.mock("../services/api", () => ({ api: mockApi }));
vi.mock("../hooks/useAuth", () => ({ useAuth: mockUseAuth }));
vi.mock("../components/Icon", () => ({ default: () => <span /> }));

import Licence from "./Licence";

// ── fixtures (the wire shapes from internal/licence/api.go) ─────────────────

const COMMUNITY_CEILINGS = {
  devices: 25, tenants: 1, orgs: 1, retention_days: 7,
  watched_prefixes: 5, skills: 0, provider_tokens_per_day: 0,
};

function ceiling(over: Partial<LicenceCeiling> = {}): LicenceCeiling {
  return {
    name: "devices", label: "monitored devices", unit: "monitored_devices",
    limit: 25, current: 12, enforced: true, over: false, ...over,
  };
}

/** The seven-row table the server always sends, enforced pair first. */
function ceilings(): LicenceCeiling[] {
  return [
    ceiling({ name: "devices", label: "monitored devices", unit: "monitored_devices", limit: 25, current: 12 }),
    ceiling({ name: "watched_prefixes", label: "watched prefixes", limit: 5, current: 2 }),
    ceiling({ name: "tenants", label: "tenants", limit: 1, current: 1, enforced: false }),
    ceiling({
      name: "orgs", label: "organizations", limit: 1, current: null,
      current_reason: "the platform does not count organizations", enforced: false,
    }),
    ceiling({ name: "retention_days", label: "retention days", limit: 7, current: null, current_reason: "retention is not counted as a usage", enforced: false }),
    ceiling({ name: "skills", label: "Iris skills", limit: 0, current: null, current_reason: "skills are not counted yet", enforced: false }),
    ceiling({
      name: "provider_tokens_per_day", label: "provider tokens per day", limit: 0,
      current: null, current_reason: "provider spend is not counted on this platform", enforced: false,
    }),
  ];
}

function feature(over: Partial<LicenceFeature> = {}): LicenceFeature {
  return { name: "saml", label: "SAML single sign-on", entitled: false, included_in: "enterprise", ...over };
}

const KEY: LicenceKey = {
  id: "k-lab-1", role: "current", base64: "Q+PMj3/TNIjbRvopQwXLM5tJfgjzPTsoHIWwiM0apR8=",
  note: "lab key, issues trial licenses only",
};

function state(over: Partial<LicenceState> = {}): LicenceState {
  return {
    source: "community", tier: "community", ceilings: COMMUNITY_CEILINGS,
    phase: "valid", in_grace: false, degraded: false, ...over,
  };
}

const VERIFY_HINT =
  "Verify a license offline with: correlix-license verify <file> — " +
  "or with the published public key: correlix-license verify <file> --pubkey <key>";

const EXPIRY_NOTE =
  "Expiry semantics are an owner decision that is still open. Nothing is ever deleted, and no license " +
  "state can affect tenant isolation, data separation, permissions or sign-in.";

/** internal/licence.ManagedByProviderDetail. */
const MANAGED_BY_DETAIL =
  "There is one license file per installation and it covers every tenant on it, so installing or replacing " +
  "it is the provider's action. Everything shown here is what that single file puts in force for you.";

/** internal/licence.TenantScopeNote. */
const SCOPE_NOTE =
  "The ceilings are the whole installation's and are shared with every tenant on it. The usage beside them " +
  "counts only your tenant, so it is not the platform's total.";

function view(over: Partial<LicenceView> = {}): LicenceView {
  return {
    scope: "platform",
    managed_by: "provider",
    managed_by_detail: MANAGED_BY_DETAIL,
    state: state(),
    ceilings: ceilings(),
    features: [
      feature({ name: "security_findings", label: "security findings", included_in: "team" }),
      feature({ name: "saml", label: "SAML single sign-on", included_in: "enterprise" }),
    ],
    overages: [],
    keys: [KEY],
    path: "/data/licence/licence.json",
    verify_hint: VERIFY_HINT,
    expiry_semantics: EXPIRY_NOTE,
    days_to_expiry: null,
    grace_days_left: null,
    ...over,
  };
}

/** An installed Team licence, in force. */
function teamView(over: Partial<LicenceView> = {}): LicenceView {
  return view({
    state: state({
      source: "file", tier: "team", licensed_tier: "team",
      customer: "Acme Networks", licence_id: "lic-2026-0007",
      issued_at: "2026-01-01T00:00:00Z", expires_at: "2027-01-01T00:00:00Z",
      grace_days: 30, key_id: "k-lab-1",
      features: ["security_findings"],
      support: { level: "business hours", contact: "support@correlix.example" },
      ceilings: { ...COMMUNITY_CEILINGS, devices: 250, watched_prefixes: 100, tenants: 5 },
    }),
    ceilings: [
      ceiling({ name: "devices", label: "devices", limit: 250, current: 118 }),
      ceiling({ name: "watched_prefixes", label: "watched prefixes", limit: 100, current: 40 }),
      ...ceilings().slice(2),
    ],
    features: [
      feature({ name: "security_findings", label: "security findings", entitled: true, included_in: "team" }),
      feature({ name: "saml", label: "SAML single sign-on", entitled: false, included_in: "enterprise" }),
    ],
    days_to_expiry: 119,
    ...over,
  });
}

/**
 * The TENANT PROJECTION, exactly as internal/licence.tenantView builds it: the
 * same licence with this tenant's own usage, and with the provider's commercial
 * identity, file path and key material ABSENT — not blanked, absent. The
 * fixture omits those keys for the same reason the server does.
 */
function tenantProjection(over: Partial<LicenceView> = {}): LicenceView {
  return {
    scope: "tenant",
    tenant: "acme",
    managed_by: "provider",
    managed_by_detail: MANAGED_BY_DETAIL,
    scope_note: SCOPE_NOTE,
    state: state({
      source: "file", tier: "team", licensed_tier: "team",
      expires_at: "2027-01-01T00:00:00Z", grace_days: 30,
      features: ["security_findings"],
      ceilings: { ...COMMUNITY_CEILINGS, devices: 250, watched_prefixes: 100, tenants: 5 },
    }),
    ceilings: [
      ceiling({ name: "devices", label: "devices", limit: 250, current: 7 }),
      ceiling({ name: "watched_prefixes", label: "watched prefixes", limit: 100, current: 1 }),
      ...ceilings().slice(2),
    ],
    features: [
      feature({ name: "security_findings", label: "security findings", entitled: true, included_in: "team" }),
      feature({ name: "saml", label: "SAML single sign-on", entitled: false, included_in: "enterprise" }),
    ],
    overages: [],
    expiry_semantics: EXPIRY_NOTE,
    days_to_expiry: 119,
    ...over,
  };
}

const OVERAGE: LicenceOverage = {
  ceiling: "devices", label: "monitored devices", current: 30, limit: 25, over: 5, lifted_by: "team",
  message:
    "5 of 30 monitored devices are over the Community ceiling of 25 — they are still here and nothing has been deleted, " +
    "but 5 are not covered by the license; the Team tier covers them",
};

// ── usage fixtures (the wire shapes from internal/metering) ─────────────────

function meterValue(over: Partial<MeterValue> & { meter: string }): MeterValue {
  return {
    value: 0, unit: "monitored_devices", source: "configuration", samples: 1, ...over,
  };
}

function usageView(over: Partial<LicenceUsageView> = {}): LicenceUsageView {
  return {
    scope: "platform",
    from: "2026-08-06", to: "2026-09-04",
    meter_definitions: [
      {
        name: "monitored_devices_unique", label: "Monitored devices (unique)",
        unit: "monitored_devices", kind: "entitlement", aggregation: "unique", scope: "any",
        doc: "Distinct devices with at least one collector enabled at any point in the day.",
      },
      {
        name: "monitored_devices_peak", label: "Monitored devices (peak)",
        unit: "monitored_devices", kind: "entitlement", aggregation: "peak", scope: "any",
        doc: "The highest number of monitored devices seen in a single sample that day.",
      },
      {
        name: "trace_accepted_spans", label: "Trace spans accepted",
        unit: "records", kind: "diagnostic", aggregation: "sum", scope: "installation",
        doc: "Trace spans that reached the trace store after processing.",
      },
    ],
    days: [
      {
        day: "2026-09-03", tenant_id: "", samples: 24, updated_at: "2026-09-03T23:00:00Z",
        meters: { monitored_devices_peak: meterValue({ meter: "monitored_devices_peak", value: 10 }) },
      },
      {
        day: "2026-09-04", tenant_id: "", samples: 12, updated_at: "2026-09-04T11:00:00Z",
        meters: { monitored_devices_peak: meterValue({ meter: "monitored_devices_peak", value: 12 }) },
      },
    ],
    totals: {
      from: "2026-08-06", to: "2026-09-04", days: 2,
      meters: [
        meterValue({ meter: "monitored_devices_unique", value: 14, samples: 36 }),
        meterValue({ meter: "monitored_devices_peak", value: 12, samples: 36 }),
        meterValue({
          meter: "trace_accepted_spans", value: null, unit: "records",
          source: "not_measured", samples: 0,
          reason: "no distributed-tracing pipeline is configured on this installation",
        }),
      ],
    },
    tenants: [
      { tenant_id: "", label: "the installation", days: 2, meters: [meterValue({ meter: "monitored_devices_unique", value: 14 })] },
      { tenant_id: "acme", label: "acme", days: 2, meters: [meterValue({ meter: "monitored_devices_unique", value: 9 })] },
    ],
    licence: { tier: "community", device_ceiling: 25 },
    last_snapshot: "2026-09-04T11:00:00Z",
    snapshot_note: "Usage is sampled hourly and rolled up by UTC day.",
    notes: ["Monitored devices are counted from configuration."],
    key: {
      id: "6a2c68c9ec2ac72e", base64: "TtEqRdOD3XkjHKGEACqOCa9r/kylZFkgWjMuGtjr9GQ=",
      created_at: "2026-09-05T00:00:00Z",
      note: "Generated by this installation and never sent anywhere.",
    },
    report_hint: "Verify a downloaded usage report offline with: correlix-license usage-verify <file>",
    ...over,
  };
}

function setup(over: { view?: LicenceView | Error; usage?: LicenceUsageView | Error; platformAdmin?: boolean } = {}) {
  const v = over.view ?? view();
  mockApi.getLicence.mockImplementation(() => (v instanceof Error ? Promise.reject(v) : Promise.resolve(v)));
  const u = over.usage ?? usageView();
  mockApi.licenceUsage.mockImplementation(() => (u instanceof Error ? Promise.reject(u) : Promise.resolve(u)));
  mockApi.downloadLicenceUsageReport.mockResolvedValue("correlix-usage-2026-08-06_2026-09-04.json");
  mockUseAuth.mockReturnValue({
    user: { username: "root", platform_admin: over.platformAdmin ?? true },
    loading: false,
  });
}

beforeEach(() => { vi.setSystemTime(new Date("2026-09-04T12:00:00Z")); });
afterEach(() => { cleanup(); vi.clearAllMocks(); vi.useRealTimers(); });


const open = async (name: string) => {
  fireEvent.click(await screen.findByRole("button", { name }));
  return screen.findByRole("dialog");
};
const limits = () => screen.getByRole("region", { name: "Limits" });

// ── the page ────────────────────────────────────────────────────────────────

describe("at a glance", () => {
  it("no license: the free edition, its limits, and nothing left blank", async () => {
    setup();
    render(<Licence />);
    expect(await screen.findByRole("heading", { name: "Community" })).toBeTruthy();
    expect(screen.getByText("Free edition")).toBeTruthy();
    expect(screen.getByText("No license installed. Community limits apply.")).toBeTruthy();
    for (const label of ["Licensed to", "Expires", "Support"]) expect(screen.queryByText(label)).toBeNull();
    expect(screen.getByRole("button", { name: "Install license" })).toBeTruthy();
  });

  it("a license in force: who, until when, support, and no extra sentence", async () => {
    setup({ view: teamView() });
    const { container } = render(<Licence />);
    expect(await screen.findByText("Acme Networks")).toBeTruthy();
    expect(screen.getByText("Active")).toBeTruthy();
    expect(screen.getByText("Jan 01, 2027 · 119 days left")).toBeTruthy();
    expect(screen.getByText("Business hours · support@correlix.example")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Replace license" })).toBeTruthy();
    // Each fact once.
    expect((container.textContent ?? "").match(/Acme Networks/g)).toHaveLength(1);
  });

  it("a refused file is said word for word, and its dates are not shown as facts", async () => {
    const reason = 'signature does not verify against key "k-lab-1"';
    setup({ view: teamView({ state: state({ load_error: reason, expires_at: "2027-01-01T00:00:00Z" }) }) });
    render(<Licence />);
    expect(await screen.findByText("License refused")).toBeTruthy();
    expect(screen.getByText(reason)).toBeTruthy();
    expect(screen.queryByText("Expires")).toBeNull();
    expect(screen.getByRole("button", { name: "Replace license" })).toBeTruthy();
  });

  it("a failed read shows one error, claims nothing, and can be retried", async () => {
    setup({ view: new Error("503 Service Unavailable: {\"error\":\"the license store is unavailable\"}") });
    render(<Licence />);
    expect(await screen.findAllByRole("alert")).toHaveLength(1);
    expect(screen.getByText("The license could not be read.")).toBeTruthy();
    expect(screen.queryByText("Community")).toBeNull();
    mockApi.getLicence.mockResolvedValue(teamView());
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Acme Networks")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("limits", () => {
  it("shows room left, and only limits that are enforced", async () => {
    setup({ view: teamView() });
    render(<Licence />);
    await screen.findByText("118 of 250");
    expect(within(limits()).getAllByRole("listitem")).toHaveLength(2);
    expect(within(limits()).getByText(/5 more limits are in the license but not enforced/)).toBeTruthy();
    fireEvent.click(within(limits()).getByRole("button", { name: "View" }));
    const dlg = await screen.findByRole("dialog", { name: "License details" });
    const others = within(dlg).getByRole("region", { name: "Not enforced" });
    expect(within(others).getByText("Organizations")).toBeTruthy();
  });

  it("a limit nobody counted gives its reason, no zero and no bar", async () => {
    setup({ view: view({ ceilings: [ceiling({ current: null, current_reason: "the inventory is unavailable" })] }) });
    render(<Licence />);
    expect(await screen.findByText("Not measured: the inventory is unavailable")).toBeTruthy();
    expect(limits().querySelector(".lic-bar")).toBeNull();
  });

  it("an unlimited one shows the count, no bar and never -1", async () => {
    setup({ view: view({ ceilings: [ceiling({ limit: -1, current: 118 })] }) });
    render(<Licence />);
    expect(await screen.findByText("118 in use · no limit")).toBeTruthy();
    expect(limits().querySelector(".lic-bar")).toBeNull();
    expect(limits().textContent).not.toContain("-1");
  });

  it("past a HARD limit: not monitored, with a link to the devices", async () => {
    setup({ view: view({ ceilings: [ceiling({ current: 37, over: true, lifted_by: "team" })] }) });
    render(<Licence />);
    expect(await screen.findByText("12 devices not monitored")).toBeTruthy();
    expect(screen.getByRole("link", { name: "View devices" }).getAttribute("href")).toBe("#/infrastructure/devices?q=Over%20license%20limit");
    expect(screen.getByText("Team raises this")).toBeTruthy();
  });

  it("past a SOFT limit: still monitored, the devices listed, no deadline", async () => {
    setup({ view: teamView({
      ceilings: [ceiling({ limit: 250, current: 252, over: true, soft: true })],
      overages: [{ ...OVERAGE, current: 252, limit: 250, over: 2, soft: true, since: "2026-09-01T00:00:00Z" }],
      over_ceiling_devices: [{ device_id: "d1", name: "leaf-31", reason: "x" }, { device_id: "d2", reason: "x" }],
    }) });
    render(<Licence />);
    expect(await screen.findByText("2 over since Sep 01, 2026 · all still monitored")).toBeTruthy();
    expect(screen.getByText("Show 2 devices")).toBeTruthy();
    expect(screen.getByText("leaf-31")).toBeTruthy();
    expect(screen.getByText("d2")).toBeTruthy();
    expect(screen.queryByText(/not monitored/)).toBeNull();
  });
});

describe("what your license includes", () => {
  it("ticks what works, names the edition for the rest, and never ticks what is not built", async () => {
    setup({ view: teamView({ features: [
      feature({ name: "saml", label: "SAML single sign-on" }),
      feature({ name: "scim", label: "SCIM provisioning", entitled: true, available: false }),
      feature({ name: "security_findings", label: "security findings", entitled: true, included_in: "team" }),
    ] }) });
    render(<Licence />);
    const block = await screen.findByRole("region", { name: "What your license includes" });
    expect(within(block).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Security findingsIncluded", "SAML single sign-onWith Enterprise", "SCIM provisioningNot available yet",
    ]);
  });
});

// ── installing ──────────────────────────────────────────────────────────────

const DOC = JSON.stringify({ tier: "team", customer: "Globex", expires_at: "2026-10-01T00:00:00Z" });

describe("installing", () => {
  it("choosing a file shows it and its warnings, and installs nothing", async () => {
    setup({ view: teamView() });
    render(<Licence />);
    const dlg = await open("Replace license");
    const file = new File([DOC], "globex.json", { type: "application/json" });
    Object.defineProperty(file, "text", { value: () => Promise.resolve(DOC) });
    fireEvent.change(within(dlg).getByLabelText("Choose file"), { target: { files: [file] } });
    expect(await within(dlg).findByText(/Not verified yet: Team · Globex · expires Oct 01, 2026/)).toBeTruthy();
    expect(within(dlg).getByText("Expires before your current license (Jan 01, 2027).")).toBeTruthy();
    expect(within(dlg).getByText("Issued to a different customer.")).toBeTruthy();
    expect(within(dlg).getByText(/Keep a copy of the old file/)).toBeTruthy();
    expect(mockApi.putLicence).not.toHaveBeenCalled();
  });

  it("sends the text unchanged, closes, says what is in force, and gives focus back", async () => {
    setup();
    mockApi.putLicence.mockResolvedValue(teamView());
    render(<Licence />);
    const opener = await screen.findByRole("button", { name: "Install license" });
    opener.focus();
    const dlg = await open("Install license");
    const submit = within(dlg).getByRole("button", { name: "Install license" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    const text = '{"licence_id": "lic-1",   "customer":"Acme"}';
    fireEvent.change(within(dlg).getByLabelText("License text"), { target: { value: text } });
    fireEvent.click(submit);
    expect(await screen.findByText("License installed: Team, expires Jan 01, 2027.")).toBeTruthy();
    expect(mockApi.putLicence).toHaveBeenCalledWith(text);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  const failing = async (e: Error) => {
    setup();
    mockApi.putLicence.mockRejectedValue(e);
    render(<Licence />);
    const dlg = await open("Install license");
    fireEvent.change(within(dlg).getByLabelText("License text"), { target: { value: "{}" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Install license" }));
    return within(dlg).findByRole("alert");
  };

  it("a refusal is the server's own words", async () => {
    const reason = "unknown signing key k-99: this build trusts k-lab-1";
    const alert = await failing(new Error(`400 Bad Request: ${JSON.stringify({ error: reason })}`));
    expect(alert.textContent).toBe(`License refused. Nothing changed.Reason: ${reason}`);
  });

  it("a refusal without a reason says so", async () => {
    expect((await failing(new Error("400 Bad Request: {}"))).textContent).toContain("The server gave no reason.");
  });

  it("a server fault is not called a refusal", async () => {
    const t = (await failing(new Error('500 Internal Server Error: {"error":"the license could not be written"}'))).textContent ?? "";
    expect(t).toContain("License not installed.");
    expect(t).not.toContain("refused");
  });

  it("no answer does not claim either outcome", async () => {
    expect((await failing(new TypeError("Failed to fetch"))).textContent)
      .toBe("No answer from the server. Refresh to see whether it was installed.");
  });
});

describe("removing", () => {
  it("says devices stop being monitored, and needs the license ID typed", async () => {
    setup({ view: teamView() });
    mockApi.deleteLicence.mockResolvedValue(view());
    render(<Licence />);
    fireEvent.click(within(await open("License details")).getByRole("button", { name: "Remove license…" }));
    const dlg = await screen.findByRole("dialog", { name: "Remove license?" });
    expect(dlg.textContent).toContain("Devices past the limit stop being monitored. No data is deleted.");
    const go = within(dlg).getByRole("button", { name: "Remove license" }) as HTMLButtonElement;
    const box = within(dlg).getByLabelText("Type lic-2026-0007 to confirm");
    fireEvent.change(box, { target: { value: "lic-2026" } });
    expect(go.disabled).toBe(true);
    fireEvent.change(box, { target: { value: "lic-2026-0007" } });
    fireEvent.click(go);
    expect(await screen.findByText("License removed. Community limits apply.")).toBeTruthy();
    expect(screen.getByText("Free edition")).toBeTruthy();
  });

  it("a failed removal keeps the dialog and the license", async () => {
    setup({ view: teamView() });
    mockApi.deleteLicence.mockRejectedValue(new Error('500 Internal Server Error: {"error":"the file is read-only"}'));
    render(<Licence />);
    fireEvent.click(within(await open("License details")).getByRole("button", { name: "Remove license…" }));
    const dlg = await screen.findByRole("dialog", { name: "Remove license?" });
    fireEvent.change(within(dlg).getByRole("textbox"), { target: { value: "lic-2026-0007" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Remove license" }));
    expect((await within(dlg).findByRole("alert")).textContent).toContain("License not removed.");
    expect(screen.getByText("Acme Networks")).toBeTruthy();
  });

  it("is not offered when nothing is installed", async () => {
    setup();
    render(<Licence />);
    expect(within(await open("License details")).queryByRole("button", { name: /Remove/ })).toBeNull();
  });
});

// ── details and usage ───────────────────────────────────────────────────────

describe("license details", () => {
  it("has the paperwork, what expiry does, and a command that runs", async () => {
    setup({ view: teamView() });
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    render(<Licence />);
    const dlg = await open("License details");
    expect(within(dlg).getByText("lic-2026-0007")).toBeTruthy();
    expect(within(dlg).getByText("Subscription")).toBeTruthy();
    expect(dlg.textContent).toContain("Devices past the limit stop being monitored.");
    expect(dlg.textContent).toContain("Data, sign-in, permissions and tenant separation never change.");
    fireEvent.click(within(dlg).getByRole("button", { name: "Copy command" }));
    expect(writeText).toHaveBeenCalledWith(`correlix-licence verify --pubkey ${KEY.base64} license.json`);
    expect(await within(dlg).findByText("Copied.")).toBeTruthy();
    vi.unstubAllGlobals();
  });

  it("hands over the public key as a file", async () => {
    setup({ view: teamView() });
    let blob: Blob | undefined;
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: (b: Blob) => { blob = b; return "blob:x"; }, revokeObjectURL: () => undefined }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    render(<Licence />);
    fireEvent.click(within(await open("License details")).getByRole("button", { name: /Download public key/ }));
    expect(await screen.findByText("Saved correlix-licence-k-lab-1.pub.")).toBeTruthy();
    expect(click).toHaveBeenCalledTimes(1);
    expect(blob?.size).toBeGreaterThan(KEY.base64.length);
    click.mockRestore();
    vi.unstubAllGlobals();
  });

  it("a build that trusts no key says no license can be installed", async () => {
    setup({ view: view({ keys: [] }) });
    render(<Licence />);
    expect((await open("License details")).textContent).toContain("This build trusts no signing key, so it can install no license.");
  });
});

describe("usage report", () => {
  it("is read only when opened, for the period chosen", async () => {
    setup();
    render(<Licence />);
    await screen.findByText("Free edition");
    expect(mockApi.licenceUsage).not.toHaveBeenCalled();
    const dlg = await open("Usage report");
    expect(mockApi.licenceUsage).toHaveBeenLastCalledWith({ from: "2026-08-06", to: "2026-09-04" });
    fireEvent.change(await within(dlg).findByLabelText("Period"), { target: { value: "7d" } });
    await waitFor(() => expect(mockApi.licenceUsage).toHaveBeenLastCalledWith({ from: "2026-08-29", to: "2026-09-04" }));
    fireEvent.click(await within(dlg).findByRole("button", { name: /Download signed report/ }));
    await waitFor(() => expect(mockApi.downloadLicenceUsageReport).toHaveBeenCalledWith({ from: "2026-08-29", to: "2026-09-04" }));
  });

  it("shows what the license counts, by tenant, and no internal meters", async () => {
    setup();
    render(<Licence />);
    const dlg = await open("Usage report");
    expect(await within(dlg).findByText("Monitored devices (unique)")).toBeTruthy();
    expect(within(dlg).queryByText("Trace spans accepted")).toBeNull();
    expect(within(dlg).getByText("Whole installation")).toBeTruthy();
    expect(within(dlg).getByText("Includes devices without a tenant")).toBeTruthy();
    expect(within(dlg).getByText("Recorded 1 hour ago.")).toBeTruthy();
  });

  it("an uncounted meter is never a zero", async () => {
    const u = usageView();
    u.totals.meters = [meterValue({ meter: "monitored_devices_peak", value: null, reason: "the registry is unavailable" })];
    setup({ usage: u });
    render(<Licence />);
    expect(await within(await open("Usage report")).findByText("Not measured: the registry is unavailable")).toBeTruthy();
  });

  it("a failed read, a failed download and a missing key are each said", async () => {
    setup({ usage: new Error('503 Service Unavailable: {"error":"usage history is unavailable"}') });
    render(<Licence />);
    const dlg = await open("Usage report");
    expect((await within(dlg).findByRole("alert")).textContent).toContain("Usage history is unavailable");
    expect((within(dlg).getByRole("button", { name: /Download/ }) as HTMLButtonElement).disabled).toBe(true);
    cleanup();

    setup({ usage: usageView({ key: undefined, key_note: "No signing key could be made." }) });
    render(<Licence />);
    expect(await within(await open("Usage report")).findByText("No signing key could be made.")).toBeTruthy();
    cleanup();

    setup();
    mockApi.downloadLicenceUsageReport.mockRejectedValue(new Error('500 Internal Server Error: {"error":"the report could not be signed"}'));
    render(<Licence />);
    const d3 = await open("Usage report");
    fireEvent.click(await within(d3).findByRole("button", { name: /Download signed report/ }));
    expect((await within(d3).findByRole("alert")).textContent).toContain("The report could not be signed");
  });
});

// ── the tenant's view ───────────────────────────────────────────────────────

describe("a tenant administrator", () => {
  it("reads their own numbers, with no control that would be refused", async () => {
    setup({ view: tenantProjection(), platformAdmin: false });
    render(<Licence />);
    expect(await screen.findByText("7 of 250")).toBeTruthy();
    expect(screen.getByText("Read-only. Your platform administrator manages this license.")).toBeTruthy();
    expect(screen.getByText("Counts your tenant only. Limits are shared.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Install|Replace/ })).toBeNull();
    const dlg = await open("License details");
    expect(within(dlg).queryByRole("button", { name: /Remove|Copy|Download/ })).toBeNull();
    expect(within(dlg).queryByRole("link", { name: "View audit log" })).toBeNull();
  });

  it("sees no hole where the provider's facts would be", async () => {
    setup({ view: tenantProjection(), platformAdmin: false });
    render(<Licence />);
    await screen.findByText("7 of 250");
    for (const label of ["Licensed to", "Support", "License ID"]) expect(screen.queryByText(label)).toBeNull();
    expect(screen.queryByText(/Not measured/)).toBeNull();
  });

  it("is never told how many devices are past a shared limit", async () => {
    setup({ view: tenantProjection({ ceilings: [ceiling({ current: 30, over: true })] }), platformAdmin: false });
    render(<Licence />);
    expect(await screen.findByText("Limit reached")).toBeTruthy();
    expect(screen.queryByText(/not monitored/)).toBeNull();
  });

  it("follows the server's scope: a platform owner inside one tenant is told how to get back", async () => {
    setup({ view: tenantProjection(), platformAdmin: true });
    render(<Licence />);
    expect(await screen.findByText("Read-only here. Switch to All tenants to change it.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Replace/ })).toBeNull();
  });
});

describe("copy guards on this page's own sources", () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const dialogs = ["LicenceSummary", "LicenceLimits", "LicenceIncluded", "InstallDialog", "DetailsDialog", "RemoveDialog", "UsageReportDialog"];
  const files = ["Licence.tsx", "licence.model.ts", ...dialogs.map((d) => `../components/licence/${d}.tsx`)];

  it("shows no denied developer-speak", () => {
    const hits = files.flatMap((f) => scanCopy(readFileSync(join(here, f), "utf-8"), `pages/${f}`));
    expect(hits, hits.join("\n")).toEqual([]);
  });

  it("never puts the engine word on screen", () => {
    const hits = files.flatMap((f) => scanForEngineVocabulary(readFileSync(join(here, f), "utf-8"), `pages/${f}`));
    expect(hits, hits.join("\n")).toEqual([]);
  });

  it("never renders the -1 sentinel or a machine token as copy", () => {
    const src = files.map((f) => readFileSync(join(here, f), "utf-8")).join("\n");
    for (const token of ["licence_ceiling", "licence_feature", "not_applicable"]) {
      expect(src).not.toContain(`>${token}<`);
    }
  });
});
