// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Devices.visual.test.tsx — the Devices page is the exemplar of the visual
// language kit (docs/design/visual-language.md, phase 2):
//
//   1. a page header: level-1 "Devices" with the fleet count;
//   2. health as ONE status chip per row — icon + word + semantic tone;
//   3. toolbar pill dropdowns that really filter (health, site, vendor);
//   4. descriptive values (vendor, source) neutral — no hue of their own;
//   5. an outlined "Open" row action that opens the device.

import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";
import type { Device } from "../services/api";

const mockApi = vi.hoisted(() => ({
  devices: vi.fn(),
  alerts: vi.fn(),
  deviceLocations: vi.fn(),
  sites: vi.fn(),
  features: vi.fn(),
  getLicence: vi.fn(),
  upsertDevice: vi.fn(),
  deleteDevice: vi.fn(),
  setDeviceSite: vi.fn(),
  clearDeviceSite: vi.fn(),
  configDriftList: vi.fn(),
  configBackupLogin: vi.fn(),
  configBackup: vi.fn(),
  configStatus: vi.fn(),
  myScopes: vi.fn().mockResolvedValue({ scopes: [], all_tenants: false }),
}));

vi.mock("../services/api", () => ({ api: mockApi, getActiveScope: () => "" }));
vi.mock("./DeviceDetailPage", () => ({ default: ({ device }: { device: Device }) => <div>detail of {device.name}</div> }));

import Devices, { syncLabel, neutralShade } from "./Devices";

function device(over: Partial<Device> = {}): Device {
  return {
    id: "leaf1", name: "leaf1", address: "10.0.0.1", source: "snmp", vendor: "cisco",
    last_seen: new Date().toISOString(), monitored: true, monitor_state: "monitored",
    monitor_methods: ["snmp"], reachability: "up",
    ...over,
  };
}

function setup(devices: Device[]) {
  mockApi.devices.mockResolvedValue(devices);
  mockApi.alerts.mockResolvedValue([]);
  mockApi.deviceLocations.mockResolvedValue({ devices: [] });
  mockApi.sites.mockResolvedValue({ sites: [], active: "internal" });
  mockApi.features.mockResolvedValue({});
  mockApi.getLicence.mockRejectedValue(new Error("403"));
  mockApi.configDriftList.mockRejectedValue(new Error("off"));
}

afterEach(() => { cleanup(); vi.clearAllMocks(); });

const fleet = [
  device({ id: "c40", name: "cEDGE-40", address: "10.255.255.40", reachability: "up", configured_location: "Site 40", model: "C8000V" }),
  device({ id: "c80", name: "cEDGE-80", address: "10.255.255.80", reachability: "partial", configured_location: "Site 80" }),
  device({ id: "v100", name: "vEdge-100", address: "10.255.255.100", reachability: "down", vendor: "viptela", configured_location: "Site 100" }),
];

describe("the Devices page in the visual language", () => {
  it("opens with a level-1 header carrying the fleet count", async () => {
    setup(fleet);
    render(<Devices />);
    expect(await screen.findByRole("heading", { level: 1, name: "Devices" })).toBeTruthy();
    expect((await screen.findByLabelText("3 items")).textContent).toBe("3");
  });

  it("shows health as one chip per row — the word, with a semantic tone", async () => {
    setup(fleet);
    const { container } = render(<Devices />);
    await screen.findByText("cEDGE-40");
    const tones = (word: string) =>
      [...container.querySelectorAll(".dtv-row .kit-status")].filter((c) => c.textContent === word).map((c) => (c as HTMLElement).dataset.tone);
    expect(tones("Up")).toEqual(["ok"]);
    expect(tones("Degraded")).toEqual(["warn"]);
    expect(tones("Down")).toEqual(["bad"]);
  });

  it("shows the hostname with its management address under it", async () => {
    setup(fleet);
    render(<Devices />);
    expect(await screen.findByText("cEDGE-40")).toBeTruthy();
    expect(screen.getByText("10.255.255.40")).toBeTruthy();
    // Vendor · model is plain, neutral text.
    expect(screen.getByText("Cisco · C8000V").className).toContain("kit-muted");
  });

  it("filters by health, by site and by vendor from the toolbar pills", async () => {
    setup(fleet);
    render(<Devices />);
    await screen.findByText("cEDGE-40");

    fireEvent.change(screen.getByRole("combobox", { name: "Filter by health" }), { target: { value: "down" } });
    await waitFor(() => expect(screen.queryByText("cEDGE-40")).toBeNull());
    expect(screen.getByText("vEdge-100")).toBeTruthy();
    fireEvent.change(screen.getByRole("combobox", { name: "Filter by health" }), { target: { value: "all" } });

    fireEvent.change(screen.getByRole("combobox", { name: "Filter by site" }), { target: { value: "Site 80" } });
    await waitFor(() => expect(screen.queryByText("cEDGE-40")).toBeNull());
    expect(screen.getByText("cEDGE-80")).toBeTruthy();
    fireEvent.change(screen.getByRole("combobox", { name: "Filter by site" }), { target: { value: "" } });

    fireEvent.change(screen.getByRole("combobox", { name: "Filter by vendor" }), { target: { value: "Viptela" } });
    await waitFor(() => expect(screen.queryByText("cEDGE-80")).toBeNull());
    expect(screen.getByText("vEdge-100")).toBeTruthy();
  });

  it("offers only the sites and vendors the fleet has, with their counts", async () => {
    setup(fleet);
    render(<Devices />);
    await screen.findByText("cEDGE-40");
    const vendor = screen.getByRole("combobox", { name: "Filter by vendor" }) as HTMLSelectElement;
    expect([...vendor.options].map((o) => o.textContent)).toEqual(["All vendors", "Cisco · 2", "Viptela · 1"]);
  });

  it("opens the device from the outlined Open action", async () => {
    setup(fleet);
    render(<Devices />);
    const row = (await screen.findByText("cEDGE-40")).closest(".dtv-row") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Open" }));
    expect(await screen.findByText("detail of cEDGE-40")).toBeTruthy();
  });
});

describe("states and descriptive values", () => {
  // Owner 2026-12-02: the Sync column is the GOLDEN comparison only.
  it("maps the sync verdict to status kinds", () => {
    expect(syncLabel(undefined)).toMatchObject({ label: "Unknown", kind: "unknown" });
    expect(syncLabel({ device_id: "d", state: "in_sync" } as never)).toMatchObject({ label: "In sync", kind: "in-sync" });
    expect(syncLabel({ device_id: "d", state: "drifted" } as never)).toMatchObject({ label: "Drifted", kind: "bad" });
    expect(syncLabel({ device_id: "d", state: "no_baseline" } as never)).toMatchObject({ label: "No baseline", kind: "neutral" });
  });

  // The defect this redesign fixes: a device restored to golden read "Not in
  // sync" because the column showed the backup TIMELINE's `changed`.
  it("never shows a timeline `changed` as Not in sync", () => {
    const r = syncLabel({ device_id: "d", state: "changed", last_capture_at: "2026-11-24T00:00:00Z", golden_sha: "g" } as never);
    expect(r.label).not.toMatch(/not in sync/i);
    expect(r.label).toBe("Unknown");
  });

  it("says how long a device has been drifted, and when and how it was checked", () => {
    const now = Date.parse("2026-12-02T12:00:00Z");
    const r = syncLabel({
      device_id: "d", state: "drifted", drift_since: "2026-12-02T09:00:00Z",
      last_checked_at: "2026-12-02T11:57:00Z", last_verified_at: "2026-12-01T12:00:00Z", check_method: "check",
    } as never, now);
    expect(r.label).toBe("Drifted · 3h");
    expect(r.help).toContain("Checked 3m ago · verified 1d ago");
    expect(r.help).toContain("Drifted since");
  });

  // Owner report 2026-11-30: the reason must win over a blank state.
  it("shows Unknown with its reason, amber when there is one", () => {
    const r = syncLabel({ device_id: "d", state: "unknown", last_error: "No SSH login is set for configuration backup." } as never);
    expect(r).toMatchObject({ label: "Unknown", kind: "warn" });
    expect(r.help).toContain("No SSH login is set");
    expect(syncLabel({ device_id: "d", state: "unknown" } as never)).toMatchObject({ label: "Unknown", kind: "unknown" });
  });

  it("tells descriptive slices apart by shades of one neutral, never a hue", () => {
    for (let i = 0; i < 8; i++) {
      const c = neutralShade("x", i);
      expect(c).toMatch(/^color-mix\(in srgb, var\(--fg-muted, var\(--muted\)\) \d+%, transparent\)$/);
    }
  });
});

// Owner report 2026-11-30: "Backup now doesn't work. Sync says not captured."
describe("configuration backup in the inventory", () => {
  function setupConfig(effective: string) {
    setup([fleet[0]]);
    mockApi.features.mockResolvedValue({ config_backup: true });
    mockApi.configDriftList.mockResolvedValue({
      items: [{ device_id: "c40", device_name: "cEDGE-40", state: "unknown",
        last_error: "No SSH login is set for configuration backup. Set a read-only login under Infrastructure → Config Drift → Backup login, then back up again." }],
      next_cursor: null, total: 1,
    });
    mockApi.configBackupLogin.mockResolvedValue({ scope: "tenant", login: { configured: false }, effective, can_edit: true, where: "x" });
  }

  it("says plainly that backups need a login, with a link to set it", async () => {
    setupConfig("none");
    render(<Devices />);
    const banner = await screen.findByText(/Correlix needs a read-only SSH login for your devices/);
    expect(banner).toBeTruthy();
    expect(screen.getAllByRole("link", { name: "Set the device login" })[0].getAttribute("href")).toBe("#/admin/discovery/logins");
    // The Sync column shows Unknown, amber, carrying the reason (owner report
    // 2026-11-30: the reason must win over a blank state).
    const chip = await screen.findByText("Unknown");
    expect(chip.closest(".kit-status")?.getAttribute("data-tone")).toBe("warn");
    expect(chip.closest(".kit-status")?.getAttribute("title") ?? "").toContain("No SSH login is set");
    expect(screen.queryByText("Not captured")).toBeNull();
  });

  it("shows no banner once a login resolves", async () => {
    setupConfig("platform");
    render(<Devices />);
    await screen.findByText("Unknown");
    expect(screen.queryByText(/Correlix needs a read-only SSH login for your devices/)).toBeNull();
  });

  it("marks a Back up now refused for want of a login as Needs login, linked to the place to set it", async () => {
    setupConfig("platform");
    mockApi.configBackup.mockRejectedValue(new Error(
      '409 Conflict: {"code":"backup_login_missing","error":"No SSH login is set for configuration backup."}'));
    render(<Devices />);
    const row = (await screen.findByText("cEDGE-40")).closest(".dtv-row") as HTMLElement;
    fireEvent.click(await within(row).findByRole("button", { name: "Back up now" }));
    const chip = await within(row).findByText("Needs login");
    expect(chip.closest("a")?.getAttribute("href")).toBe("#/admin/discovery/logins");
    expect(await screen.findByText(/Correlix needs a read-only SSH login for your devices/)).toBeTruthy();
    expect(mockApi.configStatus).not.toHaveBeenCalled();
  });
});
