// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DeviceInterfaceList — the Interfaces-tab list with a per-interface "Capture
// packets" action. Pinned: rows come from the device's own IF-MIB names; the
// action opens the capture for THAT interface; it is offered only where the
// server says a capture can run, and otherwise is disabled with the reason
// (feature off · platform without capture commands · answer unreadable); an
// unreadable interface list is UNKNOWN, never "no interfaces".

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import type { Device } from "../../services/api";

const pcapList = vi.fn();
const metricsQuery = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    pcapList: (...a: unknown[]) => pcapList(...a),
    metricsQuery: (...a: unknown[]) => metricsQuery(...a),
  },
}));

import DeviceInterfaceList from "./DeviceInterfaceList";

const DEVICE = { id: "dev-1", name: "cEDGE-40", address: "10.0.0.1", vendor: "cisco", model: "vedge-cloud", last_seen: "" } as Device;
const SUPPORTED = ["Arista EOS", "Cisco IOS-XE", "Cisco NX-OS", "Juniper Junos"];

function series(which: "oper" | "admin") {
  return [
    { metric: { device: "dev-1", ifName: "GigabitEthernet1", ifAlias: "uplink" }, value: [0, which === "oper" ? "1" : "1"] },
    { metric: { device: "dev-1", ifName: "GigabitEthernet2" }, value: [0, which === "oper" ? "2" : "1"] },
  ];
}

function interfaces() {
  metricsQuery.mockImplementation((q: string) => Promise.resolve({
    status: "success",
    data: { resultType: "vector", result: q.startsWith("device_if_oper_status") ? series("oper") : series("admin") },
  }));
}

beforeEach(() => { pcapList.mockReset(); metricsQuery.mockReset(); });
afterEach(cleanup);

describe("DeviceInterfaceList", () => {
  it("lists the device's interfaces by their own names with admin/oper state", async () => {
    interfaces();
    pcapList.mockResolvedValue({ items: [], capability: { supported: true, filter_supported: true, platform: "Cisco IOS-XE", supported_platforms: SUPPORTED } });
    render(<DeviceInterfaceList device={DEVICE} onCapture={() => {}} />);
    expect(await screen.findByRole("rowheader", { name: "GigabitEthernet1" })).toBeTruthy();
    const row2 = screen.getByRole("rowheader", { name: "GigabitEthernet2" }).closest("tr")!;
    expect(row2.textContent).toContain("Up");
    expect(row2.textContent).toContain("Down");
    expect(screen.getByText("uplink")).toBeTruthy();
    expect(screen.getByText("2 interfaces")).toBeTruthy();
    // Keyed by the device ID label (the metric `device` label is the id, not the name).
    expect(metricsQuery).toHaveBeenCalledWith('device_if_oper_status{device="dev-1"}');
  });

  it("Capture packets opens the capture for THAT interface", async () => {
    interfaces();
    pcapList.mockResolvedValue({ items: [], capability: { supported: true, filter_supported: true, platform: "Cisco IOS-XE", supported_platforms: SUPPORTED } });
    const onCapture = vi.fn();
    render(<DeviceInterfaceList device={DEVICE} onCapture={onCapture} />);
    const btn = await screen.findByRole("button", { name: "Capture packets on GigabitEthernet2" });
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(btn);
    expect(onCapture).toHaveBeenCalledWith("GigabitEthernet2");
    expect(screen.queryByTestId("ifl-capture-reason")).toBeNull();
  });

  it("a platform without capture commands: disabled action + the reason, never a button that fails", async () => {
    interfaces();
    pcapList.mockResolvedValue({ items: [], capability: { supported: false, filter_supported: false, platform: "Cisco SD-WAN vEdge (Viptela OS)", supported_platforms: SUPPORTED } });
    const onCapture = vi.fn();
    render(<DeviceInterfaceList device={DEVICE} onCapture={onCapture} />);
    const reason = await screen.findByTestId("ifl-capture-reason");
    expect(reason.textContent).toBe(
      "Packet capture is not available for Cisco SD-WAN vEdge (Viptela OS) yet. It is available today for Arista EOS, Cisco IOS-XE, Cisco NX-OS and Juniper Junos.",
    );
    const btn = await screen.findByRole("button", { name: "Capture packets on GigabitEthernet1" }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    expect(btn.getAttribute("aria-describedby")).toBe(reason.id);
    fireEvent.click(btn);
    expect(onCapture).not.toHaveBeenCalled();
  });

  it("the feature switched off: disabled action + the calm feature-off card", async () => {
    interfaces();
    pcapList.mockRejectedValue(new Error("404 Not Found: "));
    render(<DeviceInterfaceList device={DEVICE} onCapture={() => {}} />);
    const reason = await screen.findByTestId("ifl-capture-reason");
    expect(reason.textContent).toContain("Packet capture is off.");
    expect(reason.textContent).toContain("Platform › Features");
    expect((screen.getByRole("button", { name: "Capture packets on GigabitEthernet1" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("an unreadable capability answer offers nothing and says so", async () => {
    interfaces();
    pcapList.mockRejectedValue(new Error("500 Internal Server Error: "));
    render(<DeviceInterfaceList device={DEVICE} onCapture={() => {}} />);
    expect((await screen.findByTestId("ifl-capture-reason")).textContent).toContain("could not be checked");
    expect((screen.getByRole("button", { name: "Capture packets on GigabitEthernet1" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("an unreadable interface list is unknown, not 'no interfaces'", async () => {
    metricsQuery.mockRejectedValue(new Error("502 Bad Gateway: "));
    pcapList.mockResolvedValue({ items: [] });
    render(<DeviceInterfaceList device={DEVICE} onCapture={() => {}} />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("we don’t know which it has");
    expect(screen.queryByText(/No interface names collected/)).toBeNull();
  });

  it("an older server without a capability answer keeps the action (the server still refuses)", async () => {
    interfaces();
    pcapList.mockResolvedValue({ items: [] });
    render(<DeviceInterfaceList device={DEVICE} onCapture={() => {}} />);
    const btn = await screen.findByRole("button", { name: "Capture packets on GigabitEthernet1" });
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false));
  });
});
