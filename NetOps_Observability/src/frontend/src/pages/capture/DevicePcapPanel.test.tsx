// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// DevicePcapPanel.test.tsx — the device Packet capture panel.
//
// What is pinned here:
//  · the feature-off card on 404/501 — a product state, not an error
//  · the capture list: status chips, packets/bytes, honest "no filter" wording,
//    and an empty state that says an empty list means nothing was captured
//  · the guardrails refuse BEFORE the wire (61 s, 10 001 packets, `; rm -rf`)
//    and the POST body is exactly the contract when they pass
//  · 409 → "already running", 400 → the server's own reason inline,
//    403 → the no-permission line (the SERVER is the authority)
//  · polling is bounded and STOPS the moment a capture reports done or failed
//  · delete asks for confirmation and only then sends DELETE
//  · the status line is a live region (role=status, aria-live=polite)

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, act } from "@testing-library/react";
import type { Device, PcapCapture } from "../../services/api";

const pcapList = vi.fn();
const pcapStart = vi.fn();
const pcapCapture = vi.fn();
const pcapDelete = vi.fn();
const pcapDownload = vi.fn();
const portInterfaces = vi.fn();
const permissions = vi.fn();
const metricsQuery = vi.fn();

vi.mock("../../services/api", () => ({
  api: {
    pcapList: (...a: unknown[]) => pcapList(...a),
    pcapStart: (...a: unknown[]) => pcapStart(...a),
    pcapCapture: (...a: unknown[]) => pcapCapture(...a),
    pcapDelete: (...a: unknown[]) => pcapDelete(...a),
    pcapDownload: (...a: unknown[]) => pcapDownload(...a),
    portInterfaces: (...a: unknown[]) => portInterfaces(...a),
    permissions: (...a: unknown[]) => permissions(...a),
    metricsQuery: (...a: unknown[]) => metricsQuery(...a),
  },
}));

import DevicePcapPanel from "./DevicePcapPanel";
import { FEATURE_OFF_MESSAGE, NO_PERMISSION_MESSAGE, RUNNING_MESSAGE, PASSWORD_MESSAGE, USERNAME_MESSAGE } from "./pcapModel";

const DEVICE = {
  id: "leaf1", name: "leaf1", address: "10.0.0.1", vendor: "cisco", source: "static",
  last_seen: "2026-09-01T10:00:00Z",
} as Device;

const DONE: PcapCapture = {
  capture_id: "cap-done", interface: "GigabitEthernet0/0/1",
  started_at: "2026-09-01T12:00:00Z", ended_at: "2026-09-01T12:00:15Z",
  status: "stored", packets: 4210, bytes: 2048, filter: "host 10.0.0.1 and port 179",
};
const FAILED: PcapCapture = {
  capture_id: "cap-failed", interface: "GigabitEthernet0/0/2",
  started_at: "2026-09-01T11:00:00Z", ended_at: "2026-09-01T11:00:03Z",
  status: "failed", packets: 0, bytes: 0, filter: "", error: "interface is administratively down",
};
const RUNNING: PcapCapture = {
  capture_id: "cap-run", interface: "GigabitEthernet0/0/1",
  started_at: "2026-09-01T12:30:00Z", ended_at: null,
  status: "running", packets: 12, bytes: 900, filter: "",
};

/** Default happy path: two finished captures, write permission, no port inventory. */
function ok(items: PcapCapture[] = [DONE, FAILED], infra = 2) {
  pcapList.mockResolvedValue({ items });
  permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: infra } });
  portInterfaces.mockResolvedValue({ interfaces: [], total: 0, limit: 500, offset: 0 });
}

/** Fill the form's free-text fields (no port inventory ⇒ a text interface field). */
function fillForm(over: { iface?: string; packets?: string; filter?: string } = {}) {
  fireEvent.change(screen.getByPlaceholderText("GigabitEthernet0/0/1"), {
    target: { value: over.iface ?? "GigabitEthernet0/0/1" },
  });
  fireEvent.change(screen.getByLabelText(/Max packets/i), { target: { value: over.packets ?? "1000" } });
  if (over.filter !== undefined) {
    fireEvent.change(screen.getByPlaceholderText("host 10.0.0.1 and port 179"), { target: { value: over.filter } });
  }
  signIn();
}

/** The device login every start needs. */
function signIn() {
  fireEvent.change(screen.getByLabelText("Device username"), { target: { value: "jdoe" } });
  fireEvent.change(screen.getByLabelText("Device password"), { target: { value: "typed-secret" } });
}
const LOGIN = { username: "jdoe", password: "typed-secret" };

const startBtn = () => screen.getByRole("button", { name: /Start a packet capture/i });

beforeEach(() => {
  for (const m of [pcapList, pcapStart, pcapCapture, pcapDelete, pcapDownload, portInterfaces, permissions, metricsQuery]) m.mockReset();
  // No IF-MIB interfaces by default: the picker falls back to the port inventory / free text.
  metricsQuery.mockResolvedValue({ status: "success", data: { resultType: "vector", result: [] } });
});
afterEach(() => { cleanup(); vi.useRealTimers(); });

describe("feature flag — 404/501 is a product state", () => {
  it("renders the not-enabled card on a 404", async () => {
    pcapList.mockRejectedValue(new Error("404 Not Found: "));
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    render(<DevicePcapPanel device={DEVICE} />);
    expect(await screen.findByText(new RegExp(FEATURE_OFF_MESSAGE))).toBeTruthy();
    expect(screen.getByText(/A platform administrator can turn it on in Platform › Features/)).toBeTruthy();
    // No form is offered for a family that does not exist here.
    expect(screen.queryByRole("button", { name: /Start a packet capture/i })).toBeNull();
  });

  it("renders the not-enabled card on a 501 too", async () => {
    pcapList.mockRejectedValue(new Error("501 Not Implemented: "));
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    render(<DevicePcapPanel device={DEVICE} />);
    expect(await screen.findByText(new RegExp(FEATURE_OFF_MESSAGE))).toBeTruthy();
  });
});

describe("the capture list", () => {
  it("renders each capture with its status chip, packets, size and filter", async () => {
    ok();
    const { container } = render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    const rows = container.querySelectorAll("tbody tr");
    expect(rows.length).toBe(2);
    expect(rows[0].textContent).toContain("Done");
    expect(rows[0].textContent).toContain("4,210");
    expect(rows[0].textContent).toContain("2.0 KB");
    expect(rows[0].textContent).toContain("host 10.0.0.1 and port 179");
    expect(rows[1].textContent).toContain("Failed");
    // A failed capture carries the reason the backend gave, as escaped text.
    expect(rows[1].textContent).toContain("interface is administratively down");
    // An absent filter is named, never left as a blank cell.
    expect(rows[1].textContent).toContain("no filter (all traffic)");
  });

  it("offers a sized download only for a finished capture that holds bytes", async () => {
    ok();
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    expect(screen.getByRole("button", { name: /Download GigabitEthernet0_0_1\.pcap, 2\.0 KB, capture cap-done/ })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Download .*cap-failed/ })).toBeNull();
    expect(screen.getByText("Nothing to download")).toBeTruthy();
  });

  it("says plainly when no capture has run", async () => {
    ok([]);
    render(<DevicePcapPanel device={DEVICE} />);
    expect(await screen.findByText("No capture has run on this device.")).toBeTruthy();
  });

  it("renders the status line as a polite live region", async () => {
    ok();
    const { container } = render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    const live = container.querySelector('[role="status"][aria-live="polite"]');
    expect(live).toBeTruthy();
  });
});

describe("client-side guardrails refuse before the wire", () => {
  it("makes 61 s unreachable: the slider is hard-capped at 60 and clamps a forced 61", async () => {
    ok([]);
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm();
    const slider = screen.getByLabelText(/Capture duration in seconds/i) as HTMLInputElement;
    expect(slider.min).toBe("1");
    expect(slider.max).toBe("60");
    // A forced 61 is clamped by the control itself; the request that leaves is
    // the ceiling, never past it. (validateCapture refuses a raw 61 outright —
    // pinned in pcapModel.test.ts, where no DOM can clamp it first.)
    fireEvent.change(slider, { target: { value: "61" } });
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(1));
    expect(pcapStart.mock.calls[0][1].duration_s).toBe(60);
  });

  it("refuses 10 001 packets without POSTing", async () => {
    ok([]);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm({ packets: "10001" });
    fireEvent.click(startBtn());
    await waitFor(() => expect(screen.getByText(/A capture may collect 1-10,000 packets/)).toBeTruthy());
    expect(pcapStart).not.toHaveBeenCalled();
  });

  it("refuses a filter injection (`; rm -rf`) inline and never POSTs it", async () => {
    ok([]);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm({ filter: "; rm -rf" });
    // The refusal is live — it shows before the operator even clicks Start.
    await waitFor(() => expect(screen.getByText(/Shell metacharacters are not allowed/)).toBeTruthy());
    fireEvent.click(startBtn());
    await waitFor(() => expect(screen.getAllByText(/Shell metacharacters are not allowed/).length).toBeGreaterThan(0));
    expect(pcapStart).not.toHaveBeenCalled();
  });
});

describe("starting a capture", () => {
  it("POSTs exactly the contracted body and announces the accepted capture", async () => {
    ok([]);
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm({ iface: "ge-0/0/0", packets: "500", filter: "host 10.0.0.1 and port 179" });
    fireEvent.change(screen.getByLabelText(/Capture duration in seconds/i), { target: { value: "30" } });
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(1));
    expect(pcapStart).toHaveBeenCalledWith("leaf1", {
      login: LOGIN,
      interface: "ge-0/0/0",
      duration_s: 30,
      max_packets: 500,
      filter: "host 10.0.0.1 and port 179",
    });
    expect(await screen.findByText(/Capture cap-new started on ge-0\/0\/0/)).toBeTruthy();
  });

  it("omits an empty filter from the POST body", async () => {
    ok([]);
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm();
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(1));
    expect(pcapStart.mock.calls[0][1]).toEqual({
      login: LOGIN, interface: "GigabitEthernet0/0/1", duration_s: 15, max_packets: 1000,
    });
  });

  it("asks for the device login every time and drops the password once the capture starts", async () => {
    ok([]);
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} initialInterface="GigabitEthernet2" />);
    await screen.findByText(/No capture has run on this device/);
    fireEvent.click(startBtn());
    expect(await screen.findByText(USERNAME_MESSAGE)).toBeTruthy();
    expect(screen.getByText(PASSWORD_MESSAGE)).toBeTruthy();
    expect(pcapStart).not.toHaveBeenCalled();

    signIn();
    expect((screen.getByLabelText("Device password") as HTMLInputElement).type).toBe("password");
    fireEvent.click(startBtn());
    await waitFor(() => expect((screen.getByLabelText("Device password") as HTMLInputElement).value).toBe(""));
    expect((screen.getByLabelText("Device username") as HTMLInputElement).value).toBe("jdoe");
    expect(JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage })).not.toContain("typed-secret");
  });

  it("signs in with a private key, and sends no password with it", async () => {
    ok([]);
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} initialInterface="GigabitEthernet2" />);
    await screen.findByText(/No capture has run on this device/);
    signIn();
    fireEvent.click(screen.getByRole("radio", { name: "Private key" }));
    fireEvent.change(screen.getByLabelText("Private key", { selector: "textarea" }), { target: { value: "KEY" } });
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(1));
    expect(pcapStart.mock.calls[0][1].login).toEqual({ username: "jdoe", key: "KEY" });
  });

  it("never carries a typed login to another device", async () => {
    ok([]);
    const { rerender } = render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    signIn();
    rerender(<DevicePcapPanel device={{ ...DEVICE, id: "leaf2" }} />);
    await waitFor(() => expect((screen.getByLabelText("Device password") as HTMLInputElement).value).toBe(""));
  });

  it("renders a 409 as 'already running' rather than an error", async () => {
    ok([]);
    pcapStart.mockRejectedValue(new Error("409 Conflict: "));
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm();
    fireEvent.click(startBtn());
    expect(await screen.findByText(RUNNING_MESSAGE)).toBeTruthy();
  });

  it("renders a 400 guardrail breach with the server's own reason inline", async () => {
    ok([]);
    pcapStart.mockRejectedValue(new Error('400 Bad Request: {"error":"duration_s must be between 1 and 60"}'));
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm();
    fireEvent.click(startBtn());
    expect(await screen.findByText("duration_s must be between 1 and 60")).toBeTruthy();
  });

  it("renders a server 403 inline even though the client thought it could write", async () => {
    ok([]);
    pcapStart.mockRejectedValue(new Error("403 Forbidden: "));
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm();
    fireEvent.click(startBtn());
    expect(await screen.findByText(NO_PERMISSION_MESSAGE)).toBeTruthy();
  });

  it("disables the form and says why for a read-only operator", async () => {
    ok([DONE], 1);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    await waitFor(() => expect(screen.getByText(NO_PERMISSION_MESSAGE)).toBeTruthy());
    expect((startBtn() as HTMLButtonElement).disabled).toBe(true);
    // No destructive action is offered at all below write.
    expect(screen.queryByRole("button", { name: /Delete capture/ })).toBeNull();
  });
});

describe("download", () => {
  it("fetches the file and reports the size, with the blocked-download caveat", async () => {
    ok();
    pcapDownload.mockResolvedValue(undefined);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    fireEvent.click(screen.getByRole("button", { name: /Download .*\.pcap.*cap-done/ }));
    await waitFor(() => expect(pcapDownload).toHaveBeenCalledWith("leaf1", "cap-done", "leaf1-GigabitEthernet0_0_1-20260901-120000Z.pcap"));
    expect(await screen.findByText(/Downloading leaf1-GigabitEthernet0_0_1-20260901-120000Z\.pcap \(2\.0 KB\)/)).toBeTruthy();
    expect(screen.getByText(/opens in Wireshark when/)).toBeTruthy();
    expect(screen.getByText(/this browser blocked the download/)).toBeTruthy();
  });

  it("calls a text capture a .txt file, and says so before the start", async () => {
    ok();
    pcapList.mockResolvedValue({
      items: [{ ...DONE, format: "text" }],
      capability: { supported: true, filter_supported: true, format: "text", platform: "Cisco SD-WAN vEdge (Viptela OS)", supported_platforms: [] },
    });
    pcapDownload.mockResolvedValue(undefined);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    expect(screen.getByTestId("pcap-text-only").textContent).toMatch(/packet headers only.*\.txt/);
    const button = screen.getByRole("button", { name: /Download .*\.txt.*cap-done/ });
    expect(button.textContent?.trim()).toBe("GigabitEthernet0_0_1.txt");
    fireEvent.click(button);
    await waitFor(() => expect(pcapDownload).toHaveBeenCalledWith("leaf1", "cap-done", "leaf1-GigabitEthernet0_0_1-20260901-120000Z.txt"));
  });

  it("notes a 403 on download inline", async () => {
    ok();
    pcapDownload.mockRejectedValue(new Error("403 Forbidden: "));
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    fireEvent.click(screen.getByRole("button", { name: /Download .*\.pcap.*cap-done/ }));
    expect(await screen.findByText(NO_PERMISSION_MESSAGE)).toBeTruthy();
  });
});

describe("delete", () => {
  it("asks for confirmation and only then sends DELETE", async () => {
    ok();
    pcapDelete.mockResolvedValue(undefined);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");

    fireEvent.click(screen.getByRole("button", { name: "Delete capture cap-done" }));
    expect(pcapDelete).not.toHaveBeenCalled();
    expect(screen.getByText(/removes the capture file for everyone/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Confirm deleting capture cap-done" }));
    await waitFor(() => expect(pcapDelete).toHaveBeenCalledWith("leaf1", "cap-done"));
    expect(await screen.findByText("Capture cap-done deleted.")).toBeTruthy();
    // The list is re-read from the server, never patched optimistically.
    expect(pcapList).toHaveBeenCalledTimes(2);
  });

  it("cancels without sending anything", async () => {
    ok();
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText("cap-done");
    fireEvent.click(screen.getByRole("button", { name: "Delete capture cap-done" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel deleting capture cap-done" }));
    expect(pcapDelete).not.toHaveBeenCalled();
    expect(screen.queryByText(/removes the capture file for everyone/)).toBeNull();
  });
});

describe("polling — bounded, and it stops", () => {
  const tick = async (ms: number) => {
    await act(async () => {
      vi.advanceTimersByTime(ms);
      await Promise.resolve();
      await Promise.resolve();
    });
  };

  it("polls a running capture every 2 s and STOPS once it reports done", async () => {
    vi.useFakeTimers();
    ok([RUNNING]);
    // The list re-read that follows a terminal poll must agree with it, or the
    // panel would legitimately re-arm on a capture the server still calls running.
    const finished = { ...RUNNING, status: "stored" as const, ended_at: "2026-09-01T12:30:15Z", packets: 300, bytes: 4096 };
    pcapList.mockResolvedValueOnce({ items: [RUNNING] }).mockResolvedValue({ items: [finished] });
    pcapCapture.mockResolvedValueOnce({ ...RUNNING, packets: 90 }).mockResolvedValueOnce(finished);
    render(<DevicePcapPanel device={DEVICE} />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    await tick(2000);
    expect(pcapCapture).toHaveBeenCalledTimes(1);
    await tick(2000);
    expect(pcapCapture).toHaveBeenCalledTimes(2);

    // Terminal: no further poll is ever armed, however long we wait.
    await tick(2000);
    await tick(20000);
    expect(pcapCapture).toHaveBeenCalledTimes(2);
  });

  it("stops polling when the capture reports failed", async () => {
    vi.useFakeTimers();
    ok([RUNNING]);
    const broken = { ...RUNNING, status: "failed" as const, ended_at: "2026-09-01T12:30:04Z", error: "no such interface" };
    pcapList.mockResolvedValueOnce({ items: [RUNNING] }).mockResolvedValue({ items: [broken] });
    pcapCapture.mockResolvedValue(broken);
    render(<DevicePcapPanel device={DEVICE} />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    await tick(2000);
    expect(pcapCapture).toHaveBeenCalledTimes(1);
    await tick(20000);
    expect(pcapCapture).toHaveBeenCalledTimes(1);
  });

  // Review finding 3.11-07.
  it("a poll that FAILS does not rewrite the capture's status to Failed", async () => {
    vi.useFakeTimers();
    ok([RUNNING]);
    pcapCapture.mockRejectedValue(new Error("502 Bad Gateway: {}"));
    render(<DevicePcapPanel device={DEVICE} />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    await tick(2000);
    expect(pcapCapture).toHaveBeenCalledTimes(1);

    // The row still says what the DEVICE last said. Rewriting it to `failed`
    // to stop the effect re-arming made one 502 show a running capture as
    // Failed for good and hid the download for the file that did complete.
    const row = screen.getByRole("table", { name: /Packet captures for/ }).querySelector("tbody tr");
    expect(row?.textContent).toContain("Running");
    expect(screen.queryByText("Failed")).toBeNull();

    // And the polling still stops — the effect is not re-armed.
    await tick(30000);
    expect(pcapCapture).toHaveBeenCalledTimes(1);
  });

  it("never polls at all when no capture is running", async () => {
    vi.useFakeTimers();
    ok([DONE, FAILED]);
    render(<DevicePcapPanel device={DEVICE} />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    await tick(30000);
    expect(pcapCapture).not.toHaveBeenCalled();
  });
});

describe("interface picker", () => {
  it("offers the device's discovered ports when the inventory has any", async () => {
    pcapList.mockResolvedValue({ items: [] });
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({
      interfaces: [
        { device: "leaf1", port_id: "leaf1:Gi0/0/2", port_name: "Gi0/0/2", if_alias: "to-spine1" },
        { device: "leaf1", port_id: "leaf1:Gi0/0/1", port_name: "Gi0/0/1", if_alias: "" },
      ],
      total: 2,
    });
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    await waitFor(() => expect(screen.getByRole("option", { name: "Gi0/0/1" })).toBeTruthy());
    expect(screen.getByRole("option", { name: "Gi0/0/2 — to-spine1" })).toBeTruthy();
    // With a picker there is no free-text field and no vendor hint.
    expect(screen.queryByPlaceholderText("GigabitEthernet0/0/1")).toBeNull();
  });

  it("falls back to a free-text field carrying the vendor's naming hint", async () => {
    ok([]);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    expect(screen.getByPlaceholderText("GigabitEthernet0/0/1")).toBeTruthy();
    expect(screen.getByText(/Type the interface name exactly as the device reports it/)).toBeTruthy();
  });
});

// ── 2026-12-12: per-interface entry point, capability, redesign ────────────

const CAP_OK = { supported: true, filter_supported: true, platform: "Cisco IOS-XE", supported_platforms: ["Arista EOS", "Cisco IOS-XE"] };

describe("pre-filled from the Interfaces tab", () => {
  it("opens with the chosen interface and POSTs it", async () => {
    pcapList.mockResolvedValue({ items: [], capability: CAP_OK });
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} initialInterface="GigabitEthernet2" />);
    await screen.findByText(/No capture has run on this device/);
    // The chosen interface is selectable even before any inventory names it.
    expect((screen.getByLabelText("Interface to capture on") as HTMLSelectElement).value).toBe("GigabitEthernet2");
    expect(screen.getByText("Chosen from the Interfaces tab.")).toBeTruthy();
    expect(screen.getByTestId("pcap-summary").textContent).toContain("GigabitEthernet2");
    signIn();
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(1));
    expect(pcapStart.mock.calls[0][1]).toEqual({ login: LOGIN, interface: "GigabitEthernet2", duration_s: 15, max_packets: 1000 });
  });

  it("still validates a pre-filled interface — a bad name never leaves the browser", async () => {
    pcapList.mockResolvedValue({ items: [], capability: CAP_OK });
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    render(<DevicePcapPanel device={DEVICE} initialInterface="Gi1;reload" />);
    await screen.findByText(/No capture has run on this device/);
    fireEvent.click(startBtn());
    expect(await screen.findByText(/not a valid interface name/)).toBeTruthy();
    expect(pcapStart).not.toHaveBeenCalled();
  });

  it("offers the device's IF-MIB interfaces (by device id) in the picker", async () => {
    ok([]);
    metricsQuery.mockImplementation((q: string) => Promise.resolve({
      status: "success",
      data: {
        resultType: "vector",
        result: q.startsWith("device_if_oper_status")
          ? [{ metric: { device: "leaf1", ifName: "Ethernet1", ifAlias: "uplink" }, value: [0, "1"] }]
          : [],
      },
    }));
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    await waitFor(() => expect(screen.getByRole("option", { name: "Ethernet1 — uplink" })).toBeTruthy());
    expect(metricsQuery.mock.calls[0][0]).toBe('device_if_oper_status{device="leaf1"}');
  });
});

describe("capability — only where a capture can run", () => {
  it("a platform with no capture commands gets the reason and no Start button", async () => {
    pcapList.mockResolvedValue({
      items: [DONE],
      capability: { supported: false, filter_supported: false, platform: "Cisco ASA", supported_platforms: ["Arista EOS", "Cisco IOS-XE", "Cisco NX-OS", "Juniper Junos"] },
    });
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    render(<DevicePcapPanel device={DEVICE} />);
    const msg = await screen.findByTestId("pcap-unsupported");
    expect(msg.textContent).toBe(
      "Packet capture is not available for Cisco ASA yet. " +
      "It is available today for Arista EOS, Cisco IOS-XE, Cisco NX-OS and Juniper Junos.",
    );
    expect(screen.queryByRole("button", { name: /Start a packet capture/i })).toBeNull();
    // History stays readable.
    expect(screen.getByText("cap-done")).toBeTruthy();
  });

  it("a platform that cannot filter disables the filter step and says why", async () => {
    pcapList.mockResolvedValue({ items: [], capability: { ...CAP_OK, filter_supported: false } });
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    expect((screen.getByPlaceholderText("host 10.0.0.1 and port 179") as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByText(/This platform cannot filter a capture/)).toBeTruthy();
  });

  it("the feature-off card says what enables it — the switch and your own login", async () => {
    pcapList.mockRejectedValue(new Error("404 Not Found: "));
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    render(<DevicePcapPanel device={DEVICE} />);
    const card = await screen.findByTestId("pcap-off");
    expect(card.textContent).toContain("Packet capture is off.");
    expect(card.textContent).toContain("your own login on the device");
    expect(card.textContent).toContain("Platform › Features");
  });
});

describe("the redesigned form", () => {
  it("numbers the steps in order", async () => {
    ok([]);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    const steps = Array.from(document.querySelectorAll(".pcap-step-t")).map((h) => h.textContent);
    expect(steps).toEqual(["Step 1: Interface", "Step 2: Filter (optional)", "Step 3: Limits", "Step 4: Your device login", "Step 5: Start"]);
  });

  it("drops a field's refusal once the operator edits it", async () => {
    ok([]);
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm({ packets: "10001" });
    fireEvent.click(startBtn());
    expect(await screen.findByText(/A capture may collect 1-10,000 packets/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/Max packets/i), { target: { value: "500" } });
    expect(screen.queryByText(/A capture may collect 1-10,000 packets/)).toBeNull();
  });

  it("shows a live card with progress for a capture started here", async () => {
    pcapList.mockResolvedValueOnce({ items: [], capability: CAP_OK })
      .mockResolvedValue({ items: [{ ...RUNNING, capture_id: "cap-new", started_at: new Date().toISOString() }], capability: CAP_OK });
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [] });
    pcapStart.mockResolvedValue({ capture_id: "cap-new", status: "running", expires_at: "2026-09-01T13:00:00Z" });
    pcapCapture.mockResolvedValue({ ...RUNNING, capture_id: "cap-new" });
    render(<DevicePcapPanel device={DEVICE} />);
    await screen.findByText(/No capture has run on this device/);
    fillForm();
    fireEvent.click(startBtn());
    const live = await screen.findByTestId("pcap-live");
    expect(live.textContent).toContain("GigabitEthernet0/0/1");
    expect(live.textContent).toContain("stops at 15 s or 1,000 packets");
    expect(screen.getByRole("progressbar", { name: "Capture time used" })).toBeTruthy();
    expect((startBtn() as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("a saved account for captures", () => {
  it("starts without a login, and lets the user type their own instead", async () => {
    permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
    portInterfaces.mockResolvedValue({ interfaces: [], total: 0, limit: 500, offset: 0 });
    pcapList.mockResolvedValue({
      items: [], capability: { supported: true, filter_supported: true, format: "pcap", platform: "Cisco IOS-XE", supported_platforms: [], saved_login: "capture-svc" },
    });
    pcapStart.mockResolvedValue({ capture_id: "cap-1", status: "running", expires_at: "2026-12-13T12:00:00Z" });
    render(<DevicePcapPanel device={DEVICE} />);
    expect((await screen.findByTestId("pcap-saved-login")).textContent).toContain("Signs in as capture-svc");
    expect(screen.queryByLabelText("Device password")).toBeNull();
    fireEvent.change(screen.getByPlaceholderText("GigabitEthernet0/0/1"), { target: { value: "GigabitEthernet2" } });
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(1));
    expect(pcapStart.mock.calls[0][1]).not.toHaveProperty("login");

    await waitFor(() => expect((screen.getByRole("button", { name: "Use my own login" }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: "Use my own login" }));
    fireEvent.click(startBtn());
    expect(await screen.findByText(PASSWORD_MESSAGE)).toBeTruthy(); // half a login is never swapped for the saved one
    expect(pcapStart).toHaveBeenCalledTimes(1);
    signIn();
    fireEvent.click(startBtn());
    await waitFor(() => expect(pcapStart).toHaveBeenCalledTimes(2));
    expect(pcapStart.mock.calls[1][1].login).toEqual(LOGIN);
  });
});

it("a login typed earlier in the session is named as the user's own", async () => {
  permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
  portInterfaces.mockResolvedValue({ interfaces: [], total: 0, limit: 500, offset: 0 });
  pcapList.mockResolvedValue({
    items: [], capability: { supported: true, filter_supported: true, supported_platforms: [], saved_login: "noc", login_source: "session", login_kept: true },
  });
  render(<DevicePcapPanel device={DEVICE} />);
  expect((await screen.findByTestId("pcap-saved-login")).textContent).toContain("Signs in as noc, the login you typed earlier.");
  fireEvent.click(screen.getByRole("button", { name: "Use another login" }));
  expect(screen.getByText("Kept in memory until you sign out. Never stored.")).toBeTruthy();
});

it("the Correlix sign-in is named, and another login can be typed instead", async () => {
  permissions.mockResolvedValue({ role: "operator", permissions: { infrastructure: 2 } });
  portInterfaces.mockResolvedValue({ interfaces: [], total: 0, limit: 500, offset: 0 });
  pcapList.mockResolvedValue({
    items: [], capability: { supported: true, filter_supported: true, supported_platforms: [], saved_login: "anna", login_source: "correlix" },
  });
  render(<DevicePcapPanel device={DEVICE} />);
  expect((await screen.findByTestId("pcap-saved-login")).textContent).toContain("Signs in as anna, your Correlix sign-in.");
  fireEvent.click(screen.getByRole("button", { name: "Use another login" }));
  expect(screen.getByRole("button", { name: "Use my Correlix sign-in" })).toBeTruthy();
});
